//! The orchestration **drive loop** (drive-loop slice 002) — the thin coordinator
//! that turns the proven phase 3–6 pure cores into a running fleet
//! (spec-growlight-orchestrator §6 scheduler, §7 admission, §8 control, §15
//! operational must-haves).
//!
//! ## What this is (and isn't)
//!
//! [`DriveLoop::tick`] is the daemon's per-cycle coordinator. It instantiates
//! nothing new — it *binds* the existing cores: the pure scheduler
//! ([`crate::scheduler::pick`] / [`parked`]), the [`Supervisor`] (which itself
//! owns the [`crate::admission::AdmissionGovernor`] and the live
//! [`crate::supervisor::AgentBackend`]), and the daemon's control state
//! ([`Daemon::take_pending_stop`] / [`Daemon::drain_inject_lane`] /
//! [`Daemon::is_paused`]). Each tick, for the configured fleet:
//!
//! 1. **Honor control** at the per-agent boundary (spec §8): a pending boundary
//!    stop (`stop_after_slice` / `stop_after_iteration`) is read once and the
//!    agent retired when it next reaches its boundary; the boundary-async inject
//!    lane is drained (delivered at the agent's next baton, never mid-iteration);
//!    `pause` gates admission so a paused fleet starts and rolls nothing.
//! 2. **Observe + re-roll** (spec §15): each agent's [`AgentHealth`] feeds
//!    [`Supervisor::poll`]; a crash surfaces a [`NotifyEvent::AgentCrashed`] and
//!    schedules a capped-backoff re-roll, performed by [`Supervisor::tick`].
//! 3. **Schedule + admit + spawn** (spec §6/§7): the [`Snapshot`] picks each idle
//!    member's next workable part (pinned-with-fallback, pivot-on-block); an
//!    admitted [`Intent::Start`](crate::admission::Intent) spawns it via the live
//!    backend under the per-device cap, a queued/refused one is held.
//!
//! The hard logic already exists and is unit-proven in isolation; this loop is the
//! thin binding around it. The live data sources are **default-deferred seams**,
//! exactly like [`crate::leases::ThrashClear`] / [`crate::notify_dispatch::BusEmit`]:
//!
//! - [`QueueSource`] — the live impl pulls keeperd's per-queue managed regions;
//!   wiring that pull is `growlight-wire-loose-ends`.
//! - [`BudgetSampleSource`] — the live impl is the per-agent
//!   [`ClaudeBackend`] budget cell (slice 003); each tick the loop folds every
//!   agent's reading into its **owned** [`UsageAggregator`] and gates admission on
//!   the aggregate. [`RateSource`] feeds admission's second (rate) gate — live
//!   feed is `growlight-wire-loose-ends`, [`PermissiveRate`] until then.
//! - [`AgentHealthSource`] — implemented over [`crate::claude_backend::ClaudeBackend`]
//!   (slice 001), so the live loop reads real `stream-json` heartbeats.
//!
//! Keeping the sources behind seams keeps `tick` provable over fakes (scripted
//! queues / budget / health, the slice-001 fake backend) with **no real `claude`
//! spawn**, and lets the live assembly land in the slices that own each source.
//!
//! ## Time
//!
//! [`DriveLoop::tick`] takes `now` (injected Unix seconds), like every pure core;
//! only [`spawn_drive_loop`]'s live thread reads the wall clock.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use softfig_ipc::item_repo::{Handoff, RepoState, boot_signal};

use crate::admission::{BudgetUsage, RateState};
use crate::agent_harness::StreamError;
use crate::baton_store::{FirstStep, FsEntryBatonStore, with_base_line};
use crate::claude_backend::ClaudeBackend;
use crate::config::RateLimits;
use crate::daemon::Daemon;
use crate::first_claim::{self, FirstClaim};
use crate::fleet::QueueMode;
use crate::git_probe::ProbeCache;
use crate::git_stack::{self, Repo};
use crate::notifications::NotifyEvent;
use crate::notify_dispatch::NotifyDispatcher;
use crate::opencode_backend::OpencodeBackend;
use crate::schedule::{
    Admission, HoldReason, MemberRef, ScheduleVerdict, SystemZone, ZoneSource, apply_reserve,
    evaluate,
};
use crate::scheduler::{
    ClaimHold, PartStatus, QueueState, Snapshot, classify_queue, parked, pick_for,
};
use crate::scheduler_v2::{
    self, Pick, ScheduleGate, Unit, WalkOutcome, next_unit, pick_v2_reserving,
};
use crate::state::State;
use crate::supervisor::{
    AgentHealth, AgentSpec, PollOutcome, RerollOutcome, STALL_LIMIT, StartOutcome, Supervisor,
    poll_outcome_lifecycle,
};
use crate::telemetry_capture::TelemetryTags;
use crate::usage::{UsageAggregator, UsageSample, WindowResets};
use crate::v2_repo;
use crate::v2_source::V2Load;
use softfig_ipc::model_choice::{ModelChoice, member_default};
use softfig_ipc::queue_v2::{EntryKind, EntryStatus, RestackBranch};

/// How often the live drive loop ticks: schedule, observe health, honor control,
/// re-roll. Agents run for minutes per session, so a ~1s cadence is ample — this
/// is not a hot path (mirrors [`crate::bus::BUS_POLL_MS`]).
pub const DRIVE_POLL_MS: u64 = 1_000;

/// How long the device must stay offline before the sustained-outage alert pages the
/// human (network-failsafe slice 003). Below this, an offline stretch is a BLIP: the
/// pre-spawn gate holds spawns quietly and NOTHING pages — the whole point (the
/// 2026-07-01 crash loop paged every ~30min). Past it, exactly one
/// [`NotifyEvent::NetworkOffline`](crate::notifications::NotifyEvent::NetworkOffline)
/// fires, cleared by a `NetworkRecovered` on reconnect. A few minutes: long enough to
/// ride out a normal wifi hiccup, short enough that a real outage still reaches the
/// human.
pub const OFFLINE_ALERT_THRESHOLD_SECS: i64 = 180;

/// The seam the loop reads the current multi-queue [`Snapshot`] through. The
/// production impl pulls keeperd's per-queue managed regions (the `queue` /
/// `queue:<name>` item tables) — deferred to `growlight-wire-loose-ends`; a test
/// injects a fixed snapshot.
pub trait QueueSource: Send + Sync + fmt::Debug {
    /// The current view of every queue the fleet can draw from, in fallback order.
    fn snapshot(&self) -> Snapshot;

    /// Why the fleet must not claim `part` of `queue`, read FRESH at claim time
    /// from the item's own doc (task 068): its `> Fleet:` marker, or a fail-closed
    /// hold when the doc could not be read. `None` lets the claim go ahead. The
    /// queue table carries no marker, so the snapshot can't; step 3 asks this just
    /// before every fresh claim. Defaults to `None` — a source with no item docs
    /// has no markers.
    fn claim_hold(&self, _queue: &str, _part: &str) -> Option<ClaimHold> {
        None
    }

    /// Does `part`'s item doc declare a `> Not before:` that has arrived?
    /// (growlight-schedule slice 003, §3.5.) While the schedule is closed with
    /// `tasks = true`, such an item opens its own window: a member the schedule
    /// would otherwise hold may claim it. Read fresh like
    /// [`claim_hold`](Self::claim_hold); an unreadable doc, no line, a future or
    /// unparseable time all answer `false`. Defaults to `false` — a source with
    /// no item docs has no timed items.
    fn timed_due(&self, _queue: &str, _part: &str) -> bool {
        false
    }

    /// The current content of `part`'s item doc (claude-login-pool-wiring slice
    /// 004 M-E): the milestone's `CLAUDE.md` or the task's `tasks/<id>-*.md`,
    /// whichever shape `part` is. Read FRESH each tick by the reconcile pass
    /// that un-parks a model-refused member when its item's `> Model:` has
    /// moved off the latched refusal. `None` means the doc could not be read
    /// (keeperd Locked, two docs sharing one task number, a sealed region
    /// hiding the metadata, no such id); the reconcile treats "unreadable"
    /// exactly like "undeclared" — i.e. it falls back to the member default,
    /// so a transient read miss never spuriously un-parks. Defaults to `None`
    /// so a test source that never serves an item doc keeps the pre-slice-004
    /// shape of "no reconcile un-park ever fires".
    fn read_item_doc(&self, _part: &str) -> Option<String> {
        None
    }
}

/// How long a claim hold found by the claim-time marker read is trusted before
/// the doc is read again (task 068). Within it a held part is skipped without a
/// keeperd read every ~1s tick; past it the next pick re-reads, so removing a
/// `> Fleet: no` line frees the item within a minute.
pub const HOLD_RECHECK_SECS: i64 = 60;

/// How often the loop re-asserts each live legacy member's claim to keeperd
/// (review 042 G74-5). keeperd's holder map is in memory and rebuilt empty on
/// every daemon start, and task 074 refuses a member's handoff
/// `set_item_status` on an item with no recorded holder — so after a keeperd
/// cycle the loop re-records it (`active` + `holder` + `if_status = "active"`,
/// idempotent, no commit). At this cadence the post-cycle refusal window is
/// about half a minute, which the refusal text and protocol-fleet step 7c tell
/// a member to wait out.
pub const CLAIM_REASSERT_SECS: i64 = 30;

/// Period (in ticks) between re-scans of the on-disk per-slot usage directory
/// into [`RateLimitHolds`](crate::rate_limit_holds::RateLimitHolds), when the
/// live assembly points the loop at one via
/// [`DriveLoop::with_usage_by_profile_dir`] (claude-login-pool-wiring slice 002
/// M-B part 1). The first tick runs the seed (count ≡ 0), and every N-th tick
/// thereafter re-scans so a sibling writer — an interactive statusline, slice
/// 009's per-slot capture — reaches admission within one window on a running
/// daemon. Not inotify-driven: on a 1-tick/second loop this is roughly every
/// ten seconds, which is dense enough that a race between the file write and
/// a member spawn almost never catches the member's picker before the hold
/// lands, and sparse enough that a quiet fleet is not thrashing the disk.
pub const RESCAN_USAGE_BY_PROFILE_EVERY_TICKS: u64 = 10;

/// The seam the loop **claims** a picked part through before spawning its agent
/// — the WRITE counterpart to [`QueueSource`]'s read. Marking the part `active`
/// in keeperd's queue table is what closes the fallback double-assignment window
/// across ticks: once claimed, the next [`snapshot`](QueueSource::snapshot) shows
/// the part `active`, so every other agent's fallback [`pick`] flows past it. The
/// claim **gates** the spawn — it is issued between admission admitting and the
/// backend spawning ([`Supervisor::start_claiming`](crate::supervisor::Supervisor::start_claiming))
/// — so a claim that cannot be confirmed never leaves an agent running on an
/// unclaimed part. The production impl is a `set_item_status(... active)` write
/// over `call_reconnecting` ([`crate::claim::KeeperdPartClaimer`]); a test injects
/// a scripted claim result.
pub trait PartClaimer: Send + Sync + fmt::Debug {
    /// Claim `(queue, part)` for `holder` (the agent about to spawn) — mark it
    /// `active` in keeperd's queue table, stamped with the claimant's id so
    /// keeperd's holder-identity CAS refuses a later claim of the same part by a
    /// *different* agent (milestone #40, defense-in-depth behind the loop's own
    /// `assignments` dedup). `Ok(())` means the part is now ours (idempotent:
    /// re-claiming a part this agent already holds `active` is a no-op success).
    /// `Err(reason)` means the claim could NOT be confirmed (keeperd refused —
    /// another part is active OR the part is held by a different agent — was
    /// unreachable, or the write was ambiguous): the loop must NOT spawn on it.
    fn claim(&self, queue: &str, part: &str, holder: &str) -> Result<(), String>;

    /// Re-record `holder` as `(queue, part)`'s holder while the part is still
    /// `active` (review 042 G74-5) — the claim again, made conditional so it can
    /// never re-activate a part its member just handed off. Called after each
    /// re-roll and every [`CLAIM_REASSERT_SECS`] for each live assignment, which
    /// heals keeperd's holder map after a cycle. `Err` is journaled and retried
    /// on the next beat; it gates nothing.
    fn reassert(&self, queue: &str, part: &str, holder: &str) -> Result<(), String>;
}

/// The seam the loop **item-parks** a part through when its member exits
/// `BLOCKED_ON_HUMAN` / `STUCK` — the WRITE that records the block on the ITEM
/// rather than by sticking the member on its slot. The sibling of
/// [`PartClaimer`]: a claim writes `active` *before* a spawn; this writes
/// `blocked` *after* a human-block exit. Marking the part `blocked` in keeperd's
/// queue table is what makes the next [`snapshot`](QueueSource::snapshot)'s
/// [`classify_queue`](crate::scheduler::classify_queue) park that queue, so the
/// just-released member's [`pick`] pivots past it to other workable work
/// (pivot-on-block, spec §6) and the blocked head surfaces to the §9 alert. Unlike
/// a claim it does NOT gate anything — the member has already exited and been
/// released — so it is **fail-soft**: a write that cannot be confirmed leaves the
/// part `active`, and the next tick retries the block when the freed member
/// re-resolves to (and re-blocks) that still-`active` part. The production impl is
/// a `set_item_status(... blocked)` write over `call_reconnecting`
/// ([`crate::claim::KeeperdItemParker`]); a test scripts the result.
pub trait ItemParker: Send + Sync + fmt::Debug {
    /// Mark `(queue, part)` `blocked` in keeperd's queue table. `Ok(())` means the
    /// block landed (idempotent: re-blocking an already-`blocked` part is a no-op
    /// success). `Err(reason)` means it could not be confirmed — fail-soft: the
    /// member is already released, the local snapshot is item-parked regardless (so
    /// this tick still pivots + alerts), and the next tick retries.
    fn park_item(&self, queue: &str, part: &str) -> Result<(), String>;
}

/// The seam the loop reads each agent's latest reading of the **shared** account
/// budget pool through, to fold into the loop's owned cross-agent
/// [`UsageAggregator`]. The aggregate then gates admission and fires the §9 usage
/// alert. Implemented over the live [`ClaudeBackend`]'s per-agent budget cell
/// (drive-loop slice 003); a test injects per-agent readings.
pub trait BudgetSampleSource: Send + Sync + fmt::Debug {
    /// `agent`'s latest reading of the shared pool, or `None` if it has not
    /// reported a parseable reserve yet (so the aggregator skips it this tick).
    fn budget(&self, agent: &str) -> Option<BudgetUsage>;

    /// The instant admission may re-probe any rate-limit window `agent` reports as
    /// `rejected`, or `None`. The loop holds admission until this boundary then
    /// auto-resumes — the deleted `--auto` governor's timed-resume (task 037); the
    /// reopen is the wire's `resetsAt` or a pinned bounded fail-safe (fix ①), and a
    /// `warning` never sets one (fix ②). Defaulted to `None` so a seam that carries
    /// no rate-limit signal opts out; the live backend overrides it.
    fn rate_limit_reopen(&self, _agent: &str) -> Option<i64> {
        None
    }

    /// The window boundaries `agent`'s latest reading was taken against (task 048),
    /// folded into the sample so the aggregator can void a window that has
    /// demonstrably reset since the read — a bound age alone cannot supply, because
    /// the windows are anchored rather than rolling from the read. Defaulted to
    /// [`WindowResets::UNKNOWN`] so a seam with no rate-limit signal opts out and
    /// keeps the age bound alone; the live backend overrides it.
    fn budget_resets(&self, _agent: &str) -> WindowResets {
        WindowResets::UNKNOWN
    }

    /// The claude-login slot name this sample should be tagged with (slice 008),
    /// or `None` for a source that carries no profile signal. The live
    /// [`Arc<ClaudeBackend>`] impl returns the member's locked active slot (or
    /// `home` with no store); opencode's impl stays `None` — opencode's budget
    /// is `None` anyway, so no sample is written. Defaulted to `None` so test
    /// fakes without a profile concept continue to work; the step-0 and
    /// health-pass hold-set sites fold `None` into the `home` back-compat key.
    fn profile_for(&self, _agent: &str) -> Option<String> {
        None
    }
}

impl BudgetSampleSource for Arc<ClaudeBackend> {
    fn budget(&self, agent: &str) -> Option<BudgetUsage> {
        // Disambiguate from this trait method: call the inherent one on the
        // backed `ClaudeBackend`.
        self.as_ref().budget(agent)
    }

    fn rate_limit_reopen(&self, agent: &str) -> Option<i64> {
        self.as_ref().rate_limit_reopen(agent)
    }

    fn budget_resets(&self, agent: &str) -> WindowResets {
        self.as_ref().budget_resets(agent)
    }

    fn profile_for(&self, agent: &str) -> Option<String> {
        self.as_ref().active_profile(agent)
    }
}

/// The seam the loop reads a member's **admission profile set** through
/// (slice 008) — the claude-login slots the member could spawn on this tick.
/// An unpooled claude member has one slot (its active one, or `home` with no
/// store); a pooled member has its pool; an opencode member has none (empty).
///
/// The hold check `self.rate_limit_holds.member_fully_held(profiles)` reads
/// this: a member whose every slot is held waits for the earliest window
/// reopen, while a sibling with any un-held slot keeps running — the exact
/// per-account isolation review 047 B3 asked for.
///
/// Live impl in [`crate::fleet::assemble_fleet`] over the configured fleet +
/// [`ClaudeBackend::active_profile`] (pooled → the pool, unpooled → `[active]`
/// or `[home]`). A test fakes it with a scripted
/// `BTreeMap<agent, Vec<slot>>`; the [`AssumeHomeProfile`] default keeps every
/// loop built by [`DriveLoop::new`] on the pre-switcher back-compat key
/// (`["home"]`) so an untouched test continues to behave as it did.
pub trait ProfileResolver: Send + Sync + fmt::Debug {
    /// `agent`'s admission profile set as of this tick. An empty vec is never
    /// held through `RateLimitHolds::member_fully_held` (opencode).
    fn admission_profiles(&self, agent: &str) -> Vec<String>;
}

/// The default [`ProfileResolver`]: every agent reports `["home"]` — the
/// pre-switcher single-slot key. A loop built through [`DriveLoop::new`]
/// without opting into a resolver reads exactly the pre-slice-008 single
/// global hold, and the back-compat finish-check reduces to that.
#[derive(Debug, Default, Clone, Copy)]
pub struct AssumeHomeProfile;

impl ProfileResolver for AssumeHomeProfile {
    fn admission_profiles(&self, _agent: &str) -> Vec<String> {
        vec!["home".to_string()]
    }
}

/// opencode contributes **nothing** to the Anthropic budget aggregate — both
/// methods are structurally `None` (see [`OpencodeBackend::budget`]). The impl
/// exists so the same `Arc` fills this seam like every other, not because there is
/// a reading to fold: a synthetic percentage here would corrupt the admission gate
/// that governs the claude members.
impl BudgetSampleSource for Arc<OpencodeBackend> {
    fn budget(&self, agent: &str) -> Option<BudgetUsage> {
        // Disambiguate from this trait method: call the inherent one on the
        // backed `OpencodeBackend`.
        self.as_ref().budget(agent)
    }

    fn rate_limit_reopen(&self, agent: &str) -> Option<i64> {
        self.as_ref().rate_limit_reopen(agent)
    }
}

/// The seam the loop reads the per-minute **rate** (TPM/RPM) through, admission's
/// second gate alongside the budget aggregate. The loop is the clock authority —
/// it passes the tick's `now` so the source can sum its **rolling** trailing
/// minute (the meter samples and the read share one unix-seconds clock). The live
/// feed is [`LiveRate`] over the backend's per-agent meters (`growlight-live-fleet`
/// slice 006); [`PermissiveRate`] is the test/default seam that grants headroom.
pub trait RateSource: Send + Sync + fmt::Debug {
    /// The rolling-minute rate reading as of `now` (unix seconds).
    fn rate(&self, now: i64) -> RateState;
}

/// The default/test [`RateSource`]: generous per-minute headroom so the rate gate
/// never refuses. The production assembly wires [`LiveRate`] instead (slice 006);
/// this stays as the `DriveLoop` default seam and the fixture a test injects when
/// it wants the rate gate out of the way.
#[derive(Debug, Default, Clone, Copy)]
pub struct PermissiveRate;

impl RateSource for PermissiveRate {
    fn rate(&self, _now: i64) -> RateState {
        RateState {
            tpm_used: 0,
            rpm_used: 0,
            tpm_limit: u32::MAX,
            rpm_limit: u32::MAX,
            tpm_per_agent: 0,
            rpm_per_agent: 0,
        }
    }
}

/// The fleet-wide rolling-minute meter [`LiveRate`] reads its numerator from.
///
/// A separate trait from [`RateSource`] because the two answer different
/// questions: this one is "how many tokens/requests did the fleet actually burn in
/// the trailing minute", with no notion of a *limit* — the limits are the device's
/// ([`RateLimits`]), not the backend's. Introduced by opencode-fleet-backend slice
/// 005: with a per-member backend the meter is no longer one concrete
/// [`ClaudeBackend`], and admission must sum EVERY backend's window or a mixed
/// roster under-reports its own burn. Tokens per minute mean the same thing on
/// either provider, so unlike the 5h/7d account budget this window really is
/// provider-neutral and really does aggregate.
pub trait RateMeter: Send + Sync + fmt::Debug {
    /// The fleet-wide `(tpm_used, rpm_used)` in the minute trailing `now` (unix
    /// seconds). Saturating, never panicking, on a pathological sum.
    fn rate_used(&self, now: i64) -> (u32, u32);
}

impl RateMeter for ClaudeBackend {
    fn rate_used(&self, now: i64) -> (u32, u32) {
        // Disambiguate from this trait method: call the inherent one.
        ClaudeBackend::rate_used(self, now)
    }
}

impl RateMeter for OpencodeBackend {
    fn rate_used(&self, now: i64) -> (u32, u32) {
        // Disambiguate from this trait method: call the inherent one.
        OpencodeBackend::rate_used(self, now)
    }
}

/// The live [`RateSource`] (slice 006): admission's second window from real data.
/// Reads the **fleet-wide** rolling-minute `(tpm_used, rpm_used)` off a
/// [`RateMeter`] — the per-agent meters each backend's harness keeps, fed from
/// whatever that backend's wire format reports as a completed turn's token cost —
/// and pairs it with the per-device [`RateLimits`]. This is what replaces
/// [`PermissiveRate`] in [`crate::fleet::assemble_fleet`], so the TPM/RPM burst
/// gate actually gates (spec §7 "two windows, not one"; §15).
///
/// The meter is held behind an `Arc` shared with whatever the supervisor spawns
/// through and the budget/health sources read — one set of cells, read from every
/// seam. Since slice 005 that is normally the
/// [`BackendRouter`](crate::backend_router::BackendRouter), which sums each
/// distinct backend exactly once.
#[derive(Debug)]
pub struct LiveRate {
    meter: Arc<dyn RateMeter>,
    limits: RateLimits,
}

impl LiveRate {
    /// Build the live rate source over `meter`'s fleet-wide window and the
    /// per-device `limits` (the account TPM/RPM ceilings + per-agent burst
    /// headroom).
    pub fn new(meter: Arc<dyn RateMeter>, limits: RateLimits) -> Self {
        Self { meter, limits }
    }
}

impl RateSource for LiveRate {
    fn rate(&self, now: i64) -> RateState {
        let (tpm_used, rpm_used) = self.meter.rate_used(now);
        RateState {
            tpm_used,
            rpm_used,
            tpm_limit: self.limits.tpm_limit,
            rpm_limit: self.limits.rpm_limit,
            tpm_per_agent: self.limits.tpm_per_agent,
            rpm_per_agent: self.limits.rpm_per_agent,
        }
    }
}

/// The seam the loop probes network reachability through BEFORE it spawns a
/// headless `claude -p` (network-failsafe slice 001). A peer launched with no
/// route to the API errors out instantly on its first request; the supervisor then
/// misreads that as a crash — punitive backoff + a false `AgentCrashed` page — so a
/// flaky link becomes a crash loop that makes no progress and pages the human (the
/// 2026-07-01 m5b-hardening incident). The gate turns "offline at spawn" into a
/// HOLD instead: no spawn, no backoff, no crash count, and the ~1s tick cadence
/// retries until the link returns.
///
/// It is an *optimisation* layered over slice 002's mid-session backstop, not a
/// lock — a drop that kills a peer mid-session is unpreventable here, and a probe
/// that cannot tell **fails open** (see [`online`](Connectivity::online)). The live
/// impl ([`RouteConnectivity`]) reads the kernel routing table (is a default route
/// present), never a network round-trip, so probing it every tick is cheap.
/// [`AssumeOnline`] is the default/test seam (always online → spawns proceed as
/// before); a test injects a fake to exercise the offline HOLD.
pub trait Connectivity: Send + Sync + fmt::Debug {
    /// `true` when the device has a route to spawn a peer over; `false` HOLDS this
    /// tick's spawns (steps 2 + 3). A probe that cannot determine the state returns
    /// `true` (**fail-open**): a false "online" costs at most one spawn that slice
    /// 002 reclassifies as a transient network exit (no penalty), whereas a false
    /// "offline" would wedge a healthy fleet — so the safe default is to let the
    /// spawn through and lean on the mid-session backstop.
    fn online(&self) -> bool;
}

/// The default/test [`Connectivity`] seam: always online, so a loop assembled
/// without a live probe spawns exactly as before (the pre-failsafe behaviour). The
/// production assembly wires [`RouteConnectivity`] instead; this stays the
/// `DriveLoop` default seam and the fixture a test injects for the online path.
/// Mirrors [`PermissiveRate`]'s deferred-default shape.
#[derive(Debug, Default, Clone, Copy)]
pub struct AssumeOnline;

impl Connectivity for AssumeOnline {
    fn online(&self) -> bool {
        true
    }
}

/// The live [`Connectivity`] probe (network-failsafe slice 001): "is there a
/// default route" read straight from the kernel routing table — `/proc/net/route`
/// (IPv4) plus `/proc/net/ipv6_route` (IPv6) — with NO network round-trip, so the
/// per-tick cost is a couple of small `/proc` reads. A default route present is the
/// signal the link is up enough to reach the API; when wifi drops, the route
/// disappears and the gate holds the spawn. It does not detect a route-up /
/// internet-down captive-portal case — that is slice 002's mid-session job; the
/// pre-spawn gate targets the common "wifi is simply off" case. Reads **fail open**
/// (a missing/unreadable `/proc` returns online) per the trait contract.
#[derive(Debug, Default, Clone, Copy)]
pub struct RouteConnectivity;

impl Connectivity for RouteConnectivity {
    fn online(&self) -> bool {
        has_default_route()
    }
}

/// `true` if the kernel has a usable default route on any interface (IPv4 or IPv6).
/// **Fail-open**: if neither routing table can be read, assume online — never wedge
/// the fleet on a probe failure. The per-table parse is a pure function of the file
/// body ([`v4_has_default`] / [`v6_has_default`]), unit-tested over `/proc`
/// fixtures.
fn has_default_route() -> bool {
    let v4 = std::fs::read_to_string("/proc/net/route").ok();
    let v6 = std::fs::read_to_string("/proc/net/ipv6_route").ok();
    if v4.is_none() && v6.is_none() {
        return true; // cannot probe → fail open, do not hold the fleet
    }
    v4.as_deref().is_some_and(v4_has_default) || v6.as_deref().is_some_and(v6_has_default)
}

/// Parse an IPv4 `/proc/net/route` body: `true` if any row is an UP default route
/// (Destination `00000000` with the `RTF_UP` flag set). Columns are whitespace-
/// separated — `Iface Destination Gateway Flags …`; the header line has a non-hex
/// Destination and so is skipped by the `00000000` match. Pure over the body.
fn v4_has_default(body: &str) -> bool {
    body.lines().any(|line| {
        let mut cols = line.split_whitespace();
        let _iface = cols.next();
        let dest = cols.next(); // col 1: destination network, hex
        let _gateway = cols.next(); // col 2
        let flags = cols.next(); // col 3: RTF_* flags, hex
        dest == Some("00000000")
            && flags
                .and_then(|f| u32::from_str_radix(f, 16).ok())
                .is_some_and(|f| f & 0x1 != 0) // RTF_UP
    })
}

/// Parse an IPv6 `/proc/net/ipv6_route` body: `true` if any row is an UP default
/// route — destination `::/0` (all-zero 32-hex network with prefix-length `00`)
/// with the `RTF_UP` flag set (column 8, hex). Pure over the body.
fn v6_has_default(body: &str) -> bool {
    body.lines().any(|line| {
        let cols: Vec<&str> = line.split_whitespace().collect();
        cols.len() >= 9
            && cols[0] == "00000000000000000000000000000000"
            && cols[1] == "00"
            && u32::from_str_radix(cols[8], 16).is_ok_and(|f| f & 0x1 != 0) // RTF_UP
    })
}

/// The network-error needles a peer's stderr tail is matched against to recognise a
/// TRANSIENT API-connection death (network-failsafe slice 002). Case-insensitive
/// substring match, curated to connection-LAYER failures a headless `claude -p`
/// prints when the link drops (reset / refused / timeout / DNS / TLS / unreachable),
/// NOT application errors — a 4xx/5xx body or a Rust panic is a genuine failure, not
/// a blip, so it must NOT appear here (that would mask a real crash as a reconnect).
const NETWORK_ERROR_NEEDLES: &[&str] = &[
    "connection reset",
    "connection refused",
    "connection closed",
    "connection error",
    "connection timed out",
    "error sending request",
    "network is unreachable",
    "no route to host",
    "temporary failure in name resolution",
    "name or service not known",
    "dns error",
    "failed to lookup address",
    "tls handshake",
    "broken pipe",
    "socket hang up",
    "econnreset",
    "econnrefused",
    "etimedout",
    "enotfound",
    "eai_again",
    "fetch failed",
    "request timed out",
];

/// `true` if any line of a peer's stderr `tail` matches a [`NETWORK_ERROR_NEEDLES`]
/// signature (case-insensitive). Pure over the tail.
fn stderr_matches_network_signature(tail: &[String]) -> bool {
    tail.iter().any(|line| {
        let lower = line.to_ascii_lowercase();
        NETWORK_ERROR_NEEDLES
            .iter()
            .any(|needle| lower.contains(needle))
    })
}

/// The pure network-exit classifier (network-failsafe slice 002): does a non-zero
/// peer exit look like a TRANSIENT network death — reconnect off the baton with no
/// streak/backoff/alert — rather than a genuine crash? `true` when the device is
/// **offline at exit** (the link died and has not recovered) OR the stderr `tail`
/// carries a network-error signature (a blip that may already have recovered by the
/// time we poll — connectivity is racy across a flap, so the signature corroborates
/// it). A genuine crash is online AND shows no network signature → `false`, so the
/// historical crash path (backoff + `AgentCrashed`) is unchanged. The caller
/// restricts this to an actual `Exited` non-zero code — a hung child is never
/// reclassified. Pure `(tail, connectivity) → bool`, provable without a real network
/// or a real `claude`.
fn is_transient_network_exit(stderr_tail: &[String], online_at_exit: bool) -> bool {
    !online_at_exit || stderr_matches_network_signature(stderr_tail)
}

/// Identity of an on-disk binary, for the stale-binary guard (task 039 — the
/// growlightd counterpart of the retired task-007 `--auto` guard). A rebuild-and-
/// redeploy replaces the file at the launch path with a fresh inode (and typically
/// a new mtime/size), so any change here means the long-lived growlightd daemon is
/// now executing SUPERSEDED code. Compared by value; a missing reading (see
/// [`ExeProbe`]) never trips the guard.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExeIdentity {
    dev: u64,
    ino: u64,
    mtime: i64,
    size: u64,
}

/// The seam "what binary is on disk at growlightd's launch path right now", so the
/// stale-binary guard is unit-testable without a real reinstall — mirrors the other
/// live/deferred seams ([`Connectivity`], [`RateSource`]). The production
/// [`SystemExeProbe`] re-stats the path captured from `current_exe()` at daemon
/// start; a test scripts an identity that flips on cue.
pub trait ExeProbe: Send + Sync + fmt::Debug {
    /// The identity of the binary on disk at the daemon's launch path, or `None` if
    /// it can't be determined — a missing reading must NEVER trip the guard, so an
    /// un-stattable path simply disables it (never a false hold of a healthy fleet).
    fn current_identity(&self) -> Option<ExeIdentity>;
}

/// The production [`ExeProbe`]: re-stat the launch path captured once at daemon
/// start.
///
/// The path is taken from `current_exe()` *before* any reinstall and then
/// re-statted each tick — we must not call `current_exe()` again, because once the
/// running file is replaced `/proc/self/exe` reads back `…/softfig-growlightd
/// (deleted)`, which would never match the new on-disk file. Only growlightd's OWN
/// binary is watched (not the `claude` agent): the redeploy hazard this restores a
/// guard for is a `softfig` rebuild-and-install while the fleet is live, and
/// re-statting `claude` would false-trip on an unrelated Claude Code update — a
/// stop the fleet must not take (exactly the task-007 posture: guard your own
/// binary).
#[derive(Debug, Default)]
pub struct SystemExeProbe {
    path: Option<PathBuf>,
}

impl SystemExeProbe {
    /// Capture the running daemon's launch path now (resolved via `current_exe()`)
    /// for later re-stat. Infallible: an unresolvable path is stored as `None`,
    /// which disables the guard rather than wedging the loop.
    pub fn capture() -> Self {
        Self {
            path: std::env::current_exe().ok(),
        }
    }
}

impl ExeProbe for SystemExeProbe {
    fn current_identity(&self) -> Option<ExeIdentity> {
        self.path.as_deref().and_then(stat_identity)
    }
}

/// Stat a path into an [`ExeIdentity`] (Unix dev/ino/mtime/size); `None` if it
/// can't be statted. The filesystem read the production probe re-runs each tick.
fn stat_identity(path: &Path) -> Option<ExeIdentity> {
    use std::os::unix::fs::MetadataExt;
    let m = std::fs::metadata(path).ok()?;
    Some(ExeIdentity {
        dev: m.dev(),
        ino: m.ino(),
        mtime: m.mtime(),
        size: m.size(),
    })
}

/// The default [`QueueSource`] until the live keeperd queue feed lands
/// (`growlight-live-fleet` slice 002): an **empty** [`Snapshot`], so the
/// scheduler picks nothing and a gated-on fleet stays idle. Fail-closed — a
/// fleet assembled before its live queue source schedules zero work rather than
/// guessing at parts. Mirrors [`PermissiveRate`]'s deferred-default shape; the
/// live assembly ([`crate::fleet::assemble_fleet`]) wires this in until slice 002
/// replaces it with the real per-queue managed-region pull.
#[derive(Debug, Default, Clone, Copy)]
pub struct DeferredQueues;

impl QueueSource for DeferredQueues {
    fn snapshot(&self) -> Snapshot {
        Snapshot::default()
    }
}

/// The seam the spin guard reads a part's repo through (task 069): a session can
/// do real work and exit without a handoff, so "the repo moved" is progress too.
/// Read lazily — only on a continue clean exit that carries a NEXT ACTION, once
/// per session — and fed to [`Supervisor::poll_with_progress`]. The production
/// impl is [`crate::queue_source::KeeperdRepoProbe`]; a test scripts the reads.
pub trait RepoProbe: Send + Sync + fmt::Debug {
    /// The repo `part` of `queue` lands in and its current [`RepoState`], or
    /// `None` when it has none this machine can probe (or the read failed) — the
    /// spin guard then decides on NEXT ACTION alone. The path is the one probed,
    /// so the boot dirty-tree guard (task 064) names exactly the repo it read.
    fn repo_state(&self, queue: &str, part: &str) -> Option<(std::path::PathBuf, RepoState)>;

    /// The v2 resolution (queue-v2-parity slice 005): the local repo a v2
    /// entry of `project` lands in ([`crate::v2_repo::local_repo`], against
    /// this probe's `$HOME` / `$USER`), or `None` for a remote or ambiguous
    /// repo. Read once at claim and carried on the [`V2Assignment`].
    fn v2_repo(&self, project: &scheduler_v2::ProjectView) -> Option<std::path::PathBuf>;

    /// [`RepoState`] of an already-resolved `repo` — the v2 twin of
    /// [`RepoProbe::repo_state`]'s read half. `None` when the read failed.
    fn probe_repo(&self, repo: &std::path::Path) -> Option<RepoState>;
}

/// The default [`RepoProbe`]: no repo signal, so the spin guard is the
/// NEXT-ACTION-only guard it was before task 069.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoRepoProbe;

impl RepoProbe for NoRepoProbe {
    fn repo_state(&self, _queue: &str, _part: &str) -> Option<(std::path::PathBuf, RepoState)> {
        None
    }

    fn v2_repo(&self, _project: &scheduler_v2::ProjectView) -> Option<std::path::PathBuf> {
        None
    }

    fn probe_repo(&self, _repo: &std::path::Path) -> Option<RepoState> {
        None
    }
}

/// The seam the loop reads per-agent [`AgentHealth`] through, to feed
/// [`Supervisor::poll`]. Implemented over the live [`ClaudeBackend`] (slice 001),
/// which tracks a heartbeat-or-exit cell per agent; a test scripts the health.
pub trait AgentHealthSource: Send + Sync + fmt::Debug {
    /// `agent`'s current health, or `None` if it was never spawned (so the loop
    /// skips a `poll` it has no observation for).
    fn health(&self, agent: &str) -> Option<AgentHealth>;
}

impl AgentHealthSource for Arc<ClaudeBackend> {
    fn health(&self, agent: &str) -> Option<AgentHealth> {
        // Disambiguate from this trait method: call the inherent one on the
        // backed `ClaudeBackend`.
        self.as_ref().health(agent)
    }
}

impl AgentHealthSource for Arc<OpencodeBackend> {
    fn health(&self, agent: &str) -> Option<AgentHealth> {
        // Disambiguate from this trait method: call the inherent one on the
        // backed `OpencodeBackend`.
        self.as_ref().health(agent)
    }
}

/// The seam the loop reads a crashed agent's **stderr tail** through, to enrich an
/// [`NotifyEvent::AgentCrashed`] with the crash *reason* (crash-diagnostics slice
/// 001). Implemented over the live [`ClaudeBackend`]'s bounded per-agent in-memory
/// ring buffer; a test scripts the tail. Read ONLY when [`Supervisor::poll`]
/// classifies a crash, so a healthy tick pays nothing. The tail is ephemeral (lost
/// on a growlightd restart) — the alert, not a file, carries it forward.
pub trait AgentStderrSource: Send + Sync + fmt::Debug {
    /// `agent`'s most recent stderr lines (oldest→newest), or empty if it was never
    /// spawned / emitted nothing.
    fn stderr_tail(&self, agent: &str) -> Vec<String>;
}

impl AgentStderrSource for Arc<ClaudeBackend> {
    fn stderr_tail(&self, agent: &str) -> Vec<String> {
        // Disambiguate from this trait method: call the inherent one.
        self.as_ref().stderr_tail(agent)
    }
}

impl AgentStderrSource for Arc<OpencodeBackend> {
    fn stderr_tail(&self, agent: &str) -> Vec<String> {
        // Disambiguate from this trait method: call the inherent one.
        self.as_ref().stderr_tail(agent)
    }
}

/// The seam the loop reads a member's last **stdout** stream error through
/// (task 070): the in-band API error a headless member prints on STDOUT — a 429 /
/// `usage_limit_reached` rejection, or any errored result — which the stderr ring
/// structurally never sees (stderr carries only the `systemd-run` banner). Read
/// when a `poll` reaches a crash verdict (to classify a rate-limit death and to
/// enrich the alert) and when a rate-limit exit needs its `resets_at` for the
/// timed hold. Implemented over the live [`ClaudeBackend`]'s latched per-agent
/// [`StreamError`] cell; a test scripts it.
pub trait AgentStreamErrSource: Send + Sync + fmt::Debug {
    /// The member's most recent stdout stream error, or `None` if its stream
    /// ended without one (or the child never ran).
    fn stream_error(&self, agent: &str) -> Option<StreamError>;
}

impl AgentStreamErrSource for Arc<ClaudeBackend> {
    fn stream_error(&self, agent: &str) -> Option<StreamError> {
        self.as_ref().stream_error(agent)
    }
}

impl AgentStreamErrSource for Arc<OpencodeBackend> {
    fn stream_error(&self, _agent: &str) -> Option<StreamError> {
        // No latched in-band error signal on the opencode wire (yet) — the honest
        // "nothing observed", never another member's error.
        None
    }
}

/// The seam the loop reads an EXITED agent's terminal baton status through, to
/// feed [`Supervisor::poll`]'s retire-vs-park-vs-re-roll decision (the spin fix,
/// [[decision-growlight-fleet-loop-spin]]). Slice 002 implements it over the
/// per-member baton write-back (`agents/<id>/baton.md`); until then the live loop
/// wires [`DeferredBatonStatus`] (always `None` → the historical clean-exit
/// re-roll, so this slice ships with no behaviour change to a working member),
/// and a test scripts the status.
pub trait BatonStatusSource: Send + Sync + fmt::Debug {
    /// Read `agent`'s terminal baton for the retire-vs-re-roll decision: its
    /// `status:` field as of its last exit (`None` when no baton was
    /// written/readable — the clean-exit re-roll fallback), plus a diagnostic when
    /// the read fell back to the misrouted legacy single-agent path (task 042/035).
    fn status(&self, agent: &str) -> BatonRead;

    /// The baton FILE's last-modified time — the "handoff" instant the boot-time
    /// dirty-tree guard (task 064) compares the repo's newest dirty mtime against
    /// to tell "the tree moved after the last handoff" from "it did not". `None`
    /// when the path is unknown or the file is missing/unreadable. The default is
    /// `None` so the deferred/test sources keep the guard inert; the live
    /// [`crate::baton_store::FsBatonStore`] reads the real file.
    fn baton_mtime(&self, _agent: &str) -> Option<std::time::SystemTime> {
        None
    }

    /// The `slice:` `agent`'s baton names, when that baton is on `item` — the
    /// slice a spawn's token-telemetry rows are tagged with (token-telemetry-p1
    /// slice 004). `None` when the baton is on another item, names no slice, or
    /// is unreadable. The default is `None`, like [`baton_mtime`](Self::baton_mtime).
    fn baton_slice(&self, _agent: &str, _item: &str) -> Option<String> {
        None
    }
}

/// The result of reading an exited member's terminal baton
/// ([`BatonStatusSource::status`]): the `status:` the drive loop classifies on, plus
/// an optional misroute diagnostic the loop routes through the tick log's exit
/// entry-edge dedup instead of the store logging it per-call. A member latched
/// `Exited` (rate-limited / reconnecting) is re-read every ~1s tick, so a per-call
/// warning re-fired every second for the whole hold (task 042); routing it through
/// the SAME edge as the exit disposition makes it warn ONCE and re-arm on re-roll.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BatonRead {
    /// The frontmatter `status:` growlightd read (`None` = missing/unreadable →
    /// clean-exit re-roll).
    pub status: Option<String>,
    /// The `# NEXT ACTION` section body from the SAME baton the `status` was read
    /// from (the per-member file, or the legacy misroute fallback) — the spin-guard
    /// progress signal (task 038). The supervisor compares it across consecutive
    /// continue re-rolls: unchanged across `STALL_LIMIT` iterations means the member
    /// is wedged (no progress), mirroring the deleted `--auto` STUCK threshold
    /// (protocol step 6). `None` when absent/unreadable — a `None` never proves a
    /// repeat, so it can't trip the guard.
    pub next_action: Option<String>,
    /// `Some((legacy_path, per_member_path))` (display strings) when the status was
    /// read from the misrouted legacy single-agent baton instead of the per-member
    /// file — the diagnostic routed through the exit entry-edge. `None` on the normal
    /// per-member read.
    pub misroute: Option<(String, String)>,
}

/// The deferred (slice 001) baton-status source: no per-member baton write-back
/// exists yet, so every read is `None` and [`Supervisor::poll`] keeps the
/// historical clean-exit behaviour (re-roll). Slice 002 replaces it in the live
/// assembly with the real per-member reader. Mirrors [`DeferredQueues`].
#[derive(Debug)]
pub struct DeferredBatonStatus;

impl BatonStatusSource for DeferredBatonStatus {
    fn status(&self, _agent: &str) -> BatonRead {
        BatonRead::default()
    }
}

/// The seam the loop **seeds** a fresh member's per-member baton through, so an
/// assigned agent boots WITH its baton (`agents/<id>/baton.md`) instead of the
/// `(no baton yet)` `inject.sh` fallback — the WRITE counterpart to
/// [`BatonStatusSource`]'s read. The loop calls it on a **fresh start only** (the
/// step-3 spawn of an un-registered member, where the claimed `(queue, part)` is
/// known), BEFORE the part claim and the backend spawn, so the file exists when
/// the child's SessionStart hook cats it. A **re-roll** never re-seeds — the
/// member's own write-back from the prior iteration is what carries forward (the
/// curated state across iterations). The live impl is
/// [`crate::baton_store::FsBatonStore`] over the runtime `agents/` namespace; a
/// test records or scripts the seed.
pub trait BatonSeeder: Send + Sync + fmt::Debug {
    /// Seed `agent`'s baton from the claimed `(queue, part)`. `Ok` means the
    /// baton is laid down (the agent will boot with it) and says whether it is
    /// the member's own carried baton or a fresh one ([`SeedOutcome`]);
    /// `Err(reason)` aborts the spawn fail-closed (a member booting stateless is
    /// the bug this slice fixes) — the drive loop holds the start and retries
    /// next tick.
    fn seed(&self, agent: &str, queue: &str, part: &str) -> Result<SeedOutcome, String>;

    /// Put the boot dirty-tree `signal` (task 064) in `agent`'s baton, so the
    /// member's boot — which cats its baton via the SessionStart hook — sees it
    /// before it does new work. Read-only otherwise (no revert/stage/commit).
    /// Default no-op so the deferred/test seeders stay inert;
    /// [`crate::baton_store::FsBatonStore`] writes it for real.
    fn warn_dirty_tree(&self, _agent: &str, _signal: &str) -> Result<(), String> {
        Ok(())
    }
}

/// What a [`BatonSeeder::seed`] laid down (task 064 review G64-2) — which tells
/// the boot dirty-tree guard what the last handoff on the item was.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SeedOutcome {
    /// The member's own baton for this item was kept (a same-item fresh start,
    /// e.g. after a growlightd restart), last written at `handoff` — `None` when
    /// its time can't be read, or no baton store is wired at all.
    Kept {
        handoff: Option<std::time::SystemTime>,
    },
    /// A fresh baton was written: no prior handoff on this item exists.
    Fresh,
}

impl SeedOutcome {
    /// The handoff the boot guard compares against, or `None` when there is
    /// nothing to compare (the guard then stays silent).
    fn handoff(self) -> Option<Handoff> {
        match self {
            SeedOutcome::Kept { handoff } => handoff.map(Handoff::At),
            SeedOutcome::Fresh => Some(Handoff::Fresh),
        }
    }
}

/// The deferred [`BatonSeeder`] for the disabled/test seam: seeding is a no-op
/// success, so a loop assembled without the live store behaves as before (a member
/// boots `(no baton yet)`). The live assembly wires [`crate::baton_store::FsBatonStore`]
/// instead. Mirrors [`DeferredBatonStatus`].
#[derive(Debug)]
pub struct DeferredBatonSeeder;

impl BatonSeeder for DeferredBatonSeeder {
    /// Nothing is written, so there is no handoff to compare a tree against.
    fn seed(&self, _agent: &str, _queue: &str, _part: &str) -> Result<SeedOutcome, String> {
        Ok(SeedOutcome::Kept { handoff: None })
    }
}

/// The boot-time dirty-tree guard (task 064): before a member spawns, surface a
/// repo carrying uncommitted work its baton knows nothing about — dirt newer
/// than the baton's handoff, or any dirt under a fresh baton ([`boot_signal`]).
/// That is report 001's signature of a session that worked and was cut off
/// before it handed off. The ONE guard for both spawn paths (review 043
/// G64-1/G64-2): the fresh start calls it after the claim lands, the re-roll
/// from [`Supervisor::tick_with`]'s pre-spawn hook. Read-only: it journals the
/// signal and puts it in the member's baton; it never reverts, stages or
/// commits. Returns whether it surfaced a signal.
///
/// `work` names the unit for the line (`<queue>/<part>`, or a v2 entry), and
/// `read` is the repo it lands in with its state — legacy reads it through
/// [`RepoProbe::repo_state`], v2 through [`v2_repo_read`]. `None` = no repo
/// signal, so nothing to surface.
fn boot_guard(
    seeder: &dyn BatonSeeder,
    agent: &str,
    work: &str,
    read: Option<(std::path::PathBuf, RepoState)>,
    handoff: Handoff,
) -> bool {
    let Some((repo, state)) = read else {
        return false;
    };
    let Some(signal) = boot_signal(&format!("{work} ({agent})"), &repo, &state, handoff) else {
        return false;
    };
    eprintln!("growlightd: {signal}");
    if let Err(e) = seeder.warn_dirty_tree(agent, &signal) {
        eprintln!("growlightd: boot dirty tree: failed to warn {agent}: {e}");
    }
    true
}

/// A v2 member's repo and its state, for the boot guard and the spin guard
/// (queue-v2-parity rows 6/7): the repo the claim resolved
/// ([`V2Assignment::repo`]), probed now. `None` for a remote or ambiguous
/// repo, or a failed read — no repo signal, as legacy gives none.
fn v2_repo_read(
    repo_probe: &dyn RepoProbe,
    assignment: &V2Assignment,
) -> Option<(std::path::PathBuf, RepoState)> {
    let repo = assignment.repo.clone()?;
    let state = repo_probe.probe_repo(&repo)?;
    Some((repo, state))
}

// ---- queue v2 scheduling seams (queue-v2-scheduling slice 006) ----
//
// The v2 siblings of the legacy seams above, held in [`V2Seams`] and consulted
// ONLY when the §11 switch reads `queue = "v2"` — so the legacy path (every
// seam above, byte-identical) never sees them and a legacy loop's construction
// is untouched. A loop whose daemon reads `v2` but has NO seams installed (a
// test that forgot `with_v2`) schedules nothing from v2: fail-closed.

/// The seam the loop reads the v2 list through (spec §3): the live impl is
/// [`crate::v2_source::V2Source`] (`load` per tick, alert-once memory inside);
/// a test scripts [`V2Load::Snapshot`] / [`V2Load::Absent`].
pub trait V2QueueSource: Send + Sync + fmt::Debug {
    /// One tick's v2 read: a validated snapshot ready for
    /// [`pick_v2`](crate::scheduler_v2::pick_v2), `Absent` (no `queue.toml` —
    /// schedule nothing), or `Failed` (invalid — schedule nothing; the source
    /// already alerted).
    fn load(&mut self) -> V2Load;
}

/// The seam the loop claims a picked v2 unit through (spec §6.3 step 3's claim
/// at assignment, slice 005's op): keeperd's
/// `queue_v2_claim({entry, unit?, parent?, base?})`. `Ok(())` means the unit is
/// now this member's (the op's idempotent re-claim counts); `Err` aborts the
/// spawn fail-closed, exactly like the legacy [`PartClaimer`]. The live impl is
/// [`crate::claim::KeeperdV2Claimer`] over the keeperd socket.
pub trait V2Claimer: Send + Sync + fmt::Debug {
    /// Claim `entry` (the milestone identity — `"parent/sub"` for subs) and its
    /// `unit` slice id (`None` for a task, restack, or close-out). `first` is
    /// the §8 first-claim recording (queue-v2-git slice 002), present only on a
    /// never-claimed entry — a resume or re-claim passes `None` and the op
    /// leaves any recorded base untouched.
    fn claim_v2(
        &self,
        entry: &str,
        unit: Option<&str>,
        first: Option<&FirstClaim>,
    ) -> Result<(), String>;
}

/// The seam the loop item-parks a v2 ENTRY through when its member exits on a
/// human-block (`BLOCKED_ON_HUMAN` / `STUCK`): keeperd's
/// `queue_v2_set_status(entry, blocked)` — the v2 sibling of [`ItemParker`].
/// Fail-soft in the drive loop (the member is already released), exactly like
/// the legacy park. The live impl is [`crate::claim::KeeperdV2ItemParker`].
pub trait V2ItemParker: Send + Sync + fmt::Debug {
    /// Park `entry` (entry-level `active → blocked`, no unit).
    fn park_entry_v2(&self, entry: &str) -> Result<(), String>;
    /// Pause `entry` (entry-level `active → paused`) — §6.3 step 5: a member
    /// that handed off moves on to other work (urgent work, or a backend
    /// mismatch on the entry's next unit), and the entry keeps its repo slot
    /// and counters until a member resumes it (queue-v2-scheduling slice 009).
    /// A pending human change on the entry lands instead (finding 8).
    fn pause_entry_v2(&self, entry: &str) -> Result<(), String>;
}

/// The seam the loop enqueues an auto-detected §8 restack through (queue-v2-git
/// slice 003): keeperd's `queue_v2_enqueue_restack({project, stack})` — growlightd
/// detected a stale stack (read-only git) and keeperd enqueues ONE urgent restack
/// row for the project's repo (idempotent per repo) + generates the full doc. Fail-soft
/// in the drive loop: a failed enqueue is logged once per edge ([`FailSoftEdges`]),
/// never wedges a claim or handoff.
/// The live impl is [`crate::claim::KeeperdV2RestackEnqueuer`] over the keeperd
/// socket.
pub trait V2RestackEnqueuer: Send + Sync + fmt::Debug {
    /// Enqueue a restack for `project` with the ordered `stack` growlightd
    /// resolved. Returns the new entry id (`None` on the idempotent no-op), or
    /// `Err(reason)`.
    fn enqueue_restack(
        &self,
        project: &str,
        stack: &[RestackBranch],
    ) -> Result<Option<String>, String>;
}

/// The seam the loop re-records restacked branches' bases through (§8,
/// queue-v2-git slice 004): keeperd's
/// `queue_v2_re_record_bases({entries: [{entry, base}]})` — growlightd
/// recomputed each branch's base read-only with `git merge-base` after a
/// restack completed, and keeperd writes them back. Fail-soft in the drive
/// loop: a failed write is logged once per edge ([`FailSoftEdges`]) and leaves
/// the rows due, so the next tick retries it. The live impl is
/// [`crate::claim::KeeperdV2BaseReRecorder`] over the keeperd socket.
pub trait V2BaseReRecorder: Send + Sync + fmt::Debug {
    /// Re-record `entries`' bases — `(entry, new base)` pairs — and mark the
    /// archived restack rows `settled` as answered, in one write.
    fn re_record_bases(
        &self,
        entries: &[(String, String)],
        settled: &[String],
    ) -> Result<(), String>;
}

/// The seam the loop writes a member's baton through at a v2 spawn (§3.6 "At
/// spawn, growlightd copies the entry's baton into the member's baton path").
/// Distinct from [`BatonSeeder`]: that one templates a fresh seed keyed to
/// `(queue, part)`; this one carries the per-entry baton's EXACT contents (a
/// paused entry's curated state handed to its possibly different resuming
/// member). The live impl is [`crate::baton_store::FsBatonStore`] over the same
/// runtime `agents/` namespace the legacy seeder uses.
pub trait MemberBatonWriter: Send + Sync + fmt::Debug {
    /// Write `baton` verbatim to `agent`'s member baton path.
    fn write(&self, agent: &str, baton: &str) -> Result<(), String>;
}

/// One configured fleet member: the agent's spawn [`AgentSpec`] plus the
/// work-stream it is **pinned** to (pinned-with-fallback, spec §6). An unpinned
/// member (`pin: None`) goes straight to fallback.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FleetMember {
    /// The per-agent spawn spec (id + pre-approval file paths).
    pub spec: AgentSpec,
    /// The agent's pinned queue name, or `None` for an unpinned agent.
    pub pin: Option<String>,
    /// Which backend this member runs on (opencode-fleet-backend slice 005),
    /// carried so v2 scheduling (queue-v2-scheduling slice 006) can build the
    /// per-member [`crate::scheduler_v2::Member`] (backend match + the member
    /// default) without re-deriving it from the router. Defaults to
    /// [`crate::fleet::MemberBackend::Claude`] on the legacy constructors.
    pub backend: crate::fleet::MemberBackend,
}

impl FleetMember {
    /// A member pinned to `pin`'s work-stream, on the claude backend (the legacy
    /// default — use [`with_backend`](Self::with_backend) to override).
    pub fn pinned(spec: AgentSpec, pin: impl Into<String>) -> Self {
        Self {
            spec,
            pin: Some(pin.into()),
            backend: crate::fleet::MemberBackend::Claude {
                model: None,
                effort: None,
            },
        }
    }

    /// An unpinned member (fallback-only), on the claude backend.
    pub fn unpinned(spec: AgentSpec) -> Self {
        Self {
            spec,
            pin: None,
            backend: crate::fleet::MemberBackend::Claude {
                model: None,
                effort: None,
            },
        }
    }

    /// Set the member's backend (the roster's `[[fleet]]` row).
    #[must_use]
    pub fn with_backend(mut self, backend: crate::fleet::MemberBackend) -> Self {
        self.backend = backend;
        self
    }
}

/// A scheduler assignment the loop acted on this tick: which agent it started on
/// which `(queue, part)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Assignment {
    /// The agent that was started.
    pub agent: String,
    /// The queue the scheduler picked for it.
    pub queue: String,
    /// The part (item id) at that queue's head.
    pub part: String,
}

/// A `ModelRefused` park's latched identity (claude-login-pool-wiring slice 005
/// M-F): the park/release arm in each mode (legacy and v2) inserts the matching
/// variant into [`DriveLoop::model_refused_items`] alongside its own
/// `assignments.remove` / `v2_assignments.remove`, and
/// [`DriveLoop::reconcile_model_refused`] dispatches on it to re-walk the
/// identity's live `> Model:` chain through the right source.
///
/// Keyed per parked agent in that map. Slice 004 shipped only the legacy shape
/// (so v2 members fell through the reconcile's defensive un-park and silently
/// re-admitted the refused model — code-review 049 F1); slice 005 adds the v2
/// variant and teaches reconcile to dispatch on it.
#[derive(Debug, Clone, PartialEq, Eq)]
enum ModelRefusedPart {
    /// A legacy queue backlog part, addressed the same way as [`Assignment`]:
    /// resolved via [`QueueSource::read_item_doc`] against the latched
    /// `(queue, part)`.
    Legacy { queue: String, part: String },
    /// A v2 entry, addressed by its top-level entry id (the `V2Assignment::entry`
    /// shape, §3.6): resolved via a fresh [`crate::v2_source::V2Source`] load
    /// walked with [`crate::scheduler_v2::next_unit`], mirroring the admission
    /// path's [`resolve_v2_model`] over a live snapshot.
    V2 { entry: String },
}

/// A queue-v2 scheduler assignment (queue-v2-scheduling slice 006): which agent
/// was started on which `(entry, unit)` with which resolved model — spec §12's
/// "assignment carries entry + unit + resolved model". Sits BESIDE the legacy
/// [`Assignment`]: the legacy type and every legacy path that produces it stay
/// byte-identical; the v2 scheduling pass records this instead.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct V2Assignment {
    /// The agent that was started.
    pub agent: String,
    /// The milestone identity the pick returned (`"<parent>/<sub>"` for a
    /// sub-milestone) — the `entry` addressing of slice 005's ops.
    pub entry: String,
    /// The unit the pick walked to: a slice id, the close-out, or the
    /// task/restack itself.
    pub unit: Unit,
    /// The concrete launch choice for this spawn: the unit's declared list's
    /// first backend-runnable entry, or the member default when nothing was
    /// declared (§6.4). A claude member's choice is always `claude` (its model
    /// is the harness's own, not settable from this path).
    pub resolved_model: ModelChoice,
    /// The local repo the entry's work lands in, resolved once at claim
    /// ([`RepoProbe::v2_repo`] over the entry's project). `None` for a remote
    /// or ambiguous repo: the boot and spin guards then get no repo signal.
    pub repo: Option<std::path::PathBuf>,
}

/// A v2 session the loop ended after its member-verb handoff (§6.3 step 4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct V2SessionEnd {
    /// The member whose session ended.
    pub agent: String,
    /// The entry and unit it handed off.
    pub entry: String,
    pub unit: Unit,
    /// The verb that ended it.
    pub verb: &'static str,
    /// `true` when the grace ran out and the loop killed the session; `false`
    /// when it exited on its own.
    pub killed: bool,
    /// `growlight_block`'s `@human` alert text, dispatched with the tick.
    pub alert: Option<String>,
}

/// A start the admission governor did not admit this tick — queued (cap) or
/// refused (budget/rate). Carries the [`StartOutcome`] so the caller can log /
/// alert the reason.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeldStart {
    /// The agent whose start was held.
    pub agent: String,
    /// The non-admit outcome (`Queued` / `Refused` / `SpawnFailed`).
    pub outcome: StartOutcome,
}

/// A v2 claim that failed closed this tick (V3). Carries the reason so a
/// persistent failure is diagnosable from the journal and the alert instead of
/// a bare "part claim failed" hold.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct V2ClaimFailure {
    /// The member whose start failed.
    pub agent: String,
    /// The top-level entry it tried to claim.
    pub entry: String,
    /// Why the claim could not be made (the first-claim git error, or keeperd's).
    pub reason: String,
    /// Consecutive failures for this entry, this one included.
    pub streak: u32,
    /// Seconds before the entry is picked again.
    pub retry_secs: i64,
}

/// The alert for a restack the loop will not run because `branch` tracks an
/// upstream (V1): it names the repo's project and the branch so the human can
/// rebase it by hand or untrack it.
fn restack_blocked_alert(project: &str, branch: &str) -> String {
    format!("restack {project}: {branch} tracks an upstream")
}

/// The alert for a restack whose worktree was left mid-rebase (V4): the bases
/// are not re-recorded, and the human is told which worktree to look at.
fn restack_rebasing_alert(project: &str, worktree: &str) -> String {
    format!("restack {project}: worktree {worktree} is mid-rebase; bases not re-recorded")
}

/// Consecutive claim failures after which the human is alerted (V3).
const V2_CLAIM_ALERT_STREAK: u32 = 3;
/// First retry delay after a v2 claim failure; doubles per consecutive failure.
const V2_CLAIM_BACKOFF_BASE_SECS: i64 = 5;
/// The longest a failing v2 claim waits between retries.
const V2_CLAIM_BACKOFF_MAX_SECS: i64 = 300;

/// The retry delay after the `streak`-th consecutive v2 claim failure.
pub(crate) fn v2_claim_backoff_secs(streak: u32) -> i64 {
    let doublings = streak.saturating_sub(1).min(16);
    (V2_CLAIM_BACKOFF_BASE_SECS << doublings).min(V2_CLAIM_BACKOFF_MAX_SECS)
}

/// A member whose FRESH start was skipped in step 3 BEFORE admission — no workable
/// part to pick, or the part it picked was already spoken for. Distinct from a
/// [`HeldStart`] (which reached admission and was refused/queued): a `HeldFresh`
/// never even attempted a claim. Recorded so the drive loop's journal voice can
/// name a held fleet member (task 042) — before this these two `continue`s were
/// SILENT, so a held fleet-of-one left no trace (the 2026-07-07 4h stall).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeldFresh {
    /// The agent held out of a fresh start this tick.
    pub agent: String,
    /// Why (`no workable part` / `part already claimed`) — the `held (…)` reason.
    pub reason: &'static str,
}

/// A member EXIT this tick as the drive loop classified it: the terminal baton
/// status growlightd OBSERVED (from `agents/<id>/baton.md`, or the legacy-path
/// misroute fallback — see [`crate::baton_store`]) and the lifecycle disposition it
/// drove. Recorded on every classified exit so the health-pass is diagnosable from
/// the journal (task 042): a stale or misrouted baton — growlightd reading a status
/// the member never intended — is visible as a line, not a silent stall.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExitDisposition {
    /// The exiting agent.
    pub agent: String,
    /// The baton status growlightd read on the exit (`None` = missing/unreadable).
    pub baton_status: Option<String>,
    /// The one-word disposition it drove (`rolling` / `completed` / `retired` / …).
    pub disposition: &'static str,
    /// `Some((legacy_path, per_member_path))` when the terminal status was read from
    /// the misrouted legacy single-agent baton (task 042/035) instead of the
    /// per-member file — routed onto the exit's entry edge so the misroute warns ONCE
    /// per exit, not once per latched re-read tick. `None` on the normal read.
    pub misrouted: Option<(String, String)>,
}

/// A part the fleet left queued (task 068): which, why — the
/// [`ClaimHold::reason`] the claim-time marker read found — and what it waits
/// for ([`ClaimHold::waits_for`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeldPart {
    pub queue: String,
    pub part: String,
    pub reason: String,
    pub waits_for: &'static str,
}

/// Everything one [`DriveLoop::tick`] did, for the caller (the live thread, or a
/// test) to inspect and — in slice 003 — route through the single notification
/// dispatcher.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TickReport {
    /// Agents started this tick, with their scheduler assignment.
    pub started: Vec<Assignment>,
    /// The subset of `started` whose first session's token-telemetry rows carry
    /// no `slice_id`: the seed baton named no slice (a fresh seed never does),
    /// so growlightd attributes nothing rather than guess one.
    pub unattributed: Vec<Assignment>,
    /// Agents started this tick under queue v2, with their `(entry, unit)`
    /// assignment and the resolved model the spawn carried (slice 006). Empty on
    /// every legacy tick.
    pub v2_started: Vec<V2Assignment>,
    /// Entries item-parked this tick under queue v2 (a member exited on a
    /// human-block and its entry was marked `blocked` via `queue_v2_set_status`).
    pub v2_parked: Vec<V2Assignment>,
    /// Sessions ended this tick after a committed member-verb handoff (§6.3
    /// step 4, slice 009).
    pub v2_handoffs: Vec<V2SessionEnd>,
    /// Entries paused this tick at a handshake (§6.3 step 5): `(member, entry)`
    /// — the member moved on to other work, or idles.
    pub v2_paused: Vec<(String, String)>,
    /// Items that newly stopped an entry's §4 walk this tick — the blocked
    /// item's address (`<milestone>:<id>`). §2: the entry is ineligible and
    /// growlightd alerts once, so an item lands here on the tick its block is
    /// first seen, not every tick it persists.
    pub v2_walk_blocked: Vec<String>,
    /// A v2 tick whose snapshot read gave nothing (absent, torn, unreadable).
    /// The standing park and walk-block sets were not reconciled, so `dispatch`
    /// keeps their identities but pages none of them (review 061 F5).
    pub v2_read_failed: bool,
    /// Restacks withheld because a stack branch tracks an upstream (V1): the
    /// loop never rewrites a pushed branch, so the human is alerted instead.
    pub v2_restack_blocked: Vec<String>,
    /// v2 fail-soft seams that started failing or recovered this tick (V20),
    /// already worded for the journal.
    pub v2_fail_soft: Vec<String>,
    /// Starts held by admission (cap queue / budget-rate refuse / spawn failure).
    pub held_starts: Vec<HeldStart>,
    /// v2 first-claim/claim failures this tick (V3): the reason, so the journal
    /// and the alert can name why an entry cannot be claimed, plus the streak.
    pub v2_claim_failures: Vec<V2ClaimFailure>,
    /// Fresh starts SKIPPED in step 3 before admission — no workable part, or the
    /// part was already spoken for (task 042's diagnosability half). Narrated as a
    /// hold so a held fleet member names itself in the journal instead of stalling
    /// silently; edge-deduped by the [`TickLogger`] like any other hold.
    pub held_fresh: Vec<HeldFresh>,
    /// Parts the claim-time marker read newly found held for the human this tick
    /// (task 068) — journaled once per hold, never alerted: the part stays
    /// `queued`, and a member moves on to the next part instead.
    pub skipped_for_human: Vec<HeldPart>,
    /// `(queue, part)` heads a pinned pick found `active` with no live member of
    /// this fleet holding them (task 086): work in flight OUTSIDE the fleet — a
    /// semi-auto session's self-pull or a human's `set_item_status active`. Never
    /// claimed; journaled once while the part stays `active`.
    pub foreign_active: Vec<(String, String)>,
    /// Re-roll outcomes from [`Supervisor::tick`] (rerolled / held / failed).
    pub rerolls: Vec<RerollOutcome>,
    /// Crash alerts surfaced by [`Supervisor::poll`] (slice 003 dispatches these).
    pub crashes: Vec<NotifyEvent>,
    /// Members whose non-zero exit this tick was classified a TRANSIENT network death
    /// (network-failsafe slice 002) and re-rolled off the baton instead of crashing:
    /// NO `AgentCrashed` alert, NO backoff, NO failure-streak bump. Recorded distinct
    /// from [`crashes`](TickReport::crashes) so the caller logs a soft reconnect apart
    /// from a real crash; the member stays registered and step 2 re-rolls it (paced by
    /// the connectivity gate while offline).
    pub reconnecting: Vec<String>,
    /// Agents retired this tick (a boundary stop was honored).
    pub retired: Vec<String>,
    /// Agents that finished/deferred their current part this tick on an
    /// `ITEM_COMPLETE` / `ITEM_DEFERRED` baton and **released their slot** (the
    /// item boundary). Unlike [`retired`](TickReport::retired) — a permanent stop
    /// or a drained-queue idle — a completed member is immediately re-pickable:
    /// step 3 this same tick re-claims + re-seeds it onto its next workable part
    /// (the orchestrator owns continuation, not the member). Recorded distinctly so
    /// the caller can log an item boundary apart from a retire.
    pub completed: Vec<String>,
    /// Members **released on a human-block** this tick (`BLOCKED_ON_HUMAN` / `STUCK`):
    /// each left the fleet (slot freed) and had its current part item-parked —
    /// marked `blocked` in keeperd — so the freed member pivots past it to other work
    /// (pivot-on-block) and the human is alerted via [`parked`](TickReport::parked).
    /// Carries the `(agent, queue, part)` so the caller can log which item was
    /// parked. Distinct from a crash (no kill, no backoff) and from a retire (the
    /// member is immediately re-pickable in step 3 onto a *different* part).
    pub blocked: Vec<Assignment>,
    /// Every classified member EXIT this tick with the baton status growlightd
    /// observed and the disposition it drove — the health-pass diagnostic (task
    /// 042). One journal line per exit (edge-deduped by the [`TickLogger`]), so a
    /// misread/misrouted baton is visible where a silent stall used to be.
    pub exit_dispositions: Vec<ExitDisposition>,
    /// Boundary-async messages drained from inject lanes, per agent.
    pub injected: Vec<(String, Vec<String>)>,
    /// Parked (blocked-head) queues, surfaced for the §9 alert hook every tick —
    /// even while paused, so the human still learns an item needs them.
    pub parked: Vec<(String, String)>,
    /// Whether admission was gated by `pause` this tick (no starts/rolls attempted).
    pub paused: bool,
    /// Whether the pre-spawn connectivity gate HELD this tick's spawns because the
    /// device is offline (network-failsafe slice 001): steps 2 (re-roll) + 3
    /// (fresh start) were skipped — no spawn, no backoff, no crash count — and the
    /// next tick re-probes. Distinct from `paused` (a human/policy stop): this is a
    /// "waiting for the link to return" hold. Slice 003 turns this signal into the
    /// visible member state + the sustained-offline alert; slice 001 only proves
    /// the spawn is held. Health/control (step 1) still ran — exits and boundary
    /// stops are observed regardless.
    pub waiting_for_connectivity: bool,
    /// The rate-limit window boundary (unix secs) admission is HELD until this tick,
    /// or `None` when not rate-limited (task 037). While `Some(t)`, the re-roll and
    /// fresh-start passes (steps 2 and 3) HOLD every spawn — no backoff, no crash —
    /// exactly like the connectivity gate, so the fleet does not spin-spawn into a
    /// still-exhausted window. The hold self-clears at `now >= t`, so admission
    /// resumes at the window reset without a human bounce (the restored `--auto`
    /// timed-resume). The boundary is learned off a running/just-exited member's
    /// `resetsAt`, so it survives that member's exit and the task-031 forget.
    /// Health/control (step 1) still run — exits and boundary stops are observed.
    pub waiting_for_rate_limit_reset: Option<i64>,
    /// Whether the stale-binary guard has TRIPPED this tick (task 039 — the
    /// growlightd counterpart of the retired task-007 `--auto` guard): growlightd's
    /// OWN launch binary was replaced on disk since this loop started, so the running
    /// daemon is now executing SUPERSEDED code (an operator installed a fix but this
    /// process never picked it up). Once true it LATCHES true for the life of the loop
    /// and HOLDS every spawn (steps 2 + 3, the pre-spawn twin of `paused`/`offline`/
    /// `rate_limited`) — no further iteration runs on the stale binary — until the
    /// human RESTARTS the daemon, which re-execs the new build and constructs a fresh
    /// loop with a fresh baseline. The loud "binary superseded — restart required"
    /// narration is edge-logged by the [`TickLogger`] on the tripping tick. Health/
    /// control (step 1) still run, so in-flight members are still observed to their
    /// boundary; only NEW spawns/re-rolls are held.
    pub binary_superseded: bool,
    /// Whether the bounded-run limit has been reached this tick (task 040 — the
    /// growlightd counterpart of the retired `--auto --max-iterations`): the configured
    /// `config/growlight.toml` `max_iterations` completed member work-chunks have run,
    /// so the loop has stopped the fleet CLEANLY (the member(s) at the bounding boundary
    /// retired; steps 2 + 3 now HOLD every spawn). Once true it LATCHES true for the
    /// life of the loop — a bounded run does not resume without a daemon restart, which
    /// re-arms a fresh bounded batch. The loud "bounded run complete" narration is
    /// edge-logged by the [`TickLogger`] on the tripping tick. `false` on every tick of
    /// an unbounded (`max_iterations` absent) run — the default.
    pub bounded_run_stopped: bool,
    /// Members the `[schedule]` holds this tick, with the reason
    /// (growlight-schedule slice 003, §3.4): no claim, no spawn, no re-roll. A
    /// member admitted only to due timed items (`tasks = true`, §3.5) is listed
    /// with its window reason too. Empty while no schedule is enabled.
    ///
    /// A test observation: nothing outside the tests reads it. The live
    /// surfaces take the verdict itself (`FleetStatusReply.schedule`).
    pub schedule_held: Vec<(String, HoldReason)>,
    /// The schedule's open/close edge crossed this tick, as its one journal
    /// line (`schedule: window <label> opened|closed`). `None` on every other
    /// tick, and always while no schedule is enabled.
    pub schedule_edge: Option<String>,
    /// Members that went past `close_grace_minutes` after their window closed
    /// this tick (growlight-schedule slice 006, §3.4) — each raises one
    /// [`NotifyEvent::ScheduleOverrun`]. Nothing is killed.
    pub schedule_overrun: Vec<String>,
}

/// The queue-v2 scheduling seams (slice 006) — the v2 siblings of the legacy
/// seams, bundled so [`DriveLoop::with_v2`] installs them in one step and a
/// legacy loop's [`DriveLoop::new`] construction stays untouched. Consulted
/// ONLY when the daemon reads `queue = "v2"` (§11).
#[derive(Debug)]
pub struct V2Seams {
    /// The live v2 queue source (holds the alert-once memory across ticks).
    pub source: Box<dyn V2QueueSource>,
    /// The per-entry baton store (spec §3.6) over the runtime `entries/`
    /// namespace — read at spawn, seeded from the template when never claimed.
    pub entries: FsEntryBatonStore,
    /// Writes the member's baton at spawn — the §3.6 copy target
    /// (`agents/<id>/baton.md`).
    pub member_writer: Box<dyn MemberBatonWriter>,
    /// The v2 claim (`queue_v2_claim`) over the keeperd socket.
    pub claimer: Box<dyn V2Claimer>,
    /// The v2 item-park (`queue_v2_set_status(entry, blocked)`) over the keeperd
    /// socket.
    pub parker: Box<dyn V2ItemParker>,
    /// The v2 auto-restack enqueue (`queue_v2_enqueue_restack`) over the keeperd
    /// socket — §8 restack detection (queue-v2-git slice 003) at daemon start,
    /// claim and handshake.
    pub restacker: Box<dyn V2RestackEnqueuer>,
    /// The v2 base re-record (`queue_v2_re_record_bases`) over the keeperd
    /// socket — §8 re-record (queue-v2-git slice 004) after a restack completes.
    pub re_recorder: Box<dyn V2BaseReRecorder>,
}

/// One tick's per-slot usage readings ([`DriveLoop::fleet_readings`]): each
/// member's admission pool, and each pooled slot's snapshots, read once.
struct FleetReadings<'a> {
    /// `(agent, admission pool)` per member, in fleet order.
    pools: Vec<(&'a str, Vec<String>)>,
    /// Each pooled slot's [`crate::profile_budget::slot_readings`].
    by_slot: BTreeMap<String, Vec<softfig_ipc::usage::UsageSnapshot>>,
}

/// The fleet drive loop: binds the scheduler, the [`Supervisor`], and the daemon
/// control state into one per-tick coordinator. Owned by the daemon's drive-loop
/// thread (see [`spawn_drive_loop`]) — it carries `&mut self` mutable state (the
/// supervised fleet, the retire/stop bookkeeping), so it is NOT shared behind the
/// daemon mutex; it reads control through the daemon's lock-brief boundary
/// accessors.
#[derive(Debug)]
pub struct DriveLoop {
    /// The daemon handle — read-only here for control intent + lifecycle (the loop
    /// never mutates `DaemonInner` directly; it goes through the public boundary
    /// accessors, each of which takes the daemon lock only briefly).
    daemon: Daemon,
    /// The fleet supervisor (owns the live backend + admission governor).
    supervisor: Supervisor,
    /// Per-agent health probe (the live [`ClaudeBackend`] in production).
    health: Box<dyn AgentHealthSource>,
    /// Per-agent stderr-tail probe (crash-diagnostics slice 001): read only when a
    /// `poll` classifies a crash, to enrich the [`NotifyEvent::AgentCrashed`] alert
    /// with the reason. The live [`ClaudeBackend`]'s in-memory ring in production.
    stderr: Box<dyn AgentStderrSource>,
    /// Per-agent stdout stream-error probe (task 070): read when a `poll` reaches a
    /// crash verdict — to classify a rate-limit death (a 429 / `usage_limit_reached`
    /// in-band error the stderr ring can't see) and to enrich a genuine
    /// [`NotifyEvent::AgentCrashed`] with the real reason instead of the bare
    /// `systemd-run` banner. The live [`ClaudeBackend`]'s latched
    /// [`StreamError`] cell in production.
    stream_errs: Box<dyn AgentStreamErrSource>,
    /// Reads an exited agent's terminal baton status — the source for
    /// [`Supervisor::poll`]'s retire-vs-re-roll decision (the spin fix). Deferred
    /// in slice 001 ([`DeferredBatonStatus`], always `None`); slice 002 wires the
    /// real per-member reader ([`crate::baton_store::FsBatonStore`]).
    baton: Box<dyn BatonStatusSource>,
    /// Seeds a fresh member's per-member baton from its claimed `(queue, part)`
    /// (slice 002), so an assigned agent boots with its baton rather than
    /// `(no baton yet)`. Invoked on a fresh start only — a re-roll carries the
    /// member's own write-back forward (the same [`crate::baton_store::FsBatonStore`]
    /// the `baton` reader reads, in the live assembly).
    seeder: Box<dyn BatonSeeder>,
    /// Where the multi-queue snapshot comes from.
    queues: Box<dyn QueueSource>,
    /// How a picked part is claimed (`active`) before its agent spawns — the
    /// write that closes the fallback double-assignment window cross-tick.
    claimer: Box<dyn PartClaimer>,
    /// Where the spin guard reads a part's repo from (task 069). [`NoRepoProbe`]
    /// unless [`with_repo_probe`](Self::with_repo_probe) sets one.
    repo_probe: Box<dyn RepoProbe>,
    /// How a member's current part is item-parked (`blocked`) when it exits on a
    /// human-block (`BLOCKED_ON_HUMAN` / `STUCK`) — the write that records the
    /// block on the ITEM so the freed member pivots past it (the sibling of
    /// `claimer`).
    parker: Box<dyn ItemParker>,
    /// Per-agent shared-pool budget readings, folded into `aggregator` each tick.
    samples: Box<dyn BudgetSampleSource>,
    /// Per-minute rate readings — admission's second gate.
    rate: Box<dyn RateSource>,
    /// Pre-spawn network reachability probe (network-failsafe slice 001). Read once
    /// per tick (when not paused): offline → HOLD every spawn this tick — no re-roll,
    /// no fresh start, no backoff, no crash — rather than launch a headless `claude
    /// -p` into an instant crash. The live [`RouteConnectivity`] (a cheap kernel
    /// routing-table read) in production; [`AssumeOnline`] by default and in tests
    /// that don't exercise the gate.
    connectivity: Box<dyn Connectivity>,
    /// The cross-agent usage aggregate (owned): refreshed from `samples` each tick,
    /// it feeds admission (gate on real fleet burn) and the single §9 usage alert
    /// ([`UsageAggregator::fleet_alert_at`]).
    aggregator: UsageAggregator,
    /// The single notification dispatcher (owned): every tick's events — crashes,
    /// parked (blocked-head) items, the usage alert — route through it, so its
    /// per-event dedup/cooldown makes a sustained condition announce at most once
    /// per window (spec §9). Owned (not per-tick) precisely so that state persists
    /// across ticks.
    dispatcher: NotifyDispatcher,
    /// The configured fleet (specs + pins). Stable across ticks; lifecycle is
    /// tracked in `retiring`/`stopped`, not by mutating this.
    fleet: Vec<FleetMember>,
    /// Agents that were asked to stop and are awaiting their next boundary to
    /// retire (the boundary intent was consumed; this persists it until honored).
    retiring: BTreeSet<String>,
    /// Agents that have retired on a boundary stop — never re-started this run.
    stopped: BTreeSet<String>,
    /// Members whose last non-zero exit was classified a TRANSIENT network death and
    /// are awaiting a reconnect re-roll (network-failsafe slice 002). A down member is
    /// re-observed with the SAME stale exit each tick until it re-rolls, so this latch
    /// keeps the classifier from escalating that repeat into a false crash when
    /// connectivity flaps back before step 2 re-rolls it. Set on a `Reconnecting`
    /// poll, cleared when the member re-rolls (a `Rerolled` outcome) or on any other
    /// disposition — so a session that genuinely re-crashes after reconnecting is
    /// classified fresh.
    reconnecting: BTreeSet<String>,
    /// Each running member's current `(queue, part)` assignment, recorded on its
    /// fresh start (step 3) and carried across re-rolls (a re-roll stays on the same
    /// part). Read when a member exits on a human-block so the loop knows which item
    /// to park (`blocked`); cleared when the member leaves the fleet. The supervisor
    /// owns lifecycle (it knows the agent, not its part); the loop owns the
    /// assignment (it did the claim), so the part lookup lives here.
    assignments: std::collections::BTreeMap<String, (String, String)>,
    /// Members parked on a `ModelRefused` exit, each with the identity they
    /// were working at refusal time (claude-login-pool-wiring slice 004 M-E,
    /// extended by slice 005 M-F for v2). Latched by the `ModelRefused` arm
    /// alongside its removal from `assignments`/`v2_assignments` (both
    /// removes are mutually exclusive per member — the two maps never carry
    /// the same agent). [`Self::reconcile_model_refused`] reads it each tick
    /// to re-resolve the identity's `> Model:` chain through the matching
    /// source (keeperd's legacy snapshot for `Legacy`, the v2 source's
    /// assembled snapshot for `V2`), and drops the entry when the park lifts.
    /// In memory only, so a daemon restart falls back to `reconcile_on_boot`.
    model_refused_items: std::collections::BTreeMap<String, ModelRefusedPart>,
    /// The v2 scheduling seams (slice 006) — the v2 source, the per-entry baton
    /// store, the member-baton writer, and the v2 claimer/parker. `None` = a
    /// legacy loop (nothing to consult); a loop whose daemon reads
    /// `queue = "v2"` but was built without seams schedules nothing (fail-closed).
    v2: Option<V2Seams>,
    /// Whether the §8 restack scan has run once at boot (queue-v2-git slice 003).
    /// Set on the first v2 tick after the snapshot loads; a daemon restart
    /// re-runs it (the spec's "at daemon start").
    restack_boot_done: bool,
    /// The §8 git probes (queue-v2-git V13): bounded worker-thread probes whose
    /// answers are shared per repo for the tick and backed off across ticks.
    git_probes: ProbeCache,
    /// Top-level entry ids that handed off this tick (queue-v2-git slice 003):
    /// the handshake runs in step 1, before the snapshot loads, so its §8
    /// restack scan is deferred here and drained once the snapshot is read.
    v2_handoff_scans: std::collections::BTreeSet<String>,
    /// Projects whose due re-record already alerted the human (V17). The row
    /// stays due and retries every tick, so the alert goes out once per project
    /// until that project has nothing due.
    v2_re_record_alerted: std::collections::BTreeSet<String>,
    /// Which v2 fail-soft seams are failing, so each logs once per edge (V20).
    v2_fail_soft: FailSoftEdges,
    /// Each running member's current v2 `(entry, unit)` assignment — the v2 twin
    /// of `assignments`, recorded on the member's v2 fresh start and carried
    /// across re-rolls (a re-roll re-spawns on the same spec, model included).
    /// Read to (a) overlay `holder` on the per-tick snapshot (slice 003's
    /// contract — `pick_v2`'s `Held` skip needs it) and (b) know which entry to
    /// park when the member exits on a human-block.
    v2_assignments: std::collections::BTreeMap<String, V2Assignment>,
    /// Handoffs this loop has seen and not yet ended (queue-v2-scheduling slice
    /// 009): member → the tick it was first seen, the start of §6.3 step 4's
    /// `roll_grace_secs` on the loop's own injected clock.
    v2_handoff_seen: std::collections::BTreeMap<String, i64>,
    /// Entries a member handed off and still holds until its next pick (§6.3
    /// step 5): member → entry. The entry stays `active`, overlaid as held by
    /// this member, so no one else takes it before the member's pick decides:
    /// resume it, or move on and pause it.
    v2_rolled: std::collections::BTreeMap<String, String>,
    /// Paused entries → the member that paused them, the §2 step-2 resume
    /// preference overlaid as the entry's `holder`.
    v2_paused_by: std::collections::BTreeMap<String, String>,
    /// Entries whose claim failed closed, with the consecutive-failure streak and
    /// the time before which the entry is not picked again (V3). Cleared when the
    /// entry claims or leaves the list. Without it one entry whose claim keeps failing is re-picked
    /// and re-failed every ~1 s tick, head-of-line blocking its member.
    v2_claim_backoff: std::collections::BTreeMap<String, (u32, i64)>,
    /// Entries whose §4 walk stops at a `blocked` item, already alerted (§2
    /// "growlightd alerts once"): entry → the blocked item's address. In memory
    /// like the v2 source's alert memory. An entry leaves when its walk moves
    /// on, so a later block is a new incident and alerts again.
    v2_walk_blocked: std::collections::BTreeMap<String, String>,
    /// Pauses whose keeperd write failed, retried every tick: entry → the
    /// pausing member. The entry stays held by that member meanwhile, so the
    /// failure can't strand it as an `active` entry nobody may take.
    v2_to_pause: std::collections::BTreeMap<String, String>,
    /// Accepted model changes (§6.4): the next session of `(entry, unit)` runs
    /// on this model, overlaid as the unit's allowed list until that unit is
    /// spawned again or its entry leaves the list — so the backend match routes
    /// it to a member that can run it, and the spawn resolves to it.
    v2_model_overrides: Vec<(String, Unit, ModelChoice)>,
    /// Claim holds the claim-time marker read found (task 068), each with the tick
    /// it was read: re-applied to every snapshot so a held part is rolled past
    /// without re-reading its doc each tick, and dropped [`HOLD_RECHECK_SECS`]
    /// later so the next pick reads it again.
    holds: std::collections::BTreeMap<(String, String), (ClaimHold, i64)>,
    /// Parts the spin guard parked (task 069), each with the sessions the streak
    /// ran and the dirty-path count the last repo read saw: [`dispatch`](Self::dispatch)
    /// pages these as [`NotifyEvent::SpinGuardParked`], not as a human decision.
    /// Dropped when the part leaves the parked set. In memory only, so after a
    /// growlightd restart a standing spin park pages as `BlockedOnHuman`.
    spin_parks: std::collections::BTreeMap<(String, String), (u32, Option<usize>)>,
    /// The v2 twin: entries this loop parked on a member exit, each with the
    /// spin guard's `(sessions, dirty)` when the park was a spin (`None` = the
    /// member declared a human block). Held for as long as the entry stays
    /// `blocked`, so [`dispatch`](Self::dispatch) pages the standing park every
    /// tick through the 071 ladder, as itself, and reconciles its identity. In
    /// memory only: after a restart the entry is no longer in this map.
    v2_parks: std::collections::BTreeMap<String, Option<(u32, Option<usize>)>>,
    /// Holds already journaled, each with its latest reason: a part's skip is
    /// narrated once, not on every re-read, and this is the list `growlight status`
    /// shows. A part leaves it when a read finds it claimable again or the queue
    /// stops showing it `queued`.
    announced_holds: std::collections::BTreeMap<(String, String), ClaimHold>,
    /// `active` parts already journaled as in flight outside the fleet (task 086),
    /// so each is narrated once. A part leaves it when the snapshot stops showing
    /// it `active`.
    announced_foreign: BTreeSet<(String, String)>,
    /// When the loop last re-asserted its live legacy claims (review 042 G74-5,
    /// [`CLAIM_REASSERT_SECS`]); `None` until the first beat.
    last_claim_reassert: Option<i64>,
    /// When the pre-spawn connectivity gate first held THIS outage (its first offline
    /// tick's `now`), or `None` while online/paused (network-failsafe slice 003).
    /// Drives the sustained-offline alert threshold — a blip clears it before
    /// [`OFFLINE_ALERT_THRESHOLD_SECS`] (no page); a sustained outage crosses it.
    offline_since: Option<i64>,
    /// Whether the sustained-offline page has already fired for the CURRENT outage, so
    /// it pages EXACTLY ONCE (not every tick past the threshold) and re-arms only after
    /// a reconnect (network-failsafe slice 003).
    offline_alerted: bool,
    /// Per-claude-login-slot rate-limit holds (slice 008). A `rejected` from one
    /// account keys its hold on that account's slot — a co-member running on a
    /// different account is not halted. Keys are extended (never shortened) to the
    /// LATER boundary, and self-clear at `now >= hold`: the fleet auto-resumes at
    /// the reset with no human bounce (the deleted `--auto` governor's timed
    /// resume, task 037, now per-profile). An opencode member contributes no hold
    /// here — opencode gating is a separate path. See
    /// [`crate::rate_limit_holds::RateLimitHolds`] for the value core.
    rate_limit_holds: Arc<Mutex<crate::rate_limit_holds::RateLimitHolds>>,
    /// Per-member admission profile resolver (slice 008). Admission reads
    /// `profiles_resolver.admission_profiles(agent)` and gates each member on
    /// `rate_limit_holds.member_fully_held(profiles)` — a pooled member whose
    /// pool has ANY un-held slot stays admitted; an opencode member (empty vec)
    /// is never fully held through this map. Defaults to
    /// [`AssumeHomeProfile`] so every loop built through [`Self::new`] without
    /// a resolver keeps the pre-switcher single-slot key.
    profiles_resolver: Box<dyn ProfileResolver>,
    /// On-disk per-slot usage directory
    /// (`$XDG_CONFIG_HOME/softfig/growlight/usage.by-profile/`), set once by
    /// the live assembly for claude-login-pool-wiring slice 002 M-B part 1.
    /// `None` keeps the pre-switcher posture: `rate_limit_holds` starts empty
    /// and only extends from live `rate_limit_event` reports. `Some(dir)`
    /// seeds the holds on the first tick and re-scans every
    /// [`RESCAN_USAGE_BY_PROFILE_EVERY_TICKS`] ticks thereafter, so a sibling
    /// writer (an interactive statusline, slice 009's per-slot capture) reaches
    /// admission within one re-scan window.
    usage_by_profile_dir: Option<PathBuf>,
    /// Tick counter for the periodic
    /// [`RateLimitHolds::rescan_from_disk`](crate::rate_limit_holds::RateLimitHolds::rescan_from_disk)
    /// pass (slice 002 M-B part 1). Reset only on
    /// [`DriveLoop::new`]/`with_usage_by_profile_dir`, bumped every tick, and
    /// gates the re-scan at `tick_count % N == 0` so a busy 1-tick/second loop
    /// never thrashes the disk on `rejected`-less idle windows. The seed is
    /// the `== 0` case — the first tick re-scans before admission runs.
    rescan_tick_count: u64,
    /// The stale-binary guard's on-disk identity probe (task 039). Re-statted each
    /// tick and compared to `exe_baseline`; the live [`SystemExeProbe`] in production
    /// (re-stats growlightd's captured launch path), a scripted fake in tests.
    exe_probe: Box<dyn ExeProbe>,
    /// The launch binary's identity as first observed — captured LAZILY on the first
    /// tick that can stat it (not at construction), so a transient un-stattable read
    /// at boot simply defers the baseline rather than disabling the guard forever.
    /// `None` until that first successful read; a `None` probe reading never advances
    /// it and never trips the guard. The baseline every later tick compares against
    /// to detect a mid-run replacement.
    exe_baseline: Option<ExeIdentity>,
    /// The stale-binary guard's TERMINAL latch (task 039): set once the re-statted
    /// launch binary differs from `exe_baseline`, and never cleared for the life of
    /// this loop — the only cure is a daemon restart, which re-execs the new build.
    /// While set, steps 2 + 3 hold every spawn so no iteration runs on the superseded
    /// binary.
    binary_superseded: bool,
    /// Bounded-run limit (task 040 — the growlightd counterpart of the retired
    /// `--auto --max-iterations` debugging affordance): the max number of completed
    /// member work-chunks (clean continue/complete handoff boundaries) this loop runs
    /// before stopping the fleet CLEANLY. Fleet-wide (summed across members), so a
    /// fleet-of-one — the debugging case — reads it as "run N iterations then stop".
    /// `None` = unbounded (the default; a normal armed fleet runs open-ended);
    /// `Some(1)` = single-shot. Set once from `config/growlight.toml`'s
    /// `max_iterations` at [`assemble_fleet`](crate::fleet::assemble_fleet), never
    /// live-mutated (a bounded run's bound must not move mid-run).
    max_iterations: Option<u64>,
    /// Completed iterations so far (task 040): incremented once at each member's clean
    /// `Rolling`/`Completed` handoff boundary (a crash/reconnect/block is NOT a
    /// productive iteration and never counts). Compared against `max_iterations` to
    /// trip the bounded-run stop.
    iterations_completed: u64,
    /// Bounded-run TERMINAL latch (task 040): set once `iterations_completed` reaches
    /// `max_iterations`. Like `binary_superseded`, it holds every spawn (steps 2 + 3)
    /// for the life of the loop — no re-roll, no fresh start — so a bounded run stops
    /// after EXACTLY the configured count and never resumes without a daemon restart
    /// (which re-arms a fresh bounded batch). Never set when `max_iterations` is `None`.
    iteration_bound_reached: bool,
    /// Where the `[schedule]` reads local time (growlight-schedule slice 003).
    /// Consulted only while a schedule is enabled; the live [`SystemZone`]
    /// reloads when `$TZ` or `/etc/localtime` changes.
    zone: Box<dyn ZoneSource>,
    /// Whether the schedule was open last tick, and the windows open then —
    /// the edge memory behind the one `schedule: …` journal line per open/close.
    /// `None` while no schedule is enabled.
    schedule_last: Option<(bool, Vec<String>)>,
    /// The instant the schedule was last seen to close (open last tick, closed
    /// this one). The clock is read no earlier than this, so a backward step
    /// across a close cannot re-open the window ([`clamp_to_last_close`]).
    /// `None` while no schedule is enabled.
    schedule_closed_at: Option<i64>,
    /// The claude-login slots at or past their weekly reserve this tick
    /// (growlight-schedule slice 004), rewritten from every verdict. Shared
    /// with the claude backend's pool-slot picker through
    /// [`with_reserve_view`](Self::with_reserve_view), which skips these while
    /// the pool has a clear slot.
    reserve_held: Arc<Mutex<BTreeSet<String>>>,
    /// Running members whose window closed on them, and when (slice 006,
    /// §3.4): the clock behind the `close_grace_minutes` overrun flag. A
    /// member enters only on the tick its window closes while it runs, so one
    /// spawned while closed (a due timed item) is never flagged; it leaves when
    /// it exits or its window reopens.
    window_closed_at: BTreeMap<String, i64>,
    /// The members a window held last tick — the close transition's memory.
    window_held_last: BTreeSet<String>,
    /// The members past their close grace as of last tick, so each overrun
    /// notifies once.
    overrun: BTreeSet<String>,
    /// Every pooled slot's usage samples, in memory, and this tick's budget
    /// projection from them (slice 008, §3.11).
    projections: crate::projection::Projections,
    projection: Vec<softfig_ipc::growlightd::PoolProjection>,
    /// Per part, whether its item doc declares a `> Not before:` that has
    /// arrived, and when that was read — the `tasks = true` exception (§3.5).
    /// Re-read after [`TIMED_DUE_TTL_SECS`], like a claim hold.
    timed_due: BTreeMap<(String, String), (bool, i64)>,
}

/// How long a [`QueueSource::timed_due`] read is trusted — the claim-hold
/// re-read interval, so a closed schedule with `tasks = true` costs one doc read
/// per candidate part per minute, not per tick.
const TIMED_DUE_TTL_SECS: i64 = 60;

impl DriveLoop {
    /// Assemble a drive loop over its seams + fleet. The `health` and `samples`
    /// probes should observe the SAME backend the `supervisor` spawns through (in
    /// production all three are clones of one `Arc<ClaudeBackend>`). The owned
    /// [`UsageAggregator`] starts empty (a fresh fleet has burned nothing); the
    /// `dispatcher` arrives with its channels already registered (in production a
    /// [`crate::notify_dispatch::GuiNotifier`] over the daemon hub + a
    /// [`crate::notify_dispatch::LogNotifier`]). The `claimer` (`active` write) and
    /// `parker` (`blocked` write) are keeperd siblings — in production both ride the
    /// same socket ([`crate::claim`]).
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        daemon: Daemon,
        supervisor: Supervisor,
        health: Box<dyn AgentHealthSource>,
        stderr: Box<dyn AgentStderrSource>,
        stream_errs: Box<dyn AgentStreamErrSource>,
        baton: Box<dyn BatonStatusSource>,
        seeder: Box<dyn BatonSeeder>,
        queues: Box<dyn QueueSource>,
        claimer: Box<dyn PartClaimer>,
        parker: Box<dyn ItemParker>,
        samples: Box<dyn BudgetSampleSource>,
        rate: Box<dyn RateSource>,
        connectivity: Box<dyn Connectivity>,
        exe_probe: Box<dyn ExeProbe>,
        dispatcher: NotifyDispatcher,
        fleet: Vec<FleetMember>,
    ) -> Self {
        Self {
            daemon,
            supervisor,
            health,
            stderr,
            stream_errs,
            baton,
            seeder,
            queues,
            claimer,
            repo_probe: Box::new(NoRepoProbe),
            parker,
            samples,
            rate,
            connectivity,
            aggregator: UsageAggregator::new(),
            dispatcher,
            fleet,
            retiring: BTreeSet::new(),
            stopped: BTreeSet::new(),
            reconnecting: BTreeSet::new(),
            assignments: std::collections::BTreeMap::new(),
            model_refused_items: std::collections::BTreeMap::new(),
            v2: None,
            restack_boot_done: false,
            git_probes: ProbeCache::new(),
            v2_handoff_scans: std::collections::BTreeSet::new(),
            v2_re_record_alerted: std::collections::BTreeSet::new(),
            v2_fail_soft: FailSoftEdges::default(),
            v2_assignments: std::collections::BTreeMap::new(),
            v2_walk_blocked: std::collections::BTreeMap::new(),
            v2_handoff_seen: std::collections::BTreeMap::new(),
            v2_rolled: std::collections::BTreeMap::new(),
            v2_paused_by: std::collections::BTreeMap::new(),
            v2_claim_backoff: std::collections::BTreeMap::new(),
            v2_to_pause: std::collections::BTreeMap::new(),
            v2_model_overrides: Vec::new(),
            holds: std::collections::BTreeMap::new(),
            spin_parks: std::collections::BTreeMap::new(),
            v2_parks: std::collections::BTreeMap::new(),
            announced_holds: std::collections::BTreeMap::new(),
            announced_foreign: BTreeSet::new(),
            last_claim_reassert: None,
            offline_since: None,
            offline_alerted: false,
            rate_limit_holds: Arc::new(Mutex::new(crate::rate_limit_holds::RateLimitHolds::new())),
            profiles_resolver: Box::new(AssumeHomeProfile),
            usage_by_profile_dir: None,
            rescan_tick_count: 0,
            exe_probe,
            exe_baseline: None,
            binary_superseded: false,
            max_iterations: None,
            iterations_completed: 0,
            iteration_bound_reached: false,
            zone: Box::new(SystemZone::new()),
            schedule_last: None,
            schedule_closed_at: None,
            reserve_held: Arc::default(),
            window_closed_at: BTreeMap::new(),
            window_held_last: BTreeSet::new(),
            overrun: BTreeSet::new(),
            projections: Default::default(),
            projection: Vec::new(),
            timed_due: BTreeMap::new(),
        }
    }

    /// Install the local-time source the `[schedule]` is evaluated against
    /// (growlight-schedule slice 003). A builder like
    /// [`with_max_iterations`](Self::with_max_iterations): the live loop keeps
    /// the default [`SystemZone`]; a test injects a fixed zone or a failure.
    #[must_use]
    pub fn with_zone(mut self, zone: Box<dyn ZoneSource>) -> Self {
        self.zone = zone;
        self
    }

    /// Set the bounded-run limit (task 040): after `max` completed member work-chunks
    /// (clean continue/complete handoff boundaries) the loop stops the fleet cleanly —
    /// the debugging affordance the retired `--auto --max-iterations` provided
    /// (`Some(1)` = single-shot). `None` (the default) is unbounded. A builder so the
    /// 15-arg [`new`](Self::new) — and every test that builds a loop through it — is
    /// unchanged; only the live [`assemble_fleet`](crate::fleet::assemble_fleet) and
    /// the bounded-run tests opt in.
    #[must_use]
    pub fn with_max_iterations(mut self, max: Option<u64>) -> Self {
        self.max_iterations = max;
        self
    }

    /// Install a per-member admission profile resolver (slice 008). A builder
    /// like [`with_max_iterations`](Self::with_max_iterations), so the 15-arg
    /// [`new`](Self::new) — and every legacy test that builds a loop through
    /// it — is unchanged; only the live
    /// [`crate::fleet::assemble_fleet`] and the per-profile tests opt in. With
    /// a resolver absent, every agent reads back as `["home"]`
    /// ([`AssumeHomeProfile`]) and the back-compat finish-check reduces to
    /// the pre-switcher single global hold.
    #[must_use]
    pub fn with_profile_resolver(mut self, resolver: Box<dyn ProfileResolver>) -> Self {
        self.profiles_resolver = resolver;
        self
    }

    /// Install a shared rate-limit hold map (claude-login-pool-wiring slice
    /// 003 M-C) in place of the owned default. The fleet assembly builds the
    /// `Arc<Mutex<RateLimitHolds>>` and hands a clone to
    /// [`crate::claude_backend::ClaudeBackend::with_holds_view`] so the
    /// pool-slot picker's pre-filter reads the SAME map the drive loop
    /// extends — the only live source for a stdout-only 429 (no on-disk
    /// `rate_limit_event`) whose seed-from-disk path can't see it. A builder
    /// like [`with_profile_resolver`](Self::with_profile_resolver), so the
    /// 15-arg [`new`](Self::new) and every pre-slice-003 test stay unchanged
    /// (the default owned map keeps the pre-slice-003 posture).
    #[must_use]
    pub fn with_rate_limit_holds(
        mut self,
        holds: Arc<Mutex<crate::rate_limit_holds::RateLimitHolds>>,
    ) -> Self {
        self.rate_limit_holds = holds;
        self
    }

    /// Share the reserve-held slot set (growlight-schedule slice 004) with the
    /// claude backend's pool-slot picker, in place of the owned default. The
    /// fleet assembly hands the same `Arc` to
    /// [`crate::claude_backend::ClaudeBackend::with_reserve_view`].
    #[must_use]
    pub fn with_reserve_view(mut self, reserve_held: Arc<Mutex<BTreeSet<String>>>) -> Self {
        self.reserve_held = reserve_held;
        self
    }

    /// Point the loop at the on-disk per-slot usage directory
    /// (`$XDG_CONFIG_HOME/softfig/growlight/usage.by-profile/`) so a daemon
    /// restart re-derives per-slot rate-limit holds instead of booting with an
    /// empty map (claude-login-pool-wiring slice 002 M-B part 1). The first
    /// tick runs
    /// [`RateLimitHolds::seed_from_disk`](crate::rate_limit_holds::RateLimitHolds::seed_from_disk)
    /// against `dir` before admission reads the hold map; every
    /// [`RESCAN_USAGE_BY_PROFILE_EVERY_TICKS`]-th tick thereafter re-scans so a
    /// sibling writer (slice 009's per-slot capture, an interactive
    /// statusline) reaches admission without a daemon bounce.
    ///
    /// A builder like
    /// [`with_profile_resolver`](Self::with_profile_resolver): the 15-arg
    /// [`new`](Self::new) and every pre-slice-002 test stays unchanged (the
    /// default `None` keeps the empty-map posture).
    #[must_use]
    pub fn with_usage_by_profile_dir(mut self, dir: Option<PathBuf>) -> Self {
        self.usage_by_profile_dir = dir;
        self.rescan_tick_count = 0;
        self
    }

    /// Install the queue-v2 scheduling seams (slice 006). A builder like
    /// [`with_max_iterations`](Self::with_max_iterations), so the 15-arg
    /// [`new`](Self::new) — and every legacy test that builds a loop through it —
    /// is unchanged; only the live [`assemble_fleet`](crate::fleet::assemble_fleet)
    /// and the v2 tests opt in. With seams absent, a daemon that reads
    /// `queue = "v2"` schedules nothing from v2 (fail-closed).
    #[must_use]
    pub fn with_v2(mut self, seams: V2Seams) -> Self {
        self.v2 = Some(seams);
        self
    }

    /// Set where the spin guard reads a part's repo from (task 069). A builder for
    /// the same reason as [`with_max_iterations`](Self::with_max_iterations): the
    /// default [`NoRepoProbe`] keeps every existing loop on the NEXT-ACTION-only
    /// guard, and only the live assembly and the repo tests opt in.
    #[must_use]
    pub fn with_repo_probe(mut self, probe: Box<dyn RepoProbe>) -> Self {
        self.repo_probe = probe;
        self
    }

    /// Count one completed member work-chunk against the bounded-run limit (task 040)
    /// and report whether the fleet is now spent. Called once per member at each clean
    /// `Rolling`/`Completed` handoff boundary. Returns `true` — the caller retires that
    /// member at THIS boundary instead of continuing it — exactly when the configured
    /// `max_iterations` has been reached; it also sets the fleet-wide terminal latch
    /// [`iteration_bound_reached`](Self::iteration_bound_reached) that holds every later
    /// spawn (steps 2 + 3). `None` (unbounded) always returns `false`; once latched it
    /// returns `true` for any straggler so a member still mid-session retires at its
    /// next boundary too.
    fn record_iteration(&mut self) -> bool {
        let Some(max) = self.max_iterations else {
            return false; // unbounded — the default; never stops on a count
        };
        if self.iteration_bound_reached {
            return true; // already spent — retire any straggler at its boundary
        }
        self.iterations_completed = self.iterations_completed.saturating_add(1);
        if self.iterations_completed >= max {
            self.iteration_bound_reached = true;
            true
        } else {
            false
        }
    }

    /// One orchestration cycle at `now` (injected Unix seconds): honor control,
    /// observe + re-roll, then schedule + admit + spawn. Returns a [`TickReport`]
    /// of everything it did.
    pub fn tick(&mut self, now: i64) -> TickReport {
        let mut report = TickReport::default();
        self.git_probes.begin_tick(now);
        // Per-slot rate-limit hold re-scan (slice 002 M-B part 1). First tick
        // seeds from disk BEFORE any admission read; a non-first tick re-scans
        // every N ticks so a sibling writer reaches admission without a daemon
        // bounce. Runs before `paused` is read because `paused` does not gate
        // disk I/O; the admission step itself (step 2/3 below) is paused.
        if let Some(dir) = self.usage_by_profile_dir.clone() {
            if self
                .rescan_tick_count
                .is_multiple_of(RESCAN_USAGE_BY_PROFILE_EVERY_TICKS)
            {
                self.rate_limit_holds
                    .lock()
                    .unwrap()
                    .rescan_from_disk(&dir, now);
            }
            self.rescan_tick_count = self.rescan_tick_count.saturating_add(1);
        }
        // Which queue each member was draining as this tick began — read by the
        // fallback reservation (task 068) so a member released by step 1 still
        // holds its pinned queue for its own step-3 pick this same tick.
        let draining_at_start: BTreeSet<(String, String)> = self
            .assignments
            .iter()
            .map(|(agent, (queue, _))| (agent.clone(), queue.clone()))
            .collect();
        let paused = self.daemon.is_paused();
        report.paused = paused;

        // The §11 queue switch (queue-v2-scheduling slice 006): which queue model
        // this tick schedules from. Read from the daemon each tick like `policy`
        // (below) — the boot-set `config/growlight.toml` `queue` key. Under `v2`,
        // the health pass's assignment-touching arms and steps 2 + 3 run the v2
        // variants; under `legacy` (the default) every path below is byte-identical
        // to the pre-switch loop.
        let v2_mode = self.daemon.queue_mode() == QueueMode::V2;

        // Connectivity gate (network-failsafe slice 001). Probe the link BEFORE any
        // spawn: a headless `claude -p` launched offline errors out on its first API
        // request and the supervisor misreads it as a crash (punitive backoff + a
        // false `AgentCrashed` page) — so a flaky link becomes a crash loop. Offline
        // → HOLD every spawn this tick: steps 2 (re-roll) + 3 (fresh start) below are
        // gated on `!offline`, so no spawn is issued, no backoff accrues, and no
        // crash is counted. Distinct from `paused` (a human/policy admission stop)
        // and from a crash re-roll; the ~1s tick cadence is the retry (the next tick
        // re-probes; spawns resume the moment the link returns). Only meaningful when
        // not paused (a paused fleet attempts nothing regardless), and the live probe
        // is a cheap local `/proc` read, so probing every tick is fine. Health +
        // control (step 1) still run offline — exits and boundary stops are still
        // observed; only the spawn is held. A mid-session drop (the link dies while a
        // peer runs, unpreventable here) is slice 002's non-punitive re-classify.
        let offline = !paused && !self.connectivity.online();
        report.waiting_for_connectivity = offline;

        // Stale-binary guard (task 039 — restores the retired task-007 guard for
        // growlightd). Re-stat growlightd's OWN launch binary and compare to the
        // baseline (its first stattable reading). A rebuild-and-redeploy while the
        // fleet is live REPLACES the file at the launch path with a fresh inode/mtime/
        // size, so a changed identity means this long-lived daemon is now executing
        // SUPERSEDED code — the operator installed a fix but the running fleet never
        // picked it up. Rather than silently drive another iteration on the old build,
        // TRIP a terminal latch that holds every spawn below (steps 2 + 3, the pre-
        // spawn twin of `paused`/`offline`/`rate_limited`); it clears only on a daemon
        // restart, which re-execs the new build. A missing/unstattable reading never
        // trips it (fail-open — an unresolvable launch path disables the guard rather
        // than wedging a healthy fleet), and the baseline is captured on the first
        // successful read so a transient boot-time stat miss just defers it. Run
        // regardless of `paused`: a superseded binary is superseded either way, and
        // latching while paused still fires the loud one-shot narration. Health/
        // control (step 1) run regardless — in-flight members are still driven to
        // their boundary; only NEW spawns are held.
        let exe_now = self.exe_probe.current_identity();
        match (&self.exe_baseline, &exe_now) {
            // Capture the baseline the first tick a stat succeeds (a `None` reading
            // leaves it unset to retry next tick) — never a trip on the first read.
            (None, _) => self.exe_baseline = exe_now.clone(),
            // Both known and different → the launch binary was replaced mid-run.
            (Some(baseline), Some(current)) if baseline != current => {
                self.binary_superseded = true;
            }
            // Same identity, or a transient unreadable current → no trip.
            _ => {}
        }
        let superseded = self.binary_superseded;
        report.binary_superseded = superseded;

        // Refresh the admission policy from the runtime source of truth BEFORE any
        // admission decision this tick: the daemon's `config.policy` is what the
        // `set_policy` verb mutates, so re-reading it here makes a live policy
        // change (a new cap / budget rail) take effect at THIS boundary — no
        // restart (spec §11/§13 Control). Cheap: a brief daemon-lock read + a `Copy`
        // compare, rebuilding the governor only on an actual change.
        let policy = self.daemon.policy();
        if self.supervisor.policy() != policy {
            self.supervisor.set_policy(policy);
        }

        // Clone the configured fleet up front so the per-agent passes can borrow the
        // supervisor / aggregator / lifecycle sets mutably without aliasing
        // `self.fleet`.
        let fleet = self.fleet.clone();

        // 0. Refresh the cross-agent usage aggregate BEFORE the admission gate
        //    (spec §7): fold in each LIVE agent's latest reading of the shared pool,
        //    and forget every non-running agent's reading so a stale sample can never
        //    pin the aggregate after that agent stops contributing (see [`crate::usage`]).
        //    The liveness gate is the structural cure for the phantom-halt deadlock
        //    (task 031): a crashed/down/exited/never-spawned/boundary-stopped agent is
        //    not `is_running`, so its last (possibly near-full) reading is dropped
        //    rather than re-observed every tick. Without it, a crash-time high sample
        //    self-pins the fleet 5h reserve — only a running agent can report a fresh,
        //    decayed reading, but admission is halted by that very reading, so no agent
        //    can start to lower it. Dropping non-running samples means a re-rolled
        //    session re-observes fresh, and an all-down fleet reads a clean (0,0).
        for member in &fleet {
            let agent = &member.spec.agent;
            // Rate-limit timed-resume (task 037): if this member reports a window as
            // `rejected`, hold admission until it reopens. The reopen is a concrete
            // instant — the wire's `resetsAt`, or a bounded fail-safe the backend pins
            // when a rejected window carried none (fix ①) so admission can't re-roll
            // straight back into the closed window and spin the shared pool; a
            // `warning` sets no trip, so it never freezes a still-running fleet (fix
            // ②). Captured even if the member has since gone down (the budget cell
            // retains the reading until the next spawn, so a window tripped in the same
            // ~1s tick the member exits is not missed); and because the boundary is a
            // FUTURE instant that self-clears at `now >= it`, retaining it past the
            // exit (unlike the pct sample the task-031 forget drops below) can never
            // wedge admission. Extend to the LATER boundary so admission reopens only
            // once every rejected window has.
            if let Some(reopen) = self.samples.rate_limit_reopen(agent) {
                // Key the hold on the reporting member's claude-login slot so one
                // account's `rejected` cannot halt a co-member on a different
                // account (slice 008). An untagged source (test fakes, opencode)
                // folds into `home` — the back-compat key that equals the
                // pre-switcher single global hold.
                let profile = self
                    .samples
                    .profile_for(agent)
                    .unwrap_or_else(|| "home".into());
                self.rate_limit_holds
                    .lock()
                    .unwrap()
                    .extend(profile, reopen);
            }
            if self.supervisor.is_running(agent) {
                if let Some(budget) = self.samples.budget(agent) {
                    // Stamp the reading with the tick's `now`; an unchanged re-report
                    // keeps its prior age so a wedged agent's frozen sample ages out
                    // of its window (task 046 window-staleness bound). Carry the
                    // window boundaries the reading was taken against too, so a
                    // window whose `resets_at` has passed drops from the fold at once
                    // even while the reading is younger than that window (task 048).
                    // Tag the reading with the member's claude-login slot
                    // (slice 008) so the per-profile fold routes it to that
                    // slot's view only. An untagged source folds into every
                    // profile — the back-compat shim for the pre-switcher
                    // single-account case.
                    self.aggregator.observe(
                        UsageSample::new(agent.clone(), budget, now)
                            .with_resets(self.samples.budget_resets(agent))
                            .with_profile(self.samples.profile_for(agent)),
                    );
                }
            } else {
                self.aggregator.forget(agent);
            }
        }
        // Clear an ELAPSED hold — the window has reset, so admission resumes with no
        // human bounce (the restored `--auto` timed-resume). Checked against the
        // tick's injected `now`, so the pure `tick` stays time-driven and unit-proven.
        // (Moved AFTER the health pass, task 070: a rate-limit DEATH classified in
        // that pass extends the hold from the stdout stream error's `resets_at`, and
        // the elapsed-clear must run against the extended value or a freshly-pinned
        // hold would be wiped the same tick it was set.)
        self.rate_limit_holds.lock().unwrap().clear_elapsed(now);
        // Admission's budget fold is PER-MEMBER (slice 001 M-A, review 048):
        // key the 5h/7d max on the admitting member's claude-login profile
        // (`samples.profile_for(agent).unwrap_or("home")`, the same resolution
        // the step-0 + health-pass hold-set sites use) so one slot's
        // `allowed_warning` cannot halt a sibling pooled on a different slot.
        // Unpooled / untagged fleets collapse to the pre-switcher fleet-wide
        // fold through the `"home"` back-compat key. The §9 near-exhaustion
        // alert below stays fleet-wide — it is a shared-pool fact.
        //
        // Pre-compute into an owned map now (while nothing else is borrowing
        // `self.aggregator` / `self.samples`) so the admission call sites —
        // which take `&mut self.supervisor` and sibling `&mut self.*` paths —
        // can look up per-agent budgets without holding a live borrow across
        // the whole tick body. An agent outside `fleet` falls back to the
        // fleet-wide fold (symmetric with the pre-switcher behaviour).
        let per_member_budget: std::collections::HashMap<String, BudgetUsage> = fleet
            .iter()
            .map(|m| {
                let agent = m.spec.agent.clone();
                let profile = self
                    .samples
                    .profile_for(&agent)
                    .unwrap_or_else(|| "home".into());
                let b = self
                    .aggregator
                    .aggregate_or_fresh_for_profile_at(&profile, now);
                (agent, b)
            })
            .collect();
        let budget_fleetwide = self.aggregator.aggregate_or_fresh_at(now);
        let budget_for = |agent: &str| -> BudgetUsage {
            per_member_budget
                .get(agent)
                .copied()
                .unwrap_or(budget_fleetwide)
        };
        let rate = self.rate.rate(now);

        // Parts item-parked this tick (a member exited on a human-block): collected
        // in the health pass and applied to the snapshot below (`mark_blocked`), the
        // intra-tick half of the item-park — so this tick's parked-head alert AND the
        // freed member's pivot both see the block. keeperd's committed `blocked`
        // write (the `parker` call in the health pass) is the cross-tick half.
        let mut to_block: Vec<(String, String)> = Vec::new();

        // 1. Per-agent control + health pass (boundary semantics, spec §8).
        for member in &fleet {
            let agent = &member.spec.agent;

            // a. Honor a pending boundary stop, exactly once. The agent does not
            //    stop until it reaches its boundary; we just record the intent.
            if self.daemon.take_pending_stop(agent).is_some() {
                self.retiring.insert(agent.clone());
            }

            // b. Drain the boundary-async inject lane (delivered at the agent's
            //    next baton — folding it into the next session is wire-loose-ends).
            let drained = self.daemon.drain_inject_lane(agent);
            if !drained.is_empty() {
                report.injected.push((agent.clone(), drained));
            }

            // c0. A v2 session that handed off through a member verb (§6.3 steps
            //    4–5, slice 009): the server already committed it, so its exit is
            //    not classified off a baton — the loop ends the session (on exit,
            //    or after the grace) and step 3 picks for the member.
            if v2_mode && let Some(handoff) = self.daemon.v2_handoff(agent) {
                self.end_handed_off_session(agent, handoff, now, &mut report);
                continue;
            }

            // c. Health-driven lifecycle. No observation (never spawned, or already
            //    retired) → nothing to poll. On an EXIT, read the agent's terminal
            //    baton status so `poll` can retire/park/re-roll on it (the spin
            //    fix) rather than re-roll on the exit code alone; a still-alive
            //    agent has no terminal status to read.
            if let Some(health) = self.health.health(agent) {
                let baton_read = match health {
                    AgentHealth::Exited { .. } => self.baton.status(agent),
                    AgentHealth::Alive { .. } => BatonRead::default(),
                };
                let baton_status = baton_read.status.clone();
                // The member's `# NEXT ACTION` from the SAME baton — the spin guard's
                // progress signal (task 038): the supervisor trips it when this repeats
                // unchanged across `STALL_LIMIT` continue re-rolls.
                let baton_next_action = baton_read.next_action.clone();
                // Network-exit classifier (slice 002): `poll_with_exits` evaluates
                // it ONLY on a crash verdict (so a healthy tick reads no stderr). A
                // non-zero EXIT whose in-memory stderr tail carries a network-error
                // signature, OR that exited while the device is offline, is a
                // transient network death → reconnect, not crash; a hung child or a
                // non-network exit stays a genuine crash. `stderr` + `connectivity`
                // are disjoint fields from `&mut supervisor`, scoped to this block so
                // their borrows release before the `&mut self` match arms below.
                //
                // Rate-limit classifier (task 070): the SAME shape — evaluated only
                // on an un-consumed crash verdict, fed off the budget cell's
                // `rejected`-window reopen (a step-0 `rate_limit_event`) OR the
                // backend's latched stdout stream error (a 429 /
                // `usage_limit_reached` the stderr ring can't see). A matching
                // non-zero exit is a rate-limit DEATH → no `AgentCrashed`, no
                // backoff; the timed hold below gates the re-roll until `resets_at`.
                //
                // Repo progress (task 069): the spin guard reads the part's repo
                // through `repo_probe` — lazily, so `git` runs only on a continue
                // clean exit with a NEXT ACTION. The read is kept in `repo_read` so
                // a spin park can say how dirty the tree was.
                let mut repo_read: Option<RepoState> = None;
                let outcome = {
                    let stderr = &self.stderr;
                    let stream_errs = &self.stream_errs;
                    let connectivity = &self.connectivity;
                    let reconnecting = &self.reconnecting;
                    let samples = &self.samples;
                    let network_exit = || {
                        matches!(health, AgentHealth::Exited { .. })
                            // Latch: a down member is re-observed with the SAME stale
                            // exit every tick until it re-rolls (spawn resets the cell
                            // to Alive). A member already deemed reconnecting must not
                            // be escalated into a false crash if connectivity flaps back
                            // before step 2 re-rolls it — it is the same pending network
                            // death, not a new crash. Cleared on re-roll (after step 2),
                            // so a session that genuinely re-crashes after reconnecting
                            // is classified fresh.
                            && (reconnecting.contains(agent)
                                || is_transient_network_exit(
                                    &stderr.stderr_tail(agent),
                                    connectivity.online(),
                                ))
                    };
                    let rate_limit_exit = || {
                        matches!(health, AgentHealth::Exited { .. })
                            && (samples.rate_limit_reopen(agent).is_some()
                                || stream_errs
                                    .stream_error(agent)
                                    .is_some_and(|e| e.is_rate_limit()))
                    };
                    // claude-model-select slice 003: a crashed exit whose latched
                    // stream error is `ModelRefused` is a configuration refusal,
                    // not a crash. The classifier returns the refusal reason the
                    // supervisor surfaces on the alert; `None` → not a refusal.
                    let model_refused_exit = || {
                        if !matches!(health, AgentHealth::Exited { .. }) {
                            return None;
                        }
                        stream_errs
                            .stream_error(agent)
                            .filter(|e| e.is_model_refused())
                            .map(|e| e.text.clone())
                    };
                    // A v2 member reads the repo its claim resolved (queue-v2-parity
                    // row 7); the two maps never both hold one agent.
                    let repo_probe = self.repo_probe.as_ref();
                    let assignment = self.assignments.get(agent);
                    let v2_assignment = self.v2_assignments.get(agent);
                    let repo_state = || {
                        repo_read = match (assignment, v2_assignment) {
                            (Some((queue, part)), _) => repo_probe.repo_state(queue, part),
                            (None, Some(assignment)) => v2_repo_read(repo_probe, assignment),
                            (None, None) => None,
                        }
                        .map(|(_, state)| state);
                        repo_read.clone()
                    };
                    self.supervisor.poll_with_progress(
                        agent,
                        health,
                        baton_status.as_deref(),
                        baton_next_action.as_deref(),
                        now,
                        network_exit,
                        rate_limit_exit,
                        model_refused_exit,
                        repo_state,
                    )
                };
                // Record the classification for `status` (task 070) — BEFORE the
                // arms mutate lifecycle below, so the record says how THIS poll
                // read. `Down`/`Unknown` record nothing: they must not overwrite a
                // latched classification (the raw health cell latches the exit).
                let lifecycle = poll_outcome_lifecycle(&outcome);
                // Health-pass diagnostic (task 042): record what baton status this
                // EXIT was classified against and the disposition it drove, so a
                // stale/misrouted baton is visible in the journal (before this, a
                // misclassified exit stalled the fleet silently). Only real exits are
                // recorded — a still-registered `Healthy`/`Unknown` observation (e.g.
                // the cross-tick latched-`Exited` re-poll of an already-gone member)
                // is not an exit event, so it is skipped to keep the log clean; a
                // `Down` re-observation of an already-consumed crash (task 044) is
                // likewise not a new exit — the crash tick already recorded one.
                if matches!(health, AgentHealth::Exited { .. })
                    && !matches!(
                        outcome,
                        PollOutcome::Healthy | PollOutcome::Unknown | PollOutcome::Down
                    )
                {
                    report.exit_dispositions.push(ExitDisposition {
                        agent: agent.clone(),
                        baton_status: baton_status.clone(),
                        disposition: exit_disposition_label(&outcome),
                        misrouted: baton_read.misroute.clone(),
                    });
                }
                // Maintain the reconnect latch (slice 002): any non-reconnect
                // disposition clears it (the member re-rolled, exited clean, or
                // genuinely crashed — a fresh slate); the Reconnecting arm re-sets it
                // below. The classifier above already read the pre-clear value.
                if !matches!(outcome, PollOutcome::Reconnecting) {
                    self.reconnecting.remove(agent);
                }
                match outcome {
                    PollOutcome::Crashed { event, .. } => {
                        // Enrich the alert with the crashed agent's stdout stream
                        // error + stderr tail (crash-diagnostics slice 001, task
                        // 070): the supervisor built the event without a reason (it
                        // has no backend); we read the in-memory ring AND the latched
                        // in-band stream error off the backend here, before the event
                        // is dispatched, so the human sees *why* it crashed. The
                        // stdout error leads (headless members die on STDOUT errors
                        // the stderr ring never sees — stderr carries only the
                        // systemd-run banner, which is filtered out so the alert
                        // never renders the bare banner). Read once, only on a crash
                        // — a healthy tick never touches either ring.
                        let event = event
                            .with_stdout_error(self.stream_errs.stream_error(agent).map(|e| e.text))
                            .with_stderr_tail(filter_systemd_banner(
                                &self.stderr.stderr_tail(agent),
                            ));
                        report.crashes.push(event);
                        // Drop the crashed agent's last budget reading (symmetric with
                        // the Retired/Completed/Blocked arms): a crash leaves a dead
                        // session whose stale sample must never pin the fleet 5h
                        // aggregate (task 031). Step-0's `is_running` gate already stops
                        // re-observing it next tick; forgetting HERE drops it this tick
                        // so the same-tick §9 usage alert (below) reflects the live
                        // post-crash aggregate rather than the dead reading. A retiring
                        // agent that crashes at its boundary is retired for good
                        // (`retire()` also forgets).
                        if self.retiring.remove(agent) {
                            self.retire(agent, &mut report);
                        } else {
                            self.aggregator.forget(agent);
                        }
                    }
                    PollOutcome::Reconnecting => {
                        // Transient network exit (slice 002): the member lost its API
                        // connection mid-session and is re-rolled off its baton — NO
                        // `AgentCrashed` alert (nothing pushed to `report.crashes`), NO
                        // backoff, NO streak bump. Like `Rolling` but from a non-zero
                        // exit the classifier attributed to the network; the member
                        // stays down+registered so step 2 re-rolls it (held by the
                        // connectivity gate while the link is still down). A retiring
                        // agent stops here instead of reconnecting; its assignment is
                        // untouched (it re-rolls on the SAME part).
                        if self.retiring.remove(agent) {
                            self.reconnecting.remove(agent);
                            self.retire(agent, &mut report);
                        } else {
                            self.reconnecting.insert(agent.clone());
                            report.reconnecting.push(agent.clone());
                        }
                    }
                    PollOutcome::Rolling => {
                        // Clean boundary exit on a continue status (or no baton yet):
                        // a retiring agent stops here instead of re-rolling; a bounded
                        // run (task 040) that has reached its `max_iterations` retires
                        // the member at THIS clean boundary too, instead of re-rolling
                        // it in step 2 — so the fleet stops after EXACTLY the configured
                        // count; otherwise `Supervisor::tick` rolls it below. The `||`
                        // short-circuits, so a human retire never also consumes an
                        // iteration count.
                        if self.retiring.remove(agent) || self.record_iteration() {
                            self.retire(agent, &mut report);
                        }
                    }
                    PollOutcome::Retired => {
                        // QUEUE_EMPTY: the member retired itself to idle and is
                        // already gone from the supervisor — the spin fix. If a
                        // human also asked it to stop, it stops for good; otherwise
                        // it stays eligible to RE-START when new queued work appears
                        // (not in `stopped`), and the daemon idles in between.
                        if v2_mode {
                            // The v2 assignment dies with the member (a re-pick walks
                            // the tree fresh); the legacy map is never populated.
                            self.v2_assignments.remove(agent);
                        } else {
                            self.assignments.remove(agent);
                        }
                        if self.retiring.remove(agent) {
                            self.retire(agent, &mut report);
                        } else {
                            self.aggregator.forget(agent);
                            report.retired.push(agent.clone());
                        }
                    }
                    PollOutcome::Completed => {
                        // ITEM_COMPLETE / ITEM_DEFERRED: the member finished or
                        // deferred its part and released its slot (already gone from
                        // the supervisor), like the QUEUE_EMPTY idle-retire EXCEPT
                        // the queue still has work — so step 3 below re-claims +
                        // re-seeds it onto its next workable part THIS tick (the
                        // orchestrator owns continuation; no member self-pull). A
                        // pending boundary stop instead retires it for good (it must
                        // not re-pick). Drop the finished assignment; step 3 records
                        // the next one if it re-picks.
                        if v2_mode {
                            // v2: drop the (entry, unit) assignment; the entry's
                            // status transition (done/paused/…) is the §6.3 handshake's
                            // row (slice 009), so the pick re-walks the tree as the
                            // files describe it.
                            self.v2_assignments.remove(agent);
                        } else {
                            self.assignments.remove(agent);
                        }
                        // A human boundary stop OR a reached bounded-run limit (task 040)
                        // retires the member — an item boundary is a completed iteration
                        // too, so at the bound it retires instead of letting step 3
                        // re-claim it onto its next part. A plain completion (the `else`)
                        // releases its slot for that step-3 re-claim. The `||`
                        // short-circuits, so a human retire never also consumes a count.
                        if self.retiring.remove(agent) || self.record_iteration() {
                            self.retire(agent, &mut report);
                        } else {
                            self.aggregator.forget(agent);
                            report.completed.push(agent.clone());
                        }
                    }
                    PollOutcome::Blocked { spin_guard, .. } => {
                        // STUCK / BLOCKED_ON_HUMAN: the member is RELEASED to idle
                        // (already gone from the supervisor, slot freed — like an
                        // item-boundary release), NOT sticky-parked on its slot. Its
                        // current part is ITEM-PARKED — marked `blocked` in keeperd
                        // (the write seam) and in this tick's snapshot (`mark_blocked`
                        // below) — so the freed member pivots past it to other work in
                        // step 3 (pivot-on-block) and the human is alerted on the ITEM
                        // via the parked-head set. A pending boundary stop instead
                        // retires it for good. Fail-soft: a `parker` error still
                        // releases + locally item-parks (this tick pivots + alerts);
                        // the part lingers `active` in keeperd and is re-blocked when
                        // the pinned member next cycles back to it. The slot is never
                        // stuck — that is the whole fix.
                        self.aggregator.forget(agent);
                        if v2_mode {
                            // The v2 twin: park the ENTRY via `queue_v2_set_status(entry,
                            // blocked)` (fail-soft — the member is already released and
                            // `pick_v2` skips `blocked` entries, so a failed write just
                            // means a re-pick attempt next tick, which the single-active
                            // tree rule refuses rather than double-runs).
                            if let Some(assignment) = self.v2_assignments.remove(agent) {
                                if let Err(_e) = self
                                    .v2
                                    .as_ref()
                                    .expect("v2 seams installed when the daemon reads v2")
                                    .parker
                                    .park_entry_v2(&assignment.entry)
                                {
                                    // Fail-soft, see the arm comment.
                                }
                                // A spin park pages as itself (report 170); a
                                // member-declared block replaces a stale spin record.
                                let spin = spin_guard
                                    .then(|| (STALL_LIMIT, repo_read.as_ref().map(|r| r.dirty)));
                                self.v2_parks.insert(assignment.entry.clone(), spin);
                                report.v2_parked.push(assignment);
                            }
                        } else if let Some((queue, part)) = self.assignments.remove(agent) {
                            if let Err(_e) = self.parker.park_item(&queue, &part) {
                                // Fail-soft (see the arm comment): the member is
                                // already released and the local item-park below still
                                // pivots + alerts this tick; the keeperd write is
                                // re-attempted when the member next resolves to it.
                            }
                            // A spin park pages as itself, not as a human decision
                            // (task 069); a member-declared block replaces any
                            // stale spin record for the part.
                            let key = (queue.clone(), part.clone());
                            if spin_guard {
                                let dirty = repo_read.as_ref().map(|r| r.dirty);
                                self.spin_parks.insert(key, (STALL_LIMIT, dirty));
                            } else {
                                self.spin_parks.remove(&key);
                            }
                            to_block.push((queue.clone(), part.clone()));
                            report.blocked.push(Assignment {
                                agent: agent.clone(),
                                queue,
                                part,
                            });
                        }
                        if self.retiring.remove(agent) {
                            self.retire(agent, &mut report);
                        }
                    }
                    PollOutcome::ParkedRateLimited | PollOutcome::RateLimitDeath => {
                        // HALTED_RATE_LIMIT (clean park) or a rate-limit DEATH (task
                        // 070: a non-zero exit the classifier attributed to the quota
                        // wall): either way the member is down-but-registered and
                        // re-rolled by `Supervisor::tick` once its window resets; no
                        // alert. FORGET its budget sample now — symmetric with the
                        // crash/retire/complete/block arms (task 031's rule: a boundary
                        // arm never lets a departed reading linger in the aggregate).
                        // This is the "forget a parked member's reading" half of task
                        // 037 — the ONE boundary arm task 031 did not cover, so the two
                        // fixes are now ONE rule, not two overlapping patches. What
                        // actually holds its re-roll until the window's `resetsAt` is
                        // the step-0 `rate_limit_hold_until` gate (task 037), NOT a
                        // pinned sample — otherwise it would re-roll the instant its
                        // forgotten sample let admission read fresh and spin into the
                        // still-exhausted window. A boundary stop retires it instead.
                        //
                        // Task 070: when the death's signal rode the STDOUT stream
                        // error (a 429 / `usage_limit_reached` result line) rather
                        // than a `rate_limit_event`, step 0's budget-cell fold saw
                        // nothing — extend the hold from the stream error's concrete
                        // `resets_at` HERE, so the re-roll gate below holds the
                        // member this same tick. The boundary is always concrete (the
                        // backend pins the fail-safe when the wire gave none), so the
                        // hold reliably elapses.
                        let reopen = self.samples.rate_limit_reopen(agent).or_else(|| {
                            self.stream_errs
                                .stream_error(agent)
                                .and_then(|e| e.resets_at)
                        });
                        if let Some(reopen) = reopen {
                            // Key the hold on the reporting member's slot (slice
                            // 008); `home` for an untagged source.
                            let profile = self
                                .samples
                                .profile_for(agent)
                                .unwrap_or_else(|| "home".into());
                            self.rate_limit_holds
                                .lock()
                                .unwrap()
                                .extend(profile, reopen);
                        }
                        if self.retiring.remove(agent) {
                            self.retire(agent, &mut report);
                        } else {
                            self.aggregator.forget(agent);
                        }
                    }
                    PollOutcome::ModelRefused { event, reason } => {
                        // claude-model-select slice 003 + claude-login-pool-wiring
                        // slice 004 (M-E): the backend refused the configured
                        // `--model`. The member is parked indefinitely
                        // (`not_before = i64::MAX` in the supervisor); a visible
                        // alert naming the reason fires so the human sees it. No
                        // retry will succeed until the roster or item declaration
                        // is edited — and per slice 004 the per-tick reconcile
                        // pass ([`Self::reconcile_model_refused`]) un-parks the
                        // member the moment that happens, with NO daemon restart.
                        //
                        // Slice 004: park the ITEM too (not just the member) and
                        // release the slot — mirroring the clean-exit-parks arm
                        // for `Blocked` above (`park_item` + `pause_v2_entry` +
                        // the `assignments`/`v2_assignments` removes). Both
                        // writes are fail-soft: the member is already parked at
                        // the supervisor and the alert still fires, so a keeperd
                        // miss means a re-attempt on the next cycle rather than
                        // a stuck slot.
                        //
                        // The alert itself is dispatched exactly like a crash
                        // alert (same channel, same shape), with the stream-error
                        // text replacing the bare `systemd-run` banner so the
                        // message names the model and the API's refusal reason.
                        // The slice doc is explicit about the alert staying SINGLE
                        // (not spammy) — the reconcile below MUST NOT re-emit it.
                        let event = event
                            .with_stdout_error(Some(format!("model refused: {reason}")))
                            .with_stderr_tail(filter_systemd_banner(
                                &self.stderr.stderr_tail(agent),
                            ));
                        report.crashes.push(event);
                        // Slice 005 M-F: EACH branch inserts its matching
                        // ModelRefusedPart variant alongside its own `remove`.
                        // The two branches are mutually exclusive per member
                        // (one assignments map carries each agent), so only
                        // one insert fires per park. Slice 004 only populated
                        // the legacy variant, which left the v2 reconcile
                        // missing the latch and silently un-parking (review
                        // 049 F1) — same tight spawn/park loop and per-tick
                        // credit burn the 30-min alert cooldown masked.
                        let v2_entry = self.v2_assignments.remove(agent);
                        let legacy_entry = self.assignments.remove(agent);
                        debug_assert!(
                            !(v2_entry.is_some() && legacy_entry.is_some()),
                            "assignments and v2_assignments must not both hold agent {agent} at one tick"
                        );
                        if let Some(assignment) = v2_entry {
                            self.pause_v2_entry(&assignment.entry, agent, &mut report);
                            self.model_refused_items.insert(
                                agent.clone(),
                                ModelRefusedPart::V2 {
                                    entry: assignment.entry,
                                },
                            );
                        } else if let Some((queue, part)) = legacy_entry {
                            if let Err(_e) = self.parker.park_item(&queue, &part) {
                                // Fail-soft (see the Blocked arm's park_item
                                // comment): the member is already parked at the
                                // supervisor, the alert still fires, and the
                                // keeperd write is re-asserted when the reconcile
                                // un-parks the member and it re-rolls.
                            }
                            self.model_refused_items
                                .insert(agent.clone(), ModelRefusedPart::Legacy { queue, part });
                        }
                        if self.retiring.remove(agent) {
                            self.retire(agent, &mut report);
                        } else {
                            self.aggregator.forget(agent);
                        }
                    }
                    PollOutcome::Down => {
                        // A re-observation of an exit already consumed (task 044):
                        // the crash tick armed the backoff and `Supervisor::tick`
                        // below owns the re-roll — nothing to do here EXCEPT honor
                        // a boundary stop posted while the member is down: down IS
                        // a boundary (between sessions), so it retires now rather
                        // than being re-spawned just to stop at its next exit.
                        if self.retiring.remove(agent) {
                            self.retire(agent, &mut report);
                        }
                    }
                    PollOutcome::Healthy | PollOutcome::Unknown => {}
                }
                // Push the classification to `status` (task 070) — after the arms,
                // so a boundary-stop retire and the record agree. `None` (a `Down`
                // re-observation / an `Unknown`) leaves the latched record alone.
                if let Some(lifecycle) = lifecycle {
                    self.daemon.record_member_lifecycle(agent, lifecycle);
                }
            }
        }

        // Slice 004 M-E: every tick, walk the model-refused park set and
        // un-park any member whose live `> Model:` resolution has moved off
        // the latched refusal (a roster or item-doc edit, both covered by
        // the §6.4 resolver chain). Runs AFTER the health pass so a member
        // the ModelRefused arm *just* parked gets its first reconcile pass
        // on the NEXT tick (not the one that parked it); step 2 below is
        // where a cleared park actually re-rolls. The slice-003 alert is
        // not re-emitted here — the reconcile keeps the single alert single.
        //
        // This tick's one v2 read (F7), shared with the v2 scheduling pass
        // below. Read when that pass runs or a v2 park needs its chain;
        // nothing between here and that pass writes the queue.
        let any_v2_park = self
            .supervisor
            .agents_in_model_refused_park()
            .iter()
            .any(|agent| {
                matches!(
                    self.model_refused_items.get(agent),
                    Some(ModelRefusedPart::V2 { .. }),
                )
            });
        let v2_load = if v2_mode || any_v2_park {
            self.v2.as_mut().map(|seams| seams.source.load())
        } else {
            None
        };
        let mut v2_snapshot = match v2_load {
            Some(V2Load::Snapshot(snapshot)) => Some(snapshot),
            // Schedule nothing from v2 this tick (the source alerted already,
            // once), and a v2 park resolves its member default.
            Some(V2Load::Absent) | Some(V2Load::Failed { .. }) | None => None,
        };
        self.reconcile_model_refused(now, &fleet, v2_snapshot.as_ref());

        // A live hold gates spawns this tick (steps 2 + 3), the pre-spawn HOLD twin
        // of `offline`: no re-roll, no fresh start, no backoff, no crash count — the
        // fleet simply waits out the window instead of crash-looping into it.
        // Computed AFTER the health pass (task 070) so a rate-limit death classified
        // there — whose signal rode the stdout stream, not a step-0 `rate_limit_event`
        // — gates the re-roll the SAME tick it is recognized.
        //
        // Since slice 008 the hold is PER-PROFILE: an account's `rejected` keys its
        // hold on that account's claude-login slot, and only members whose admission
        // profile set is *fully* held wait. A sibling member on a different account
        // (or a different pool) is unaffected. The single `earliest()` boundary is
        // what `report.waiting_for_rate_limit_reset` renders for status.
        report.waiting_for_rate_limit_reset = self.rate_limit_holds.lock().unwrap().earliest();

        // ---- queue v2 scheduling (slice 006): steps 2 + 3 on the v2 source ----
        //
        // Under `queue = "v2"` the legacy snapshot read, step 2 (re-roll) and step 3
        // (fresh start) below are REPLACED by the v2 variants — the v2 source (003)
        // + `pick_v2` (002) + the keeperd claim op (005), the per-unit model, and
        // the §3.6 entry-baton copy. The shared gates (`paused` / `offline` /
        // `rate_limited` / `superseded` / `bound_reached`) apply to both modes.
        // `Absent`/`Failed` (or seams never installed) schedule nothing from v2:
        // fail-closed, exactly as the source's contract states.
        //
        // Bounded-run stop (task 040): once the iteration limit was reached (latched in
        // the health pass above, when a member's clean boundary hit `max_iterations`),
        // HOLD every spawn — no re-roll (step 2), no fresh start (step 3) — the
        // pre-spawn twin of `superseded`, and equally TERMINAL (only a daemon restart
        // clears it, re-arming a fresh bounded batch). The member(s) that hit the bound
        // already retired above; this stops the fleet from starting anything new, so the
        // fleet stops after EXACTLY the configured count. Read AFTER the health pass
        // (the latch may have just been set) — unlike `superseded`, which is known up
        // front. Hoisted above the mode split (from its pre-switch position after the
        // legacy parked computation) so both modes share the one gate; reading it here
        // is the same pure field read the legacy path always did.
        let bound_reached = self.iteration_bound_reached;
        report.bounded_run_stopped = bound_reached;

        // The `[schedule]` (growlight-schedule slice 003, spec §3.3–3.5): one
        // verdict per tick, applied beside the per-member rate-limit filter in
        // both modes' steps 2 + 3. A held member gets no claim, no spawn and no
        // re-roll; a running member is never touched, so a window's close lets
        // the current iteration finish. Evaluated from `now` alone, so a wake
        // from suspend into an open window admits on that tick (a late open, no
        // catch-up). No schedule, or `enabled = false`, is `ungated`: nobody is
        // held and every path below is byte-identical to the unscheduled loop.
        let schedule = self.daemon.schedule().filter(|cfg| cfg.enabled);
        let tasks = schedule.as_ref().is_some_and(|cfg| cfg.tasks);
        // The per-slot readings load every tick, schedule or not: the reserve
        // and projection read them, and so does the fleet-wide budget frame
        // (report 207), published only when it changes.
        let readings = self.fleet_readings(&fleet);
        self.daemon
            .publish_fleet_budget(crate::profile_budget::FleetBudget::over(
                readings.by_slot.values().flatten(),
                now,
            ));
        let verdict = self.schedule_verdict(schedule.as_ref(), &fleet, &readings, now);
        *self.reserve_held.lock().unwrap() = verdict.reserve_held_slots();
        report.schedule_edge = self.schedule_edge(schedule.is_some(), &verdict);
        report.schedule_held = verdict.held.iter().map(|(a, r)| (a.clone(), *r)).collect();
        report.schedule_overrun = self.track_overrun(schedule.as_ref(), &verdict, &fleet, now);
        let admission = |agent: &str| verdict.admission(agent, tasks);

        if v2_mode {
            // No snapshot schedules nothing this tick. Health/control (step 1)
            // still ran — exits and boundary stops are observed; only the v2
            // spawns are held.
            let mut snapshot = v2_snapshot.take();
            if let Some(snapshot) = snapshot.as_mut() {
                // The `not_before` hold reads the loop's own clock (§2 Holds).
                snapshot.now_unix = now;
                // §2's blocked walk: alert once per stopped entry, whatever the
                // gates below decide about spawning.
                self.note_v2_blocked_walks(snapshot, &mut report);
                // A park outlives its entry's `blocked` status only until the
                // snapshot shows it moved on (un-blocked, done, re-queued); one
                // made this tick is not in this snapshot yet.
                self.v2_parks.retain(|entry, _| {
                    report.v2_parked.iter().any(|a| &a.entry == entry)
                        || snapshot
                            .entries
                            .iter()
                            .any(|e| &e.id == entry && e.status == EntryStatus::Blocked)
                });
                // The runtime overlay (slices 003/006/009): who holds which entry,
                // and the accepted model changes. Retry a pause that failed earlier
                // first, so the entry it lands on reads as what it is; a pauser is
                // only a preference while its entry is still paused.
                self.retry_v2_pauses();
                self.v2_paused_by.retain(|entry, _| {
                    snapshot
                        .entries
                        .iter()
                        .any(|e| &e.id == entry && e.status == EntryStatus::Paused)
                });
                // An entry that left the list (archived or dropped) is never
                // picked or spawned again: drop its backoff and model rows (F7).
                let live: BTreeSet<&str> = snapshot.entries.iter().map(|e| e.id.as_str()).collect();
                self.v2_claim_backoff
                    .retain(|entry, _| live.contains(entry.as_str()));
                self.v2_model_overrides
                    .retain(|(entry, _, _)| live.contains(entry.as_str()));
                apply_v2_overlay(snapshot, &self.v2_overlay());
                // Publish the v2 holds to `growlight status` (parity row 2): the
                // same `held` list the legacy pass fills, read off the one hold
                // rule `pick_v2` applies. It replaces the whole list, so a hold
                // the human lifted (or a legacy list from before a mode flip)
                // drops at the next good read.
                self.daemon.record_held_parts(
                    scheduler_v2::held_entries(snapshot)
                        .into_iter()
                        .filter_map(|(entry, reason)| {
                            Some(softfig_ipc::growlightd::HeldPartSummary {
                                queue: entry.project.clone(),
                                part: entry.id.clone(),
                                reason: reason.hold_text(entry)?,
                            })
                        })
                        .collect(),
                );

                // §8 re-record: every archived restack still due, ahead of the
                // scans below, so a follow-up restack they enqueue this tick
                // renders the new bases rather than the pre-rebase ones.
                let re_records_due = snapshot.re_records_due.clone();
                self.v2_re_record_alerted
                    .retain(|p| re_records_due.contains_key(p));
                self.v2_fail_soft
                    .retain_re_records(|p| re_records_due.contains_key(p));
                for (project, restacks) in &re_records_due {
                    self.re_record_restack(
                        snapshot,
                        project,
                        restacks,
                        &mut report.v2_restack_blocked,
                    );
                }

                // §8 restack detection (queue-v2-git slice 003): once at daemon
                // start, and once per handoff this tick (deferred from step 1,
                // which runs before the snapshot loads).
                if !self.restack_boot_done {
                    self.scan_restacks(snapshot, None, &mut report.v2_restack_blocked);
                    self.restack_boot_done = true;
                }
                let handoff_scans = std::mem::take(&mut self.v2_handoff_scans);
                for entry_id in &handoff_scans {
                    // An entry that completed has left `entries` for the archive.
                    if let Some(p) = snapshot
                        .entries
                        .iter()
                        .find(|e| e.id == *entry_id)
                        .map(|e| &e.project)
                        .or_else(|| snapshot.done_projects.get(entry_id))
                        .cloned()
                    {
                        self.scan_restacks(snapshot, Some(&p), &mut report.v2_restack_blocked);
                    }
                }

                // The per-member `pick_v2` input, built from the configured fleet:
                // backend + roster default from the member's row; the pin carried
                // through as-is (under v2 a pin names a project, §2 — the live
                // config stays legacy-pinned until the migration, so a v2 pin
                // rarely matches and the member simply falls back).
                let v2_members: std::collections::BTreeMap<&str, scheduler_v2::Member> = fleet
                    .iter()
                    .map(|member| {
                        (
                            member.spec.agent.as_str(),
                            scheduler_v2::Member {
                                id: member.spec.agent.clone(),
                                backend: member.backend.ipc_backend(),
                                pin: member.pin.clone(),
                                schedule: v2_schedule_gate(
                                    admission(&member.spec.agent),
                                    &snapshot.entries,
                                    now,
                                ),
                            },
                        )
                    })
                    .collect();

                // The fallback reservation (§2, report 169): the projects whose
                // own pinned member is free or exiting at the tick's start, which
                // no member's step-4 fallback may take. Computed once, before any
                // member's pick, so roster order never decides it.
                //
                // Only a member that could take its project's next entry this
                // tick reserves it (review 061 F4): not one held by a rate-limit
                // or the schedule, retiring or stopped, and not one merely live
                // on an entry (a live member is busy on it; the entry a handshake
                // rolled it off is `v2_rolled`, which is what "exiting" means).
                let reserved = {
                    let can_start = |agent: &str| {
                        !self.retiring.contains(agent)
                            && !self.stopped.contains(agent)
                            && !matches!(admission(agent), Admission::Held(_))
                            && !self.rate_limit_holds.lock().unwrap().member_fully_held(
                                &self.profiles_resolver.admission_profiles(agent),
                            )
                    };
                    let free: Vec<&scheduler_v2::Member> = fleet
                        .iter()
                        .filter(|m| {
                            let agent = &m.spec.agent;
                            !self.supervisor.is_registered(agent) && can_start(agent)
                        })
                        .filter_map(|m| v2_members.get(m.spec.agent.as_str()))
                        .collect();
                    let exiting: Vec<(&scheduler_v2::Member, &str)> = v2_members
                        .values()
                        .filter(|m| can_start(&m.id))
                        .filter_map(|m| Some((m, self.v2_rolled.get(&m.id)?.as_str())))
                        .collect();
                    scheduler_v2::reserved_projects(snapshot, &free, &exiting)
                };

                // Step 2 analog — the re-roll, with the same shared gates. The
                // workable gate is the v2 twin of the legacy closure: a down
                // member's own entry still standing `active` in the fresh snapshot
                // is workable (resume own work — `pick_v2` alone would skip it as
                // held), as is anything `pick_v2` would hand it.
                if !paused && !offline && !superseded && !bound_reached {
                    let assignments = &self.v2_assignments;
                    let holds = Arc::clone(&self.rate_limit_holds);
                    let profiles_resolver = self.profiles_resolver.as_ref();
                    let workable = |agent: &str| -> bool {
                        // Per-member rate-limit filter (slice 008): a member
                        // whose every admission profile is held waits here,
                        // emitted as `HeldNoWork` — zero `AgentCrashed`, zero
                        // crash-backoff. A sibling with any un-held slot keeps
                        // going.
                        if holds
                            .lock()
                            .unwrap()
                            .member_fully_held(&profiles_resolver.admission_profiles(agent))
                        {
                            return false;
                        }
                        // The schedule (slice 003): a held member re-rolls onto
                        // nothing, not even its own entry — its last iteration
                        // finished at the close. `pick_v2` applies the same
                        // gate below, through the member's `ScheduleGate`.
                        let gate = v2_members.get(agent).map(|m| &m.schedule);
                        let resumes_own = assignments.get(agent).is_some_and(|a| {
                            gate.is_some_and(|g| g.admits(&a.entry))
                                && snapshot
                                    .entries
                                    .iter()
                                    .any(|e| e.id == a.entry && e.status == EntryStatus::Active)
                        });
                        resumes_own
                            || v2_members.get(agent).is_some_and(|m| {
                                pick_v2_reserving(snapshot, m, &reserved).picked.is_some()
                            })
                    };
                    // The boot dirty-tree guard before each re-roll's spawn
                    // (parity row 6) — the legacy `pre_spawn` twin: a
                    // re-rolled member boots onto its carried baton, whose last
                    // write is the handoff.
                    let (repo_probe, baton, seeder) = (
                        self.repo_probe.as_ref(),
                        self.baton.as_ref(),
                        self.seeder.as_ref(),
                    );
                    let pre_spawn = |spec: &mut AgentSpec| {
                        let agent = spec.agent.clone();
                        if let Some(assignment) = assignments.get(&agent)
                            && let Some(handoff) = baton.baton_mtime(&agent)
                        {
                            let read = v2_repo_read(repo_probe, assignment);
                            boot_guard(
                                seeder,
                                &agent,
                                &assignment.entry,
                                read,
                                Handoff::At(handoff),
                            );
                        }
                    };
                    report.rerolls =
                        self.supervisor
                            .tick_with(&budget_for, rate, now, &workable, &pre_spawn);
                    for outcome in &report.rerolls {
                        if let RerollOutcome::Rerolled { agent } = outcome {
                            self.reconnecting.remove(agent);
                        }
                    }
                }

                // Step 3 analog — schedule + claim + admit + spawn over the
                // snapshot, with the same shared gates. The claim (the keeperd op)
                // and the §3.6 baton copy sit between admission and the spawn,
                // exactly where the legacy seed + claim sit: a failed claim or
                // copy aborts the start fail-closed before any child exists.
                if !paused && !offline && !superseded && !bound_reached {
                    // Entries already spoken for — every live member's recorded
                    // assignment (cross-tick), extended per-tick below — so the
                    // SAME entry is never assigned twice.
                    let mut spoken_for: std::collections::BTreeSet<String> = self
                        .v2_assignments
                        .values()
                        .map(|a| a.entry.clone())
                        .collect();
                    for member in &fleet {
                        let agent = &member.spec.agent;
                        // Per-member rate-limit filter (slice 008): skip a
                        // member whose every admission profile is held. No
                        // claim, no spawn, no backoff, no page — the hold
                        // elapses on its own at the window's `resets_at`.
                        if self
                            .rate_limit_holds
                            .lock()
                            .unwrap()
                            .member_fully_held(&self.profiles_resolver.admission_profiles(agent))
                        {
                            continue;
                        }
                        // Schedule-held (slice 003): the same skip as the rate-limit
                        // hold above. A `TimedOnly` member still reaches `pick_v2`,
                        // which admits only its gate's due entries.
                        if matches!(admission(agent), Admission::Held(_)) {
                            continue;
                        }
                        // A stopping/stopped agent is never (re-)started; a registered
                        // one re-rolls via step 2, it is not re-`start`ed.
                        if self.retiring.contains(agent) || self.stopped.contains(agent) {
                            // A stopping member never re-picks, so an entry it
                            // handed off and still holds goes to `paused` now.
                            if let Some(rolled) = self.v2_rolled.remove(agent) {
                                self.pause_v2_entry(&rolled, agent, &mut report);
                            }
                            continue;
                        }
                        if self.supervisor.is_registered(agent) {
                            continue;
                        }
                        let Some(v2_member) = v2_members.get(agent.as_str()) else {
                            // Not in the configured fleet map — cannot happen (both
                            // are built from `fleet`), but fail-closed rather than
                            // pick with a fabricated member.
                            continue;
                        };
                        let picked = pick_v2_reserving(snapshot, v2_member, &reserved).picked;
                        // §6.3 step 5 / §9: a member that handed off and is not
                        // resuming its entry — urgent work won the pick, or the
                        // entry's next unit needs a model this member's backend
                        // can't run — leaves it `paused`, keeping its repo slot and
                        // its slice's counter, for any member to resume.
                        if let Some(rolled) = self.v2_rolled.remove(agent) {
                            if picked.as_ref().map(|p| &p.entry) != Some(&rolled) {
                                self.pause_v2_entry(&rolled, agent, &mut report);
                            } else {
                                self.v2_rolled.insert(agent.clone(), rolled);
                            }
                        }
                        let Some(pick) = picked else {
                            // Nothing workable for this member right now — the v2
                            // twin of the legacy held-fresh narration.
                            report.held_fresh.push(HeldFresh {
                                agent: agent.clone(),
                                reason: "no workable unit",
                            });
                            continue;
                        };
                        // An entry already spoken for — held by a live member
                        // (cross-tick) or claimed earlier this tick — is taken;
                        // never double-assign it (the v2 twin of the legacy guard).
                        if spoken_for.contains(&pick.entry) {
                            report.held_fresh.push(HeldFresh {
                                agent: agent.clone(),
                                reason: "entry already claimed",
                            });
                            continue;
                        }
                        // A claim that failed closed recently is not retried until
                        // its backoff elapses (V3) — no per-tick re-fail.
                        if let Some(&(_, until)) = self.v2_claim_backoff.get(&pick.entry)
                            && now < until
                        {
                            report.held_fresh.push(HeldFresh {
                                agent: agent.clone(),
                                reason: "claim backing off",
                            });
                            continue;
                        }
                        // Resolve the concrete model (§6.4): the unit's declared
                        // list's first entry this member's backend runs, or the
                        // member default when nothing was declared. `pick_v2` only
                        // yields units whose declared list the backend can run
                        // (`BackendMismatch` skips otherwise), so the `and_then`
                        // falling through to the default is the undeclared case.
                        let resolved = resolve_v2_model(&pick, member);
                        // The spawn spec: the resolved §6.4 choice rides argv
                        // for its backend. opencode's goes to `--model` (slice
                        // 006), claude's to `--model`/`--effort`
                        // (claude-model-select slice 003). A choice that
                        // amounts to the harness default (claude with no model
                        // and no effort) is carried as `None` so the spawn
                        // argv stays byte-identical to the legacy invocation.
                        let override_choice = match &resolved {
                            ModelChoice {
                                backend: softfig_ipc::model_choice::Backend::Claude,
                                model: None,
                                variant: None,
                            } => None,
                            other => Some(other.clone()),
                        };
                        // The entry id the per-entry store keys on: the TOP-LEVEL
                        // entry (a `"parent/sub"` identity shares its top-level
                        // entry's baton, §3.6). The claim op takes the unit's
                        // milestone identity (`"parent/sub"` for a sub-milestone's
                        // slice — `pick.entry` is always the top-level row, slice
                        // 005's addressing) and the slice id, omitted for a task,
                        // restack or close-out.
                        let entry_top = pick.entry.split('/').next().unwrap_or(&pick.entry);
                        let (claim_entry, unit_arg) = match &pick.unit {
                            Unit::Slice { milestone, slice } => {
                                (milestone.clone(), Some(slice.clone()))
                            }
                            Unit::CloseOut { milestone } => (milestone.clone(), None),
                            Unit::Entry => (pick.entry.clone(), None),
                        };
                        // v2 has no named queues: the entry's project stands in
                        // as the telemetry `queue` tag.
                        let tags = TelemetryTags {
                            item_id: Some(claim_entry.clone()),
                            slice_id: unit_arg.clone(),
                            queue: snapshot
                                .entries
                                .iter()
                                .find(|e| e.id == pick.entry)
                                .map(|e| e.project.clone()),
                        };
                        let spec = match override_choice {
                            Some(c) => member.spec.clone().with_model(c),
                            None => member.spec.clone(),
                        }
                        .with_telemetry(tags);
                        // Borrow the v2 seams as locals so the claim closure below
                        // captures disjoint fields while `start_claiming` takes
                        // `&mut self.supervisor` (the legacy seed/claim pattern).
                        let v2_seams = self.v2.as_ref().expect("v2 seams installed");
                        let entries = &v2_seams.entries;
                        let member_writer = &v2_seams.member_writer;
                        let v2_claimer = &v2_seams.claimer;
                        let (repo_probe, seeder) = (self.repo_probe.as_ref(), self.seeder.as_ref());
                        // Where the entry's work lands (queue-v2-parity slice
                        // 005), resolved once here and carried on the
                        // assignment for the re-roll and the spin guard.
                        let repo = v2_repo::entry_project(snapshot, &pick.entry)
                            .and_then(|project| repo_probe.v2_repo(project));
                        let git_probes = &self.git_probes;
                        // Per-member admission budget (slice 001 M-A): fold on
                        // this member's claude-login profile only.
                        let member_budget = budget_for(agent);
                        // Held from here to the assignment record below, so a
                        // human verb asking keeperd about this entry while the
                        // claim lands and the member spawns sees a holder
                        // (report 172).
                        self.daemon.claim_started(entry_top);
                        let outcome =
                            self.supervisor
                                .start_claiming(spec, member_budget, rate, now, || {
                                    // Baton FIRST, then the claim — the legacy order
                                    // (seed before claim), so a baton failure aborts
                                    // before the keeperd write and never orphans an
                                    // `active` entry.
                                    //
                                    // First claim (§8, queue-v2-git slice 002): a
                                    // never-claimed entry gets its `parent`/`base`
                                    // computed from the stack here, its baton seeded
                                    // with the concrete `create <branch> from <base>`
                                    // line, and those values passed to the claim op.
                                    // A resume or re-claim (`claimed` already set, or
                                    // an `active` row, where keeperd records nothing)
                                    // computes nothing and passes `None`, so an
                                    // already-recorded base is never overwritten. A
                                    // git failure here fails the claim closed — no
                                    // spawn, retried next tick.
                                    let first =
                                        match snapshot.entries.iter().find(|e| e.id == entry_top) {
                                            Some(ev)
                                                if ev.claimed.is_empty()
                                                    && ev.status != EntryStatus::Active =>
                                            {
                                                let home = std::env::var_os("HOME")
                                                    .map(std::path::PathBuf::from);
                                                let user = std::env::var("USER").ok();
                                                first_claim::first_claim(
                                                    snapshot,
                                                    ev,
                                                    home.as_deref(),
                                                    user.as_deref(),
                                                    git_probes,
                                                )
                                                .map_err(|e| e.to_string())?
                                            }
                                            _ => None,
                                        };
                                    let base_line = first.as_ref().map(|fc| {
                                        if fc.existing {
                                            FirstStep::Resume { branch: &fc.branch }
                                        } else {
                                            FirstStep::Create {
                                                branch: &fc.branch,
                                                base: &fc.base,
                                            }
                                        }
                                    });
                                    let handoff = copy_entry_baton(
                                        entries,
                                        &**member_writer,
                                        entry_top,
                                        agent,
                                        base_line,
                                    )?;
                                    v2_claimer.claim_v2(
                                        &claim_entry,
                                        unit_arg.as_deref(),
                                        first.as_ref(),
                                    )?;
                                    // The boot dirty-tree guard (parity row 6), once the
                                    // claim has landed and before the spawn — the legacy
                                    // fresh start's placement. The entry baton says what
                                    // the last handoff was. Read-only; best-effort.
                                    if let Some(handoff) = handoff
                                        && let Some(repo) = &repo
                                    {
                                        let read = repo_probe
                                            .probe_repo(repo)
                                            .map(|state| (repo.clone(), state));
                                        boot_guard(seeder, agent, &pick.entry, read, handoff);
                                    }
                                    Ok(())
                                });
                        // Anything but a started session leaves no holder.
                        if !matches!(outcome, StartOutcome::Started) {
                            self.daemon.claim_ended(entry_top);
                        }
                        match outcome {
                            StartOutcome::Started => {
                                spoken_for.insert(pick.entry.clone());
                                self.v2_claim_backoff.remove(&pick.entry);
                                // The handshake's bookkeeping for this entry is
                                // spent: it is held by a running member again,
                                // and a model change reached its session.
                                self.v2_rolled.remove(agent);
                                self.v2_paused_by.remove(&pick.entry);
                                self.v2_model_overrides
                                    .retain(|(e, u, _)| !(e == &pick.entry && u == &pick.unit));
                                let assignment = V2Assignment {
                                    agent: agent.clone(),
                                    entry: pick.entry.clone(),
                                    unit: pick.unit.clone(),
                                    resolved_model: resolved,
                                    repo,
                                };
                                self.v2_assignments
                                    .insert(agent.clone(), assignment.clone());
                                // Hold it in the overlay at once; the end-of-tick
                                // publish repeats this.
                                self.daemon.publish_v2_overlay(self.v2_overlay());
                                self.daemon.claim_ended(entry_top);
                                report.v2_started.push(assignment);

                                // §8 restack detection at claim (queue-v2-git
                                // slice 003): check the claimed entry's repo.
                                if let Some(ev) =
                                    snapshot.entries.iter().find(|e| e.id == entry_top)
                                {
                                    self.scan_restacks(
                                        snapshot,
                                        Some(&ev.project),
                                        &mut report.v2_restack_blocked,
                                    );
                                }
                            }
                            // The claim landed even though the spawn failed — keep
                            // the entry excluded this tick so no peer grabs what
                            // keeperd now shows `active`; the agent retries next
                            // tick via a re-pick of its (now `active`) entry.
                            outcome @ StartOutcome::SpawnFailed { .. } => {
                                spoken_for.insert(pick.entry.clone());
                                report.held_starts.push(HeldStart {
                                    agent: agent.clone(),
                                    outcome,
                                });
                            }
                            // Backend picker stalled on an exhausted claude-login
                            // pool (slice 002 M-B part 2). The claim + baton
                            // landed inside the start_claiming closure, so keep
                            // the entry excluded this tick (same as SpawnFailed);
                            // extend `rate_limit_holds` for every slot the picker
                            // called exhausted so next tick's admission check
                            // short-circuits via `member_fully_held` and the
                            // picker is NOT re-run every tick until the window
                            // reopens (no per-tick inject.sh/loop.json/mcp.json
                            // rewrites — the preflight ran before preapproval).
                            // No `AgentCrashed` alert fires: the dispatcher only
                            // pages on `SpawnFailed`.
                            StartOutcome::Hold { slots, until } => {
                                spoken_for.insert(pick.entry.clone());
                                let fallback = now + crate::profile_budget::STALE_FLOOR_SECS;
                                {
                                    let mut holds = self.rate_limit_holds.lock().unwrap();
                                    for slot in &slots {
                                        holds.extend(slot.clone(), until.unwrap_or(fallback));
                                    }
                                }
                                report.held_starts.push(HeldStart {
                                    agent: agent.clone(),
                                    outcome: StartOutcome::Hold { slots, until },
                                });
                            }
                            // The claim failed closed (V3): nothing claimed, nothing
                            // excluded, but the entry backs off and the reason
                            // surfaces instead of the member re-failing it each tick.
                            StartOutcome::ClaimFailed { reason } => {
                                let streak = self
                                    .v2_claim_backoff
                                    .get(&pick.entry)
                                    .map_or(0, |&(n, _)| n)
                                    .saturating_add(1);
                                let retry_secs = v2_claim_backoff_secs(streak);
                                self.v2_claim_backoff
                                    .insert(pick.entry.clone(), (streak, now + retry_secs));
                                report.v2_claim_failures.push(V2ClaimFailure {
                                    agent: agent.clone(),
                                    entry: pick.entry.clone(),
                                    reason: reason.clone(),
                                    streak,
                                    retry_secs,
                                });
                                report.held_starts.push(HeldStart {
                                    agent: agent.clone(),
                                    outcome: StartOutcome::ClaimFailed { reason },
                                });
                            }
                            // Queued / Refused (no claim attempted): nothing
                            // claimed, nothing excluded.
                            outcome => report.held_starts.push(HeldStart {
                                agent: agent.clone(),
                                outcome,
                            }),
                        }
                    }
                }
            } else {
                // No snapshot (absent, torn, unreadable): the standing park and
                // walk-block sets below could not be reconciled this tick, so
                // `dispatch` must not page from them (review 061 F5).
                report.v2_read_failed = true;
            }
        } else {
            // Read this tick's queue snapshot ONCE, before the re-roll: BOTH the
            // re-roll's queue-gate (step 2) and the fresh-start claim (step 3) consult
            // it, so they share one consistent view. Step 3 mutates a working copy
            // (`mark_claimed`) as it claims; step 2 only reads it through `workable`.
            let mut snapshot = self.queues.snapshot();
            // Apply this tick's item-parks to the working snapshot BEFORE the parked-head
            // alert and the re-roll/start picks read it, so the block is seen this tick
            // regardless of snapshot freshness (the intra-tick half — `mark_claimed`'s
            // sibling): the parked head surfaces to the §9 alert, and the just-released
            // member's `pick` pivots past its own item-parked part to other work.
            for (queue, part) in &to_block {
                snapshot.mark_blocked(queue, part);
            }
            // Re-apply the claim holds still trusted (task 068) before anything picks or
            // classifies; a stale one is dropped so step 3 reads its marker again.
            self.holds
                .retain(|_, (_, read_at)| now - *read_at < HOLD_RECHECK_SECS);
            for ((queue, part), (hold, _)) in &self.holds {
                snapshot.mark_held(queue, part, hold.clone());
            }
            report.parked = parked(&snapshot);

            // 2. Re-roll due agents ([`Intent::Roll`]). `pause` is the admission gate
            //    (spec §8): a paused fleet attempts no rolls (and no starts, below).
            //    The re-roll is ALSO queue-gated — a member is re-rolled only if its
            //    OWN recorded assignment still stands (its part is its queue's
            //    head-active row: the mid-item carry-forward) or its
            //    pinned-with-fallback `pick` yields a workable part, so a clean
            //    exit is never respawned into a drained queue (belt-and-suspenders to
            //    slice 001's terminal-status retire).
            //    ALSO connectivity-gated (`!offline`): a re-roll re-spawns a `claude -p`,
            //    so an offline re-roll would instant-crash exactly like a fresh start —
            //    the 2026-07-01 crash-loop path. Held here means no re-spawn, no backoff,
            //    no crash; the member stays down (its `not_before` is absolute, so
            //    skipping `Supervisor::tick` strands nothing) and re-rolls once online.
            //    ALSO rate-limit-gated (`!rate_limited`, task 037): re-rolling a
            //    HALTED_RATE_LIMIT/exited member into a still-exhausted window would
            //    instant-trip it again — the spin the task-031 forget otherwise enables
            //    once its pinning sample is dropped. Held here until the window's
            //    `resetsAt`, then it re-rolls on the first tick past the boundary.
            //    ALSO stale-binary-gated (`!superseded`, task 039): once growlightd's own
            //    launch binary is replaced mid-run, re-rolling a member would spawn a fresh
            //    session on the SUPERSEDED daemon build — the very thing the guard exists to
            //    stop. Held here (TERMINAL, unlike the transient holds above) until a human
            //    restarts the daemon onto the new binary.
            if !paused && !offline && !superseded && !bound_reached {
                // Map each configured member to its pin so the queue-gate can ask "is
                // there workable work for this agent?" via the same `pick` a fresh
                // start uses. A member not in the configured fleet (shouldn't happen)
                // is treated as having no work, so it is never blindly re-rolled.
                let pins: std::collections::BTreeMap<&str, Option<&str>> = fleet
                    .iter()
                    .map(|m| (m.spec.agent.as_str(), m.pin.as_deref()))
                    .collect();
                // The `tasks = true` exception for a re-roll (slice 003, §3.5): a
                // member the closed schedule admits only to due timed items may
                // resume its own part only if that part is one. Read before the
                // closure borrows the loop.
                let timed_own: Vec<(String, (String, String))> = fleet
                    .iter()
                    .map(|m| &m.spec.agent)
                    .filter(|agent| admission(agent) == Admission::TimedOnly)
                    .filter_map(|agent| {
                        self.assignments
                            .get(agent)
                            .map(|a| (agent.clone(), a.clone()))
                    })
                    .collect();
                let mut timed_resume = BTreeSet::new();
                for (agent, (queue, part)) in timed_own {
                    if self.timed_due_at(&queue, &part, now) {
                        timed_resume.insert(agent);
                    }
                }
                let snap = &snapshot;
                let assignments = &self.assignments;
                let draining = draining_queues(&draining_at_start, &self.assignments);
                let (retiring, stopped) = (&self.retiring, &self.stopped);
                let holds = Arc::clone(&self.rate_limit_holds);
                let profiles_resolver = self.profiles_resolver.as_ref();
                let workable = |agent: &str| -> bool {
                    // The schedule (slice 003): a held member is not workable —
                    // `HeldNoWork`, like the rate-limit hold below — so an exit
                    // after the close is never re-rolled.
                    let gate = admission(agent);
                    if matches!(gate, Admission::Held(_)) {
                        return false;
                    }
                    // Per-member rate-limit filter (slice 008): a member whose
                    // every admission profile is held is not workable, emitted as
                    // `HeldNoWork` by `tick_with` — no re-roll, no backoff, no
                    // crash count. A sibling member on a different account keeps
                    // rolling.
                    if holds
                        .lock()
                        .unwrap()
                        .member_fully_held(&profiles_resolver.admission_profiles(agent))
                    {
                        return false;
                    }
                    // A down member's OWN in-progress part is workable — for itself.
                    // Its claim marked the part `active`, and `pick`'s fallback
                    // deliberately skips `active` heads (they are someone's work —
                    // here, its own), so an unpinned member (or a pinned one whose
                    // fallback pick landed in another queue) would otherwise read as
                    // "no work" and be held `HeldNoWork` every tick, stranding the
                    // item `active` with no agent forever (the 2026-07-06 stall,
                    // task 033). The loop recorded the assignment at claim time;
                    // the part still standing as its queue's head-active row is
                    // exactly the "resume own part" right `pick` gives a pinned
                    // member over its pinned queue.
                    let resumes_own = assignments.get(agent).is_some_and(|(queue, part)| {
                        snap.queue(queue).is_some_and(|q| {
                        matches!(classify_queue(q), QueueState::Active(head) if head == *part)
                    })
                    });
                    // Outside its window with `tasks = true`: only its own part, and
                    // only if that part is a due timed item.
                    if gate == Admission::TimedOnly {
                        return resumes_own && timed_resume.contains(agent);
                    }
                    resumes_own
                        || pins.get(agent).is_some_and(|pin| {
                            let reserved =
                                reserved_queues(&fleet, retiring, stopped, &draining, agent);
                            pick_for(snap, *pin, &reserved).is_some()
                        })
                };
                // The boot dirty-tree guard (task 064), run before each re-roll's
                // spawn (review 043 G64-1): a re-rolled member boots onto its
                // carried baton, whose last write is the handoff. A baton with no
                // readable time has nothing to compare against, so it stays silent.
                let (repo_probe, baton, seeder) = (
                    self.repo_probe.as_ref(),
                    self.baton.as_ref(),
                    self.seeder.as_ref(),
                );
                // The re-roll also re-reads the slice the carried baton names, so
                // the new session's telemetry rows follow the member's handoff.
                let pre_spawn = |spec: &mut AgentSpec| {
                    let agent = spec.agent.clone();
                    let Some((queue, part)) = assignments.get(&agent) else {
                        return;
                    };
                    if let Some(handoff) = baton.baton_mtime(&agent) {
                        let read = repo_probe.repo_state(queue, part);
                        boot_guard(
                            seeder,
                            &agent,
                            &format!("{queue}/{part}"),
                            read,
                            Handoff::At(handoff),
                        );
                    }
                    spec.telemetry.slice_id = baton.baton_slice(&agent, part);
                };
                report.rerolls =
                    self.supervisor
                        .tick_with(&budget_for, rate, now, &workable, &pre_spawn);
                // A member that re-rolled has consumed its pending-reconnect latch (slice
                // 002): the fresh session's next exit is a NEW event to classify anew, so a
                // genuine re-crash after a reconnect is never masked by a stale latch.
                for outcome in &report.rerolls {
                    if let RerollOutcome::Rerolled { agent } = outcome {
                        self.reconnecting.remove(agent);
                        // A re-roll is a new session on the same claim: re-record
                        // the holder before it can hand off (review 042 G74-5).
                        self.reassert_claim(agent);
                    }
                }
                // Re-roll side of `StartOutcome::Hold` (claude-login-pool-wiring
                // slice 009 F1). The symmetric site of drive_loop.rs:2776 and
                // :3117: a re-roll into an exhausted pool extends
                // `rate_limit_holds` per slot so next tick's admission check
                // short-circuits via `member_fully_held` instead of re-running
                // the picker. NOT paged `AgentCrashed` (the alert dispatcher at
                // :3241 only fires on `SpawnFailed`); not crash-backed-off (the
                // supervisor's Hold arm leaves `consecutive_failures` + `not_before`
                // untouched). Before this handler the re-roll's Err path collapsed
                // every `SpawnKind` into `SpawnFailed`, pageing the operator on
                // every tick a pooled member found its slots exhausted.
                for outcome in &report.rerolls {
                    if let RerollOutcome::HeldForSlot { slots, until, .. } = outcome {
                        let fallback = now + crate::profile_budget::STALE_FLOOR_SECS;
                        let mut holds = self.rate_limit_holds.lock().unwrap();
                        for slot in slots {
                            holds.extend(slot.clone(), until.unwrap_or(fallback));
                        }
                    }
                }
            }

            // 3. Schedule + claim + admit + spawn over the snapshot read above. Each
            //    successful claim stamps the part `active` in the LOCAL working copy
            //    (`mark_claimed`) so a later member's `pick` in the SAME tick flows
            //    past it — the intra-tick half of the double-assignment fix. keeperd's
            //    committed `active` write (the claim itself) is the cross-tick half:
            //    the next tick's snapshot shows the part claimed, so every other
            //    agent's fallback skips it.
            //    Connectivity-gated (`!offline`) like the re-roll: the pre-spawn HOLD —
            //    an offline fresh start is exactly the "spawn a headless `claude -p` with
            //    no route" instant-crash this milestone exists to prevent, so it is held
            //    (no claim, no spawn, no backoff) and retried next tick once online.
            //    Rate-limit-gated (`!rate_limited`, task 037) for the same reason as the
            //    re-roll above: a fresh start into an exhausted window instant-trips it,
            //    so admission is held until the window's `resetsAt`, then resumes.
            //    Stale-binary-gated (`!superseded`, task 039): a fresh start would claim +
            //    seed + spawn a new part on a SUPERSEDED daemon build, so once the launch
            //    binary is replaced mid-run no fresh start is admitted — terminally, until a
            //    daemon restart. No claim, no seed, no spawn.
            if !paused && !offline && !superseded && !bound_reached {
                // Parts already SPOKEN FOR — excluded before a fresh start so the SAME
                // `(queue, part)` is never assigned twice. SEEDED from the LIVE
                // `assignments` (every part a registered member already holds, recorded on
                // its fresh start and carried across re-rolls), so the cross-tick
                // pinned-resume hole is closed (milestone `fleet-resume-double-claim`): a
                // member PINNED to a queue whose head a live peer claimed last tick would
                // otherwise re-resolve to that now-`active` head (`scheduler.rs:228` resume
                // path, which fallback's `active`-skip does NOT cover) and double-claim it,
                // since keeperd's claim of an already-`active` part is idempotent-`Ok`.
                // Each this-tick claim is then inserted as before — the same-tick
                // belt-and-suspenders for two members mis-pinned to one queue, where
                // marking the head `active` would otherwise read as a *resume*. Resume
                // after a daemon restart needs no `active` path: boot reconcile resets
                // every orphaned `active` item to `queued` before the first pick, and the
                // same-item seed keeps the member's baton (task 086).
                let mut spoken_for: BTreeSet<(String, String)> =
                    self.assignments.values().cloned().collect();
                for member in &fleet {
                    let agent = &member.spec.agent;
                    // A stopping/stopped agent is never (re-)started; a registered one
                    // re-rolls via step 2, it is not re-`start`ed.
                    if self.retiring.contains(agent)
                        || self.stopped.contains(agent)
                        || self.supervisor.is_registered(agent)
                    {
                        continue;
                    }
                    // Per-member rate-limit filter (slice 008): a member whose
                    // every admission profile is held is not admitted this tick —
                    // no claim, no spawn, no backoff, no page. The hold elapses
                    // on its own at the window's `resets_at`.
                    if self
                        .rate_limit_holds
                        .lock()
                        .unwrap()
                        .member_fully_held(&self.profiles_resolver.admission_profiles(agent))
                    {
                        continue;
                    }
                    // Schedule-held (slice 003): skipped exactly like the rate-limit
                    // hold above. A member admitted only to due timed items
                    // (`tasks = true`, §3.5) picks over a private view of the
                    // snapshot, on which every claimable part that isn't one is marked
                    // `OutsideWindow` — never on the shared snapshot, so a member the
                    // schedule admits still sees it.
                    let gate = admission(agent);
                    if matches!(gate, Admission::Held(_)) {
                        continue;
                    }
                    let mut timed_view = (gate == Admission::TimedOnly).then(|| snapshot.clone());
                    // Fallback leaves a queue to the member pinned to it while that
                    // member is live on it or just exiting it (task 068).
                    let draining = draining_queues(&draining_at_start, &self.assignments);
                    let reserved =
                        reserved_queues(&fleet, &self.retiring, &self.stopped, &draining, agent);
                    // The claim-time marker read (task 068): before a fresh claim, read
                    // the part's own doc. A held part is marked on the working snapshot
                    // (so no later member re-reads it this tick) and the member picks
                    // again, past it — each pass holds one more part, so this ends.
                    //
                    // An `active` head no live member holds is never this fleet's work
                    // (task 086): boot reconcile resets every `active` item at startup, and
                    // a live member's part is in `spoken_for`. It is a semi-auto session's
                    // self-pull, a human's claim, or a part whose member just exited
                    // without marking it — claiming it re-runs someone else's or finished
                    // work, and skips the `> Fleet:` marker read besides. The pin is
                    // occupied, so the member pivots to fallback, which never picks an
                    // `active` head: at most one extra pass.
                    let mut pin = member.pin.as_deref();
                    let picked = loop {
                        let view = timed_view.as_ref().unwrap_or(&snapshot);
                        let Some((queue, part)) = pick_for(view, pin, &reserved) else {
                            break None;
                        };
                        let key = (queue.clone(), part.clone());
                        if spoken_for.contains(&key) {
                            break Some((queue, part));
                        }
                        let fresh = view.queue(&queue).is_some_and(|q| {
                            q.parts
                                .iter()
                                .any(|p| p.id == part && p.status == PartStatus::Queued)
                        });
                        if !fresh {
                            if self.announced_foreign.insert(key) {
                                report.foreign_active.push((queue, part));
                            }
                            pin = None;
                            continue;
                        }
                        let Some(hold) = self.queues.claim_hold(&queue, &part) else {
                            self.announced_holds.remove(&key);
                            if let Some(view) = timed_view.as_mut()
                                && !self.timed_due_at(&queue, &part, now)
                            {
                                view.mark_held(&queue, &part, ClaimHold::OutsideWindow);
                                continue;
                            }
                            break Some((queue, part));
                        };
                        if self
                            .announced_holds
                            .insert(key.clone(), hold.clone())
                            .is_none()
                        {
                            report.skipped_for_human.push(HeldPart {
                                queue: queue.clone(),
                                part: part.clone(),
                                reason: hold.reason(),
                                waits_for: hold.waits_for(),
                            });
                        }
                        snapshot.mark_held(&queue, &part, hold.clone());
                        if let Some(view) = timed_view.as_mut() {
                            view.mark_held(&queue, &part, hold.clone());
                        }
                        self.holds.insert(key, (hold, now));
                    };
                    let Some((queue, part)) = picked else {
                        // Nothing workable for this agent's pin right now. Before task 042
                        // this `continue` was SILENT, so a held fleet-of-one (e.g. a
                        // completed member whose next queued head has not yet surfaced)
                        // left no journal trace — the 2026-07-07 4h stall. Narrate it as a
                        // hold, edge-deduped like the re-roll `HeldNoWork`.
                        report.held_fresh.push(HeldFresh {
                            agent: agent.clone(),
                            reason: if timed_view.is_some() {
                                "outside the schedule window (no due timed item)"
                            } else {
                                "no workable part"
                            },
                        });
                        continue;
                    };
                    // A part already spoken for — held by a live member (cross-tick) or
                    // claimed earlier this tick — is taken; never double-assign it (the
                    // resume-collision guard, now cross-tick as well as same-tick).
                    if spoken_for.contains(&(queue.clone(), part.clone())) {
                        report.held_fresh.push(HeldFresh {
                            agent: agent.clone(),
                            reason: "part already claimed",
                        });
                        continue;
                    }
                    // Seed the per-member baton, then claim the part (mark it `active`
                    // in keeperd), both BETWEEN admission and the spawn (slice 002 +
                    // 001). Order is deliberate: the local seed write comes FIRST so a
                    // seed failure aborts the start before the keeperd claim — a claim
                    // that landed before a later seed failure would orphan an `active`
                    // part. The seed is fresh-start only (this step-3 path); a re-roll
                    // re-spawns through `Supervisor::tick` without re-seeding, carrying
                    // the member's own write-back forward. Either step's `Err` aborts
                    // fail-closed ([`StartOutcome::ClaimFailed`]): nothing spawned, no
                    // agent left running on an unclaimed part, retried next tick. The
                    // claimer/seeder borrows are disjoint fields from `supervisor`.
                    let claimer = &self.claimer;
                    let seeder = self.seeder.as_ref();
                    let repo_probe = self.repo_probe.as_ref();
                    // Per-member admission budget (slice 001 M-A): fold on this
                    // member's claude-login profile only.
                    let member_budget = budget_for(agent);
                    // The slice comes from the member's baton only while that baton
                    // is on this part: a kept baton carries it, a fresh seed has none.
                    let slice_id = self.baton.baton_slice(agent, &part);
                    let slice_known = slice_id.is_some();
                    let tags = TelemetryTags {
                        item_id: Some(part.clone()),
                        slice_id,
                        queue: Some(queue.clone()),
                    };
                    let outcome = self.supervisor.start_claiming(
                        member.spec.clone().with_telemetry(tags),
                        member_budget,
                        rate,
                        now,
                        || {
                            let seeded = seeder.seed(agent, &queue, &part)?;
                            claimer.claim(&queue, &part, agent)?;
                            // The boot dirty-tree guard (task 064), once the claim
                            // has landed and before the spawn (review 043 G64-2): the
                            // seed says what the last handoff was — the member's kept
                            // baton, or none under a fresh one. Read-only; best-effort.
                            if let Some(handoff) = seeded.handoff() {
                                let read = repo_probe.repo_state(&queue, &part);
                                boot_guard(
                                    seeder,
                                    agent,
                                    &format!("{queue}/{part}"),
                                    read,
                                    handoff,
                                );
                            }
                            Ok(())
                        },
                    );
                    match outcome {
                        StartOutcome::Started => {
                            snapshot.mark_claimed(&queue, &part);
                            spoken_for.insert((queue.clone(), part.clone()));
                            // Record the assignment so a later human-block exit knows
                            // which item to park (the part lookup the supervisor can't
                            // do). A re-roll keeps the member on the same part, so this
                            // is overwritten only on its next fresh start.
                            self.assignments
                                .insert(agent.clone(), (queue.clone(), part.clone()));
                            let assignment = Assignment {
                                agent: agent.clone(),
                                queue,
                                part,
                            };
                            if !slice_known {
                                report.unattributed.push(assignment.clone());
                            }
                            report.started.push(assignment);
                        }
                        // The claim landed (it precedes the spawn) even though the
                        // spawn failed — keep the part excluded this tick so no peer
                        // grabs the part keeperd now shows `active`; the agent retries
                        // next tick via a re-pick of its (now `active`) part.
                        outcome @ StartOutcome::SpawnFailed { .. } => {
                            snapshot.mark_claimed(&queue, &part);
                            spoken_for.insert((queue, part));
                            report.held_starts.push(HeldStart {
                                agent: agent.clone(),
                                outcome,
                            });
                        }
                        // Backend picker stalled on an exhausted claude-login pool
                        // (slice 002 M-B part 2). Claim + baton seed already landed
                        // inside the start_claiming closure, so mark the part held
                        // (same as SpawnFailed above) and extend the per-slot
                        // `rate_limit_holds` so the next tick's admission check
                        // short-circuits via `member_fully_held` — no per-tick
                        // preapproval rewrites, no `AgentCrashed` alert, no
                        // crash-backoff streak.
                        StartOutcome::Hold { slots, until } => {
                            snapshot.mark_claimed(&queue, &part);
                            spoken_for.insert((queue, part));
                            let fallback = now + crate::profile_budget::STALE_FLOOR_SECS;
                            {
                                let mut holds = self.rate_limit_holds.lock().unwrap();
                                for slot in &slots {
                                    holds.extend(slot.clone(), until.unwrap_or(fallback));
                                }
                            }
                            report.held_starts.push(HeldStart {
                                agent: agent.clone(),
                                outcome: StartOutcome::Hold { slots, until },
                            });
                        }
                        // Queued / Refused (no claim attempted) or ClaimFailed (claim
                        // refused, fail-closed): nothing claimed, nothing excluded.
                        outcome => report.held_starts.push(HeldStart {
                            agent: agent.clone(),
                            outcome,
                        }),
                    }
                }
            }

            // Publish the held parts to `growlight status` (task 068): every journaled
            // hold whose part is still `queued`. An expired hold stays listed until a
            // read frees it, so the list does not flicker while every member is busy.
            // An empty snapshot is a failed read, which proves nothing either way.
            if !snapshot.queues.is_empty() {
                self.announced_holds.retain(|(queue, part), _| {
                    snapshot.queue(queue).is_some_and(|q| {
                        q.parts
                            .iter()
                            .any(|p| p.id == *part && p.status == PartStatus::Queued)
                    })
                });
                // Task 086: a part is narrated again only after it stops being `active`.
                self.announced_foreign.retain(|(queue, part)| {
                    snapshot.queue(queue).is_some_and(|q| {
                        q.parts
                            .iter()
                            .any(|p| p.id == *part && p.status == PartStatus::Active)
                    })
                });
            }
            self.daemon.record_held_parts(
                self.announced_holds
                    .iter()
                    .map(
                        |((queue, part), hold)| softfig_ipc::growlightd::HeldPartSummary {
                            queue: queue.clone(),
                            part: part.clone(),
                            reason: hold.reason(),
                        },
                    )
                    .collect(),
            );
        }

        // The claim heartbeat (review 042 G74-5): re-record every live legacy
        // member's holder, so a keeperd cycle never leaves a member's handoff
        // refused for longer than one beat.
        if !v2_mode
            && self
                .last_claim_reassert
                .is_none_or(|last| now - last >= CLAIM_REASSERT_SECS)
        {
            self.last_claim_reassert = Some(now);
            let live: Vec<String> = self
                .assignments
                .keys()
                .filter(|agent| self.supervisor.is_registered(agent))
                .cloned()
                .collect();
            for agent in &live {
                self.reassert_claim(agent);
            }
        }

        // Mirror the v2 assignments for the member verbs' assignment-match check
        // (queue-v2-scheduling slice 008): every insert/remove above happened this
        // tick, so the copy is current before any spawned session can call a verb.
        self.daemon.publish_v2_assignments(&self.v2_assignments);
        // …and the runtime overlay, for `queue pick` (slice 012).
        self.daemon.publish_v2_overlay(self.v2_overlay());

        // The `[schedule]` for `growlight status` (slice 006): this tick's
        // verdict, the members past their close grace, and the items still
        // waiting on their `> Not before:`.
        self.daemon
            .record_schedule_summary(schedule.as_ref().map(|_| {
                let held_items = self
                    .announced_holds
                    .iter()
                    .filter_map(|((queue, part), hold)| match hold {
                        ClaimHold::NotYet(at) => Some(format!("{queue}/{part} at {at}")),
                        _ => None,
                    })
                    .collect();
                crate::schedule::summary(
                    &verdict,
                    &self.overrun,
                    held_items,
                    self.projection.clone(),
                )
            }));

        // 4. Route this tick's events through the single owned dispatcher (spec
        //    §9). The report is still RETURNED for the caller (and tests) to
        //    inspect — dispatch is the live side-effect on top of it.
        self.dispatch(&report, now);

        report.v2_fail_soft = std::mem::take(&mut self.v2_fail_soft.lines);
        report
    }

    /// Re-assert `agent`'s legacy claim, if it holds one ([`PartClaimer::reassert`]).
    /// Best-effort: a failure is journaled and the next beat retries.
    /// Every member's admission pool and each pooled slot's readings
    /// ([`crate::profile_budget::slot_readings`]), loaded once per tick for the
    /// schedule's reserve and projection and for the fleet budget frame. No
    /// per-slot usage directory means no readings.
    fn fleet_readings<'a>(&self, fleet: &'a [FleetMember]) -> FleetReadings<'a> {
        let pools: Vec<(&str, Vec<String>)> = fleet
            .iter()
            .map(|m| {
                (
                    m.spec.agent.as_str(),
                    self.profiles_resolver.admission_profiles(&m.spec.agent),
                )
            })
            .collect();
        let dir = self.usage_by_profile_dir.as_deref();
        // A slot two members share is read once: skip it once it is in the map.
        let mut by_slot: BTreeMap<String, Vec<softfig_ipc::usage::UsageSnapshot>> = BTreeMap::new();
        for slot in pools.iter().flat_map(|(_, pool)| pool) {
            if !by_slot.contains_key(slot) {
                let read = dir
                    .map(|dir| crate::profile_budget::slot_readings(dir, slot))
                    .unwrap_or_default();
                by_slot.insert(slot.clone(), read);
            }
        }
        FleetReadings { pools, by_slot }
    }

    /// The `[schedule]` verdict at `now` for the configured fleet
    /// (growlight-schedule slice 003). `None` — no schedule, or one with
    /// `enabled = false` — is [`ScheduleVerdict::ungated`] and reads no zone. A
    /// zone that can't be read holds every member (§3.2, fail-closed).
    fn schedule_verdict(
        &mut self,
        cfg: Option<&crate::schedule::ScheduleConfig>,
        fleet: &[FleetMember],
        readings: &FleetReadings<'_>,
        now: i64,
    ) -> ScheduleVerdict {
        let Some(cfg) = cfg else {
            self.schedule_closed_at = None;
            return ScheduleVerdict::ungated();
        };
        let members: Vec<MemberRef<'_>> = fleet
            .iter()
            .map(|m| MemberRef {
                agent: &m.spec.agent,
                backend: m.backend.ipc_backend(),
            })
            .collect();
        let at = crate::schedule::clamp_to_last_close(self.schedule_closed_at, now);
        let was_open = self.schedule_last.as_ref().is_some_and(|(open, _)| *open);
        let mut verdict = match self.zone.zone() {
            Ok(zone) => {
                let verdict = evaluate(cfg, zone, at, &members);
                if was_open && !verdict.open {
                    self.schedule_closed_at = Some(at);
                }
                verdict
            }
            Err(why) => ScheduleVerdict::zone_unreadable(&members, &why),
        };
        // The weekly reserve (slice 004, §3.6), over the same admission pools
        // the rate-limit hold reads. No per-slot usage directory means no
        // reading, so every reserve is unknown and nothing is held.
        let pools = &readings.pools;
        apply_reserve(&mut verdict, cfg, pools, |slot| {
            crate::profile_budget::vouchable_7d(&readings.by_slot[slot], now)
        });
        // The same readings feed the budget projection (slice 008, §3.11).
        self.projection = self.projections.tick(
            verdict
                .reserves
                .iter()
                .map(|(slot, r)| (slot.as_str(), r.reserve_pct)),
            |slot| readings.by_slot.get(slot).cloned().unwrap_or_default(),
            now,
        );
        verdict
    }

    /// The journal line for the schedule's open/close edge, if `verdict`
    /// crossed one since last tick (slice 003). The first verdict of an
    /// enabled schedule is an edge too, so the journal says where it starts;
    /// disabling the schedule clears the memory silently.
    fn schedule_edge(&mut self, enabled: bool, verdict: &ScheduleVerdict) -> Option<String> {
        if !enabled {
            self.schedule_last = None;
            return None;
        }
        let last = self
            .schedule_last
            .replace((verdict.open, verdict.open_windows.clone()));
        let was_open = last.as_ref().map(|(open, _)| *open);
        if was_open == Some(verdict.open) {
            return None;
        }
        Some(if verdict.open {
            format!(
                "schedule: window {} opened",
                verdict.open_windows.join(", ")
            )
        } else if verdict
            .held
            .values()
            .any(|r| *r == HoldReason::ZoneUnreadable)
        {
            "schedule: closed (local time unreadable)".to_string()
        } else {
            match last {
                Some((_, windows)) if !windows.is_empty() => {
                    format!("schedule: window {} closed", windows.join(", "))
                }
                _ => "schedule: closed (no window open)".to_string(),
            }
        })
    }

    /// Advance the `close_grace_minutes` clock (slice 006, §3.4) and return the
    /// members that went past it this tick. A member's clock starts on the tick
    /// a window closes on it while it runs — a reserve hold or an unreadable
    /// zone is not a window's close — and it is past the grace once it has run
    /// more than `close_grace_minutes` since. Information only: nothing here
    /// touches a member. No enabled schedule clears every clock.
    fn track_overrun(
        &mut self,
        cfg: Option<&crate::schedule::ScheduleConfig>,
        verdict: &ScheduleVerdict,
        fleet: &[FleetMember],
        now: i64,
    ) -> Vec<String> {
        let Some(cfg) = cfg else {
            self.window_closed_at.clear();
            self.window_held_last.clear();
            self.overrun.clear();
            return Vec::new();
        };
        let window_held: BTreeSet<String> = verdict
            .held
            .iter()
            .filter(|(_, reason)| crate::schedule::is_window_hold(**reason))
            .map(|(agent, _)| agent.clone())
            .collect();
        for member in fleet {
            let agent = &member.spec.agent;
            if !(window_held.contains(agent) && self.supervisor.is_running(agent)) {
                self.window_closed_at.remove(agent);
            } else if !self.window_held_last.contains(agent) {
                self.window_closed_at.entry(agent.clone()).or_insert(now);
            }
        }
        self.window_held_last = window_held;
        let grace = i64::from(cfg.close_grace_minutes) * 60;
        let overrun: BTreeSet<String> = self
            .window_closed_at
            .iter()
            .filter(|(_, closed)| now - **closed > grace)
            .map(|(agent, _)| agent.clone())
            .collect();
        let newly = overrun.difference(&self.overrun).cloned().collect();
        self.overrun = overrun;
        newly
    }

    /// Whether `part` of `queue` is an item whose `> Not before:` has arrived
    /// ([`QueueSource::timed_due`]), trusted for [`TIMED_DUE_TTL_SECS`].
    fn timed_due_at(&mut self, queue: &str, part: &str, now: i64) -> bool {
        let key = (queue.to_string(), part.to_string());
        if let Some(&(due, read_at)) = self.timed_due.get(&key)
            && now - read_at < TIMED_DUE_TTL_SECS
        {
            return due;
        }
        let due = self.queues.timed_due(queue, part);
        self.timed_due.insert(key, (due, now));
        due
    }

    fn reassert_claim(&self, agent: &str) {
        if let Some((queue, part)) = self.assignments.get(agent)
            && let Err(e) = self.claimer.reassert(queue, part, agent)
        {
            eprintln!("growlightd: claim re-assert for {agent} on {queue}/{part} failed: {e}");
        }
    }

    /// Route a completed tick's events through the single owned
    /// [`NotifyDispatcher`] (spec §9): every surfaced crash and every parked
    /// (blocked-head) item alerts, and the cross-agent usage aggregate reaching
    /// the single near-exhaustion rung ([`UsageAggregator::fleet_alert_at`]) fires
    /// the one usage alert. The dispatcher's per-event dedup/cooldown makes a
    /// sustained condition — a still-blocked head, a still-hot pool — announce at
    /// most once per window, even though `tick` surfaces it every cycle; a
    /// `BlockedOnHuman` block follows the reminder ladder (task 071: 30 min →
    /// 2 h → 8 h → daily) and an un-blocked-then-re-blocked item pages fresh.
    fn dispatch(&mut self, report: &TickReport, now: i64) {
        for crash in &report.crashes {
            self.dispatcher.notify(crash, now);
        }
        if !report.schedule_overrun.is_empty()
            && let Some(cfg) = self.daemon.schedule()
        {
            for agent in &report.schedule_overrun {
                let grace_minutes = cfg.close_grace_minutes;
                let event = NotifyEvent::ScheduleOverrun {
                    agent: agent.clone(),
                    grace_minutes,
                };
                self.dispatcher.notify(&event, now);
            }
        }
        // A start or re-roll whose backend spawn FAILED is an operator alert, not a
        // silent held-start: a fail-closed pre-approval generation failure (slice
        // 004) — or any launch failure — means an agent could not be (re-)spawned
        // and needs a human, exactly like a crash. Surfaced as `AgentCrashed` so it
        // rides the §9 alert path; the dispatcher's per-event cooldown dedups a
        // persistently-failing agent (one alert per window, not one per tick).
        for held in &report.held_starts {
            if let StartOutcome::SpawnFailed { .. } = held.outcome {
                // A spawn failure: the child never ran, so there is no stderr tail —
                // the bare `agent_crashed` shape (crash-diagnostics slice 001).
                self.dispatcher
                    .notify(&NotifyEvent::agent_crashed(held.agent.clone()), now);
            }
        }
        // A v2 claim that keeps failing is the same class: the member cannot start
        // and needs a human. The reason rides the alert; the dispatcher's
        // per-agent cooldown dedups a still-failing claim.
        for f in &report.v2_claim_failures {
            if f.streak >= V2_CLAIM_ALERT_STREAK {
                let event = NotifyEvent::agent_crashed(f.agent.clone())
                    .with_stdout_error(Some(format!("claim of {} failed: {}", f.entry, f.reason)));
                self.dispatcher.notify(&event, now);
            }
        }
        for reroll in &report.rerolls {
            if let RerollOutcome::SpawnFailed { agent, .. } = reroll {
                self.dispatcher
                    .notify(&NotifyEvent::agent_crashed(agent.clone()), now);
            }
        }
        // Reconcile the blocked-item identities FIRST (task 071): an item that
        // left this tick's parked set (un-blocked, done, re-queued) is forgotten,
        // so a later re-block pages immediately instead of being swallowed by a
        // still-running reminder backoff. Items still in the set keep their
        // identity, so the ladder keeps stepping.
        // The v2 standing set rides the same reconcile (report 170): entries this
        // loop parked, and the items that stop an entry's walk.
        let mut parked_items: Vec<&str> = report
            .parked
            .iter()
            .map(|(_, part)| part.as_str())
            .collect();
        parked_items.extend(self.v2_parks.keys().map(String::as_str));
        parked_items.extend(self.v2_walk_blocked.values().map(String::as_str));
        self.dispatcher.reconcile_blocked(&parked_items);
        // A part the spin guard parked pages as a spin park (task 069) — its own
        // identity and text — for as long as it stays parked.
        self.spin_parks.retain(|key, _| report.parked.contains(key));
        for (queue, part) in &report.parked {
            let event = match self.spin_parks.get(&(queue.clone(), part.clone())) {
                Some(&(sessions, dirty)) => NotifyEvent::SpinGuardParked {
                    item: part.clone(),
                    sessions,
                    dirty,
                },
                None => NotifyEvent::BlockedOnHuman { item: part.clone() },
            };
            self.dispatcher.notify(&event, now);
        }
        // The v2 twins (slice 009): `growlight_block`'s reason reaches @human
        // (§6.6), and an entry parked on a human-block exit alerts like a
        // parked legacy head.
        for end in &report.v2_handoffs {
            if let Some(alert) = &end.alert {
                self.dispatcher.notify(
                    &NotifyEvent::BlockedOnHuman {
                        item: alert.clone(),
                    },
                    now,
                );
            }
        }
        // Every tick, like the legacy parked set: the dispatcher's ladder keeps a
        // standing park to one page per window, and a re-block pages afresh.
        //
        // A tick with no snapshot (F5) pages no STANDING identity: the sets were
        // not reconciled, so a block the human resolved meanwhile would page on
        // the ladder. Their identities stay in `reconcile_blocked` above, so a
        // block that is still standing after the outage does not page afresh.
        // A park made this tick (`v2_parked`) is new, not stale, and pages.
        for (entry, spin) in &self.v2_parks {
            if report.v2_read_failed && !report.v2_parked.iter().any(|a| &a.entry == entry) {
                continue;
            }
            let event = match *spin {
                Some((sessions, dirty)) => NotifyEvent::SpinGuardParked {
                    item: entry.clone(),
                    sessions,
                    dirty,
                },
                None => NotifyEvent::BlockedOnHuman {
                    item: entry.clone(),
                },
            };
            self.dispatcher.notify(&event, now);
        }
        // V1: a restack withheld over an upstream-tracking branch needs the human.
        for what in &report.v2_restack_blocked {
            self.dispatcher
                .notify(&NotifyEvent::BlockedOnHuman { item: what.clone() }, now);
        }
        // §2: a walk stopped at a human-`blocked` item (review R3), standing so
        // the ladder reminds and an un-block then re-block pages again.
        for at in self.v2_walk_blocked.values() {
            if report.v2_read_failed {
                break;
            }
            self.dispatcher
                .notify(&NotifyEvent::BlockedOnHuman { item: at.clone() }, now);
        }
        // The §9 near-exhaustion alert carries the LIVE fleet-aggregate 5h reserve %
        // (task 031), not the constant rung — so a genuinely-pinned or stale value is
        // diagnosable straight from the log/bus (the old alert always rendered "97%",
        // indistinguishable from a real 97%). The dispatcher's `usage` dedup still
        // fires it exactly once per cooldown regardless of the number carried.
        let agg = self.aggregator.aggregate_or_fresh_at(now);
        if crate::usage::usage_alert_reached(agg) {
            self.dispatcher.notify(
                &NotifyEvent::Usage {
                    pct: agg.session_5h_pct,
                },
                now,
            );
        }
        // Sustained-offline alert policy (network-failsafe slice 003). A blip stays
        // QUIET — the pre-spawn gate holds spawns but NOTHING pages while offline is
        // shorter than the threshold (the whole point: the 2026-07-01 loop paged every
        // ~30min). A SUSTAINED outage pages the human EXACTLY ONCE past
        // `OFFLINE_ALERT_THRESHOLD_SECS`, and the state clears on reconnect — so a
        // later outage pages again and `growlight watch` shows the recovery. The event
        // stream (GUI hub + log + bus) is the surface: a distinct per-agent "waiting"
        // status field in `growlight status` waits on the deferred live per-agent
        // status surface (see the milestone's deferred verification).
        if report.waiting_for_connectivity {
            let since = *self.offline_since.get_or_insert(now);
            if !self.offline_alerted && now.saturating_sub(since) >= OFFLINE_ALERT_THRESHOLD_SECS {
                let secs = now.saturating_sub(since);
                self.dispatcher
                    .notify(&NotifyEvent::NetworkOffline { secs }, now);
                self.offline_alerted = true;
            }
        } else if self.offline_since.take().is_some() {
            // Reconnected (or paused): the outage is over (the `.take()` clears its
            // start). If we had paged, announce recovery so `watch`/the log show it
            // cleared and re-arm for a future outage; a blip that never paged clears
            // silently.
            if self.offline_alerted {
                self.dispatcher.notify(&NotifyEvent::NetworkRecovered, now);
                self.offline_alerted = false;
            }
        }
    }

    /// Reconcile every member parked on a `ModelRefused` exit against the
    /// *current* `> Model:` chain (claude-login-pool-wiring slice 004 M-E;
    /// v2 dispatch added by slice 005 M-F — review 049 F1). Called once per
    /// tick, right after the health pass, so the un-park takes effect at the
    /// SAME tick's step-2 re-roll with no daemon restart.
    ///
    /// For each parked member it:
    ///
    /// 1. Reads the latched identity from [`Self::model_refused_items`]. A
    ///    missing latch is **noisy** — it is logged and the park is left
    ///    alive until the next roster rebuild. Slice 004 silently un-parked
    ///    on a miss, which is what masked the v2-latch gap in review 049 F1
    ///    (a re-admitted member re-spawned with the refused model and
    ///    re-latched, in a per-tick credit-burn loop the 30-min alert
    ///    cooldown hid).
    /// 2. Resolves the identity's live `> Model:` chain through the matching
    ///    source:
    ///    - `Legacy { queue, part }` — [`QueueSource::read_item_doc`] against
    ///      the latched part, same shape as the semi-auto launcher.
    ///    - `V2 { entry }` — the tick's one [`V2QueueSource::load`] + the entry's
    ///      [`crate::scheduler_v2::next_unit`] walk, mirroring the admission
    ///      path's [`resolve_v2_model`] over a live snapshot.
    ///
    ///    Both fall through to the member default (roster model + variant)
    ///    when nothing is declared or the chain can't be read: a transient
    ///    keeperd miss, a v2 absent/failed load, or a v2 entry archived since
    ///    the park all read as "no override" (slice 007, code-review 050 F1).
    ///    A park whose refusal IS the member default therefore stays parked;
    ///    one whose refusal came from an item declaration un-parks onto the
    ///    default. The park already released the member's claim and paused /
    ///    parked the item (fail-soft).
    /// 3. Compares the resolved choice against the supervisor's latched
    ///    [`Supervisor::refused_model`]. On a difference, **releases the
    ///    member** at the supervisor layer — a `supervisor.retire` plus
    ///    `aggregator.forget` + `reconnecting.remove` + the latch drop
    ///    (slice 008, growlight report 090). The same tick's step 3 then
    ///    sees the member unregistered, picks + claims + makes the §3.6
    ///    baton copy + spawns with the live-resolved model. Before slice
    ///    008 this branch only reset `not_before = now` and refreshed
    ///    `spec.model`, which left step 3 skipping (`is_registered` true)
    ///    and step 2 re-rolling the member off its stale per-member baton
    ///    with no fresh claim and no assignment.
    ///
    /// A member removed from the roster between park and this tick is
    /// un-parked here — its `Supervised` entry is still alive from the park,
    /// but there is no live member to re-resolve against; letting the retire
    /// pass clean it up next tick is cheaper than pinning the slot. (Legacy
    /// behavior, unchanged.)
    ///
    /// Keeps the slice-003 single alert exactly single: no event is pushed
    /// onto `report.crashes` here, so a park whose refused model is still
    /// refused does NOT re-page.
    fn reconcile_model_refused(
        &mut self,
        now: i64,
        fleet: &[FleetMember],
        v2_snapshot: Option<&scheduler_v2::V2Snapshot>,
    ) {
        let parked = self.supervisor.agents_in_model_refused_park();
        if parked.is_empty() {
            return;
        }
        // `v2_snapshot` is the tick's one v2 read (F7), taken whenever a v2
        // park exists, before any overlay. `None` (absent / failed / no
        // seams) makes each V2-latched park resolve its member default (same
        // shape as an unreadable legacy item doc).
        for agent in parked {
            // The latched identity. On a miss, keep the park alive (slice
            // 005): the silent defensive un-park is what masked review 049
            // F1. One journal line per occurrence so an actual stuck park
            // is visible without re-alerting.
            let Some(part) = self.model_refused_items.get(&agent).cloned() else {
                eprintln!(
                    "growlightd: reconcile model-refused: no latch for {agent}; \
                     keeping park alive (next roster rebuild clears it)"
                );
                continue;
            };
            // The member in the current roster. A member removed from the
            // fleet config between the park and this tick (operator edit
            // + daemon rebuild) has no roster to re-resolve against — un-park
            // defensively; the retiring/stopped pass will clean up next tick.
            let Some(member) = fleet.iter().find(|m| m.spec.agent == agent) else {
                self.model_refused_items.remove(&agent);
                self.supervisor.clear_model_refused_park(&agent, now);
                continue;
            };
            let backend = member.backend.ipc_backend();
            // §6.4 resolve on live state. `Legacy` walks keeperd's snapshot
            // for the latched part; `V2` walks the v2 snapshot for the
            // latched entry's current next unit (`next_unit` yields the
            // chain-resolved `models` for a slice / close-out / entry).
            // Both read the SAME helpers as admission (`item_model_field` +
            // `parse_declaration` + `first_for_backend` for legacy;
            // `resolve_v2_model`'s structure for v2) so the two sides can't
            // disagree about what the chain resolves to.
            let declared: Option<ModelChoice> = match &part {
                ModelRefusedPart::Legacy { part, .. } => {
                    self.queues.read_item_doc(part).and_then(|doc| {
                        let field = softfig_ipc::model_choice::item_model_field(&doc)?;
                        match softfig_ipc::model_choice::parse_declaration(field).ok()? {
                            softfig_ipc::model_choice::Declaration::List(list) => {
                                list.first_for_backend(backend).cloned()
                            }
                            softfig_ipc::model_choice::Declaration::Auto => None,
                        }
                    })
                }
                ModelRefusedPart::V2 { entry } => {
                    // No live snapshot (absent / failed load / no seams) or
                    // no live row for the entry (archived / dropped between
                    // park and now) leaves no chain to walk. Both read as "no
                    // override" and fall through to the member default, the
                    // legacy branch's shape on an unreadable item doc (slice
                    // 007, code-review 050 F1). Slice 005 `continue`d here,
                    // which stranded the park at `not_before = i64::MAX` even
                    // after a roster edit moved the default off the refusal.
                    match v2_snapshot {
                        None => {
                            eprintln!(
                                "growlightd: reconcile model-refused: v2 snapshot unavailable \
                                 while reconciling {agent} on entry {entry}; falling through \
                                 to member_default"
                            );
                            None
                        }
                        Some(snapshot) => {
                            match snapshot.entries.iter().find(|e| &e.id == entry) {
                                None => {
                                    eprintln!(
                                        "growlightd: reconcile model-refused: v2 entry {entry} \
                                         absent from the live snapshot while reconciling \
                                         {agent}; falling through to member_default"
                                    );
                                    None
                                }
                                // Walk the entry's next unit; a stopped walk
                                // (Blocked / NoUnit) has no declared models to
                                // compare against, so we fall through to the
                                // member default like admission's undeclared
                                // case does.
                                Some(entry_view) => match next_unit(snapshot, entry_view) {
                                    WalkOutcome::Unit { models, .. } => models
                                        .and_then(|list| list.first_for_backend(backend).cloned()),
                                    WalkOutcome::Blocked { .. } | WalkOutcome::NoUnit => None,
                                },
                            }
                        }
                    }
                }
            };
            let resolved = declared.unwrap_or_else(|| {
                softfig_ipc::model_choice::member_default(
                    backend,
                    member.backend.roster_model(),
                    member.backend.roster_variant(),
                )
                .first()
                .clone()
            });
            // Did the resolution move off the latched refusal? If not, keep
            // the park (the slice-003 single alert stands); if yes, release
            // the member at an item boundary so the SAME tick's step 3 picks
            // + claims + copies a fresh §3.6 baton + spawns with the live
            // resolution (slice 008, growlight report 090).
            //
            // The release uses `Supervisor::retire` directly, NOT
            // `DriveLoop::retire`: the latter also inserts into `self.stopped`
            // (`retired` is permanent for this run), which would stop the
            // member for good instead of letting step 3 pick for it.
            // `aggregator.forget` and `reconnecting.remove` mirror
            // `end_handed_off_session`'s boundary-release pattern; the latch
            // drops with the park.
            //
            // `supervisor.retire` returns the live child, if any. A parked
            // member has already exited so this reads `None` in practice; a
            // surprise child is killed outside any daemon lock (the
            // AgentChild contract).
            let differs = self
                .supervisor
                .refused_model(&agent)
                .is_some_and(|r| r != &resolved);
            if differs {
                if let Some(child) = self.supervisor.retire(&agent) {
                    child.kill();
                }
                self.aggregator.forget(&agent);
                self.reconnecting.remove(&agent);
                self.model_refused_items.remove(&agent);
            }
        }
    }

    /// Retire `agent` from the supervisor on a boundary stop, killing any live
    /// child OUTSIDE any daemon lock (the [`crate::control::AgentChild`] contract).
    /// Records the retire and marks the agent permanently stopped for this run.
    fn retire(&mut self, agent: &str, report: &mut TickReport) {
        if let Some(child) = self.supervisor.retire(agent) {
            child.kill();
        }
        // Drop its budget reading so a departed agent can't pin the fleet aggregate,
        // and its assignment so a stale part is never item-parked later.
        self.aggregator.forget(agent);
        self.assignments.remove(agent);
        // The v2 twin (slice 006) — a no-op on a legacy loop's always-empty map.
        self.v2_assignments.remove(agent);
        // Slice 004 (M-E): a retired member is no longer parked at the
        // supervisor (its `Supervised` entry is gone), so its reconcile latch
        // must go with it — otherwise the reconcile would read a stale map
        // forever.
        self.model_refused_items.remove(agent);
        self.stopped.insert(agent.to_string());
        report.retired.push(agent.to_string());
    }

    /// §8 restack detection (queue-v2-git slice 003): scan the snapshot's LOCAL
    /// repos (read-only git) for a stack whose `main` moved under an open
    /// branch, and enqueue one restack per affected repo through the restacker
    /// seam. `project: None` scans every local project (daemon start);
    /// `Some(p)` scans just `p`'s repo (a claim or handshake in it). Fail-soft:
    /// a detection or enqueue error is skipped — the next scan re-detects it,
    /// and a restack row already enqueued is an idempotent no-op in keeperd.
    ///
    /// Never auto-enqueues a restack over a branch that tracks an upstream (§8,
    /// V1): the loop does not rewrite a pushed branch. That repo's restack is
    /// withheld and `blocked` gets an alert for the human instead; a git error
    /// while checking withholds it too (fail closed, re-checked next scan).
    fn scan_restacks(
        &mut self,
        snapshot: &scheduler_v2::V2Snapshot,
        project: Option<&str>,
        blocked: &mut Vec<String>,
    ) {
        let Some(seams) = self.v2.as_ref() else {
            return;
        };
        let home = std::env::var_os("HOME").map(std::path::PathBuf::from);
        let user = std::env::var("USER").ok();
        let want_repo = project.map(|want| {
            snapshot
                .projects
                .iter()
                .find(|p| p.name == want)
                .map(|p| p.repo.as_str())
        });
        // One bounded probe per repo (V13), all started before any is waited on,
        // so a boot scan over every project costs one deadline, not one each. The
        // stack is per repo (§8), so the first project naming a repo speaks for
        // it, and keeperd merges into a live row that another project holds.
        let mut scanned = std::collections::HashSet::new();
        let mut probes = Vec::new();
        for proj in &snapshot.projects {
            if want_repo.is_some_and(|want| want != Some(proj.repo.as_str()))
                || !scanned.insert(proj.repo.as_str())
            {
                continue;
            }
            let repo = Repo::of(proj, home.as_deref(), user.as_deref());
            let repo_path = match &repo {
                Repo::Local(path) => path.clone(),
                Repo::Remote => continue, // a remote repo never auto-enqueues (§8)
            };
            let entries: Vec<git_stack::RestackEntry> = snapshot
                .entries_in_repo(&proj.repo)
                .map(|e| git_stack::RestackEntry {
                    id: e.id.clone(),
                    branch: e.branch.clone(),
                    lane: e.lane,
                    claimed: e.claimed.clone(),
                    parent: e.parent.clone(),
                    base: e.base.clone(),
                    auto_restack: e.auto_restack,
                })
                .collect();
            if entries.is_empty() {
                continue;
            }
            let main = proj.main.clone();
            let archived = snapshot.done_branches.clone();
            let probe = self.git_probes.spawn(&repo_path, move |git| {
                let Some(stack) =
                    git_stack::detect_restack(&repo, &main, &entries, &archived, git)?
                else {
                    return Ok(None);
                };
                let upstream = git_stack::restack_upstream_branch(&stack, git)?;
                Ok(Some((stack, upstream)))
            });
            probes.push((proj.name.clone(), probe));
        }
        for (name, probe) in probes {
            // Fail-soft / fail closed: on an error nothing is enqueued, and the
            // next scan re-detects (a timed-out repo is held, not re-probed
            // every tick).
            let scan = probe.wait().map_err(|e| e.to_string());
            match self
                .v2_fail_soft
                .note(FailSoft::RestackScan(name.clone()), scan)
            {
                Some(Some((stack, None))) => {
                    let enqueued = seams.restacker.enqueue_restack(&name, &stack);
                    self.v2_fail_soft
                        .note(FailSoft::RestackEnqueue(name), enqueued);
                }
                Some(Some((_, Some(branch)))) => {
                    blocked.push(restack_blocked_alert(&name, &branch));
                }
                Some(None) | None => {}
            }
        }
    }

    /// §8 re-record (queue-v2-git slice 004): `restacks` are this project's
    /// archived rows still due. Recompute each restacked local branch's `base`
    /// read-only (`git merge-base <branch> <its parent's tip or main>`), write
    /// them back through the re-recorder seam with the rows marked settled, and
    /// patch `snapshot` so this tick's scans carry the new bases.
    ///
    /// The rows stay due, and the next tick retries, on anything that can still
    /// come right: a git error, a failed write, a worktree mid-rebase, or a live
    /// restack row on the repo. That last one is the drop's case: its child
    /// keeps a `base` it needs until the rewrite lands, and it contains `main`
    /// beforehand, so a pass now would move that base. The later row's own
    /// completion settles both.
    ///
    /// A branch that tracks an upstream settles the rows instead: the loop
    /// never rewrites it, so waiting changes nothing, its base stays as recorded
    /// and the human is told through `blocked`. This is the backstop:
    /// [`Self::scan_restacks`] withholds a restack over such a branch up front,
    /// and the restack's doc and the v2 protocol tell the agent to end with
    /// `growlight_block kind = human`, so reaching it means a branch gained an
    /// upstream mid-restack.
    fn re_record_restack(
        &mut self,
        snapshot: &mut scheduler_v2::V2Snapshot,
        project: &str,
        restacks: &[String],
        blocked: &mut Vec<String>,
    ) {
        let Some(seams) = self.v2.as_ref() else {
            return;
        };
        let seam = FailSoft::ReRecord(project.to_string());
        let Some(proj) = snapshot.projects.iter().find(|p| p.name == project) else {
            self.v2_fail_soft
                .note(seam, seams.re_recorder.re_record_bases(&[], restacks));
            return;
        };
        if snapshot
            .entries_in_repo(&proj.repo)
            .any(|e| e.kind == EntryKind::Restack)
        {
            return;
        }
        let home = std::env::var_os("HOME").map(std::path::PathBuf::from);
        let user = std::env::var("USER").ok();
        let repo = Repo::of(proj, home.as_deref(), user.as_deref());
        let repo_path = match &repo {
            Repo::Local(path) => path.clone(),
            // A remote repo has no commit to resolve: the human re-records (§8).
            Repo::Remote => {
                self.v2_fail_soft
                    .note(seam, seams.re_recorder.re_record_bases(&[], restacks));
                return;
            }
        };
        let entries: Vec<git_stack::RestackEntry> = snapshot
            .entries_in_repo(&proj.repo)
            .map(|e| git_stack::RestackEntry {
                id: e.id.clone(),
                branch: e.branch.clone(),
                lane: e.lane,
                claimed: e.claimed.clone(),
                parent: e.parent.clone(),
                base: e.base.clone(),
                auto_restack: e.auto_restack,
            })
            .collect();
        // Fresh reads: this runs after a restack the loop was told about, and
        // writes bases back, so it must not answer from this tick's earlier scans.
        let main = proj.main.clone();
        let archived = snapshot.done_branches.clone();
        let probe = self.git_probes.spawn_fresh(&repo_path, move |git| {
            git_stack::re_record_bases(&repo, &main, &entries, &archived, git)
        });
        let probed = probe.wait().map_err(|e| e.to_string());
        // Fail-soft: on an error the rows stay due, so the next tick retries.
        let bases = match self
            .v2_fail_soft
            .note(FailSoft::ReRecordProbe(project.to_string()), probed)
        {
            Some(git_stack::ReRecord::Bases(bases)) => bases,
            // A branch tracks an upstream: the loop never rewrites it, so the
            // bases stay as recorded and the human is told.
            Some(git_stack::ReRecord::Upstream { branch }) => {
                self.v2_fail_soft
                    .note(seam, seams.re_recorder.re_record_bases(&[], restacks));
                if self.v2_re_record_alerted.insert(project.to_string()) {
                    blocked.push(restack_blocked_alert(project, &branch));
                }
                return;
            }
            // A stack worktree is mid-rebase (a killed restack session): the
            // branch has not moved yet, so record nothing and tell the human.
            Some(git_stack::ReRecord::Rebasing { worktree }) => {
                if self.v2_re_record_alerted.insert(project.to_string()) {
                    blocked.push(restack_rebasing_alert(project, &worktree));
                }
                return;
            }
            None => return,
        };
        let pairs: Vec<(String, String)> = bases
            .iter()
            .map(|b| (b.entry.clone(), b.base.clone()))
            .collect();
        let written = seams.re_recorder.re_record_bases(&pairs, restacks);
        if self.v2_fail_soft.note(seam, written).is_none() {
            return;
        }
        for (id, base) in pairs {
            if let Some(e) = snapshot.entries.iter_mut().find(|e| e.id == id) {
                e.base = base;
            }
        }
    }

    /// §6.3 step 4 for a member whose verb committed a handoff (slice 009):
    /// end the session when its process exits or once `roll_grace_secs` have
    /// passed since the loop first saw the handoff, whichever comes first. The
    /// member is then released like an item boundary — slot freed, its budget
    /// reading and assignment dropped — and step 3 picks for it this tick
    /// (step 5). An entry that is still active work stays held by this member
    /// until that pick; a boundary stop (or a reached bounded run) instead
    /// retires the member and pauses the entry at once, since it will never
    /// pick.
    fn end_handed_off_session(
        &mut self,
        agent: &str,
        handoff: crate::member_handoff::V2Handoff,
        now: i64,
        report: &mut TickReport,
    ) {
        let seen = *self.v2_handoff_seen.entry(agent.to_string()).or_insert(now);
        let alive = matches!(self.health.health(agent), Some(AgentHealth::Alive { .. }));
        let grace = i64::try_from(self.daemon.roll_grace_secs()).unwrap_or(i64::MAX);
        if alive && now.saturating_sub(seen) < grace {
            return; // the agent is ending its turn; give it the grace
        }
        self.daemon.take_v2_handoff(agent);
        self.v2_handoff_seen.remove(agent);
        // Deregister; a session still alive past the grace is killed (outside
        // any daemon lock, the AgentChild contract).
        let killed = match self.supervisor.retire(agent) {
            Some(child) if alive => {
                child.kill();
                true
            }
            _ => false,
        };
        self.aggregator.forget(agent);
        self.reconnecting.remove(agent);
        self.v2_assignments.remove(agent);
        let entry = handoff.entry_top().to_string();
        // §8 restack detection at handshake (queue-v2-git slice 003): deferred
        // until the snapshot loads (step 3), then drained by the tick.
        self.v2_handoff_scans.insert(entry.clone());
        if let Some(model) = &handoff.next_model {
            // The same unit's next session runs on the requested model (§6.4).
            let unit = handoff.assignment.unit.clone();
            self.v2_model_overrides
                .retain(|(e, u, _)| !(e == &entry && u == &unit));
            self.v2_model_overrides
                .push((entry.clone(), unit, model.clone()));
        }
        report.v2_handoffs.push(V2SessionEnd {
            agent: agent.to_string(),
            entry: handoff.assignment.entry.clone(),
            unit: handoff.assignment.unit.clone(),
            verb: handoff.verb,
            killed,
            alert: handoff.alert.clone(),
        });
        // A handoff is a completed work chunk, like a clean boundary.
        let stops = self.retiring.remove(agent) || self.record_iteration();
        if handoff.continues {
            if stops {
                self.pause_v2_entry(&entry, agent, report);
            } else {
                self.v2_rolled.insert(agent.to_string(), entry);
            }
        }
        if stops {
            self.retire(agent, report);
        }
    }

    /// Pause `entry` for `agent` (§6.3 step 5) through keeperd. A failed write
    /// is retried every tick, the entry staying held by `agent` meanwhile.
    fn pause_v2_entry(&mut self, entry: &str, agent: &str, report: &mut TickReport) {
        let Some(seams) = self.v2.as_ref() else {
            return;
        };
        let paused = seams.parker.pause_entry_v2(entry);
        match self
            .v2_fail_soft
            .note(FailSoft::Pause(entry.to_string()), paused)
        {
            Some(()) => {
                self.v2_to_pause.remove(entry);
                self.v2_paused_by
                    .insert(entry.to_string(), agent.to_string());
                report
                    .v2_paused
                    .push((agent.to_string(), entry.to_string()));
            }
            None => {
                self.v2_to_pause
                    .insert(entry.to_string(), agent.to_string());
            }
        }
    }

    /// Re-issue every pause whose keeperd write failed on an earlier tick.
    fn retry_v2_pauses(&mut self) {
        let Some(seams) = self.v2.as_ref() else {
            return;
        };
        let landed: Vec<(String, String)> = self
            .v2_to_pause
            .iter()
            .filter(|(entry, _)| seams.parker.pause_entry_v2(entry).is_ok())
            .map(|(entry, agent)| (entry.clone(), agent.clone()))
            .collect();
        for (entry, agent) in landed {
            self.v2_to_pause.remove(&entry);
            self.v2_fail_soft.clear(&FailSoft::Pause(entry.clone()));
            self.v2_paused_by.insert(entry, agent);
        }
    }

    /// §2: an entry whose walk stops at a `blocked` item has no next slice, so
    /// it is ineligible and growlightd alerts once (review R3 — the skip used
    /// to land only in `pick_v2`'s skips, so the milestone stalled silently).
    /// Only an entry the pick would otherwise walk counts (`queued`, `active`,
    /// `paused`); a block not seen last tick, or one that moved to another
    /// item, lands on the report for the dispatcher.
    fn note_v2_blocked_walks(
        &mut self,
        snapshot: &scheduler_v2::V2Snapshot,
        report: &mut TickReport,
    ) {
        let stopped: std::collections::BTreeMap<String, String> = snapshot
            .entries
            .iter()
            .filter(|e| {
                matches!(
                    e.status,
                    EntryStatus::Queued | EntryStatus::Active | EntryStatus::Paused
                )
            })
            .filter_map(|e| match next_unit(snapshot, e) {
                WalkOutcome::Blocked { at } => Some((e.id.clone(), at)),
                _ => None,
            })
            .collect();
        for (entry, at) in &stopped {
            if self.v2_walk_blocked.get(entry) != Some(at) {
                report.v2_walk_blocked.push(at.clone());
            }
        }
        self.v2_walk_blocked = stopped;
    }

    /// The loop's runtime state over a v2 snapshot, as data (slices 003, 006,
    /// 009), in the order it applies:
    /// - a registered member's assignment holds its entry (slice 003's contract:
    ///   `pick_v2`'s `Held` skip). A released member's entry reads `None` again,
    ///   so it is re-pickable;
    /// - an entry a member handed off and still holds until its next pick, or
    ///   whose pause has not landed yet, reads `active` held by that member;
    /// - a paused entry carries its pauser (slice 002's step-2 resume
    ///   preference);
    /// - an accepted model change becomes its unit's allowed list.
    ///
    /// Published to the daemon each tick, so `queue pick` applies the same
    /// overlay to its own read (slice 012).
    fn v2_overlay(&self) -> V2Overlay {
        let hold = |entry: &str, agent: &str, status| V2Hold {
            entry: entry.to_string(),
            agent: agent.to_string(),
            status,
        };
        let mut holds: Vec<V2Hold> = self
            .v2_assignments
            .iter()
            .filter(|(agent, _)| self.supervisor.is_registered(agent))
            .map(|(agent, a)| hold(&a.entry, agent, None))
            .collect();
        holds.extend(
            self.v2_rolled
                .iter()
                .map(|(agent, entry)| hold(entry, agent, Some(EntryStatus::Active))),
        );
        holds.extend(
            self.v2_to_pause
                .iter()
                .map(|(entry, agent)| hold(entry, agent, Some(EntryStatus::Active))),
        );
        holds.extend(
            self.v2_paused_by
                .iter()
                .map(|(entry, agent)| hold(entry, agent, Some(EntryStatus::Paused))),
        );
        V2Overlay {
            holds,
            model_overrides: self.v2_model_overrides.clone(),
        }
    }
}

/// One runtime hold over a v2 snapshot: `agent` holds `entry` while the entry
/// reads `status` (`None`: whatever it reads).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct V2Hold {
    pub entry: String,
    pub agent: String,
    pub status: Option<EntryStatus>,
}

/// The drive loop's runtime state over a v2 snapshot: the holds `pick_v2`
/// reads as `holder`, and the accepted model changes (§6.4) as
/// `(entry, unit, model)`. Built by the loop each tick and applied by
/// [`apply_v2_overlay`] — to the loop's own snapshot, and to `queue pick`'s
/// through the daemon's copy, so the two picks read the same runtime state.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct V2Overlay {
    pub holds: Vec<V2Hold>,
    pub model_overrides: Vec<(String, Unit, ModelChoice)>,
}

/// Apply `overlay` to `snapshot`: each hold, in order, sets its entry's
/// `holder` (a later hold on the same entry wins), then each accepted model
/// change becomes its unit's only allowed model.
pub fn apply_v2_overlay(snapshot: &mut scheduler_v2::V2Snapshot, overlay: &V2Overlay) {
    for hold in &overlay.holds {
        if let Some(e) = snapshot
            .entries
            .iter_mut()
            .find(|e| e.id == hold.entry && hold.status.is_none_or(|s| e.status == s))
        {
            e.holder = Some(hold.agent.clone());
        }
    }
    for (entry, unit, choice) in &overlay.model_overrides {
        overlay_unit_model(snapshot, entry, unit, choice);
    }
}

/// Make `choice` the only allowed model of `entry`'s `unit` in the snapshot —
/// an accepted `model_change` (§6.4), so `pick_v2`'s backend match and the
/// spawn's resolution both follow it.
fn overlay_unit_model(
    snapshot: &mut scheduler_v2::V2Snapshot,
    entry: &str,
    unit: &Unit,
    choice: &ModelChoice,
) {
    let list = Some(softfig_ipc::model_choice::ModelList::single(choice.clone()));
    match unit {
        Unit::Slice { milestone, slice } => {
            if let Some(item) = snapshot.trees.get_mut(milestone).and_then(|t| {
                t.items
                    .iter_mut()
                    .find(|i| i.kind == softfig_ipc::queue_v2::SliceKind::Slice && &i.id == slice)
            }) {
                item.models = list;
            }
        }
        Unit::CloseOut { milestone } => {
            if let Some(tree) = snapshot.trees.get_mut(milestone) {
                tree.models = list;
            }
        }
        Unit::Entry => {
            if let Some(e) = snapshot.entries.iter_mut().find(|e| e.id == entry) {
                e.models = list;
            }
        }
    }
}

/// Resolve the concrete launch choice for a picked v2 unit (§6.4): the unit's
/// declared list's first entry the member's backend can run, or the member
/// default when nothing was declared (the roster's model + variant for an
/// opencode member, `claude` for a claude member). Pure — proven directly.
///
/// `pick_v2` only yields units whose declared list the member's backend can run
/// (an un-runnable list skips with `BackendMismatch`), so a `Some` declared list
/// always resolves; the member default is the `None` (undeclared) case and the
/// defensive fallback if a list ever disagrees.
fn resolve_v2_model(pick: &Pick, member: &FleetMember) -> ModelChoice {
    let backend = member.backend.ipc_backend();
    pick.declared
        .as_ref()
        .and_then(|list| list.first_for_backend(backend))
        .cloned()
        .unwrap_or_else(|| {
            member_default(
                backend,
                member.backend.roster_model(),
                member.backend.roster_variant(),
            )
            .first()
            .clone()
        })
}

/// The §3.6 spawn copy: write the entry's baton — seeding it from the template
/// first when the entry was never claimed — into the member's baton path. The
/// entry id is the TOP-LEVEL id (a `"parent/sub"` identity shares its top-level
/// entry's baton). Fail-closed: any read/seed/write error aborts the spawn
/// before the claim (the legacy seed-before-claim order), so a member never
/// boots stateless and a claim never lands behind a failed baton.
///
/// The §8 base line (queue-v2-git slice 002): a first claim passes the CONCRETE
/// `(branch, base)` (computed by [`crate::first_claim`]) so the seeded baton
/// reads `create <branch> from <base>` (`resume <branch>` when the branch
/// already exists, report 171). A resume or a branchless entry (a
/// restack) passes `None` and a seed carries no line. A first claim that finds a
/// baton is a retry: the earlier attempt's seed gets this attempt's values,
/// because they are what this claim records (V18).
fn copy_entry_baton(
    entries: &FsEntryBatonStore,
    member_writer: &dyn MemberBatonWriter,
    entry_top: &str,
    agent: &str,
    base_line: Option<FirstStep<'_>>,
) -> Result<Option<Handoff>, String> {
    let (baton, handoff) = match entries.read(entry_top) {
        Some(stored) => {
            // The handoff is the stored baton's write, read before the base line
            // rewrites it: that write is the session's, this one is ours.
            let handoff = entries.mtime(entry_top).map(Handoff::At);
            let baton = match base_line {
                Some(step) => {
                    let baton = with_base_line(&stored, step);
                    entries.write(entry_top, &baton)?;
                    baton
                }
                None => stored,
            };
            (baton, handoff)
        }
        None => {
            entries.seed(entry_top, base_line)?;
            let baton = entries
                .read(entry_top)
                .ok_or_else(|| format!("entry baton for {entry_top} unreadable after seed"))?;
            (baton, Some(Handoff::Fresh))
        }
    };
    member_writer.write(agent, &baton)?;
    Ok(handoff)
}

/// The journal label for a v2 unit (slice 006) — the `unit` half of a
/// `started … on v2 <entry> · <unit>` line.
fn v2_unit_label(unit: &Unit) -> String {
    match unit {
        Unit::Slice { slice, .. } => format!("slice {slice}"),
        Unit::CloseOut { .. } => "close-out".to_string(),
        Unit::Entry => "the entry".to_string(),
    }
}

/// The journal label for a resolved model (slice 006): `claude` for a claude
/// member, the `provider/model[#variant]` ref for an opencode one.
pub(crate) fn model_ref_label(choice: &ModelChoice) -> String {
    match choice.backend {
        softfig_ipc::model_choice::Backend::Claude => "claude".to_string(),
        softfig_ipc::model_choice::Backend::Opencode => choice.opencode_model_ref(),
    }
}

/// The one-word disposition label for an exit poll's [`PollOutcome`] — the
/// health-pass journal line (task 042). Exhaustive so a new outcome variant forces
/// a label choice rather than silently reading as an unclassified exit.
/// `(agent, queue)` for every member draining a queue this tick: holding a part
/// there now, or holding one when the tick began (released by step 1 since). The
/// union is what lets a member that is just exiting keep its queue (task 068).
fn draining_queues(
    at_start: &BTreeSet<(String, String)>,
    assignments: &std::collections::BTreeMap<String, (String, String)>,
) -> BTreeSet<(String, String)> {
    let mut draining = at_start.clone();
    draining.extend(
        assignments
            .iter()
            .map(|(agent, (queue, _))| (agent.clone(), queue.clone())),
    );
    draining
}

/// The queues `agent`'s fallback must leave alone (task 068): each queue pinned by
/// ANOTHER member that is live on it or just exiting it (it is in `draining` for
/// that queue) and is not stopping or stopped. Such a member takes its queue's
/// next part itself as soon as it is free.
///
/// This is the 2026-10-16 17:34 sequence: `psy`'s pinned member set `psy-events`
/// `deferred`, so `psy-booking` read `queued` for the ~30s before the member
/// exited, and a drained member's fallback took it in that window. A pinned member
/// busy on ANOTHER queue's part reserves nothing (it cannot take its own queue's
/// next part until it is done there), and neither does one that has not started
/// yet — fleet order still decides a race between two free members, as before.
fn reserved_queues(
    fleet: &[FleetMember],
    retiring: &BTreeSet<String>,
    stopped: &BTreeSet<String>,
    draining: &BTreeSet<(String, String)>,
    agent: &str,
) -> BTreeSet<String> {
    fleet
        .iter()
        .filter(|m| m.spec.agent != agent)
        .filter(|m| !retiring.contains(&m.spec.agent) && !stopped.contains(&m.spec.agent))
        .filter_map(|m| {
            let pin = m.pin.clone()?;
            draining
                .contains(&(m.spec.agent.clone(), pin.clone()))
                .then_some(pin)
        })
        .collect()
}

fn exit_disposition_label(outcome: &PollOutcome) -> &'static str {
    match outcome {
        PollOutcome::Crashed { .. } => "crashed",
        PollOutcome::Down => "down (awaiting re-roll)",
        PollOutcome::Reconnecting => "reconnecting (transient network)",
        PollOutcome::Rolling => "rolling (continue status)",
        PollOutcome::Retired => "retired (queue drained)",
        PollOutcome::Completed => "completed (item boundary)",
        // The supervisor's spin guard synthesized this block (NEXT ACTION unchanged
        // across `STALL_LIMIT` re-rolls with no repo movement to excuse them, tasks
        // 038 + 069) — name it distinctly so a spin never reads as a member-declared
        // human block in the journal.
        PollOutcome::Blocked {
            spin_guard: true, ..
        } => "stuck (spin guard — no progress)",
        PollOutcome::Blocked { .. } => "blocked on human",
        PollOutcome::ParkedRateLimited => "held (rate-limited)",
        // Task 070: a rate-limit DEATH reads as the hold it is — never "crashed".
        PollOutcome::RateLimitDeath => "held (rate-limited)",
        // claude-model-select slice 003: a configuration refusal reads as a park.
        PollOutcome::ModelRefused { .. } => "parked (model refused)",
        PollOutcome::Healthy => "healthy",
        PollOutcome::Unknown => "unknown",
    }
}

/// The v2 eligibility clause for one member's schedule [`Admission`]
/// (growlight-schedule §3.10). A `TimedOnly` member takes only the due timed
/// entries: those whose `not_before` parses and has arrived by `now` (§3.5). A
/// human-only entry (`fleet = false`) is never due — the exception opens a
/// window for a timed item and lifts no other hold, as the legacy
/// [`doc_timed_due`](crate::queue_source::doc_timed_due) reads it.
fn v2_schedule_gate(
    admission: Admission,
    entries: &[scheduler_v2::EntryView],
    now: i64,
) -> ScheduleGate {
    match admission {
        Admission::Open => ScheduleGate::Open,
        Admission::Held(_) => ScheduleGate::Held,
        Admission::TimedOnly => ScheduleGate::TimedOnly {
            due: entries
                .iter()
                .filter(|entry| {
                    entry.fleet
                        && entry
                            .not_before
                            .as_deref()
                            .and_then(|at| softfig_ipc::fleet::parse_not_before(at).ok())
                            .is_some_and(|at| at <= now)
                })
                .map(|entry| entry.id.clone())
                .collect(),
        },
    }
}

/// Drop the `systemd-run` scope banner from a crash's stderr tail (task 070): a
/// headless member's stderr typically holds ONLY `Running as unit:
/// growlight-agent-<id>-<n>.scope; invocation ID: …` — the launch wrapper's line,
/// not a reason — and the real error rode the member's STDOUT stream (which the
/// crash alert carries separately). The banner is filtered so a crash body with
/// nothing else reads plainly instead of showing the useless banner. Pure, so it
/// is unit-proven directly.
fn filter_systemd_banner(tail: &[String]) -> Vec<String> {
    tail.iter()
        .filter(|line| !line.starts_with("Running as unit:"))
        .cloned()
        .collect()
}

/// A v2 seam the loop keeps going past when it fails, and what it was doing:
/// the project (or, for a pause, the entry) it failed for.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum FailSoft {
    RestackScan(String),
    RestackEnqueue(String),
    ReRecordProbe(String),
    ReRecord(String),
    Pause(String),
}

impl fmt::Display for FailSoft {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::RestackScan(project) => write!(f, "restack scan of {project}"),
            Self::RestackEnqueue(project) => write!(f, "restack enqueue for {project}"),
            Self::ReRecordProbe(project) => write!(f, "base re-record probe for {project}"),
            Self::ReRecord(project) => write!(f, "base re-record for {project}"),
            Self::Pause(entry) => write!(f, "pause of v2 {entry}"),
        }
    }
}

/// The journal voice of the v2 fail-soft seams (V20). They retry on their own
/// schedule, the re-record and the pause every tick, so a seam logs when it
/// starts failing and when it recovers, never per attempt. The latch lives here
/// and not in [`TickLogger`] because a restack scan runs only at boot and at a
/// handoff: a tick without one says nothing about whether it still fails.
#[derive(Debug, Default)]
struct FailSoftEdges {
    failing: BTreeSet<FailSoft>,
    /// Edges not yet handed to a [`TickReport`].
    lines: Vec<String>,
}

impl FailSoftEdges {
    /// Record how `seam` went, and hand back its value when it worked.
    fn note<T>(&mut self, seam: FailSoft, result: Result<T, String>) -> Option<T> {
        match result {
            Ok(value) => {
                self.clear(&seam);
                Some(value)
            }
            Err(reason) => {
                let line = format!("{seam} failed ({reason}); will retry");
                if self.failing.insert(seam) {
                    self.lines.push(line);
                }
                None
            }
        }
    }

    fn clear(&mut self, seam: &FailSoft) {
        if self.failing.remove(seam) {
            self.lines.push(format!("{seam} recovered"));
        }
    }

    /// Clear the re-record of every project `due` no longer holds. A write can
    /// land with its reply lost, and the row then leaves `due` with no success
    /// to clear it, which would mute that project's next failure.
    fn retain_re_records(&mut self, due: impl Fn(&str) -> bool) {
        let settled: Vec<FailSoft> = self
            .failing
            .iter()
            .filter(|seam| {
                matches!(seam, FailSoft::ReRecordProbe(p) | FailSoft::ReRecord(p) if !due(p))
            })
            .cloned()
            .collect();
        for seam in &settled {
            self.clear(seam);
        }
    }
}

/// The drive loop's journal voice (task 033's diagnosability half): render one
/// terse line per fleet lifecycle event so a silent stall is debuggable from the
/// systemd journal — before this, growlightd logged nothing after "drive loop
/// running", so a fleet that stopped spawning left no trace of why. One-shot
/// events (a start, a re-roll, an exit disposition) log every occurrence; HELD
/// states recur every tick by design (the ~1s cadence is their retry), so they
/// log only on ENTRY — keyed `(agent, kind)`, re-armed when the hold clears — a
/// stalled fleet writes one line, not one per second. Crash-shaped events
/// (`AgentCrashed`, spawn failures) already reach the journal through the §9
/// dispatcher's stderr [`crate::notify_dispatch::LogNotifier`], so they are NOT
/// duplicated here. Pure over the report (returns the lines); the live thread
/// prints them, so the dedup is provable without capturing stderr.
#[derive(Debug, Default)]
struct TickLogger {
    /// The held `(agent, kind)` states seen last tick — a hold logs only when its
    /// key enters this set.
    held: BTreeSet<(String, &'static str)>,
    /// Agents whose EXIT was narrated last tick — an exit disposition (task 042)
    /// logs only on its ENTRY edge, so a member re-observed `Exited` every tick
    /// until it re-rolls/retires (e.g. a rate-limited hold) writes one line, not one
    /// per second. Re-armed once the agent is no longer in an exit state.
    exits: BTreeSet<String>,
    /// Agents whose transient-network-exit disposition was narrated last tick — the
    /// "hit a transient network exit" line logs only on its ENTRY edge (task 034),
    /// the reconnect twin of `exits`. A latched member is re-observed with the SAME
    /// stale exit every tick while the connectivity hold gates its re-roll, so it
    /// re-populates `reconnecting` per tick — a HELD state, not a fresh occurrence.
    /// Without this edge it re-narrated ~1/tick (642 lines across the 2026-07-06
    /// wifi-drop). Re-armed once the member leaves the latch (re-rolled / exited
    /// clean / genuinely crashed), so a genuinely NEW network exit narrates again.
    reconnecting: BTreeSet<String>,
    /// Whether the connectivity HOLD was on last tick (its enter/exit edges log).
    offline: bool,
    /// Whether the rate-limit timed HOLD was on last tick (task 037). Its enter/exit
    /// edges log ONCE — a held fleet is re-observed every ~1s tick until the window
    /// resets, so without this edge it would narrate ~1/tick for hours. No page: a
    /// rate-limit hold is a transient, expected wait (the deleted `--auto` governor
    /// slept silently), unlike the sustained-offline alert.
    rate_limited: bool,
    /// Whether the stale-binary guard's latch was on last tick (task 039). Its
    /// entry edge logs ONCE — the latch is TERMINAL (it never clears until a daemon
    /// restart, at which point a fresh loop starts with a fresh logger), so without
    /// this edge the loud "restart required" line would repeat every ~1s tick. Unlike
    /// the transient rate-limit/offline holds there is no clearing edge to narrate.
    binary_superseded: bool,
    /// Whether the bounded-run stop was reported last tick (task 040). Its entry edge
    /// logs ONCE — the latch is TERMINAL like `binary_superseded` (a bounded run does
    /// not resume without a daemon restart, at which point a fresh loop starts with a
    /// fresh logger), so without this edge the "bounded run complete" line would repeat
    /// every ~1s tick.
    bounded_run_stopped: bool,
}

impl TickLogger {
    /// The journal lines this tick's `report` earns, updating the edge state.
    fn lines(&mut self, r: &TickReport) -> Vec<String> {
        let mut out = Vec::new();
        for a in &r.started {
            out.push(format!(
                "fleet: started {} on {}/{}",
                a.agent, a.queue, a.part
            ));
        }
        for a in &r.unattributed {
            out.push(format!(
                "telemetry: {}'s first session on {}/{} is unattributed to a slice (its baton names none); its rows carry slice_id null until a re-roll reads the slice it hands off",
                a.agent, a.queue, a.part
            ));
        }
        for a in &r.v2_started {
            // The v2 journal voice (slice 006): name the entry, unit and resolved
            // model so a v2 assignment is diagnosable like a legacy one.
            out.push(format!(
                "fleet: started {} on v2 {} · {} ({})",
                a.agent,
                a.entry,
                v2_unit_label(&a.unit),
                model_ref_label(&a.resolved_model),
            ));
        }
        for what in &r.v2_restack_blocked {
            out.push(format!(
                "fleet: {what}; the loop never rewrites a pushed branch, so no restack was enqueued"
            ));
        }
        // Already edge-deduped, by `FailSoftEdges`.
        for what in &r.v2_fail_soft {
            out.push(format!("fleet: {what}"));
        }
        // Not edge-deduped: the claim backoff already spaces these out, and each
        // carries a new streak and reason (V3).
        for f in &r.v2_claim_failures {
            out.push(format!(
                "fleet: claim of v2 {} by {} failed ({}); failure {}, retrying in {}s",
                f.entry, f.agent, f.reason, f.streak, f.retry_secs
            ));
        }
        let mut held_now: BTreeSet<(String, &'static str)> = BTreeSet::new();
        for roll in &r.rerolls {
            match roll {
                RerollOutcome::Rerolled { agent } => {
                    out.push(format!(
                        "fleet: re-rolled {agent} (fresh session, same part)"
                    ));
                }
                // Alerted through the dispatcher (`AgentCrashed`) — no duplicate.
                RerollOutcome::SpawnFailed { .. } => {}
                RerollOutcome::HeldForBackoff { agent, .. } => {
                    held_now.insert((agent.clone(), "crash backoff"));
                }
                RerollOutcome::HeldNoWork { agent } => {
                    held_now.insert((agent.clone(), "no workable part"));
                }
                RerollOutcome::HeldForAdmission { agent, .. } => {
                    held_now.insert((agent.clone(), "admission budget/rate"));
                }
                // Re-roll picker-stall (claude-login-pool-wiring slice 009 F1).
                // The per-slot rate-limit hold already narrates "waiting for
                // rate limit reset" through the status surface, mirroring the
                // start-side `StartOutcome::Hold` `continue` branch below —
                // skip the edge-dedup line here to avoid a double-narration.
                RerollOutcome::HeldForSlot { .. } => {}
            }
        }
        for held in &r.held_starts {
            let kind = match held.outcome {
                StartOutcome::Queued { .. } => "agent cap",
                StartOutcome::Refused { .. } => "admission budget/rate",
                StartOutcome::ClaimFailed { .. } => "part claim failed",
                // `Started` never lands in `held_starts`; a spawn failure is
                // alerted through the dispatcher — no duplicate.
                StartOutcome::Started | StartOutcome::SpawnFailed { .. } => continue,
                // Picker stall (claude-login-pool-wiring slice 002 M-B part 2):
                // the per-slot rate-limit hold already narrates "waiting for
                // rate limit reset" through the status surface, so skip the
                // edge-dedup line here to avoid a double-narration.
                StartOutcome::Hold { .. } => continue,
            };
            held_now.insert((held.agent.clone(), kind));
        }
        // Step-3 fresh-start holds (task 042): a member with no workable part, or
        // whose part was already claimed, joins the same edge-deduped hold set — so a
        // held fleet-of-one narrates once on entry, mirroring the re-roll `HeldNoWork`.
        for hf in &r.held_fresh {
            held_now.insert((hf.agent.clone(), hf.reason));
        }
        // Human-only skips (task 068): the loop already narrates each hold once.
        for h in &r.skipped_for_human {
            out.push(format!(
                "fleet: skipping {}/{} — {}; left queued for {}",
                h.queue, h.part, h.reason, h.waits_for
            ));
        }
        // Task 086: an `active` head no member holds is someone else's in-flight work.
        for (queue, part) in &r.foreign_active {
            out.push(format!(
                "fleet: leaving {queue}/{part} alone — active, but no fleet member holds it \
                 (a semi-auto session, a human claim, or a member that exited without \
                 marking it)"
            ));
        }
        for (agent, kind) in held_now.difference(&self.held) {
            out.push(format!("fleet: holding {agent} ({kind})"));
        }
        self.held = held_now;
        // Exit dispositions (task 042 health pass): what baton status each exit was
        // classified against and the disposition it drove — logged once on the entry
        // edge so a stale/misrouted baton is visible where a silent stall used to be.
        let mut exits_now: BTreeSet<String> = BTreeSet::new();
        for ed in &r.exit_dispositions {
            exits_now.insert(ed.agent.clone());
        }
        for ed in &r.exit_dispositions {
            if !self.exits.contains(&ed.agent) {
                out.push(format!(
                    "fleet: {} exited — baton {} -> {}",
                    ed.agent,
                    ed.baton_status.as_deref().unwrap_or("(none)"),
                    ed.disposition,
                ));
                // Misroute diagnostic (task 042/035): the terminal status was read
                // from the misrouted legacy single-agent baton, not the per-member
                // file. Rides the exit's SAME entry edge — a member latched `Exited`
                // and re-read every tick warns once, and re-arms when it re-rolls.
                if let Some((legacy, per_member)) = &ed.misrouted {
                    out.push(format!(
                        "fleet: {} baton misrouted to the legacy single-agent path {legacy} \
                         (task 035) — honored over the stale per-member {per_member}",
                        ed.agent,
                    ));
                }
            }
        }
        self.exits = exits_now;
        for agent in &r.retired {
            out.push(format!("fleet: retired {agent} to idle"));
        }
        for agent in &r.completed {
            out.push(format!(
                "fleet: {agent} finished its part (item boundary; slot released)"
            ));
        }
        for a in &r.blocked {
            out.push(format!(
                "fleet: {} blocked on human — item-parked {}/{}",
                a.agent, a.queue, a.part
            ));
        }
        for a in &r.v2_parked {
            out.push(format!(
                "fleet: {} blocked on human — entry-parked v2 {}",
                a.agent, a.entry
            ));
        }
        for end in &r.v2_handoffs {
            // The handshake's voice (slice 009): which verb handed off which
            // unit, and whether the session exited or outlived its grace.
            out.push(format!(
                "fleet: {} handed off v2 {} · {} via {} (session {})",
                end.agent,
                end.entry,
                v2_unit_label(&end.unit),
                end.verb,
                if end.killed {
                    "killed after the grace"
                } else {
                    "exited"
                },
            ));
        }
        for (agent, entry) in &r.v2_paused {
            out.push(format!(
                "fleet: {agent} moved on — v2 {entry} paused for any member to resume"
            ));
        }
        // Transient network exits (network-failsafe slice 002): a latched member
        // whose re-roll is gated by the connectivity hold is re-classified
        // `Reconnecting` every tick — a HELD state, not a fresh occurrence — so it
        // narrates once on its entry edge and dedups like the exit dispositions
        // above (task 034). A genuinely new network exit re-arms the edge and re-logs.
        // One pass: dedup against last tick's latch (`self.reconnecting`) while
        // rebuilding this tick's set. The check reads the OLD set, so folding the
        // insert in is behavior-identical to the two split passes it replaces.
        let mut reconnecting_now: BTreeSet<String> = BTreeSet::new();
        for agent in &r.reconnecting {
            if !self.reconnecting.contains(agent) {
                out.push(format!(
                    "fleet: {agent} hit a transient network exit (will re-roll)"
                ));
            }
            reconnecting_now.insert(agent.clone());
        }
        self.reconnecting = reconnecting_now;
        if r.waiting_for_connectivity != self.offline {
            self.offline = r.waiting_for_connectivity;
            out.push(if self.offline {
                "fleet: offline — holding spawns until the link returns".to_string()
            } else {
                "fleet: connectivity hold cleared — spawns resume".to_string()
            });
        }
        // Rate-limit timed HOLD (task 037): narrate its enter/exit edges once so the
        // journal shows the window-reset wait AND the auto-resume — where a pinned
        // deadlock used to strand the fleet with no trace until a human bounce.
        let rate_limited = r.waiting_for_rate_limit_reset.is_some();
        if rate_limited != self.rate_limited {
            self.rate_limited = rate_limited;
            out.push(match r.waiting_for_rate_limit_reset {
                Some(until) => format!(
                    "fleet: rate-limited — holding spawns until the window resets (resetsAt {until})"
                ),
                None => "fleet: rate-limit hold cleared — window reset, spawns resume".to_string(),
            });
        }
        // Stale-binary guard (task 039): growlightd's own launch binary was replaced
        // on disk mid-run, so the running daemon is now executing SUPERSEDED code.
        // LATCHED terminal — narrate LOUDLY exactly once on the tripping edge (it
        // never clears until a restart re-execs the daemon into a fresh loop), naming
        // the required action so the operator sees the fleet is now idle on stale code
        // until they restart. This is the growlightd counterpart of the retired task-007
        // "stop the --auto loop loudly" banner.
        if r.binary_superseded && !self.binary_superseded {
            self.binary_superseded = true;
            out.push(
                "fleet: BINARY SUPERSEDED — growlightd's launch binary was replaced on disk \
                 mid-run; holding all spawns on the stale build, RESTART REQUIRED \
                 (`systemctl --user restart softfig-growlightd.service`) to pick up the new build"
                    .to_string(),
            );
        }
        // Bounded-run stop (task 040): the configured `max_iterations` was reached, so
        // the loop has stopped the fleet cleanly. LATCHED terminal like the stale-binary
        // guard — narrate once on the tripping edge, naming that a restart re-arms a
        // fresh bounded batch. The growlightd counterpart of the retired `--auto
        // --max-iterations` completing its bounded run.
        if r.bounded_run_stopped && !self.bounded_run_stopped {
            self.bounded_run_stopped = true;
            out.push(
                "fleet: BOUNDED RUN COMPLETE — reached the configured max_iterations; \
                 holding all spawns (restart growlightd to run another bounded batch)"
                    .to_string(),
            );
        }
        // The schedule's edge (growlight-schedule slice 003): the loop already
        // edge-detects it, so this is one line per open/close, not per tick.
        if let Some(line) = &r.schedule_edge {
            out.push(line.clone());
        }
        out
    }
}

/// Spawn the daemon-owned drive-loop thread: tick the loop every `interval` until
/// the daemon enters [`State::Stopping`], mirroring [`crate::bus::spawn_bus_tailer`].
/// The live thread reads the wall clock for `now`; the pure [`DriveLoop::tick`]
/// stays time-injected so it is unit-proven against fakes. Each tick's report is
/// narrated to stderr (→ the systemd journal) through a [`TickLogger`], so member
/// spawns/exits/holds are diagnosable after the fact (task 033).
///
/// Construction of a *live* `DriveLoop` (a real [`ClaudeBackend`] behind both
/// [`AgentHealthSource`] and [`BudgetSampleSource`], the keeperd [`QueueSource`],
/// a [`RateSource`]) is assembled by the slices that own each source; this is the
/// thread shape that drives it.
pub fn spawn_drive_loop(
    daemon: Daemon,
    mut drive: DriveLoop,
    interval: Duration,
) -> std::io::Result<JoinHandle<()>> {
    thread::Builder::new()
        .name("growlightd-drive-loop".into())
        .spawn(move || {
            let mut logger = TickLogger::default();
            while daemon.state() != State::Stopping {
                let report = drive.tick(unix_now());
                for line in logger.lines(&report) {
                    eprintln!("softfig-growlightd: {line}");
                }
                thread::sleep(interval);
            }
        })
}

/// Wall-clock Unix seconds for the live thread's `now`. The pure policy stays
/// time-injected; only this live driver reads the clock (mirrors
/// [`crate::claude_backend`]'s local clock).
pub(crate) fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::admission::{AdmissionDecision, AdmissionGovernor, RefuseReason};
    use crate::agent_harness::{StreamError, StreamErrorKind};
    use crate::config::{GrowlightdConfig, Policy};
    use crate::control::AgentChild;
    use crate::hub::EventHub;
    use crate::notifications::NotifyPolicy;
    use crate::notify_dispatch::{GuiNotifier, LogNotifier, LogSink};
    use crate::scheduler::{PartView, QueueState, QueueView, classify_queue};
    use crate::supervisor::{AgentBackend, Backoff, MemberLifecycle, SpawnError, SpawnKind};
    use softfig_ipc::growlightd::StopLevel;
    use std::collections::BTreeMap;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    /// A fake live child that records how many times it was killed.
    #[derive(Debug)]
    struct FakeChild {
        kills: Arc<AtomicUsize>,
    }
    impl AgentChild for FakeChild {
        fn kill(&self) {
            self.kills.fetch_add(1, Ordering::SeqCst);
        }
    }

    /// A fake fleet backend that is BOTH the spawn seam ([`AgentBackend`]) and the
    /// health probe ([`AgentHealthSource`]) — the production split is `ClaudeBackend`
    /// behind both. Records every spawn, scripts each agent's health, and shares a
    /// kill counter with the children it makes.
    #[derive(Debug, Default)]
    struct FakeFleet {
        spawns: Mutex<Vec<String>>,
        /// Every spawned [`AgentSpec`] (slice 006 — a test asserts the model the
        /// spawn carried; the legacy `spawns` records ids only).
        spawned_specs: Mutex<Vec<AgentSpec>>,
        kills: Arc<AtomicUsize>,
        health: Mutex<BTreeMap<String, AgentHealth>>,
        /// Scripted stderr tail per agent (the live loop reads it off the backend's
        /// ring to enrich a crash alert — crash-diagnostics slice 001).
        stderr: Mutex<BTreeMap<String, Vec<String>>>,
        /// Scripted stdout stream error per agent (task 070 — what the live claude
        /// backend latches off an in-band 429 / `usage_limit_reached` result line;
        /// the stderr ring never sees it). Unset = the stream ended clean.
        stream_errors: Mutex<BTreeMap<String, StreamError>>,
        budgets: Mutex<BTreeMap<String, BudgetUsage>>,
        /// Scripted rate-limit reopen instant (unix secs) per agent — what the live
        /// backend surfaces off a `rejected` window (task 037): the wire's `resetsAt`
        /// or a pinned fail-safe (fix ①). Unset = no rejected window; the cell is
        /// retained past the agent's exit (mirroring the live budget cell) until a
        /// test clears it.
        rate_limit_reopens: Mutex<BTreeMap<String, i64>>,
        /// Scripted terminal baton status per agent (the per-member write-back the
        /// live loop reads on exit — slice 002's real reader is `FsBatonStore`).
        baton: Mutex<BTreeMap<String, String>>,
        /// Scripted `# NEXT ACTION` per agent (the spin-guard progress signal, task
        /// 038). Unset = no NEXT ACTION (the guard stays inert, as with the historical
        /// no-baton read); the real reader parses it off the same baton as the status.
        baton_next_action: Mutex<BTreeMap<String, String>>,
        /// Recorded per-member baton seeds `(agent, queue, part)` — the slice-002
        /// seed the loop writes on a FRESH start. A test asserts a fresh start
        /// seeds and a re-roll does not (carry-across-iterations).
        seeds: Mutex<Vec<(String, String, String)>>,
        /// Scripted per-agent baton file mtime (task 064 — what the live
        /// [`crate::baton_store::FsBatonStore`] reads off the real baton file).
        /// Unset = `None` (no mtime → the boot dirty-tree guard stays inert).
        baton_mtime: Mutex<BTreeMap<String, std::time::SystemTime>>,
        /// Recorded boot-guard warnings `(agent, signal)` — what the loop puts in
        /// a member's baton when the guard surfaces a dirty tree.
        warns: Mutex<Vec<(String, String)>>,
        /// When set, `seed` reports a fresh baton (review 043 G64-2); otherwise it
        /// reports the member's kept baton, last written at its scripted mtime.
        seed_fresh: AtomicBool,
        /// `spawn:<agent>` / `warn:<agent>` in call order, so a test can prove the
        /// boot guard's warning lands before the spawn (review 043 G64-1).
        events: Mutex<Vec<String>>,
        /// Recorded v2 member-baton writes `(agent, contents)` — the §3.6 copy the
        /// v2 fresh start performs (slice 006); the legacy loop never touches this.
        member_writes: Mutex<Vec<(String, String)>>,
        /// When set, every v2 member-baton write fails (the fail-closed copy path —
        /// a member that can't be given its entry baton is not spawned).
        fail_member_write: AtomicBool,
        /// When set, every `spawn` fails (models a fail-closed pre-approval
        /// generation failure, slice 004 — `ClaudeBackend::spawn` returns
        /// `SpawnError` before exec).
        fail_spawn: AtomicBool,
        /// Slice 009 F1 — when `Some`, every `spawn` returns
        /// `SpawnKind::Hold` with this payload. Models the live ClaudeBackend's
        /// `pick_pool_slot` Stall path, so a drive-loop test can drive a
        /// `tick_with` re-roll into an exhausted pool without wiring in the
        /// real picker.
        spawn_hold: Mutex<Option<(Vec<String>, Option<i64>)>>,
        /// When set, every `seed` fails (the fail-closed seed path — a member that
        /// can't be given its baton is not spawned).
        fail_seed: AtomicBool,
        /// When set, the [`Connectivity`] probe reports **offline** (the pre-spawn
        /// HOLD path, network-failsafe slice 001). Defaults to `false` = online, so a
        /// loop built by `make_*` spawns exactly as before unless a test toggles it.
        offline: AtomicBool,
        /// Scripted on-disk launch-binary identity the [`ExeProbe`] returns (the
        /// stale-binary guard's probe, task 039). Defaults to `None` = un-stattable, so
        /// a loop built by `make_*` never captures a baseline and the guard stays inert
        /// (existing tests spawn exactly as before); a test flips it to a concrete
        /// identity to arm the baseline, then to a DIFFERENT one to simulate a mid-run
        /// reinstall and trip the guard.
        exe_identity: Mutex<Option<ExeIdentity>>,
        /// Scripted claude-login slot tag per agent (slice 008 — the live
        /// backend reads this off [`ClaudeBackend::active_profile`]; here a
        /// test writes it directly). An entry's `Some(..)` tags the member's
        /// `UsageSample` with that slot AND the step-0 rate-limit hold is
        /// keyed on it; `None` (or absent) leaves the sample untagged → folds
        /// into every profile → back-compat with the pre-switcher behaviour.
        profile_tags: Mutex<BTreeMap<String, Option<String>>>,
    }
    impl FakeFleet {
        fn new() -> Arc<Self> {
            Arc::new(Self::default())
        }
        fn set_health(&self, agent: &str, h: AgentHealth) {
            self.health.lock().unwrap().insert(agent.to_string(), h);
        }
        /// Script `agent`'s stderr tail (what the loop reads to enrich a crash alert).
        fn set_stderr(&self, agent: &str, lines: &[&str]) {
            self.stderr.lock().unwrap().insert(
                agent.to_string(),
                lines.iter().map(|s| s.to_string()).collect(),
            );
        }
        /// Script `agent`'s latched stdout stream error (task 070 — what the live
        /// backend latches off an in-band 429 / errored result line).
        fn set_stream_error(&self, agent: &str, err: StreamError) {
            self.stream_errors
                .lock()
                .unwrap()
                .insert(agent.to_string(), err);
        }
        /// Drop `agent`'s scripted stdout stream error — models a fresh session's
        /// stream, which the live backend would surface as "no error observed"
        /// (the per-session reset the real cell does on a new spawn). Slice 008
        /// uses this before ticking past an un-park, so the newly step-3-spawned
        /// member does not immediately re-poll the previous session's scripted
        /// `ModelRefused` and re-park. Paired with [`clear_health`] so the
        /// member's new instance polls healthy end-to-end.
        fn clear_stream_error(&self, agent: &str) {
            self.stream_errors.lock().unwrap().remove(agent);
        }
        /// Drop `agent`'s scripted health, so the next observe reads the backend
        /// default rather than a persisted `Exited`. Slice 008 companion to
        /// [`clear_stream_error`].
        fn clear_health(&self, agent: &str) {
            self.health.lock().unwrap().remove(agent);
        }
        /// Script `agent`'s terminal baton status (read by the loop on its exit).
        fn set_baton(&self, agent: &str, status: &str) {
            self.baton
                .lock()
                .unwrap()
                .insert(agent.to_string(), status.to_string());
        }
        /// Script `agent`'s `# NEXT ACTION` (the spin-guard progress signal, task 038).
        fn set_baton_next_action(&self, agent: &str, next_action: &str) {
            self.baton_next_action
                .lock()
                .unwrap()
                .insert(agent.to_string(), next_action.to_string());
        }
        /// Force every subsequent `spawn` to fail (the fail-closed path).
        fn set_fail_spawn(&self, fail: bool) {
            self.fail_spawn.store(fail, Ordering::SeqCst);
        }
        /// Slice 009 F1 — arm every subsequent `spawn` to return
        /// `SpawnKind::Hold` with this payload. Clear by passing `None`.
        fn set_spawn_hold(&self, hold: Option<(Vec<String>, Option<i64>)>) {
            *self.spawn_hold.lock().unwrap() = hold;
        }
        /// Force every subsequent `seed` to fail (the fail-closed seed path).
        fn set_fail_seed(&self, fail: bool) {
            self.fail_seed.store(fail, Ordering::SeqCst);
        }
        /// Toggle the connectivity probe offline (`true`) / online (`false`) — the
        /// pre-spawn HOLD gate (network-failsafe slice 001).
        fn set_offline(&self, offline: bool) {
            self.offline.store(offline, Ordering::SeqCst);
        }
        /// Script the on-disk launch-binary identity the [`ExeProbe`] reads (the
        /// stale-binary guard's probe, task 039): `Some(id)` = a stattable binary with
        /// that identity, `None` = un-stattable. A test arms the baseline with one
        /// identity then flips to a DIFFERENT one to simulate a mid-run reinstall.
        fn set_exe_identity(&self, id: Option<ExeIdentity>) {
            *self.exe_identity.lock().unwrap() = id;
        }
        /// The recorded `(agent, queue, part)` seeds, in call order.
        fn seeds(&self) -> Vec<(String, String, String)> {
            self.seeds.lock().unwrap().clone()
        }
        /// Script `agent`'s baton file mtime (task 064).
        fn set_baton_mtime(&self, agent: &str, mtime: std::time::SystemTime) {
            self.baton_mtime
                .lock()
                .unwrap()
                .insert(agent.to_string(), mtime);
        }
        /// The recorded boot-guard warnings `(agent, signal)`, in order.
        fn warns(&self) -> Vec<(String, String)> {
            self.warns.lock().unwrap().clone()
        }
        /// Script whether `seed` reports a fresh baton (G64-2).
        fn set_seed_fresh(&self, fresh: bool) {
            self.seed_fresh.store(fresh, Ordering::SeqCst);
        }
        /// The `spawn:` / `warn:` call order (G64-1).
        fn events(&self) -> Vec<String> {
            self.events.lock().unwrap().clone()
        }
        /// Script `agent`'s latest reading of the shared pool (its budget cell).
        fn set_budget(&self, agent: &str, b: BudgetUsage) {
            self.budgets.lock().unwrap().insert(agent.to_string(), b);
        }
        /// Script `agent`'s rejected-window reopen instant (unix secs) — the
        /// timed-resume hold source (task 037), whether the wire's `resetsAt` or a
        /// backend-pinned fail-safe (fix ①); at the drive-loop layer they are the same
        /// concrete boundary. Retained past its exit like the live budget cell, so a
        /// member that trips the window then goes down still surfaces its reopen until
        /// [`clear_budget_reset`] (a fresh session's spawn).
        fn set_budget_reset(&self, agent: &str, reset_at: i64) {
            self.rate_limit_reopens
                .lock()
                .unwrap()
                .insert(agent.to_string(), reset_at);
        }
        /// Clear `agent`'s scripted reopen — models the budget cell being replaced on
        /// the next spawn (a fresh session reads a not-yet-rejected window).
        fn set_profile_tag(&self, agent: &str, tag: Option<&str>) {
            self.profile_tags
                .lock()
                .unwrap()
                .insert(agent.into(), tag.map(|s| s.to_string()));
        }
        fn clear_budget_reset(&self, agent: &str) {
            self.rate_limit_reopens.lock().unwrap().remove(agent);
        }
        fn spawns(&self) -> Vec<String> {
            self.spawns.lock().unwrap().clone()
        }
        fn spawned_specs(&self) -> Vec<AgentSpec> {
            self.spawned_specs.lock().unwrap().clone()
        }
        fn member_writes(&self) -> Vec<(String, String)> {
            self.member_writes.lock().unwrap().clone()
        }
        fn spawn_count(&self) -> usize {
            self.spawns.lock().unwrap().len()
        }
        fn kill_count(&self) -> usize {
            self.kills.load(Ordering::SeqCst)
        }
    }
    impl AgentBackend for Arc<FakeFleet> {
        fn spawn(&self, spec: &AgentSpec) -> Result<Box<dyn AgentChild>, SpawnKind> {
            self.spawns.lock().unwrap().push(spec.agent.clone());
            self.events
                .lock()
                .unwrap()
                .push(format!("spawn:{}", spec.agent));
            self.spawned_specs.lock().unwrap().push(spec.clone());
            if let Some((slots, until)) = self.spawn_hold.lock().unwrap().clone() {
                return Err(SpawnKind::Hold { slots, until });
            }
            if self.fail_spawn.load(Ordering::SeqCst) {
                return Err(SpawnError(format!(
                    "pre-approval generation failed for agent {}",
                    spec.agent
                ))
                .into());
            }
            Ok(Box::new(FakeChild {
                kills: Arc::clone(&self.kills),
            }))
        }
    }
    /// The v2 member-baton writer (slice 006): record the copy the loop performs
    /// at a v2 spawn, scriptable to fail like the legacy seeder.
    impl MemberBatonWriter for Arc<FakeFleet> {
        fn write(&self, agent: &str, baton: &str) -> Result<(), String> {
            if self.fail_member_write.load(Ordering::SeqCst) {
                return Err("member write refused".into());
            }
            self.member_writes
                .lock()
                .unwrap()
                .push((agent.to_string(), baton.to_string()));
            Ok(())
        }
    }
    impl AgentHealthSource for Arc<FakeFleet> {
        fn health(&self, agent: &str) -> Option<AgentHealth> {
            self.health.lock().unwrap().get(agent).copied()
        }
    }
    impl AgentStderrSource for Arc<FakeFleet> {
        fn stderr_tail(&self, agent: &str) -> Vec<String> {
            self.stderr
                .lock()
                .unwrap()
                .get(agent)
                .cloned()
                .unwrap_or_default()
        }
    }
    impl AgentStreamErrSource for Arc<FakeFleet> {
        fn stream_error(&self, agent: &str) -> Option<StreamError> {
            self.stream_errors.lock().unwrap().get(agent).cloned()
        }
    }
    impl BudgetSampleSource for Arc<FakeFleet> {
        fn budget(&self, agent: &str) -> Option<BudgetUsage> {
            self.budgets.lock().unwrap().get(agent).copied()
        }
        fn rate_limit_reopen(&self, agent: &str) -> Option<i64> {
            self.rate_limit_reopens.lock().unwrap().get(agent).copied()
        }
        fn profile_for(&self, agent: &str) -> Option<String> {
            self.profile_tags
                .lock()
                .unwrap()
                .get(agent)
                .cloned()
                .flatten()
        }
    }
    impl BatonStatusSource for Arc<FakeFleet> {
        fn status(&self, agent: &str) -> BatonRead {
            BatonRead {
                status: self.baton.lock().unwrap().get(agent).cloned(),
                next_action: self.baton_next_action.lock().unwrap().get(agent).cloned(),
                misroute: None,
            }
        }
        fn baton_mtime(&self, agent: &str) -> Option<std::time::SystemTime> {
            self.baton_mtime.lock().unwrap().get(agent).copied()
        }
    }
    impl BatonSeeder for Arc<FakeFleet> {
        fn seed(&self, agent: &str, queue: &str, part: &str) -> Result<SeedOutcome, String> {
            if self.fail_seed.load(Ordering::SeqCst) {
                return Err("seed refused".into());
            }
            self.seeds.lock().unwrap().push((
                agent.to_string(),
                queue.to_string(),
                part.to_string(),
            ));
            Ok(if self.seed_fresh.load(Ordering::SeqCst) {
                SeedOutcome::Fresh
            } else {
                SeedOutcome::Kept {
                    handoff: self.baton_mtime.lock().unwrap().get(agent).copied(),
                }
            })
        }
        fn warn_dirty_tree(&self, agent: &str, signal: &str) -> Result<(), String> {
            self.warns
                .lock()
                .unwrap()
                .push((agent.to_string(), signal.to_string()));
            self.events.lock().unwrap().push(format!("warn:{agent}"));
            Ok(())
        }
    }
    impl Connectivity for Arc<FakeFleet> {
        fn online(&self) -> bool {
            !self.offline.load(Ordering::SeqCst)
        }
    }
    impl ExeProbe for Arc<FakeFleet> {
        fn current_identity(&self) -> Option<ExeIdentity> {
            self.exe_identity.lock().unwrap().clone()
        }
    }

    /// A recording [`LogSink`] — captures the audit lines the loop's owned
    /// dispatcher fanned out, so a test can assert "exactly one alert" without
    /// scraping stderr.
    #[derive(Debug, Default)]
    struct SpyLog {
        lines: Mutex<Vec<String>>,
    }
    impl SpyLog {
        fn new() -> Arc<Self> {
            Arc::new(Self::default())
        }
        fn lines(&self) -> Vec<String> {
            self.lines.lock().unwrap().clone()
        }
    }
    impl LogSink for Arc<SpyLog> {
        fn write_line(&self, line: &str) {
            self.lines.lock().unwrap().push(line.to_string());
        }
    }

    /// The dispatch side a test inspects after a tick: the GUI subscribe stream the
    /// loop's [`GuiNotifier`] fans alerts onto, and the audit-log spy. The fake
    /// backend publishes nothing to this hub, so every event on it is a dispatched
    /// alert.
    struct Probe {
        alerts: crate::hub::Subscription,
        log: Arc<SpyLog>,
    }
    impl Probe {
        /// Drain and count the alert bus-messages dispatched to the GUI hub.
        fn gui_alerts(&self) -> usize {
            let mut n = 0;
            while self.alerts.try_recv().is_ok() {
                n += 1;
            }
            n
        }
        fn log_lines(&self) -> Vec<String> {
            self.log.lines()
        }
    }

    /// A fixed (mutable) queue snapshot source.
    #[derive(Debug)]
    struct FixedQueues {
        snapshot: Mutex<Snapshot>,
        /// `> Fleet:` claim-hold table, keyed by part id (task 068).
        holds: Mutex<BTreeMap<String, ClaimHold>>,
        /// Count of `claim_hold` reads (task 068 — proves the marker is read
        /// afresh at claim time).
        marker_reads: Mutex<usize>,
        /// Per-part item-doc text (claude-login-pool-wiring slice 004 M-E): the
        /// reconcile pass reads this to re-resolve `> Model:`. A part not in
        /// the map returns `None` — undeclared.
        item_docs: Mutex<BTreeMap<String, String>>,
    }
    impl FixedQueues {
        fn new(qs: Vec<QueueView>) -> Arc<Self> {
            Arc::new(Self {
                snapshot: Mutex::new(Snapshot::new(qs)),
                holds: Mutex::default(),
                marker_reads: Mutex::default(),
                item_docs: Mutex::default(),
            })
        }
        /// Give a part's item doc a `> Fleet: no` line (task 068).
        fn mark_human_only(&self, part: &str) {
            self.holds
                .lock()
                .unwrap()
                .insert(part.into(), ClaimHold::HumanOnly("no".into()));
        }
        /// Remove a part's `> Fleet:` line — the owner authorizes the fleet on it.
        fn clear_marker(&self, part: &str) {
            self.holds.lock().unwrap().remove(part);
        }
        /// How many claim-time marker reads the loop has made.
        fn marker_reads(&self) -> usize {
            *self.marker_reads.lock().unwrap()
        }
        /// Script `part`'s item doc text (claude-login-pool-wiring slice 004
        /// M-E) — what the reconcile pass reads to walk the `> Model:` chain.
        fn set_item_doc(&self, part: &str, doc: &str) {
            self.item_docs
                .lock()
                .unwrap()
                .insert(part.into(), doc.into());
        }
        /// Mark a part `blocked` in the shared snapshot — models keeperd's
        /// committed item-park write, so the NEXT `snapshot()` shows it blocked (the
        /// cross-tick half of pivot-on-block).
        fn mark_blocked(&self, queue: &str, part: &str) {
            self.snapshot.lock().unwrap().mark_blocked(queue, part);
        }
        /// Mark a part `active` in the shared snapshot — models keeperd's
        /// committed claim write, so the NEXT `snapshot()` shows it claimed (the
        /// cross-tick half of the double-assignment fix).
        fn mark_active(&self, queue: &str, part: &str) {
            self.snapshot.lock().unwrap().mark_claimed(queue, part);
        }
        /// Replace the whole snapshot — models the queue tables moving on between
        /// ticks (e.g. an agent marked its item `done` before reporting
        /// QUEUE_EMPTY, so the next tick sees a drained queue).
        fn set(&self, qs: Vec<QueueView>) {
            *self.snapshot.lock().unwrap() = Snapshot::new(qs);
        }
    }
    impl QueueSource for Arc<FixedQueues> {
        fn snapshot(&self) -> Snapshot {
            self.snapshot.lock().unwrap().clone()
        }
        fn claim_hold(&self, _queue: &str, part: &str) -> Option<ClaimHold> {
            *self.marker_reads.lock().unwrap() += 1;
            self.holds.lock().unwrap().get(part).cloned()
        }
        fn read_item_doc(&self, part: &str) -> Option<String> {
            self.item_docs.lock().unwrap().get(part).cloned()
        }
        fn timed_due(&self, _queue: &str, part: &str) -> bool {
            self.item_docs.lock().unwrap().get(part).is_some_and(|doc| {
                crate::queue_source::doc_timed_due(doc, crate::agent_harness::unix_now())
            })
        }
    }

    /// A fake [`PartClaimer`]: records every claim, can be scripted to fail (the
    /// fail-closed path), and on success marks the part `active` in the SAME
    /// `FixedQueues` the loop reads — so a claim shows up on the next tick's
    /// snapshot exactly as keeperd's committed write would (the cross-tick half).
    #[derive(Debug)]
    struct FakeClaimer {
        claims: Mutex<Vec<(String, String)>>,
        /// Per-claim holder id (the agent the loop stamped the claim with), in
        /// claim order — proves the member id is plumbed to keeperd's CAS.
        holders: Mutex<Vec<String>>,
        /// Every claim re-assert (review 042 G74-5), as `(queue, part, holder)`.
        reasserts: Mutex<Vec<(String, String, String)>>,
        fail: AtomicBool,
        committed: Arc<FixedQueues>,
    }
    impl FakeClaimer {
        fn new(committed: Arc<FixedQueues>) -> Arc<Self> {
            Arc::new(Self {
                claims: Mutex::new(Vec::new()),
                holders: Mutex::new(Vec::new()),
                reasserts: Mutex::new(Vec::new()),
                fail: AtomicBool::new(false),
                committed,
            })
        }
        fn set_fail(&self, fail: bool) {
            self.fail.store(fail, Ordering::SeqCst);
        }
        fn claims(&self) -> Vec<(String, String)> {
            self.claims.lock().unwrap().clone()
        }
        fn holders(&self) -> Vec<String> {
            self.holders.lock().unwrap().clone()
        }
        fn reasserts(&self) -> Vec<(String, String, String)> {
            self.reasserts.lock().unwrap().clone()
        }
    }
    impl PartClaimer for Arc<FakeClaimer> {
        fn claim(&self, queue: &str, part: &str, holder: &str) -> Result<(), String> {
            if self.fail.load(Ordering::SeqCst) {
                return Err("claim refused".into());
            }
            self.claims
                .lock()
                .unwrap()
                .push((queue.to_string(), part.to_string()));
            self.holders.lock().unwrap().push(holder.to_string());
            self.committed.mark_active(queue, part);
            Ok(())
        }
        fn reassert(&self, queue: &str, part: &str, holder: &str) -> Result<(), String> {
            self.reasserts.lock().unwrap().push((
                queue.to_string(),
                part.to_string(),
                holder.to_string(),
            ));
            Ok(())
        }
    }

    /// A fake [`ItemParker`]: records every item-park, can be scripted to fail (the
    /// fail-soft path), and on success marks the part `blocked` in the SAME
    /// `FixedQueues` the loop reads — so the block shows up on the next tick's
    /// snapshot exactly as keeperd's committed `blocked` write would (the cross-tick
    /// half), mirroring [`FakeClaimer`].
    #[derive(Debug)]
    struct FakeParker {
        parks: Mutex<Vec<(String, String)>>,
        fail: AtomicBool,
        committed: Arc<FixedQueues>,
    }
    impl FakeParker {
        fn new(committed: Arc<FixedQueues>) -> Arc<Self> {
            Arc::new(Self {
                parks: Mutex::new(Vec::new()),
                fail: AtomicBool::new(false),
                committed,
            })
        }
        fn set_fail(&self, fail: bool) {
            self.fail.store(fail, Ordering::SeqCst);
        }
        fn parks(&self) -> Vec<(String, String)> {
            self.parks.lock().unwrap().clone()
        }
    }
    impl ItemParker for Arc<FakeParker> {
        fn park_item(&self, queue: &str, part: &str) -> Result<(), String> {
            self.parks
                .lock()
                .unwrap()
                .push((queue.to_string(), part.to_string()));
            if self.fail.load(Ordering::SeqCst) {
                return Err("block refused".into());
            }
            self.committed.mark_blocked(queue, part);
            Ok(())
        }
    }

    fn hot_budget() -> BudgetUsage {
        BudgetUsage::new(90, 5) // over the 85 5h halt
    }
    fn spec(id: &str) -> AgentSpec {
        AgentSpec::new(
            id,
            format!("/cfg/{id}/loop.json"),
            format!("/cfg/{id}/mcp.json"),
        )
    }
    fn member(id: &str, pin: &str) -> FleetMember {
        FleetMember::pinned(spec(id), pin)
    }
    fn q(name: &str, rows: &[(&str, &str)]) -> QueueView {
        QueueView::new(
            name,
            rows.iter().map(|(i, s)| PartView::new(*i, s)).collect(),
        )
    }
    /// A daemon whose runtime policy matches the supervisor's governor — exactly
    /// the production invariant (both derive from one `config.policy`). The drive
    /// loop refreshes its governor from the daemon each tick, so they must start
    /// consistent or the refresh would clobber a test's non-default policy.
    fn daemon(policy: Policy) -> Daemon {
        Daemon::new(
            GrowlightdConfig::new("/run/g.sock".into(), "/garden".into()).with_policy(policy),
        )
    }

    /// Assemble a loop with the given fleet + policy over fresh seam fakes,
    /// returning the loop plus the handles a test pokes (daemon control, the fake
    /// backend = health + budget source, and a [`Probe`] over the owned
    /// dispatcher's GUI hub + audit log). The supervisor uses a small,
    /// easy-to-assert backoff; the dispatcher's cooldown is huge so a sustained
    /// condition (a still-blocked head re-surfaced every tick) announces once.
    fn make(
        fleet: Vec<FleetMember>,
        snapshot: Vec<QueueView>,
        policy: Policy,
    ) -> (DriveLoop, Daemon, Arc<FakeFleet>, Probe) {
        let (drive, d, backend, _claimer, _queues, probe) = make_claiming(fleet, snapshot, policy);
        (drive, d, backend, probe)
    }

    /// Like [`make`], but also hands back the [`FakeClaimer`] so a test can inspect
    /// the recorded claims or script a claim failure. The claimer is wired to the
    /// SAME [`FixedQueues`] the loop reads, so a successful claim marks the part
    /// `active` in the shared snapshot (the cross-tick half) while the loop's own
    /// `mark_claimed` is the intra-tick half. A thin wrapper over [`make_full`] that
    /// drops the parker handle (most tests don't poke item-parking).
    fn make_claiming(
        fleet: Vec<FleetMember>,
        snapshot: Vec<QueueView>,
        policy: Policy,
    ) -> (
        DriveLoop,
        Daemon,
        Arc<FakeFleet>,
        Arc<FakeClaimer>,
        Arc<FixedQueues>,
        Probe,
    ) {
        let (drive, d, backend, claimer, _parker, queues, probe) =
            make_full(fleet, snapshot, policy);
        (drive, d, backend, claimer, queues, probe)
    }

    /// The full builder: like [`make_claiming`] but ALSO hands back the
    /// [`FakeParker`] so a slice-003 item-park test can inspect the recorded
    /// `blocked` writes or script a fail-soft failure. The parker is wired to the
    /// SAME [`FixedQueues`] the loop reads, so a successful item-park marks the part
    /// `blocked` in the shared snapshot (the cross-tick half) while the loop's own
    /// `mark_blocked` is the intra-tick half — mirroring the claimer.
    #[allow(clippy::type_complexity)]
    fn make_full(
        fleet: Vec<FleetMember>,
        snapshot: Vec<QueueView>,
        policy: Policy,
    ) -> (
        DriveLoop,
        Daemon,
        Arc<FakeFleet>,
        Arc<FakeClaimer>,
        Arc<FakeParker>,
        Arc<FixedQueues>,
        Probe,
    ) {
        let d = daemon(policy);
        let backend = FakeFleet::new();
        let queues = FixedQueues::new(snapshot);
        let claimer = FakeClaimer::new(Arc::clone(&queues));
        let parker = FakeParker::new(Arc::clone(&queues));
        let sup = Supervisor::with_backoff(
            Box::new(Arc::clone(&backend)),
            AdmissionGovernor::new(policy),
            Backoff {
                base_secs: 2,
                cap_secs: 8,
            },
            100,
        );
        let hub = EventHub::new();
        let alerts = hub.subscribe();
        let log = SpyLog::new();
        let mut dispatcher = NotifyDispatcher::with_policy(NotifyPolicy::with_cooldown(1_000_000));
        dispatcher.register(Box::new(GuiNotifier::new(hub)));
        dispatcher.register(Box::new(LogNotifier::new(Arc::clone(&log))));
        let drive = DriveLoop::new(
            d.clone(),
            sup,
            Box::new(Arc::clone(&backend)), // health
            Box::new(Arc::clone(&backend)), // stderr tail — scripted via set_stderr
            Box::new(Arc::clone(&backend)), // stream errs — scripted via set_stream_error (task 070)
            Box::new(Arc::clone(&backend)), // baton status — scripted via set_baton
            Box::new(Arc::clone(&backend)), // seeder — records seeds, scriptable failure
            Box::new(Arc::clone(&queues)),
            Box::new(Arc::clone(&claimer)),
            Box::new(Arc::clone(&parker)),
            Box::new(Arc::clone(&backend)),
            Box::new(PermissiveRate),
            Box::new(Arc::clone(&backend)), // connectivity — scripted via set_offline (default online)
            Box::new(Arc::clone(&backend)), // exe_probe — scripted via set_exe_identity (default None → guard inert)
            dispatcher,
            fleet,
        );
        (
            drive,
            d,
            backend,
            claimer,
            parker,
            queues,
            Probe { alerts, log },
        )
    }

    /// SLICE 001 — offline at a FRESH START: the pre-spawn connectivity gate HOLDS
    /// the start (no spawn, no claim, no crash, no alert) and flags
    /// `waiting_for_connectivity`; when the link returns the next tick spawns
    /// cleanly, with NO backoff (the spawn was never attempted, so no failure streak
    /// accrued) — the whole point of the failsafe.
    #[test]
    fn offline_holds_the_fresh_start_then_resumes_when_the_link_returns() {
        let (mut loop_, _d, backend, claimer, _queues, probe) = make_claiming(
            vec![member("a1", "qa")],
            vec![q("qa", &[("p1", "queued")])],
            Policy::default(),
        );

        backend.set_offline(true);
        let r = loop_.tick(0);
        assert!(
            r.waiting_for_connectivity,
            "the tick reports the offline HOLD"
        );
        assert!(r.started.is_empty(), "no start issued while offline");
        assert!(
            backend.spawns().is_empty(),
            "no `claude -p` spawned while offline"
        );
        assert!(claimer.claims().is_empty(), "no part claimed while offline");
        assert!(r.crashes.is_empty(), "an offline hold is NOT a crash");
        assert_eq!(probe.gui_alerts(), 0, "a blip pages nobody");

        // The link returns: the held start now proceeds, cleanly and exactly once.
        backend.set_offline(false);
        let r2 = loop_.tick(1);
        assert!(!r2.waiting_for_connectivity);
        assert_eq!(
            r2.started,
            vec![Assignment {
                agent: "a1".into(),
                queue: "qa".into(),
                part: "p1".into(),
            }],
            "the spawn proceeds the moment the link returns",
        );
        assert_eq!(
            backend.spawns(),
            vec!["a1"],
            "exactly one spawn, on reconnect"
        );
        assert_eq!(
            claimer.claims(),
            vec![("qa".into(), "p1".into())],
            "the part is claimed only on the real start, never during the hold",
        );
    }

    /// SLICE 001 — offline holds the RE-ROLL too (the ACTUAL 2026-07-01 crash-loop
    /// path: a running member's session dies and would re-roll into an instant crash
    /// while the link is down). A member that exited clean and is due to re-roll is
    /// NOT re-spawned while offline — no re-roll, no backoff, no crash — and re-rolls
    /// on the same part once the link returns.
    #[test]
    fn offline_holds_a_reroll_then_resumes_when_the_link_returns() {
        let (mut loop_, _d, backend, _probe) = make(
            vec![member("a1", "qa")],
            vec![q("qa", &[("p1", "queued")])],
            Policy::default(),
        );

        // tick 0: a1 starts on p1 (online).
        loop_.tick(0);
        assert_eq!(backend.spawns(), vec!["a1"], "a1 starts online");

        // a1 exits clean on a continue baton → a down re-roll candidate. Offline now
        // HOLDS the re-spawn (step 2): no re-roll, no crash — just the waiting flag.
        backend.set_health("a1", AgentHealth::Exited { code: 0 });
        backend.set_baton("a1", "IN_PROGRESS");
        backend.set_offline(true);
        let r1 = loop_.tick(1);
        assert!(r1.waiting_for_connectivity);
        assert!(r1.rerolls.is_empty(), "no re-roll attempted while offline");
        assert!(r1.crashes.is_empty(), "a held re-roll is NOT a crash");
        assert_eq!(backend.spawn_count(), 1, "no re-spawn while offline");

        // The link returns → it re-rolls on the same part, no backoff delay.
        backend.set_offline(false);
        let r2 = loop_.tick(2);
        assert!(!r2.waiting_for_connectivity);
        assert_eq!(
            r2.rerolls,
            vec![RerollOutcome::Rerolled { agent: "a1".into() }],
            "re-rolls the moment the link returns",
        );
        assert_eq!(backend.spawns(), vec!["a1", "a1"], "re-rolled on reconnect");
    }

    /// TASK 039 — the stale-binary guard restores the retired task-007 protection for
    /// growlightd. growlightd's OWN launch binary being REPLACED on disk between ticks
    /// (a rebuild-and-redeploy while the fleet is live) trips a TERMINAL latch that
    /// HOLDS every spawn — no re-roll, no fresh start — and reports `binary_superseded`,
    /// so the daemon never silently drives another iteration on the superseded build.
    /// Structured exactly like the offline-holds-a-reroll test above (the clean
    /// IN_PROGRESS exit re-rolls absent a hold), with the on-disk identity flipped in
    /// place of the connectivity toggle — except this hold, unlike the offline one, is
    /// TERMINAL: a later matching read does NOT un-stick it (only a daemon restart does).
    #[test]
    fn a_replaced_launch_binary_trips_the_guard_and_holds_the_reroll() {
        let (mut loop_, _d, backend, _probe) = make(
            vec![member("a1", "qa")],
            vec![q("qa", &[("p1", "queued")])],
            Policy::default(),
        );

        // tick 0: arm the baseline with a concrete on-disk identity; a1 starts on p1.
        // The guard NEVER trips on its first (baseline) reading.
        backend.set_exe_identity(Some(ExeIdentity {
            dev: 1,
            ino: 100,
            mtime: 10,
            size: 4096,
        }));
        let r0 = loop_.tick(0);
        assert!(
            !r0.binary_superseded,
            "the baseline reading does not trip the guard"
        );
        assert_eq!(
            backend.spawns(),
            vec!["a1"],
            "a1 starts on the baseline tick"
        );

        // a1 exits clean on a continue baton → a down re-roll candidate (the offline
        // test proves this re-rolls absent a hold). A rebuild-and-redeploy replaces the
        // file at the launch path → a NEW inode/mtime/size. The next tick re-stats it,
        // sees the change, and trips the guard, which HOLDS the re-roll.
        backend.set_health("a1", AgentHealth::Exited { code: 0 });
        backend.set_baton("a1", "IN_PROGRESS");
        backend.set_exe_identity(Some(ExeIdentity {
            dev: 2,
            ino: 200,
            mtime: 12,
            size: 5120,
        }));
        let r1 = loop_.tick(1);
        assert!(
            r1.binary_superseded,
            "a replaced launch binary trips the guard"
        );
        assert!(
            r1.rerolls.is_empty(),
            "no re-roll is attempted on the superseded build"
        );
        assert!(
            r1.started.is_empty(),
            "no fresh start is admitted on the superseded build"
        );
        assert!(r1.crashes.is_empty(), "a held spawn is NOT a crash");
        assert_eq!(
            backend.spawn_count(),
            1,
            "NO new spawn once the binary is superseded"
        );

        // The latch is TERMINAL: even a later reading that MATCHES the replaced binary
        // keeps the guard tripped and every spawn held — only a daemon restart (a fresh
        // loop with a fresh baseline) clears it. This is the key difference from the
        // transient offline/rate-limit holds, which self-clear.
        backend.set_exe_identity(Some(ExeIdentity {
            dev: 2,
            ino: 200,
            mtime: 12,
            size: 5120,
        }));
        let r2 = loop_.tick(2);
        assert!(
            r2.binary_superseded,
            "the guard latch is terminal — it does not un-stick"
        );
        assert!(r2.rerolls.is_empty(), "still holding the re-roll on tick 2");
        assert_eq!(backend.spawn_count(), 1, "still no new spawn on tick 2");
    }

    /// TASK 039 — a missing/unstattable probe reading NEVER trips the guard (fail-open):
    /// a loop whose probe always returns `None` (an unresolvable launch path) captures
    /// no baseline and drives normally, spawning exactly as it would with no guard at
    /// all — so an un-stattable exe can never wedge a healthy fleet.
    #[test]
    fn an_unstattable_launch_binary_leaves_the_guard_inert() {
        let (mut loop_, _d, backend, _probe) = make(
            vec![member("a1", "qa")],
            vec![q("qa", &[("p1", "queued")])],
            Policy::default(),
        );
        // Probe defaults to `None` (un-stattable) — never set an identity.
        let r0 = loop_.tick(0);
        assert!(
            !r0.binary_superseded,
            "no reading → no baseline → the guard stays inert"
        );
        assert_eq!(backend.spawns(), vec!["a1"], "a1 starts normally");

        // A clean exit still re-rolls (the guard is inert), proving spawns are not held.
        backend.set_health("a1", AgentHealth::Exited { code: 0 });
        backend.set_baton("a1", "IN_PROGRESS");
        let r1 = loop_.tick(1);
        assert!(!r1.binary_superseded, "still inert on a subsequent tick");
        assert_eq!(
            r1.rerolls,
            vec![RerollOutcome::Rerolled { agent: "a1".into() }],
            "the re-roll proceeds — an un-stattable exe never holds a spawn",
        );
    }

    /// TASK 039 — the production probe's core [`stat_identity`]: a file re-statted in
    /// place reads the SAME identity (the guard must NOT trip), while REPLACING the file
    /// at the same path (a reinstall → new inode/size) reads a DIFFERENT identity (the
    /// guard MUST trip) — no real `softfig-growlightd` reinstall needed. An un-stattable
    /// path reads `None`.
    #[test]
    fn stat_identity_distinguishes_a_replaced_binary_from_a_stable_one() {
        let dir =
            std::env::temp_dir().join(format!("softfig-growlightd-exeid-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("bin");

        std::fs::write(&path, b"v1").unwrap();
        let a = stat_identity(&path).expect("stat v1");
        // Same file, re-statted → identical identity (the guard must NOT trip).
        assert_eq!(stat_identity(&path).as_ref(), Some(&a));

        // Replace the file at the same path (drop + recreate → new inode/size, exactly
        // like a rebuild-and-install over the launch path).
        std::fs::remove_file(&path).unwrap();
        std::fs::write(&path, b"v2-longer").unwrap();
        let b = stat_identity(&path).expect("stat v2");
        assert_ne!(a, b, "a replaced binary reads a different identity");

        assert!(stat_identity(&dir.join("does-not-exist")).is_none());
        std::fs::remove_dir_all(&dir).ok();
    }

    /// SLICE 001 — the pure IPv4 routing-table parser [`v4_has_default`] over
    /// `/proc/net/route` fixtures: an UP default route reads online; a header-only,
    /// non-default-only, or down (no `RTF_UP`) table reads offline.
    #[test]
    fn v4_route_table_default_detection() {
        let with_default = "\
Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT
wlan0\t00000000\t0100A8C0\t0003\t0\t0\t600\t00000000\t0\t0\t0
wlan0\t0000A8C0\t00000000\t0001\t0\t0\t600\t00FFFFFF\t0\t0\t0";
        assert!(
            v4_has_default(with_default),
            "an UP default route is online"
        );

        let header_only =
            "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT";
        assert!(!v4_has_default(header_only), "no routes → offline");

        let no_default = "\
Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT
eth0\t0000A8C0\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0";
        assert!(
            !v4_has_default(no_default),
            "a non-default route only → offline"
        );

        let down_default = "\
Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT
wlan0\t00000000\t0100A8C0\t0002\t0\t0\t600\t00000000\t0\t0\t0";
        assert!(
            !v4_has_default(down_default),
            "a default route without RTF_UP → offline",
        );
    }

    /// SLICE 001 — the pure IPv6 routing-table parser [`v6_has_default`] over
    /// `/proc/net/ipv6_route` fixtures: an UP `::/0` route reads online; loopback +
    /// link-local only, or a `::/0` without `RTF_UP`, reads offline.
    #[test]
    fn v6_route_table_default_detection() {
        let with_default = "00000000000000000000000000000000 00 00000000000000000000000000000000 00 fe800000000000000000000000000001 00000400 00000001 00000000 00000003 wlan0";
        assert!(v6_has_default(with_default), "an UP ::/0 route is online");

        let loopback_and_ll = "\
00000000000000000000000000000001 80 00000000000000000000000000000000 00 00000000000000000000000000000000 00000000 00000001 00000000 80200001 lo
fe800000000000000000000000000000 40 00000000000000000000000000000000 00 00000000000000000000000000000000 00000100 00000000 00000000 00000001 wlan0";
        assert!(
            !v6_has_default(loopback_and_ll),
            "loopback + link-local only → offline",
        );

        let down_default = "00000000000000000000000000000000 00 00000000000000000000000000000000 00 00000000000000000000000000000000 00000400 00000001 00000000 00000000 wlan0";
        assert!(
            !v6_has_default(down_default),
            "a ::/0 route without RTF_UP → offline",
        );
    }

    /// SLICE 002 — a mid-session network death (the peer's stderr tail carries a
    /// connection-error signature while online) is classified TRANSIENT: the member
    /// re-rolls off its baton with NO `AgentCrashed` alert, NO backoff, NO streak
    /// bump — the false-crash-loop fix. Online, so it re-rolls the same tick.
    #[test]
    fn a_mid_session_network_exit_reconnects_without_a_crash_alert() {
        let (mut loop_, _d, backend, probe) = make(
            vec![member("a1", "qa")],
            vec![q("qa", &[("p1", "queued")])],
            Policy::default(),
        );
        loop_.tick(0);
        assert_eq!(backend.spawns(), vec!["a1"], "a1 starts");

        // The link blips: a1 exits non-zero with an API connection-error tail while
        // still (just) online. Slice 002 reads that as a transient reconnect.
        backend.set_health("a1", AgentHealth::Exited { code: 1 });
        backend.set_stderr(
            "a1",
            &["API Error: Connection error (connection reset by peer)"],
        );
        let r = loop_.tick(1);
        assert_eq!(
            r.reconnecting,
            vec!["a1".to_string()],
            "a network exit reconnects"
        );
        assert!(
            r.crashes.is_empty(),
            "NO AgentCrashed alert for a network blip"
        );
        assert_eq!(probe.gui_alerts(), 0, "nobody is paged for a reconnect");
        // Re-rolled off the baton the SAME tick (online) — no backoff delay.
        assert_eq!(
            r.rerolls,
            vec![RerollOutcome::Rerolled { agent: "a1".into() }]
        );
        assert_eq!(
            backend.spawns(),
            vec!["a1", "a1"],
            "reconnected off the baton"
        );
    }

    /// SLICE 002 — an exit with NO network signature but OFFLINE at exit is still
    /// transient (the connectivity signal), and the reconnect LATCH keeps the SAME
    /// stale exit — re-polled after the link returns before step 2 re-rolls it — from
    /// escalating into a false crash. Slice 001's gate + slice 002's latch compose:
    /// no page, resume on reconnect.
    #[test]
    fn an_offline_exit_reconnects_and_the_latch_prevents_a_false_crash_on_return() {
        let (mut loop_, _d, backend, probe) = make(
            vec![member("a1", "qa")],
            vec![q("qa", &[("p1", "queued")])],
            Policy::default(),
        );
        loop_.tick(0);
        assert_eq!(backend.spawns(), vec!["a1"]);

        // The link drops: a1 exits non-zero with NO stderr signature, offline. The
        // connectivity signal alone marks it transient; the slice-001 gate then holds
        // the re-roll while still offline.
        backend.set_health("a1", AgentHealth::Exited { code: 1 });
        backend.set_offline(true);
        let r1 = loop_.tick(1);
        assert_eq!(
            r1.reconnecting,
            vec!["a1".to_string()],
            "an offline exit is a reconnect, not a crash",
        );
        assert!(r1.crashes.is_empty(), "no crash alert");
        assert!(
            r1.waiting_for_connectivity,
            "the gate holds the re-roll while offline"
        );
        assert_eq!(backend.spawn_count(), 1, "no re-spawn while offline");

        // The link returns. step 1 RE-POLLS the same stale exit — now online, with no
        // signature — which WITHOUT the latch would classify a false crash. The latch
        // keeps it a reconnect, and step 2 re-rolls it off the baton.
        backend.set_offline(false);
        let r2 = loop_.tick(2);
        assert!(
            r2.crashes.is_empty(),
            "the latch prevents a false crash on reconnect"
        );
        assert_eq!(probe.gui_alerts(), 0, "still nobody paged");
        assert_eq!(
            r2.rerolls,
            vec![RerollOutcome::Rerolled { agent: "a1".into() }]
        );
        assert_eq!(backend.spawns(), vec!["a1", "a1"], "resumed on reconnect");
    }

    /// SLICE 002 — the pure network-exit classifier over fixtures (network vs genuine
    /// crash), the provable core the drive loop feeds `poll_with_network`.
    #[test]
    fn network_exit_classifier_distinguishes_network_from_a_genuine_crash() {
        // Online + a connection-error signature → transient (a blip that recovered).
        assert!(is_transient_network_exit(
            &["API Error: Connection reset by peer".to_string()],
            true,
        ));
        // Online + a DNS signature → transient.
        assert!(is_transient_network_exit(
            &["error sending request: dns error: failed to lookup address".to_string()],
            true,
        ));
        // Offline at exit, no signature at all → transient (the connectivity signal).
        assert!(is_transient_network_exit(&[], false));
        // Online + a genuine crash (a panic, no network signature) → NOT transient.
        assert!(!is_transient_network_exit(
            &["thread 'main' panicked at src/main.rs:12:5: index out of bounds".to_string()],
            true,
        ));
        // Online + an application error (a 500, no connection-layer signature) → NOT
        // transient: a real failure must still crash, not silently reconnect-loop.
        assert!(!is_transient_network_exit(
            &["API Error: 500 Internal Server Error".to_string()],
            true,
        ));
        // The signature match is case-insensitive and specific to the connection layer.
        assert!(stderr_matches_network_signature(
            &["ECONNRESET".to_string()]
        ));
        assert!(!stderr_matches_network_signature(&[
            "clean shutdown".to_string()
        ]));
    }

    /// SLICE 003 — a connectivity BLIP stays quiet: offline for less than the
    /// sustained-outage threshold pages NOBODY (the whole point — the 2026-07-01 loop
    /// paged every ~30min), even though the pre-spawn gate holds spawns; and its
    /// recovery clears silently since it never paged.
    #[test]
    fn a_connectivity_blip_pages_nobody() {
        let (mut loop_, _d, backend, probe) = make(
            vec![member("a1", "qa")],
            vec![q("qa", &[("p1", "queued")])],
            Policy::default(),
        );
        backend.set_offline(true);
        loop_.tick(0); // offline_since = 0
        loop_.tick(30);
        loop_.tick(60); // still well under the threshold
        backend.set_offline(false);
        loop_.tick(90); // reconnect before the threshold → silent clear
        assert_eq!(probe.gui_alerts(), 0, "a blip and its recovery page nobody");
        assert!(probe.log_lines().is_empty(), "and log nothing");
    }

    /// SLICE 003 — a SUSTAINED outage pages the human EXACTLY ONCE past the threshold
    /// (not every tick), and a `NetworkRecovered` clears it on reconnect — the quiet-
    /// on-blip / alert-once-on-outage policy the milestone requires.
    #[test]
    fn a_sustained_outage_pages_once_then_clears_on_reconnect() {
        let (mut loop_, _d, backend, probe) = make(
            vec![member("a1", "qa")],
            vec![q("qa", &[("p1", "queued")])],
            Policy::default(),
        );
        backend.set_offline(true);
        loop_.tick(0); // offline_since = 0
        loop_.tick(OFFLINE_ALERT_THRESHOLD_SECS - 1); // still under → quiet
        assert_eq!(probe.gui_alerts(), 0, "under the threshold stays quiet");

        // Cross the threshold and stay offline several ticks: exactly one page.
        loop_.tick(OFFLINE_ALERT_THRESHOLD_SECS);
        loop_.tick(OFFLINE_ALERT_THRESHOLD_SECS + 60);
        loop_.tick(OFFLINE_ALERT_THRESHOLD_SECS + 120);
        assert_eq!(
            probe.gui_alerts(),
            1,
            "a sustained outage pages exactly once, not per tick"
        );

        // Reconnect emits exactly one recovery event (the clear), so `watch` sees it.
        backend.set_offline(false);
        loop_.tick(OFFLINE_ALERT_THRESHOLD_SECS + 150);
        assert_eq!(probe.gui_alerts(), 1, "reconnect emits one recovery event");
    }

    /// The loop picks each member's pinned part, admits under the per-device cap,
    /// and queues the over-cap start.
    #[test]
    fn schedules_and_starts_under_the_cap_queuing_the_rest() {
        let (mut loop_, _d, backend, _probe) = make(
            vec![member("a1", "qa"), member("a2", "qb"), member("a3", "qc")],
            vec![
                q("qa", &[("p1", "queued")]),
                q("qb", &[("p2", "queued")]),
                q("qc", &[("p3", "queued")]),
            ],
            Policy::default(), // cap 2
        );

        let r = loop_.tick(0);
        assert_eq!(
            r.started,
            vec![
                Assignment {
                    agent: "a1".into(),
                    queue: "qa".into(),
                    part: "p1".into()
                },
                Assignment {
                    agent: "a2".into(),
                    queue: "qb".into(),
                    part: "p2".into()
                },
            ],
            "two members start, each on its pinned part",
        );
        assert_eq!(
            r.held_starts,
            vec![HeldStart {
                agent: "a3".into(),
                outcome: StartOutcome::Queued { active: 2, cap: 2 },
            }],
            "the third is queued behind the cap",
        );
        assert_eq!(
            backend.spawns(),
            vec!["a1", "a2"],
            "only admitted starts spawn"
        );

        // A second tick starts nothing new (the two are running; the third is still
        // capped) and re-rolls nothing (all healthy / no observation).
        let r2 = loop_.tick(1);
        assert!(r2.started.is_empty());
        assert_eq!(
            backend.spawn_count(),
            2,
            "no duplicate spawn of running agents"
        );
    }

    /// A live `set_policy` change to the runtime policy takes effect at the next
    /// admission boundary: the loop refreshes its governor from the daemon's policy
    /// each tick, so raising the cap admits a previously-capped start on the very
    /// next tick — and lowering it later holds new starts — with no restart.
    #[test]
    fn a_runtime_policy_change_takes_effect_at_the_next_tick() {
        let (mut loop_, d, backend, _probe) = make(
            vec![member("a1", "qa"), member("a2", "qb"), member("a3", "qc")],
            vec![
                q("qa", &[("p1", "queued")]),
                q("qb", &[("p2", "queued")]),
                q("qc", &[("p3", "queued")]),
            ],
            Policy::default(), // cap 2
        );

        // Tick 0: cap 2 → a1, a2 start; a3 is queued behind the cap.
        let r0 = loop_.tick(0);
        assert_eq!(r0.started.len(), 2);
        assert_eq!(backend.spawns(), vec!["a1", "a2"]);

        // Raise the cap to 3 at runtime — exactly what the `set_policy` verb writes.
        d.set_policy(Policy {
            max_concurrent_agents: 3,
            ..Policy::default()
        });

        // The next tick reflects the new cap: a3 is now admitted (no restart).
        let r1 = loop_.tick(1);
        assert_eq!(
            r1.started,
            vec![Assignment {
                agent: "a3".into(),
                queue: "qc".into(),
                part: "p3".into()
            }],
            "raising the cap admits the previously-queued start at the next boundary",
        );
        assert_eq!(backend.spawns(), vec!["a1", "a2", "a3"]);
        // The governor now reports the live cap (the refresh rebuilt it).
        assert_eq!(loop_.supervisor.policy().max_concurrent_agents, 3);
    }

    /// An exhausted shared budget refuses a fresh start (not a slot wait): a LIVE
    /// member's hot reading of the shared pool pushes the fleet aggregate over the
    /// rail, so admission refuses another member's start on `Budget5h`. Post-task-031
    /// the gating reading must come from a *running* contributor — a not-yet-started
    /// agent's injected sample no longer gates (only a live agent reads the shared
    /// meter), so the hot reading is staged from a1 while it runs.
    #[test]
    fn an_exhausted_budget_refuses_the_start() {
        // cap 1: a1 runs first and reads the pool hot; a2 waits behind the cap.
        let policy = Policy {
            max_concurrent_agents: 1,
            ..Policy::default()
        };
        let (mut loop_, d, backend, _probe) = make(
            vec![member("a1", "qa"), member("a2", "qb")],
            vec![q("qa", &[("p1", "queued")]), q("qb", &[("p2", "queued")])],
            policy,
        );

        // Tick 0: a1 starts (cap 1); a2 is held behind the cap.
        assert_eq!(loop_.tick(0).started.len(), 1);
        assert_eq!(backend.spawns(), vec!["a1"]);

        // a1 — now running — reads the shared pool over the 5h rail, and the cap is
        // raised so a2 is cap-eligible: only the exhausted aggregate can hold it now.
        backend.set_budget("a1", hot_budget());
        d.set_policy(Policy {
            max_concurrent_agents: 2,
            ..Policy::default()
        });

        let r = loop_.tick(1);
        assert!(
            r.started.is_empty(),
            "a2's start is refused on the shared budget, not slot-waited",
        );
        assert_eq!(
            r.held_starts,
            vec![HeldStart {
                agent: "a2".into(),
                outcome: StartOutcome::Refused {
                    reason: RefuseReason::Budget5h
                },
            }],
        );
        assert_eq!(backend.spawn_count(), 1, "a refused start never spawns");
    }

    /// A blocked pinned head does not halt the agent — it pivots to another queue,
    /// and the blocked head is surfaced as parked for the §9 alert.
    #[test]
    fn pivots_off_a_blocked_pinned_queue_and_surfaces_the_park() {
        let (mut loop_, _d, backend, _probe) = make(
            vec![member("a1", "mine")],
            vec![
                q("mine", &[("p1", "blocked"), ("p2", "queued")]),
                q("other", &[("o1", "queued")]),
            ],
            Policy::default(),
        );

        let r = loop_.tick(0);
        assert_eq!(
            r.started,
            vec![Assignment {
                agent: "a1".into(),
                queue: "other".into(),
                part: "o1".into()
            }],
            "a blocked pinned head pivots to the fallback queue",
        );
        assert_eq!(
            r.parked,
            vec![("mine".into(), "p1".into())],
            "the blocked head is surfaced for the human alert",
        );
        assert_eq!(backend.spawns(), vec!["a1"]);
    }

    /// A pending boundary stop is honored once: the agent retires at its next clean
    /// boundary instead of re-rolling, and is never re-started.
    #[test]
    fn honors_a_boundary_stop_then_never_re_starts_the_agent() {
        let (mut loop_, d, backend, _budget) = make(
            vec![member("a1", "qa")],
            vec![q("qa", &[("p1", "queued")])],
            Policy::default(),
        );

        // Tick 1 starts a1.
        assert_eq!(loop_.tick(0).started.len(), 1);
        assert_eq!(backend.spawns(), vec!["a1"]);

        // The human asks a1 to stop after its slice; a1 then reaches a clean
        // boundary (exit 0).
        d.inner
            .lock()
            .unwrap()
            .control
            .request_stop("a1", StopLevel::AfterSlice);
        backend.set_health("a1", AgentHealth::Exited { code: 0 });

        let r = loop_.tick(1);
        assert_eq!(
            r.retired,
            vec!["a1".to_string()],
            "the boundary stop retired a1"
        );
        assert!(r.rerolls.is_empty(), "a retiring agent does not re-roll");
        assert_eq!(backend.spawn_count(), 1, "a1 was not re-spawned");

        // The stop is permanent for this run: even with workable queued work, a
        // later tick never re-starts a1.
        let r2 = loop_.tick(2);
        assert!(r2.started.is_empty() && r2.rerolls.is_empty());
        assert_eq!(
            backend.spawn_count(),
            1,
            "a stopped agent is never re-started"
        );
    }

    /// TASK 040 — a bounded run stops after EXACTLY `max_iterations` completed member
    /// work-chunks. A fleet-of-one that keeps handing off on a continue baton runs
    /// exactly `max` sessions (the initial start + `max - 1` re-rolls); the `max`-th
    /// clean boundary retires it instead of re-rolling, the tick reports
    /// `bounded_run_stopped`, and no later tick ever re-spawns it — the growlightd
    /// counterpart of the retired `--auto --max-iterations`.
    #[test]
    fn a_bounded_run_stops_after_exactly_the_configured_iteration_count() {
        let (loop_, _d, backend, _probe) = make(
            vec![member("a1", "qa")],
            vec![q("qa", &[("p1", "queued")])],
            Policy::default(),
        );
        let mut loop_ = loop_.with_max_iterations(Some(3));

        // Tick 0 starts a1 (session 1). No iteration has COMPLETED yet.
        assert_eq!(loop_.tick(0).started.len(), 1);
        assert_eq!(backend.spawn_count(), 1);

        // Each subsequent tick a1 exits clean on a continue status (no baton write-back
        // → the historical continue re-roll), which is one completed iteration. With no
        // baton set the exit re-classifies Rolling every tick, so ticking drives the
        // count. Iterations 1 and 2 are BELOW the bound → the member re-rolls.
        backend.set_health("a1", AgentHealth::Exited { code: 0 });
        let r1 = loop_.tick(1);
        assert!(!r1.bounded_run_stopped, "iteration 1 is below the bound");
        assert!(
            r1.retired.is_empty(),
            "a below-bound boundary re-rolls, not retires"
        );
        assert_eq!(
            backend.spawn_count(),
            2,
            "iteration 1 re-rolled (session 2)"
        );

        let r2 = loop_.tick(2);
        assert!(
            !r2.bounded_run_stopped,
            "iteration 2 is still below the bound"
        );
        assert_eq!(
            backend.spawn_count(),
            3,
            "iteration 2 re-rolled (session 3)"
        );

        // Iteration 3 REACHES the bound: a1 retires at this clean boundary instead of
        // re-rolling, and the tick reports the bounded-run stop.
        let r3 = loop_.tick(3);
        assert_eq!(
            r3.retired,
            vec!["a1".to_string()],
            "the bound retired a1 cleanly"
        );
        assert!(
            r3.bounded_run_stopped,
            "the tick reports the bounded-run stop"
        );
        assert!(
            r3.rerolls
                .iter()
                .all(|o| !matches!(o, RerollOutcome::Rerolled { .. })),
            "the bounding iteration does not re-roll",
        );
        assert_eq!(
            backend.spawn_count(),
            3,
            "EXACTLY max=3 sessions ran, no 4th"
        );

        // The stop is TERMINAL: later ticks never re-spawn, even with p1 still workable,
        // and keep reporting the latch.
        let r4 = loop_.tick(4);
        assert!(r4.started.is_empty() && r4.rerolls.is_empty());
        assert!(r4.bounded_run_stopped, "the bounded-run latch is terminal");
        assert_eq!(
            backend.spawn_count(),
            3,
            "a spent bounded run is never re-started"
        );
    }

    /// TASK 040 — single-shot (`max_iterations = 1`): the fleet runs ONE work-chunk
    /// then stops. The first clean boundary retires the member; exactly one session
    /// ever spawns.
    #[test]
    fn single_shot_runs_one_iteration_then_stops() {
        let (loop_, _d, backend, _probe) = make(
            vec![member("a1", "qa")],
            vec![q("qa", &[("p1", "queued")])],
            Policy::default(),
        );
        let mut loop_ = loop_.with_max_iterations(Some(1));

        loop_.tick(0); // start a1 (session 1)
        assert_eq!(backend.spawn_count(), 1);

        // a1 completes its one chunk (continue baton) — single-shot stops here.
        backend.set_health("a1", AgentHealth::Exited { code: 0 });
        let r = loop_.tick(1);
        assert_eq!(
            r.retired,
            vec!["a1".to_string()],
            "single-shot retires after one chunk"
        );
        assert!(r.bounded_run_stopped);
        assert!(
            r.rerolls
                .iter()
                .all(|o| !matches!(o, RerollOutcome::Rerolled { .. }))
        );
        assert_eq!(backend.spawn_count(), 1, "exactly one session ran");

        let r2 = loop_.tick(2);
        assert!(r2.started.is_empty() && r2.rerolls.is_empty());
        assert_eq!(backend.spawn_count(), 1, "single-shot never re-starts");
    }

    /// TASK 040 — an ITEM boundary (`ITEM_COMPLETE`) is a completed iteration too, so it
    /// counts against the bound: a single-shot member that finishes its part retires
    /// (reported `retired`, NOT `completed`) instead of being re-claimed onto its next
    /// part in step 3.
    #[test]
    fn an_item_boundary_counts_as_a_bounded_iteration() {
        let (loop_, _d, backend, _probe) = make(
            vec![member("a1", "qa")],
            // Two queued parts: without the bound, completing p1 would re-claim p2.
            vec![q("qa", &[("p1", "queued"), ("p2", "queued")])],
            Policy::default(),
        );
        let mut loop_ = loop_.with_max_iterations(Some(1));

        loop_.tick(0); // start a1 on p1 (session 1)
        assert_eq!(backend.spawn_count(), 1);

        // a1 finishes its part: ITEM_COMPLETE at a clean exit → the item boundary.
        backend.set_baton("a1", "ITEM_COMPLETE");
        backend.set_health("a1", AgentHealth::Exited { code: 0 });
        let r = loop_.tick(1);
        assert_eq!(
            r.retired,
            vec!["a1".to_string()],
            "the bound retired a1 at the item boundary"
        );
        assert!(
            r.completed.is_empty(),
            "a bounded item boundary is a retire, not a re-pickable completion"
        );
        assert!(r.bounded_run_stopped);
        assert_eq!(
            backend.spawn_count(),
            1,
            "p2 is NOT re-claimed — the fleet stopped at the bound"
        );
    }

    /// TASK 040 — the default (`max_iterations` absent ⇒ `None`) is unbounded: the loop
    /// re-rolls open-endedly and never reports a bounded-run stop, so an armed fleet's
    /// behaviour is byte-identical to before the knob existed.
    #[test]
    fn an_unbounded_run_never_trips_the_iteration_stop() {
        let (mut loop_, _d, backend, _probe) = make(
            vec![member("a1", "qa")],
            vec![q("qa", &[("p1", "queued")])],
            Policy::default(),
        );

        loop_.tick(0); // start a1
        backend.set_health("a1", AgentHealth::Exited { code: 0 });
        for t in 1..=5 {
            let r = loop_.tick(t);
            assert!(
                !r.bounded_run_stopped,
                "an unbounded run never stops on a count"
            );
            assert!(
                r.retired.is_empty(),
                "an unbounded run never retires on a count"
            );
        }
        assert_eq!(
            backend.spawn_count(),
            6,
            "unbounded: 1 start + 5 re-rolls, still going"
        );
    }

    /// The inject lane is boundary-async: a queued message is invisible until the
    /// next tick drains it, and it is delivered exactly once.
    #[test]
    fn drains_the_inject_lane_at_the_boundary_once() {
        let (mut loop_, d, _backend, _budget) = make(
            vec![member("a1", "qa")],
            vec![q("qa", &[("p1", "queued")])],
            Policy::default(),
        );
        loop_.tick(0); // start a1

        // Queue two messages mid-run; nothing observes them yet.
        d.inner
            .lock()
            .unwrap()
            .control
            .queue_inject("a1", "ping".into());
        d.inner
            .lock()
            .unwrap()
            .control
            .queue_inject("a1", "pong".into());

        let r = loop_.tick(1);
        assert_eq!(
            r.injected,
            vec![(
                "a1".to_string(),
                vec!["ping".to_string(), "pong".to_string()]
            )],
            "the lane drains in FIFO order at the boundary",
        );

        // Delivered once — the next boundary drains nothing.
        let r2 = loop_.tick(2);
        assert!(r2.injected.is_empty(), "a second boundary drains nothing");
    }

    /// A crashed agent surfaces an `AgentCrashed` alert, is held through its
    /// backoff window, then re-rolls when the window opens.
    #[test]
    fn re_rolls_a_crashed_agent_after_its_backoff() {
        let (mut loop_, _d, backend, _budget) = make(
            vec![member("a1", "qa")],
            vec![q("qa", &[("p1", "queued")])],
            Policy::default(),
        );

        // Tick 1 starts a1.
        loop_.tick(0);
        assert_eq!(backend.spawns(), vec!["a1"]);

        // a1 errors out → crash classification. A GENUINE crash (a panic — no
        // network signature, and online), so network-failsafe slice 002 does NOT
        // reclassify it as a transient reconnect; its stderr ring holds the reason
        // (crash-diagnostics slice 001), so the surfaced alert must carry it.
        backend.set_health("a1", AgentHealth::Exited { code: 1 });
        backend.set_stderr("a1", &["thread 'main' panicked at src/main.rs:12:5: boom"]);
        let r = loop_.tick(0);
        assert_eq!(
            r.crashes,
            vec![NotifyEvent::agent_crashed("a1").with_stderr_tail(vec![
                "thread 'main' panicked at src/main.rs:12:5: boom".to_string()
            ])],
            "the crash surfaces an alert carrying the stderr tail (crash-diagnostics slice 001)",
        );
        assert_eq!(
            r.rerolls,
            vec![RerollOutcome::HeldForBackoff {
                agent: "a1".into(),
                not_before: 2,
            }],
            "inside the backoff window it is held",
        );
        assert_eq!(backend.spawn_count(), 1, "no re-spawn yet");

        // At the backoff boundary it re-rolls. The health cell still holds the
        // LATCHED exit — production only resets it on the re-spawn itself — so
        // this tick's health pass re-observes the consumed crash (the inert
        // `Down`, task 044) and must raise no new alert nor re-push the backoff.
        let r2 = loop_.tick(2);
        assert!(
            r2.crashes.is_empty(),
            "a re-observed latched exit is not a new crash"
        );
        assert_eq!(
            r2.rerolls,
            vec![RerollOutcome::Rerolled { agent: "a1".into() }],
        );
        assert_eq!(backend.spawns(), vec!["a1", "a1"], "a1 was re-spawned");
    }

    /// TASK 070 — the reported incident shape, end to end at the tick level: a
    /// member killed by the 5h quota wall (non-zero exit coinciding with a
    /// `rejected` window) is a RATE-LIMIT DEATH, not a crash — no `AgentCrashed`
    /// page, journaled as the rate-limit hold, and held (no re-spawn) until the
    /// window's `resets_at`, when the timed hold clears and it re-rolls with no
    /// backoff.
    #[test]
    fn a_rate_limit_death_does_not_page_and_is_held_until_resets_at() {
        let (mut loop_, d, backend, probe) = make(
            vec![member("a1", "qa")],
            vec![q("qa", &[("p1", "queued")])],
            Policy::default(),
        );

        // Fresh start.
        loop_.tick(0);
        assert_eq!(backend.spawns(), vec!["a1"]);

        // The member dies on the quota wall: exit 1, and the budget cell latches a
        // `rejected` window reopening at 1000 (the step-0 `rate_limit_event` shape,
        // task 037).
        backend.set_budget_reset("a1", 1000);
        backend.set_health("a1", AgentHealth::Exited { code: 1 });
        let r = loop_.tick(10);
        assert!(
            r.crashes.is_empty(),
            "a rate-limit death raises NO AgentCrashed"
        );
        assert_eq!(probe.gui_alerts(), 0, "nothing pages the human");
        assert!(
            probe.log_lines().iter().all(|l| !l.contains("crashed")),
            "no audit line reads `crashed`: {:?}",
            probe.log_lines(),
        );
        assert_eq!(
            r.waiting_for_rate_limit_reset,
            Some(1000),
            "the member is held until the window's resets_at",
        );
        assert!(
            r.exit_dispositions
                .iter()
                .any(|ed| ed.agent == "a1" && ed.disposition == "held (rate-limited)"),
            "the exit journals as rate-limited, not crashed: {:?}",
            r.exit_dispositions,
        );
        assert_eq!(
            d.member_lifecycle("a1"),
            Some(MemberLifecycle::RateLimitedHeld),
            "`status` records the hold, not `crashed (1)`",
        );

        // The hold gates every re-roll until the boundary.
        let r2 = loop_.tick(999);
        assert_eq!(
            r2.waiting_for_rate_limit_reset,
            Some(1000),
            "still held inside the window",
        );
        assert_eq!(
            backend.spawn_count(),
            1,
            "no re-spawn into the exhausted window"
        );

        // At the boundary the hold clears and the member re-rolls — no backoff
        // (a rate-limit death never bumped the crash streak).
        let r3 = loop_.tick(1000);
        assert!(
            r3.rerolls
                .iter()
                .any(|o| matches!(o, RerollOutcome::Rerolled { agent } if agent == "a1")),
            "the member re-rolls at resets_at: {:?}",
            r3.rerolls,
        );
        assert_eq!(backend.spawns(), vec!["a1", "a1"]);
    }

    /// TASK 070 — the in-band variant: the member dies on a 429 /
    /// `usage_limit_reached` STDOUT stream error (no `rate_limit_event` rode this
    /// run, so step 0's budget fold saw nothing). The health pass classifies the
    /// death and extends the timed hold to the stream error's concrete `resets_at`
    /// the SAME tick — still no page, still held to the boundary, then re-rolled.
    #[test]
    fn a_429_stream_error_death_is_held_until_the_streams_resets_at() {
        let (mut loop_, d, backend, probe) = make(
            vec![member("a1", "qa")],
            vec![q("qa", &[("p1", "queued")])],
            Policy::default(),
        );

        loop_.tick(0);
        assert_eq!(backend.spawns(), vec!["a1"]);

        backend.set_stream_error(
            "a1",
            StreamError {
                kind: StreamErrorKind::RateLimit,
                text: "You've hit your session limit · resets 4:40pm".to_string(),
                resets_at: Some(2000),
            },
        );
        backend.set_health("a1", AgentHealth::Exited { code: 1 });
        let r = loop_.tick(10);
        assert!(r.crashes.is_empty(), "a 429 death raises NO AgentCrashed");
        assert_eq!(probe.gui_alerts(), 0);
        assert_eq!(
            r.waiting_for_rate_limit_reset,
            Some(2000),
            "the hold extends to the stream error's resets_at this same tick",
        );
        assert_eq!(
            d.member_lifecycle("a1"),
            Some(MemberLifecycle::RateLimitedHeld),
        );

        // Held until the stream's boundary, then re-rolled.
        assert_eq!(loop_.tick(1999).waiting_for_rate_limit_reset, Some(2000));
        assert_eq!(
            backend.spawn_count(),
            1,
            "no re-spawn while the hold stands"
        );
        assert!(
            loop_
                .tick(2000)
                .rerolls
                .iter()
                .any(|o| matches!(o, RerollOutcome::Rerolled { agent } if agent == "a1")),
        );
        assert_eq!(backend.spawns(), vec!["a1", "a1"]);
    }

    /// TASK 070 — a GENUINE crash (no rate-limit signal) still pages, and its body
    /// carries the member's last STDOUT stream error when there is one — the
    /// in-band reason stderr-only enrichment is blind to — and never the bare
    /// `systemd-run` banner (which is all the stderr ring held).
    #[test]
    fn a_genuine_crash_carries_the_stdout_error_and_never_the_bare_banner() {
        let (mut loop_, _d, backend, probe) = make(
            vec![member("a1", "qa")],
            vec![q("qa", &[("p1", "queued")])],
            Policy::default(),
        );
        loop_.tick(0);

        backend.set_health("a1", AgentHealth::Exited { code: 1 });
        backend.set_stderr(
            "a1",
            &["Running as unit: growlight-agent-a1-0.scope; invocation ID: deadbeef"],
        );
        backend.set_stream_error(
            "a1",
            StreamError {
                kind: StreamErrorKind::Other,
                text: "API error: Connection reset".to_string(),
                resets_at: None,
            },
        );
        let r = loop_.tick(10);
        assert_eq!(r.crashes.len(), 1, "a genuine crash still pages");
        match &r.crashes[0] {
            NotifyEvent::AgentCrashed {
                agent,
                stderr_tail,
                stdout_error,
            } => {
                assert_eq!(agent, "a1");
                assert_eq!(
                    stdout_error.as_deref(),
                    Some("API error: Connection reset"),
                    "the alert carries the last stdout stream error",
                );
                assert!(
                    stderr_tail.is_empty(),
                    "the systemd-run banner is filtered, never carried: {stderr_tail:?}",
                );
            }
            other => panic!("expected AgentCrashed, got {other:?}"),
        }

        // Dispatched: exactly one alert, body = the real reason, never the banner.
        assert_eq!(probe.gui_alerts(), 1);
        let lines = probe.log_lines();
        assert_eq!(lines.len(), 1);
        assert!(
            lines[0].contains("API error: Connection reset"),
            "the body names the stdout reason: {:?}",
            lines,
        );
        assert!(
            !lines[0].contains("Running as unit"),
            "the alert never renders the bare systemd-run banner: {:?}",
            lines,
        );
    }

    /// TASK 070 — with ONLY the `systemd-run` banner on stderr and no stdout
    /// stream error, a genuine crash reads plainly (`agent \`a1\` crashed`): the
    /// banner is never the reason.
    #[test]
    fn a_crash_with_only_the_banner_reads_plain() {
        let (mut loop_, _d, backend, probe) = make(
            vec![member("a1", "qa")],
            vec![q("qa", &[("p1", "queued")])],
            Policy::default(),
        );
        loop_.tick(0);

        backend.set_health("a1", AgentHealth::Exited { code: 1 });
        backend.set_stderr(
            "a1",
            &["Running as unit: growlight-agent-a1-0.scope; invocation ID: deadbeef"],
        );
        let r = loop_.tick(10);
        assert_eq!(
            r.crashes,
            vec![NotifyEvent::agent_crashed("a1")],
            "the banner is filtered out entirely, leaving the plain crash",
        );
        assert_eq!(
            probe.log_lines(),
            vec!["growlightd alert: agent `a1` crashed".to_string()],
        );
    }

    /// TASK 044 — the 2026-07-11 incident shape, end to end at the tick level: a
    /// fleet-of-one member CRASHES mid-item (its scope dies; the exit stays
    /// latched non-zero in the health cell) while its item is still `active`.
    /// The loop must not go idle-silent: the crash pages once, the member is
    /// held through its ORIGINAL backoff, and a later tick RE-ROLLS it onto the
    /// SAME still-`active` item — no re-seed, no second claim (the baton
    /// carry-forward). Before the consumed-exit guard the latched exit re-ran
    /// the crash path every tick, pushing `not_before` past `now` forever: the
    /// re-roll was held on every tick and the fleet sat silent ~10h on a
    /// still-`active` item.
    #[test]
    fn a_crash_exit_re_rolls_the_still_active_item_on_a_later_tick() {
        let (mut loop_, _d, backend, claimer, _queues, probe) = make_claiming(
            vec![member("a1", "qa")],
            vec![q("qa", &[("p1", "queued")])],
            Policy::default(),
        );

        // Fresh start: seeded + claimed p1 (now `active`) + spawned.
        loop_.tick(0);
        assert_eq!(backend.spawns(), vec!["a1"]);
        assert_eq!(claimer.claims(), vec![("qa".to_string(), "p1".to_string())]);

        // ~31s in, the member's scope dies: a genuine crash (online, no network
        // signature). The exit LATCHES in the health cell — this test never
        // resets it by hand, matching production (only a re-spawn resets it).
        backend.set_health("a1", AgentHealth::Exited { code: 1 });
        let r = loop_.tick(31);
        assert_eq!(r.crashes.len(), 1, "the crash pages the human");

        // The next tick re-observes the SAME latched exit: no new crash, and the
        // hold still shows the ORIGINAL backoff (base 2 → 33) — pre-fix this
        // re-ran the crash path and pushed the hold to 36, then 40, forever.
        let r2 = loop_.tick(32);
        assert!(
            r2.crashes.is_empty(),
            "a re-observed exit is not a new crash"
        );
        assert_eq!(
            r2.rerolls,
            vec![RerollOutcome::HeldForBackoff {
                agent: "a1".into(),
                not_before: 33
            }],
            "held through the original backoff — the re-observation pushed nothing",
        );

        // The backoff elapses → the loop re-rolls the member onto its
        // still-`active` item: a re-spawn, no second claim, no re-seed.
        let r3 = loop_.tick(33);
        assert_eq!(
            r3.rerolls,
            vec![RerollOutcome::Rerolled { agent: "a1".into() }]
        );
        assert_eq!(
            backend.spawns(),
            vec!["a1", "a1"],
            "re-rolled onto the same part"
        );
        assert_eq!(
            claimer.claims().len(),
            1,
            "the standing claim is reused, not re-claimed"
        );
        assert_eq!(
            backend.seeds().len(),
            1,
            "a re-roll never re-seeds (carry-forward)"
        );
        assert_eq!(
            probe.gui_alerts(),
            1,
            "exactly one page across the whole episode"
        );
    }

    /// Review 042 G74-5: the loop re-asserts each live legacy member's claim —
    /// on the heartbeat (first beat on the tick that claims, then every
    /// [`CLAIM_REASSERT_SECS`]) and after every re-roll — so a keeperd cycle that
    /// empties the holder map never leaves the member's handoff refused for long.
    #[test]
    fn the_loop_re_asserts_a_live_members_claim_on_a_beat_and_after_a_re_roll() {
        let (mut loop_, _d, backend, claimer, _queues, _probe) = make_claiming(
            vec![member("a1", "qa")],
            vec![q("qa", &[("p1", "queued")])],
            Policy::default(),
        );
        let beat = ("qa".to_string(), "p1".to_string(), "a1".to_string());

        loop_.tick(0);
        assert_eq!(
            claimer.reasserts(),
            vec![beat.clone()],
            "the first beat, on the claiming tick"
        );
        loop_.tick(10);
        assert_eq!(claimer.reasserts().len(), 1, "no beat inside the interval");
        loop_.tick(CLAIM_REASSERT_SECS);
        assert_eq!(claimer.reasserts().len(), 2, "the next beat");

        // A crash, its backoff, then the re-roll onto the same claim: the
        // re-roll re-asserts at once, between beats.
        backend.set_health("a1", AgentHealth::Exited { code: 1 });
        loop_.tick(31);
        loop_.tick(32);
        let r = loop_.tick(33);
        assert_eq!(
            r.rerolls,
            vec![RerollOutcome::Rerolled { agent: "a1".into() }]
        );
        assert_eq!(
            claimer.reasserts(),
            vec![beat.clone(), beat.clone(), beat],
            "the re-roll's"
        );
        assert_eq!(
            claimer.claims().len(),
            1,
            "a re-assert is not a fresh claim"
        );
    }

    /// TASK 044 — a boundary stop posted while a member is DOWN (crashed,
    /// awaiting its re-roll) is honored at that down-boundary: down IS between
    /// sessions, so the member retires without being re-spawned just to stop at
    /// its next exit.
    #[test]
    fn a_stop_posted_while_a_member_is_down_retires_it_without_a_re_spawn() {
        let (mut loop_, d, backend, _probe) = make(
            vec![member("a1", "qa")],
            vec![q("qa", &[("p1", "queued")])],
            Policy::default(),
        );
        loop_.tick(0);
        backend.set_health("a1", AgentHealth::Exited { code: 1 });
        loop_.tick(1); // the crash is consumed; the backoff is armed for t=3

        // The human posts a boundary stop while the member is down.
        d.inner
            .lock()
            .unwrap()
            .control
            .request_stop("a1", StopLevel::AfterSlice);
        let r = loop_.tick(2);
        assert_eq!(
            r.retired,
            vec!["a1".to_string()],
            "retired at the down-boundary"
        );

        // Never re-spawned — not even well past every backoff.
        let r2 = loop_.tick(100);
        assert!(
            r2.rerolls.is_empty() && r2.started.is_empty(),
            "stopped for good"
        );
        assert_eq!(backend.spawn_count(), 1, "no re-spawn after the stop");
    }

    /// THE SPIN FIX end-to-end ([[decision-growlight-fleet-loop-spin]]): a member
    /// that exits clean with a `QUEUE_EMPTY` baton is retired to idle and NOT
    /// re-rolled — no fresh `claude -p` against a drained queue — and the daemon
    /// stays resident, re-starting a member only when new queued work appears.
    #[test]
    fn a_queue_empty_baton_retires_to_idle_then_re_starts_on_new_work() {
        let (mut loop_, _d, backend, _claimer, queues, _probe) = make_claiming(
            vec![member("a1", "qa")],
            vec![q("qa", &[("p1", "queued")])],
            Policy::default(),
        );

        // Tick 0 starts a1 on p1 (claiming it `active`).
        loop_.tick(0);
        assert_eq!(backend.spawns(), vec!["a1"]);

        // a1 finished its item and reported QUEUE_EMPTY: the queue is drained
        // (p1 `done`) and the member exits clean with that terminal baton.
        queues.set(vec![q("qa", &[("p1", "done")])]);
        backend.set_health("a1", AgentHealth::Exited { code: 0 });
        backend.set_baton("a1", "QUEUE_EMPTY");

        let r = loop_.tick(1);
        assert_eq!(
            r.retired,
            vec!["a1".to_string()],
            "the member retired to idle"
        );
        assert!(
            r.rerolls.is_empty(),
            "a QUEUE_EMPTY member is NOT re-rolled — the inverse of the old spin",
        );
        assert!(r.started.is_empty(), "nothing to start on a drained queue");
        assert_eq!(
            backend.spawn_count(),
            1,
            "NO fresh claude -p on the drained queue"
        );

        // The daemon stays resident and idle — a tick on the still-drained queue
        // spawns nothing (zero agents running, no burn).
        let r2 = loop_.tick(2);
        assert!(
            r2.rerolls.is_empty() && r2.started.is_empty(),
            "idle: zero agents"
        );
        assert_eq!(backend.spawn_count(), 1, "still no spin while idle");

        // New queued work appears → the loop re-starts a member.
        queues.set(vec![q("qa", &[("p2", "queued")])]);
        let r3 = loop_.tick(3);
        assert_eq!(r3.started.len(), 1, "new queued work re-starts a member");
        assert_eq!(
            backend.spawns(),
            vec!["a1", "a1"],
            "a1 re-started on the new part"
        );
    }

    /// SLICE 003 — the headline: a `STUCK` / `BLOCKED_ON_HUMAN` member is RELEASED
    /// to idle (not sticky-parked on its slot), its current part is **item-parked**
    /// (`blocked` in keeperd), the human is alerted on the ITEM, and the freed member
    /// **pivots** the same tick onto a different queue's work (pivot-on-block).
    #[test]
    fn a_stuck_member_is_released_item_parked_and_pivots() {
        let (mut loop_, _d, backend, _claimer, parker, queues, probe) = make_full(
            vec![member("a1", "qa")],
            vec![
                q("qa", &[("p1", "queued")]), // a1's pinned work
                q("qb", &[("o1", "queued")]), // the pivot target
            ],
            Policy::default(),
        );

        loop_.tick(0); // a1 starts on its pinned qa/p1 (claimed active)
        assert_eq!(backend.spawn_count(), 1);

        // a1 exits clean but wrote a STUCK baton → release + item-park p1 + pivot.
        backend.set_health("a1", AgentHealth::Exited { code: 0 });
        backend.set_baton("a1", "STUCK");

        let r = loop_.tick(1);

        // The part is item-parked — both in keeperd (the write seam) and surfaced.
        assert_eq!(
            parker.parks(),
            vec![("qa".into(), "p1".into())],
            "the member's current part is marked blocked in keeperd",
        );
        assert_eq!(
            r.blocked,
            vec![Assignment {
                agent: "a1".into(),
                queue: "qa".into(),
                part: "p1".into()
            }],
            "the release-on-block is reported with its item",
        );
        assert_eq!(
            r.parked,
            vec![("qa".into(), "p1".into())],
            "the item-parked head is surfaced for the §9 alert this tick",
        );
        assert_eq!(
            probe.gui_alerts(),
            1,
            "the human is alerted on the item, once"
        );
        assert!(r.crashes.is_empty(), "a human-block is not a crash");

        // The freed member pivots onto the other queue's work the same tick.
        assert_eq!(
            r.started,
            vec![Assignment {
                agent: "a1".into(),
                queue: "qb".into(),
                part: "o1".into()
            }],
            "the released member pivots past its blocked part to qb (pivot-on-block)",
        );
        assert!(
            r.rerolls.is_empty(),
            "a released member re-starts, it is not re-rolled"
        );
        assert_eq!(backend.spawn_count(), 2, "the pivot is a fresh spawn");

        // keeperd now holds p1 `blocked` (committed by the parker) — so a later
        // snapshot keeps pivoting past it until a human clears it (slice 004).
        assert_eq!(
            classify_queue(queues.snapshot.lock().unwrap().queue("qa").unwrap()),
            QueueState::Blocked("p1".into()),
        );
    }

    /// SPIN GUARD (task 038) end-to-end: a member that keeps clean-exiting
    /// `IN_PROGRESS` with an UNCHANGED `# NEXT ACTION` is caught by the supervisor's
    /// spin guard on the `STALL_LIMIT`-th re-roll and flows through the SAME release
    /// path as an agent-written STUCK — its part is item-parked (`blocked`), the human
    /// is alerted on the item, and the freed member pivots past it — instead of being
    /// re-rolled forever against the shared budget. The FIRST repeat still re-rolls
    /// (it might be progress); only the REPEAT is a stall.
    #[test]
    fn a_spinning_member_is_caught_item_parked_and_pivots() {
        let (mut loop_, _d, backend, _claimer, parker, queues, probe) = make_full(
            vec![member("a1", "qa")],
            vec![
                q("qa", &[("p1", "queued")]), // a1's pinned work — the one it spins on
                q("qb", &[("o1", "queued")]), // the pivot target
            ],
            Policy::default(),
        );

        loop_.tick(0); // a1 starts on qa/p1
        assert_eq!(backend.spawn_count(), 1);

        // a1 clean-exits on a continue status with a FIXED NEXT ACTION (a compile it
        // can't fix) — the wedged-member signature.
        backend.set_health("a1", AgentHealth::Exited { code: 0 });
        backend.set_baton("a1", "IN_PROGRESS");
        backend.set_baton_next_action("a1", "compile it (can't fix)");

        // First such exit: the streak only ARMS (1) — a1 re-rolls, not parked.
        let r1 = loop_.tick(1);
        assert!(r1.blocked.is_empty(), "the first repeat is not yet a stall");
        assert_eq!(
            probe.gui_alerts(),
            0,
            "no alert on the first continue re-roll"
        );
        assert_eq!(
            backend.spawn_count(),
            2,
            "a1 re-rolled on the continue status"
        );

        // Second IDENTICAL exit (health + baton unchanged): no progress → the guard
        // trips (STALL_LIMIT = 2) and releases a1 exactly like an agent-written STUCK.
        let r2 = loop_.tick(2);
        assert_eq!(
            parker.parks(),
            vec![("qa".into(), "p1".into())],
            "the spun-out member's part is marked blocked in keeperd",
        );
        assert_eq!(
            r2.blocked,
            vec![Assignment {
                agent: "a1".into(),
                queue: "qa".into(),
                part: "p1".into()
            }],
            "the spin-guard release is reported with its item",
        );
        assert_eq!(
            probe.gui_alerts(),
            1,
            "the human is alerted on the spun item, once"
        );
        assert!(r2.crashes.is_empty(), "a spin-guard park is not a crash");
        // The freed member pivots onto qb the same tick — NOT re-rolled onto the stall.
        assert_eq!(
            r2.started,
            vec![Assignment {
                agent: "a1".into(),
                queue: "qb".into(),
                part: "o1".into()
            }],
            "the released member pivots past its stalled part (pivot-on-block)",
        );
        assert!(
            r2.rerolls.is_empty(),
            "a released member re-starts, it is not re-rolled"
        );
        assert_eq!(
            backend.spawn_count(),
            3,
            "the pivot is a fresh spawn, not a re-roll of the stall"
        );

        // keeperd now holds p1 `blocked` — later snapshots keep pivoting past it.
        assert_eq!(
            classify_queue(queues.snapshot.lock().unwrap().queue("qa").unwrap()),
            QueueState::Blocked("p1".into()),
        );
    }

    /// A scripted [`RepoProbe`] (task 069): every read answers the current state
    /// and is recorded with the `(queue, part)` it asked for. A v2 read
    /// resolves through the real [`v2_repo::local_repo`] (home `/home/t`, user
    /// `t`) and is recorded with the path it probed (slot 3).
    #[derive(Debug, Default)]
    struct ScriptedRepo(
        Mutex<Option<RepoState>>,
        Mutex<Vec<(String, String)>>,
        Mutex<Option<std::path::PathBuf>>,
        Mutex<Vec<std::path::PathBuf>>,
    );
    impl ScriptedRepo {
        fn set(&self, head: &str, dirty: usize, fingerprint: u64) {
            *self.0.lock().unwrap() = Some(RepoState {
                head: Some(head.into()),
                dirty,
                newest_dirty_mtime: None,
                fingerprint,
            });
        }
        /// Set a repo state with a concrete newest-dirty mtime (task 064).
        fn set_dirty(
            &self,
            head: &str,
            dirty: usize,
            fingerprint: u64,
            mtime: std::time::SystemTime,
        ) {
            *self.0.lock().unwrap() = Some(RepoState {
                head: Some(head.into()),
                dirty,
                newest_dirty_mtime: Some(mtime),
                fingerprint,
            });
        }
        /// Script the resolved repo path (task 064 — the guard names it).
        fn set_path(&self, path: &str) {
            *self.2.lock().unwrap() = Some(path.into());
        }
        fn reads(&self) -> Vec<(String, String)> {
            self.1.lock().unwrap().clone()
        }
        fn v2_reads(&self) -> Vec<std::path::PathBuf> {
            self.3.lock().unwrap().clone()
        }
    }
    impl RepoProbe for Arc<ScriptedRepo> {
        fn repo_state(&self, queue: &str, part: &str) -> Option<(std::path::PathBuf, RepoState)> {
            self.1.lock().unwrap().push((queue.into(), part.into()));
            let path = self
                .2
                .lock()
                .unwrap()
                .clone()
                .unwrap_or_else(|| "/scripted-repo".into());
            self.0.lock().unwrap().clone().map(|state| (path, state))
        }
        fn v2_repo(&self, project: &scheduler_v2::ProjectView) -> Option<std::path::PathBuf> {
            v2_repo::local_repo(project, Some(std::path::Path::new("/home/t")), Some("t"))
        }
        fn probe_repo(&self, repo: &std::path::Path) -> Option<RepoState> {
            self.3.lock().unwrap().push(repo.to_path_buf());
            self.0.lock().unwrap().clone()
        }
    }

    /// TASK 064 — the boot-time dirty-tree guard: at a fresh start, a repo that
    /// is dirty AND newer than the member's baton handoff is surfaced (a warning
    /// appended to the baton naming the repo + dirty-path count) BEFORE the spawn.
    /// A clean tree surfaces nothing, and a baton with no readable mtime keeps the
    /// guard inert (it can't prove "newer"). Read-only: nothing is reverted/staged/
    /// committed — the only observable effect is the recorded warn.
    #[test]
    fn boot_surfaces_a_dirty_tree_newer_than_the_baton() {
        let past = std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_000);
        let future = past + std::time::Duration::from_secs(10);

        // A clean tree surfaces nothing, even with a baton mtime present.
        let (loop_, _d, backend, _c, _p, _q, _pr) = make_full(
            vec![member("a1", "psy")],
            vec![q("psy", &[("booking", "queued")])],
            Policy::default(),
        );
        let repo = Arc::new(ScriptedRepo::default());
        let mut loop_ = loop_.with_repo_probe(Box::new(Arc::clone(&repo)));
        backend.set_baton_mtime("a1", past);
        repo.set("h1", 0, 0);
        loop_.tick(0);
        assert!(
            backend.warns().is_empty(),
            "a clean tree produces no warning"
        );

        // No baton mtime -> the guard is inert (it cannot prove "newer").
        let (loop_, _d, backend, _c, _p, _q, _pr) = make_full(
            vec![member("a1", "psy")],
            vec![q("psy", &[("booking", "queued")])],
            Policy::default(),
        );
        let repo = Arc::new(ScriptedRepo::default());
        let mut loop_ = loop_.with_repo_probe(Box::new(Arc::clone(&repo)));
        repo.set_dirty("h1", 3, 7, future);
        loop_.tick(0);
        assert!(
            backend.warns().is_empty(),
            "no baton mtime reads as no signal"
        );

        // Dirt NEWER than the baton handoff: the guard fires and warns, naming the
        // repo and the dirty-path count.
        let (loop_, _d, backend, _c, _p, _q, _pr) = make_full(
            vec![member("a1", "psy")],
            vec![q("psy", &[("booking", "queued")])],
            Policy::default(),
        );
        let repo = Arc::new(ScriptedRepo::default());
        let mut loop_ = loop_.with_repo_probe(Box::new(Arc::clone(&repo)));
        backend.set_baton_mtime("a1", past);
        repo.set_dirty("h1", 3, 7, future);
        repo.set_path("/repo");
        loop_.tick(0);
        let warns = backend.warns();
        assert_eq!(warns.len(), 1, "{warns:?}");
        assert!(
            warns[0].1.contains("/repo has 3 uncommitted path(s)")
                && warns[0].1.contains("newer than the baton"),
            "the guard names the repo, the dirty-path count and the recency: {warns:?}",
        );
    }

    /// Review 043 G64-2: a fresh start whose seed wrote a NEW baton (the member
    /// last worked a different item, or never) has no handoff to compare against,
    /// so any dirt in the item's repo surfaces — the dirty tree its baton cannot
    /// know about. Before the fix the guard compared against the just-written
    /// seed's "now" and could never fire.
    #[test]
    fn a_fresh_baton_surfaces_any_dirt_in_the_items_repo() {
        let (loop_, _d, backend, _c, _p, _q, _pr) = make_full(
            vec![member("a1", "psy")],
            vec![q("psy", &[("booking", "queued")])],
            Policy::default(),
        );
        let repo = Arc::new(ScriptedRepo::default());
        let mut loop_ = loop_.with_repo_probe(Box::new(Arc::clone(&repo)));
        backend.set_seed_fresh(true);
        let long_ago = std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_000);
        repo.set_dirty("h1", 2, 7, long_ago);
        repo.set_path("/psy");
        loop_.tick(0);
        let warns = backend.warns();
        assert_eq!(
            warns.len(),
            1,
            "a fresh baton surfaces old dirt too: {warns:?}"
        );
        assert!(
            warns[0].1.contains("/psy has 2 uncommitted path(s)") && warns[0].1.contains("fresh")
        );
        assert_eq!(
            backend.events(),
            vec!["warn:a1", "spawn:a1"],
            "before the spawn"
        );
    }

    /// Review 043 G64-1: on a re-roll the guard runs in the supervisor's
    /// pre-spawn hook, so the warning is in the member's baton before the member
    /// boots — on the old post-spawn call it raced the SessionStart hook.
    #[test]
    fn a_re_roll_warns_before_it_spawns() {
        let (loop_, _d, backend, _c, _p, _q, _pr) = make_full(
            vec![member("a1", "psy")],
            vec![q("psy", &[("booking", "queued")])],
            Policy::default(),
        );
        let repo = Arc::new(ScriptedRepo::default());
        let mut loop_ = loop_.with_repo_probe(Box::new(Arc::clone(&repo)));
        let handoff = std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_000);
        backend.set_baton_mtime("a1", handoff);
        repo.set("h1", 0, 0);
        loop_.tick(0); // fresh start on a clean tree: nothing to surface
        assert_eq!(backend.events(), vec!["spawn:a1"]);

        // The session is cut off by the network (a transient exit → reconnect
        // re-roll, report 001's path), leaving work newer than its handoff.
        repo.set_dirty("h1", 4, 9, handoff + std::time::Duration::from_secs(60));
        backend.set_health("a1", AgentHealth::Exited { code: 1 });
        backend.set_stderr("a1", &["error: getaddrinfo ENOTFOUND api.anthropic.com"]);
        let mut rerolled = false;
        for now in 1..40 {
            if loop_
                .tick(now)
                .rerolls
                .contains(&RerollOutcome::Rerolled { agent: "a1".into() })
            {
                rerolled = true;
                break;
            }
        }
        assert!(rerolled, "the member re-rolls");
        assert_eq!(
            backend.events(),
            vec!["spawn:a1", "warn:a1", "spawn:a1"],
            "warned, then spawned"
        );
    }

    fn alert_lines(probe: &Probe) -> Vec<String> {
        probe
            .log_lines()
            .into_iter()
            .filter(|l| l.starts_with("growlightd alert:"))
            .collect()
    }

    /// TASK 069 — the psy `booking` replay (2026-10-16 18:59): a member hands off
    /// a NEXT ACTION, then works a whole session and ends it without a handoff.
    /// The tree is dirty with that session's work, so it re-rolls — the old guard
    /// parked it here as "blocked on a human decision". A session after that which
    /// moves nothing is a spin, and pages as one: its own text, with the dirty
    /// count, never a human decision.
    #[test]
    fn a_session_that_worked_without_a_handoff_is_not_parked() {
        let (loop_, _d, backend, _claimer, parker, _queues, probe) = make_full(
            vec![member("a1", "psy")],
            vec![q("psy", &[("booking", "queued")])],
            Policy::default(),
        );
        let repo = Arc::new(ScriptedRepo::default());
        let mut loop_ = loop_.with_repo_probe(Box::new(Arc::clone(&repo)));

        loop_.tick(0); // a1 starts on psy/booking
        assert!(repo.reads().is_empty(), "a start reads no repo");

        // Session 1 hands off X on a clean tree.
        repo.set("h1", 0, 0);
        backend.set_health("a1", AgentHealth::Exited { code: 0 });
        backend.set_baton("a1", "IN_PROGRESS");
        backend.set_baton_next_action("a1", "wire the booking form");
        let r1 = loop_.tick(1);
        assert!(r1.blocked.is_empty());
        assert_eq!(
            repo.reads(),
            vec![("psy".into(), "booking".into())],
            "one read, for its part"
        );

        // Session 2 works and ends with no handoff: same NEXT ACTION, 5 files dirty.
        repo.set("h1", 5, 42);
        let r2 = loop_.tick(2);
        assert!(
            r2.blocked.is_empty(),
            "the repo moved — progress, not a spin"
        );
        assert!(parker.parks().is_empty(), "booking is not parked");
        assert_eq!(probe.gui_alerts(), 0, "nothing pages");
        assert_eq!(backend.spawn_count(), 3, "a1 re-rolled onto booking");

        // Session 3 moves nothing: now it is a spin.
        let r3 = loop_.tick(3);
        assert_eq!(
            r3.blocked,
            vec![Assignment {
                agent: "a1".into(),
                queue: "psy".into(),
                part: "booking".into()
            }],
        );
        assert_eq!(probe.gui_alerts(), 1, "the spin park pages once");
        assert_eq!(
            alert_lines(&probe),
            vec![
                "growlightd alert: `booking` stuck (spin guard): 2 sessions ended with no new \
                 handoff — repo dirty: 5 files"
                    .to_string()
            ],
        );
        assert_eq!(
            repo.reads().len(),
            3,
            "one repo read per session exit, none per tick"
        );

        // While it stands, the tick-by-tick parked set never re-pages it.
        loop_.tick(4);
        assert_eq!(probe.gui_alerts(), 0);
    }

    /// TASK 069 — a spin park's record lasts only while the part stays parked:
    /// once the human un-blocks it, a later member-declared `BLOCKED_ON_HUMAN` on
    /// the same part reads as the human decision it is.
    #[test]
    fn a_member_declared_block_after_a_spin_park_reads_as_a_human_decision() {
        let (mut loop_, _d, backend, _claimer, _parker, queues, probe) = make_full(
            vec![member("a1", "qa")],
            vec![q("qa", &[("p1", "queued")])],
            Policy::default(),
        );

        loop_.tick(0);
        backend.set_health("a1", AgentHealth::Exited { code: 0 });
        backend.set_baton("a1", "IN_PROGRESS");
        backend.set_baton_next_action("a1", "same");
        loop_.tick(1);
        loop_.tick(2); // no repo signal (NoRepoProbe): the plain streak trips
        assert_eq!(
            alert_lines(&probe),
            vec![
                "growlightd alert: `p1` stuck (spin guard): 2 sessions ended with no new \
                 handoff — repo unknown"
                    .to_string()
            ],
        );

        // The human re-queues p1; a1 re-claims it and declares a real block.
        queues.set(vec![q("qa", &[("p1", "queued")])]);
        loop_.tick(3);
        assert!(loop_.spin_parks.is_empty(), "the record left with the park");
        backend.set_health("a1", AgentHealth::Exited { code: 0 });
        backend.set_baton("a1", "BLOCKED_ON_HUMAN");
        loop_.tick(4);
        let lines = alert_lines(&probe);
        assert_eq!(
            lines.last().map(String::as_str),
            Some("growlightd alert: `p1` is blocked on a human decision"),
            "{lines:?}",
        );
    }

    /// TASK 047 (integration): a continue-status member whose re-roll is admission-
    /// HELD is re-observed with the SAME latched clean exit every tick — that stays a
    /// HOLD (part workable, no §9 alert), never a spin-guard mislabel-park. Pre-fix,
    /// two held ticks bumped the unchanged-NEXT-ACTION streak to `STALL_LIMIT` (= 2)
    /// and the loop parked the item `blocked` on a human + started the 30-min alert
    /// nag (the 2026-07-20 m5f double-park: `holding a (admission budget/rate)` → one
    /// second later `blocked on a human decision`). A live co-member keeps the shared
    /// budget exhausted so the hold spans several ticks; when it cools, the held
    /// member resumes on the next admission window — no park ever happened. The
    /// counterpart to `a_spinning_member_is_caught_item_parked_and_pivots`: a REAL
    /// spin still parks; a mere budget hold must not.
    #[test]
    fn an_admission_held_continue_member_holds_without_a_mislabel_park() {
        let policy = Policy {
            max_concurrent_agents: 2,
            ..Policy::default()
        };
        let (mut loop_, _d, backend, _claimer, parker, queues, probe) = make_full(
            vec![member("a1", "qa"), member("a2", "qb")],
            vec![
                q("qa", &[("p1", "queued")]), // a1's part — the one it "holds" on
                q("qb", &[("p2", "queued")]), // a2's part — a2 stays live, budget hot
            ],
            policy,
        );

        // Tick 0: both start (cap 2). a2's live reading will keep the pool exhausted.
        loop_.tick(0);
        assert_eq!(backend.spawn_count(), 2);
        backend.set_budget("a2", hot_budget());

        // a1 clean-exits on a continue status with a FIXED NEXT ACTION — the same
        // signature the spin guard trips on, but here it is merely budget-held.
        backend.set_health("a1", AgentHealth::Exited { code: 0 });
        backend.set_baton("a1", "IN_PROGRESS");
        backend.set_baton_next_action("a1", "compile it");

        // Several HELD ticks: a1's re-roll is refused on a2's hot budget, and each
        // re-observed latched exit is inert — never a park, never an alert, and its
        // part stays workable (`active`), so admission can resume it later.
        for t in 1..=4 {
            let r = loop_.tick(t);
            assert!(
                r.blocked.is_empty(),
                "a budget-held member is never item-parked (tick {t})"
            );
            assert!(
                parker.parks().is_empty(),
                "nothing is written `blocked` in keeperd (tick {t})"
            );
            assert_eq!(
                probe.gui_alerts(),
                0,
                "no blocked-on-human alert while merely held (tick {t})"
            );
            assert_eq!(
                classify_queue(queues.snapshot.lock().unwrap().queue("qa").unwrap()),
                QueueState::Active("p1".into()),
                "a1's part stays active/workable while held (tick {t})",
            );
        }
        assert_eq!(
            backend.spawn_count(),
            2,
            "no re-roll while the shared budget is exhausted"
        );

        // The co-member's window cools → admission recovers → a1 resumes on the next
        // window, with no park having ever happened.
        backend.set_budget("a2", BudgetUsage::new(20, 5)); // cool → admission re-admits
        let r = loop_.tick(5);
        assert_eq!(
            r.rerolls,
            vec![RerollOutcome::Rerolled { agent: "a1".into() }],
            "a1 resumes via the next admission window",
        );
        assert!(
            r.blocked.is_empty() && parker.parks().is_empty(),
            "resume parks nothing"
        );
        assert_eq!(
            probe.gui_alerts(),
            0,
            "resume is silent — the mislabel-park nag never fired"
        );
        assert_eq!(
            backend.spawn_count(),
            3,
            "a1 re-rolled: start a1 + start a2 + resume a1"
        );
    }

    /// Fail-soft: if the keeperd item-park WRITE can't be confirmed, the member is
    /// STILL released and STILL pivots this tick (the local snapshot mark drives the
    /// pivot + alert); only the cross-tick `blocked` commit is missing, so keeperd's
    /// part lingers `active` until the pinned member cycles back and re-blocks it.
    /// The slot is never stuck — that is the whole fix.
    #[test]
    fn a_failed_item_park_still_releases_and_pivots() {
        let (mut loop_, _d, backend, _claimer, parker, queues, probe) = make_full(
            vec![member("a1", "qa")],
            vec![q("qa", &[("p1", "queued")]), q("qb", &[("o1", "queued")])],
            Policy::default(),
        );

        loop_.tick(0); // a1 starts on qa/p1
        parker.set_fail(true); // keeperd refuses / is unreachable for the block write

        backend.set_health("a1", AgentHealth::Exited { code: 0 });
        backend.set_baton("a1", "BLOCKED_ON_HUMAN");

        let r = loop_.tick(1);
        assert_eq!(
            parker.parks(),
            vec![("qa".into(), "p1".into())],
            "the write was attempted"
        );
        assert_eq!(
            probe.gui_alerts(),
            1,
            "the human is still alerted this tick"
        );
        assert_eq!(
            r.started,
            vec![Assignment {
                agent: "a1".into(),
                queue: "qb".into(),
                part: "o1".into()
            }],
            "the member still pivots locally even though the block write failed",
        );
        // keeperd's qa/p1 was NOT committed blocked (the write failed) — it lingers
        // `active`, to be re-blocked when the member next resolves to it. No sticky slot.
        assert_eq!(
            classify_queue(queues.snapshot.lock().unwrap().queue("qa").unwrap()),
            QueueState::Active("p1".into()),
            "the uncommitted block left the part active in keeperd (fail-soft)",
        );
    }

    /// `pause` is the admission gate: a paused fleet starts nothing and re-rolls
    /// nothing; resuming releases both. Parked queues are still surfaced.
    #[test]
    fn pause_gates_starts_and_re_rolls_resume_releases_them() {
        let (mut loop_, d, backend, _probe) = make(
            vec![member("a1", "qa")],
            vec![
                q("qa", &[("p1", "queued")]),
                q("parked", &[("b1", "blocked")]),
            ],
            Policy::default(),
        );

        // Start a1, then crash it so a re-roll is pending.
        loop_.tick(0);
        backend.set_health("a1", AgentHealth::Exited { code: 1 });
        loop_.tick(0); // crash → held for backoff (not_before 2)
        assert_eq!(backend.spawn_count(), 1);

        // Pause; past the backoff window a re-roll would be due, but pause gates it.
        d.inner.lock().unwrap().control.pause();
        backend.set_health("a1", AgentHealth::Alive { last_active: 2 });
        let r = loop_.tick(2);
        assert!(r.paused, "the tick reports the paused gate");
        assert!(r.rerolls.is_empty(), "no re-roll while paused");
        assert!(r.started.is_empty(), "no new start while paused");
        assert_eq!(
            r.parked,
            vec![("parked".into(), "b1".into())],
            "parked queues are surfaced even while paused",
        );
        assert_eq!(backend.spawn_count(), 1, "paused: nothing spawned");

        // Resume → the held re-roll fires.
        d.inner.lock().unwrap().control.resume();
        let r2 = loop_.tick(3);
        assert!(!r2.paused);
        assert_eq!(
            r2.rerolls,
            vec![RerollOutcome::Rerolled { agent: "a1".into() }],
            "resume releases the re-roll",
        );
        assert_eq!(backend.spawns(), vec!["a1", "a1"]);
    }

    /// Slice-003 (a): `pause` gates EVERY spawn path. A member that FINISHES on a
    /// clean boundary (which would otherwise re-roll immediately) spawns nothing for
    /// as long as the fleet is paused — across repeated ticks — then resuming
    /// releases exactly one respawn. This is the smoke's "pause didn't stop the
    /// spawns" regression, in its sharpest form (a clean finish, not a crash).
    #[test]
    fn paused_a_finished_member_never_respawns_until_resume() {
        let (mut loop_, d, backend, _claimer, _queues, _probe) = make_claiming(
            vec![member("a1", "qa")],
            vec![q("qa", &[("p1", "queued"), ("p2", "queued")])],
            Policy::default(),
        );

        loop_.tick(0); // a1 starts on p1
        assert_eq!(backend.spawn_count(), 1);

        // Pause, THEN a1 finishes a slice on a continue boundary (it would re-roll).
        d.inner.lock().unwrap().control.pause();
        backend.set_health("a1", AgentHealth::Exited { code: 0 });
        backend.set_baton("a1", "IN_PROGRESS");

        // Many ticks while paused → not a single respawn (every spawn path gated).
        for now in 1..=5 {
            let r = loop_.tick(now);
            assert!(r.paused, "tick {now} reports the paused gate");
            assert!(
                r.rerolls.is_empty() && r.started.is_empty(),
                "tick {now}: paused fleet (re-)spawns nothing",
            );
        }
        assert_eq!(
            backend.spawn_count(),
            1,
            "paused: zero spawns across 5 ticks"
        );

        // Resume → the held re-roll finally fires (exactly once).
        d.inner.lock().unwrap().control.resume();
        let r = loop_.tick(6);
        assert_eq!(
            r.rerolls,
            vec![RerollOutcome::Rerolled { agent: "a1".into() }]
        );
        assert_eq!(
            backend.spawn_count(),
            2,
            "resume releases exactly one respawn"
        );
    }

    /// Slice-003 (c): atomic `max_agents` at the loop level. With cap 1, while one
    /// member is down inside its crash backoff (it still OWNS its slot), a second
    /// member's fresh start stays QUEUED — concurrency never transiently exceeds the
    /// cap, even though no child is live at the instant the start is considered.
    /// (With the old live-child gate the start was admitted into the momentarily
    /// empty slot, then the backing-off member re-rolled → TWO concurrent vs cap 1.)
    #[test]
    fn concurrency_never_exceeds_the_cap_while_a_member_backs_off() {
        let policy = Policy {
            max_concurrent_agents: 1,
            ..Policy::default()
        };
        let (mut loop_, _d, backend, _claimer, _queues, _probe) = make_claiming(
            vec![member("a1", "qa"), member("a2", "qb")],
            vec![q("qa", &[("p1", "queued")]), q("qb", &[("p2", "queued")])],
            policy,
        );

        // Tick 0: only a1 starts (cap 1); a2 is held behind the cap.
        let r0 = loop_.tick(0);
        assert_eq!(r0.started.len(), 1, "one start under cap 1");
        assert_eq!(backend.spawns(), vec!["a1"]);

        // a1 crashes → down, registered, inside its backoff window.
        backend.set_health("a1", AgentHealth::Exited { code: 1 });
        let r1 = loop_.tick(1);
        assert!(
            matches!(
                r1.rerolls.as_slice(),
                [RerollOutcome::HeldForBackoff { .. }]
            ),
            "a1 is down, held inside its backoff: {:?}",
            r1.rerolls,
        );
        // a2 must STILL be queued — the down member's slot is reserved, not stolen.
        assert!(
            r1.started.is_empty(),
            "a fresh start cannot fill the slot a backing-off member still owns",
        );
        assert!(
            r1.held_starts
                .iter()
                .any(|h| h.agent == "a2" && matches!(h.outcome, StartOutcome::Queued { .. })),
            "a2 stays queued behind the committed cap: {:?}",
            r1.held_starts,
        );
        assert_eq!(
            backend.spawn_count(),
            1,
            "never two concurrent against cap 1"
        );
    }

    /// Slice-003 (2): the re-roll's queue-gate at the loop level. A member that
    /// exits on a CONTINUE status but whose queue has since DRAINED is held
    /// (`HeldNoWork`), not respawned into an empty queue — the belt-and-suspenders
    /// to slice 001's `QUEUE_EMPTY` retire. When queued work reappears it re-rolls.
    #[test]
    fn a_continue_exit_into_a_drained_queue_is_held_not_re_rolled() {
        let (mut loop_, _d, backend, _claimer, queues, _probe) = make_claiming(
            vec![member("a1", "qa")],
            vec![q("qa", &[("p1", "queued")])],
            Policy::default(),
        );

        loop_.tick(0); // a1 starts on p1
        assert_eq!(backend.spawn_count(), 1);

        // a1 exits on a CONTINUE status, but its queue drained in the meantime
        // (the item finished `done`, nothing else queued).
        queues.set(vec![q("qa", &[("p1", "done")])]);
        backend.set_health("a1", AgentHealth::Exited { code: 0 });
        backend.set_baton("a1", "IN_PROGRESS");

        let r = loop_.tick(1);
        assert_eq!(
            r.rerolls,
            vec![RerollOutcome::HeldNoWork { agent: "a1".into() }],
            "a continue-status exit into a drained queue is held, not respawned",
        );
        assert_eq!(
            backend.spawn_count(),
            1,
            "no fresh claude -p into an empty queue"
        );

        // New queued work appears → it re-rolls.
        queues.set(vec![q("qa", &[("p2", "queued")])]);
        let r2 = loop_.tick(2);
        assert_eq!(
            r2.rerolls,
            vec![RerollOutcome::Rerolled { agent: "a1".into() }]
        );
        assert_eq!(
            backend.spawn_count(),
            2,
            "work reappears → the member re-rolls"
        );
    }

    /// Task-033 regression (the 2026-07-06 stall): a fleet-of-one UNPINNED member
    /// exits clean on a CONTINUE status (`IN_PROGRESS` — same part carries
    /// forward, the member exits for the orchestrator) while its own part is the
    /// queue's `active` head — its own claim. Fallback `pick` deliberately skips
    /// `active` heads (anti-starvation for OTHER agents), so without the
    /// own-assignment check the queue-gate reads "no work" and holds the member
    /// `HeldNoWork` every tick forever: the item stays `active`, `agents (none)`,
    /// the fleet is not self-sustaining. The member must re-roll onto its own
    /// in-progress part instead.
    #[test]
    fn an_unpinned_member_resumes_its_own_active_part_after_a_continue_exit() {
        let (mut loop_, _d, backend, _claimer, _queues, _probe) = make_claiming(
            vec![FleetMember::unpinned(spec("a1"))],
            vec![q("qa", &[("p1", "queued")])],
            Policy::default(),
        );

        loop_.tick(0); // a1 claims p1 (`active` in the shared snapshot) and starts
        assert_eq!(backend.spawn_count(), 1);

        // a1 exits clean mid-item; p1 is still `active` (its own claim), nothing
        // else queued anywhere.
        backend.set_health("a1", AgentHealth::Exited { code: 0 });
        backend.set_baton("a1", "IN_PROGRESS");

        let r = loop_.tick(1);
        assert_eq!(
            r.rerolls,
            vec![RerollOutcome::Rerolled { agent: "a1".into() }],
            "the member re-rolls onto its own in-progress part, not HeldNoWork",
        );
        assert_eq!(backend.spawn_count(), 2, "the fleet keeps driving the item");

        // And it keeps sustaining across further iterations on the same part.
        backend.set_health("a1", AgentHealth::Exited { code: 0 });
        let r2 = loop_.tick(2);
        assert_eq!(
            r2.rerolls,
            vec![RerollOutcome::Rerolled { agent: "a1".into() }],
            "iteration after iteration, no manual nudge",
        );
        assert_eq!(backend.spawn_count(), 3);
    }

    /// The pinned flavour of the same hole: a member pinned to a DRAINED queue
    /// whose fallback pick landed it in ANOTHER queue — its pin yields nothing and
    /// fallback skips its own now-`active` part, so only the recorded assignment
    /// makes it workable again after a continue exit.
    #[test]
    fn a_pinned_member_resumes_its_own_fallback_part_after_a_continue_exit() {
        let (mut loop_, _d, backend, _claimer, _queues, _probe) = make_claiming(
            vec![member("a1", "qa")],
            vec![q("qa", &[]), q("qb", &[("p1", "queued")])],
            Policy::default(),
        );

        loop_.tick(0); // pin qa is empty → fallback claims qb/p1
        assert_eq!(backend.spawn_count(), 1);

        backend.set_health("a1", AgentHealth::Exited { code: 0 });
        backend.set_baton("a1", "IN_PROGRESS");

        let r = loop_.tick(1);
        assert_eq!(
            r.rerolls,
            vec![RerollOutcome::Rerolled { agent: "a1".into() }],
            "the fallback part it holds is its own workable work",
        );
        assert_eq!(backend.spawn_count(), 2);
    }

    /// Task-033 diagnosability: one-shot lifecycle events narrate every
    /// occurrence, while a HELD state (re-observed every ~1s tick by design) logs
    /// only on its ENTRY edge and re-arms after it clears — a stalled fleet writes
    /// one journal line, not one per second.
    #[test]
    fn tick_logger_narrates_one_shots_and_dedups_held_states() {
        let mut logger = TickLogger::default();

        let started = TickReport {
            started: vec![Assignment {
                agent: "a".into(),
                queue: "default".into(),
                part: "020".into(),
            }],
            ..TickReport::default()
        };
        assert_eq!(
            logger.lines(&started),
            vec!["fleet: started a on default/020".to_string()],
        );

        // A first spawn whose baton names no slice says so, beside its start.
        let first = Assignment {
            agent: "a".into(),
            queue: "default".into(),
            part: "020".into(),
        };
        let unattributed = TickReport {
            started: vec![first.clone()],
            unattributed: vec![first],
            ..TickReport::default()
        };
        let lines = logger.lines(&unattributed);
        assert_eq!(lines.len(), 2, "{lines:?}");
        assert!(
            lines[1].starts_with("telemetry: a's first session on default/020 is unattributed")
        );

        // The stall shape: held (no workable part) tick after tick → one line.
        let held = TickReport {
            rerolls: vec![RerollOutcome::HeldNoWork { agent: "a".into() }],
            ..TickReport::default()
        };
        assert_eq!(
            logger.lines(&held),
            vec!["fleet: holding a (no workable part)".to_string()],
            "the hold logs on entry",
        );
        assert!(
            logger.lines(&held).is_empty() && logger.lines(&held).is_empty(),
            "a persisting hold does not repeat",
        );

        // The hold clears (a re-roll fires) → narrated; a LATER hold re-logs.
        let rolled = TickReport {
            rerolls: vec![RerollOutcome::Rerolled { agent: "a".into() }],
            ..TickReport::default()
        };
        assert_eq!(
            logger.lines(&rolled),
            vec!["fleet: re-rolled a (fresh session, same part)".to_string()],
        );
        assert_eq!(
            logger.lines(&held),
            vec!["fleet: holding a (no workable part)".to_string()],
            "the edge re-arms once the hold clears",
        );
    }

    /// Task-033 diagnosability: exit dispositions and the connectivity hold edge
    /// narrate; crash-shaped events (dispatcher-alerted) are not duplicated.
    #[test]
    fn tick_logger_narrates_exits_and_connectivity_edges() {
        let mut logger = TickLogger::default();

        let boundary = TickReport {
            completed: vec!["a".into()],
            retired: vec!["b".into()],
            blocked: vec![Assignment {
                agent: "c".into(),
                queue: "default".into(),
                part: "021".into(),
            }],
            ..TickReport::default()
        };
        assert_eq!(
            logger.lines(&boundary),
            vec![
                "fleet: retired b to idle".to_string(),
                "fleet: a finished its part (item boundary; slot released)".to_string(),
                "fleet: c blocked on human — item-parked default/021".to_string(),
            ],
        );

        // Offline edge: enter once, silent while it persists, exit once.
        let offline = TickReport {
            waiting_for_connectivity: true,
            ..TickReport::default()
        };
        assert_eq!(
            logger.lines(&offline),
            vec!["fleet: offline — holding spawns until the link returns".to_string()],
        );
        assert!(
            logger.lines(&offline).is_empty(),
            "no per-tick offline spam"
        );
        assert_eq!(
            logger.lines(&TickReport::default()),
            vec!["fleet: connectivity hold cleared — spawns resume".to_string()],
        );

        // A re-roll spawn failure rides the §9 dispatcher alert — no line here.
        let failed = TickReport {
            rerolls: vec![RerollOutcome::SpawnFailed {
                agent: "a".into(),
                error: "boom".into(),
            }],
            ..TickReport::default()
        };
        assert!(logger.lines(&failed).is_empty());
    }

    /// TASK 042 diagnosability: a fresh-start HOLD (no workable part / part already
    /// claimed) narrates on its entry edge and dedups like any other hold, and each
    /// EXIT narrates its observed baton status + disposition once — so a held
    /// fleet-of-one and a stale/misrouted baton are both visible in the journal
    /// where a silent stall used to be.
    #[test]
    fn tick_logger_narrates_a_human_only_skip() {
        let mut logger = TickLogger::default();
        let skipped = TickReport {
            skipped_for_human: vec![HeldPart {
                queue: "hoverview".into(),
                part: "hover-view-sticky".into(),
                reason: "human-only (> Fleet: no)".into(),
                waits_for: "the human",
            }],
            ..TickReport::default()
        };
        assert_eq!(
            logger.lines(&skipped),
            vec![
                "fleet: skipping hoverview/hover-view-sticky — human-only (> Fleet: no); \
                 left queued for the human"
                    .to_string(),
            ],
        );
    }

    #[test]
    fn tick_logger_narrates_a_scheduled_skip_as_waiting_for_its_time() {
        let mut logger = TickLogger::default();
        let hold = ClaimHold::NotYet("2026-10-31 02:00 -04:00".into());
        let skipped = TickReport {
            skipped_for_human: vec![HeldPart {
                queue: "remote-runner".into(),
                part: "084".into(),
                reason: hold.reason(),
                waits_for: hold.waits_for(),
            }],
            ..TickReport::default()
        };
        assert_eq!(
            logger.lines(&skipped),
            vec![
                "fleet: skipping remote-runner/084 — scheduled (> Not before: 2026-10-31 02:00 \
                 -04:00); left queued for its start time"
                    .to_string(),
            ],
        );
    }

    #[test]
    fn tick_logger_narrates_an_active_part_left_alone() {
        let mut logger = TickLogger::default();
        let foreign = TickReport {
            foreign_active: vec![("default".into(), "067".into())],
            ..TickReport::default()
        };
        assert_eq!(
            logger.lines(&foreign),
            vec![
                "fleet: leaving default/067 alone — active, but no fleet member holds it \
                 (a semi-auto session, a human claim, or a member that exited without \
                 marking it)"
                    .to_string(),
            ],
        );
    }

    #[test]
    fn tick_logger_narrates_held_fresh_and_exit_dispositions() {
        let mut logger = TickLogger::default();

        // A completed exit that could not be re-placed this tick (the next head is
        // not visible yet): the exit disposition AND the fresh-start hold both narrate.
        let held_and_exited = TickReport {
            completed: vec!["a".into()],
            exit_dispositions: vec![ExitDisposition {
                agent: "a".into(),
                baton_status: Some("ITEM_COMPLETE".into()),
                disposition: "completed (item boundary)",
                misrouted: None,
            }],
            held_fresh: vec![HeldFresh {
                agent: "a".into(),
                reason: "no workable part",
            }],
            ..TickReport::default()
        };
        assert_eq!(
            logger.lines(&held_and_exited),
            vec![
                "fleet: holding a (no workable part)".to_string(),
                "fleet: a exited — baton ITEM_COMPLETE -> completed (item boundary)".to_string(),
                "fleet: a finished its part (item boundary; slot released)".to_string(),
            ],
        );

        // The hold persists (still no head) AND the member is re-observed exited
        // (latched) — neither repeats: one line per second is the stall bug this fixes.
        let still_held = TickReport {
            exit_dispositions: vec![ExitDisposition {
                agent: "a".into(),
                baton_status: Some("ITEM_COMPLETE".into()),
                disposition: "unknown",
                misrouted: None,
            }],
            held_fresh: vec![HeldFresh {
                agent: "a".into(),
                reason: "no workable part",
            }],
            ..TickReport::default()
        };
        assert!(
            logger.lines(&still_held).is_empty(),
            "a persisting hold + a latched exit do not repeat",
        );

        // Both edges re-arm once the member starts (leaves the hold + exit states).
        let started = TickReport {
            started: vec![Assignment {
                agent: "a".into(),
                queue: "default".into(),
                part: "y".into(),
            }],
            ..TickReport::default()
        };
        assert_eq!(
            logger.lines(&started),
            vec!["fleet: started a on default/y".to_string()],
        );
        // A NEW exit re-logs (the edge re-armed).
        let re_exit = TickReport {
            exit_dispositions: vec![ExitDisposition {
                agent: "a".into(),
                baton_status: None,
                disposition: "rolling (continue status)",
                misrouted: None,
            }],
            ..TickReport::default()
        };
        assert_eq!(
            logger.lines(&re_exit),
            vec!["fleet: a exited — baton (none) -> rolling (continue status)".to_string()],
        );
    }

    /// TASK 042: a member that misrouted its terminal baton to the legacy
    /// single-agent path is re-read every tick while latched `Exited` (rate-limited /
    /// reconnecting). The misroute diagnostic rides the exit's SAME entry edge — it
    /// warns ONCE per exit (not once per ~1s tick, the eMMC/log churn this fixes) and
    /// re-arms when the member re-rolls, so a genuinely new misroute warns again.
    #[test]
    fn tick_logger_edge_dedups_the_misroute_warning_with_the_exit() {
        let mut logger = TickLogger::default();
        let misrouted = || TickReport {
            exit_dispositions: vec![ExitDisposition {
                agent: "a".into(),
                baton_status: Some("ITEM_COMPLETE".into()),
                disposition: "completed (item boundary)",
                misrouted: Some(("/g/baton.md".into(), "/g/agents/a/baton.md".into())),
            }],
            ..TickReport::default()
        };

        // Entry edge: the exit line AND the misroute line both narrate, once.
        assert_eq!(
            logger.lines(&misrouted()),
            vec![
                "fleet: a exited — baton ITEM_COMPLETE -> completed (item boundary)".to_string(),
                "fleet: a baton misrouted to the legacy single-agent path /g/baton.md \
                 (task 035) — honored over the stale per-member /g/agents/a/baton.md"
                    .to_string(),
            ],
        );
        // Latched re-read (same exit, same misroute) every tick → nothing repeats.
        assert!(
            logger.lines(&misrouted()).is_empty(),
            "a latched misrouted exit does not re-warn per tick",
        );

        // The member re-rolls (leaves the exit state) → the edge re-arms.
        let started = TickReport {
            started: vec![Assignment {
                agent: "a".into(),
                queue: "default".into(),
                part: "y".into(),
            }],
            ..TickReport::default()
        };
        assert_eq!(
            logger.lines(&started),
            vec!["fleet: started a on default/y".to_string()]
        );
        // A NEW misrouted exit re-warns (both lines) — the edge re-armed.
        assert_eq!(
            logger.lines(&misrouted()),
            vec![
                "fleet: a exited — baton ITEM_COMPLETE -> completed (item boundary)".to_string(),
                "fleet: a baton misrouted to the legacy single-agent path /g/baton.md \
                 (task 035) — honored over the stale per-member /g/agents/a/baton.md"
                    .to_string(),
            ],
        );
    }

    /// TASK 034: a LATCHED transient network exit — a member re-observed `Exited`
    /// every tick while the connectivity hold gates its re-roll re-populates
    /// `reconnecting` per tick — narrates once on its ENTRY edge, not once per tick
    /// (the 2026-07-06 wifi-drop logged this line 642 times in ~40 min). Once the
    /// member leaves the latch (re-rolls), the edge re-arms so a genuinely NEW
    /// network exit narrates again.
    #[test]
    fn tick_logger_edge_dedups_a_latched_network_exit() {
        let mut logger = TickLogger::default();

        // Entry edge: the transient network exit narrates once.
        let reconnect = TickReport {
            reconnecting: vec!["a".into()],
            ..TickReport::default()
        };
        assert_eq!(
            logger.lines(&reconnect),
            vec!["fleet: a hit a transient network exit (will re-roll)".to_string()],
        );

        // Latched: the offline gate holds the re-roll, so the member is re-classified
        // `Reconnecting` every tick — across many ticks the line must NOT repeat.
        for _ in 0..100 {
            assert!(
                logger.lines(&reconnect).is_empty(),
                "a latched network exit does not re-narrate while spawns are held",
            );
        }

        // The re-roll tick, in the shape production ACTUALLY emits: step-1's health
        // poll re-pushes the still-`Exited` member into `reconnecting` BEFORE step-2
        // re-rolls it, so a real re-roll tick carries BOTH `reconnecting:[a]` AND the
        // `Rerolled` outcome. The reconnect line stays silent (still latched — no new
        // entry edge); only the re-roll narrates. The edge does NOT re-arm on this
        // tick — the member is still present in `reconnecting`.
        let rerolled = TickReport {
            reconnecting: vec!["a".into()],
            rerolls: vec![RerollOutcome::Rerolled { agent: "a".into() }],
            ..TickReport::default()
        };
        assert_eq!(
            logger.lines(&rerolled),
            vec!["fleet: re-rolled a (fresh session, same part)".to_string()],
            "the re-roll narrates but the still-latched reconnect line stays silent",
        );

        // The fresh session is first observed `Alive` the NEXT tick: no reconnecting
        // entry, so THIS is where the edge actually re-arms. Nothing to narrate.
        assert!(
            logger.lines(&TickReport::default()).is_empty(),
            "the empty post-re-roll tick re-arms the edge with no narration",
        );

        // A genuinely NEW network exit re-logs (the edge re-armed).
        assert_eq!(
            logger.lines(&reconnect),
            vec!["fleet: a hit a transient network exit (will re-roll)".to_string()],
            "a genuinely new network exit narrates after the latch cleared",
        );
    }

    /// An immediate-stop (force_stop hard kill) retiring agent that is still alive
    /// at its boundary crash is killed via the returned child, outside any lock.
    #[test]
    fn a_hung_retiring_agent_is_killed_on_retire() {
        let (mut loop_, d, backend, _budget) = make(
            vec![member("a1", "qa")],
            vec![q("qa", &[("p1", "queued")])],
            Policy::default(),
        );
        loop_.tick(0); // start a1
        assert_eq!(backend.kill_count(), 0);

        // Ask a1 to stop, and have it hang (stale heartbeat) — poll classifies a
        // crash and kills the still-live child; the retire path also drops it.
        d.inner
            .lock()
            .unwrap()
            .control
            .request_stop("a1", StopLevel::AfterIteration);
        backend.set_health("a1", AgentHealth::Alive { last_active: 0 });
        let r = loop_.tick(1000); // 1000s gap >> 100s hang window → hung crash

        assert_eq!(r.retired, vec!["a1".to_string()]);
        assert!(
            r.crashes.contains(&NotifyEvent::agent_crashed("a1")),
            "the hung agent also surfaces a crash alert",
        );
        // The supervisor's poll kills the hung child once; retire finds it already
        // taken, so no double kill.
        assert_eq!(
            backend.kill_count(),
            1,
            "the hung child was killed exactly once"
        );
        // Permanently stopped: never re-started.
        let r2 = loop_.tick(1001);
        assert!(r2.started.is_empty());
        assert_eq!(backend.spawn_count(), 1);
    }

    /// An unpinned member falls back to the first ready queue.
    #[test]
    fn an_unpinned_member_takes_the_first_ready_queue() {
        let (mut loop_, _d, backend, _probe) = make(
            vec![FleetMember::unpinned(spec("a1"))],
            vec![
                q("claimed", &[("c1", "active")]), // skipped (claimed)
                q("free", &[("f1", "queued")]),
            ],
            Policy::default(),
        );
        let r = loop_.tick(0);
        assert_eq!(
            r.started,
            vec![Assignment {
                agent: "a1".into(),
                queue: "free".into(),
                part: "f1".into()
            }],
        );
        assert_eq!(backend.spawns(), vec!["a1"]);
    }

    /// Belt-and-suspenders: a budget that goes hot AFTER the fleet is running holds a
    /// re-roll on admission (the cap never gates a roll, the budget rail does). The
    /// hot reading comes from a LIVE peer (a2) — post-task-031 the crashed member's
    /// OWN pre-crash reading is dropped the moment it stops running, so it can never
    /// self-pin its re-roll (that self-pin was the phantom-halt deadlock; the fleet's
    /// legitimate cross-agent gate — a *live* peer over the rail — still holds).
    #[test]
    fn a_re_roll_is_held_when_the_budget_goes_hot() {
        let (mut loop_, _d, backend, _probe) = make(
            vec![member("a1", "qa"), member("a2", "qb")],
            vec![q("qa", &[("p1", "queued")]), q("qb", &[("p2", "queued")])],
            Policy::default(), // cap 2 → both a1 and a2 run
        );
        loop_.tick(0); // start a1 + a2
        assert_eq!(backend.spawns(), vec!["a1", "a2"]);

        // a1 crashes (genuine — online, no network signature) → held for backoff.
        backend.set_health("a1", AgentHealth::Exited { code: 1 });
        loop_.tick(0); // crash → backoff not_before 2

        // a2 stays alive and now reads the shared pool HOT: the live peer pins the
        // aggregate over the rail, so a1's re-roll at its backoff boundary is refused.
        backend.set_budget("a2", hot_budget());
        let r = loop_.tick(2);
        assert_eq!(
            r.rerolls,
            vec![RerollOutcome::HeldForAdmission {
                agent: "a1".into(),
                decision: AdmissionDecision::Refuse {
                    reason: RefuseReason::Budget5h
                },
            }],
        );
        assert_eq!(
            backend.spawn_count(),
            2,
            "the held re-roll did not spawn a third session"
        );
    }

    /// TASK 031 finish-criterion (a) — the phantom-halt cure at the tick level: a
    /// fleet-of-one member reads the shared pool HOT, then CRASHES. Its last (hot)
    /// sample must NOT gate its own re-roll — else the fleet self-pins forever (only a
    /// running agent can report a fresh, decayed reading, but admission is halted by
    /// that very reading, so nothing can start to lower it). The crash drops the
    /// sample (the symmetric crash-arm forget + the `is_running` step-0 gate), so the
    /// aggregate reads fresh and the re-roll is ADMITTED at its backoff boundary.
    /// Before the fix this re-roll was `HeldForAdmission { Budget5h }` every tick,
    /// indefinitely — the 2026-07-06 live phantom halt.
    #[test]
    fn a_crashed_agents_stale_reading_never_holds_its_reroll() {
        let (mut loop_, _d, backend, _probe) = make(
            vec![member("a1", "qa")],
            vec![q("qa", &[("p1", "queued")])],
            Policy::default(),
        );

        // Tick 0: a1 starts. It then reads the shared pool HOT while running, and the
        // per-tick refresh folds that reading into the fleet aggregate.
        loop_.tick(0);
        assert_eq!(backend.spawns(), vec!["a1"]);
        backend.set_budget("a1", hot_budget());
        loop_.tick(1);
        assert_eq!(
            loop_.aggregator.aggregate_or_fresh_at(1),
            hot_budget(),
            "while a1 runs, its hot reading (over the 85 rail) is in the aggregate",
        );

        // a1 crashes: its hot sample is dropped (symmetric with the boundary arms), so
        // the fleet aggregate falls straight back to a fresh (0,0) — a crashed agent
        // never pins it.
        backend.set_health("a1", AgentHealth::Exited { code: 1 });
        loop_.tick(2); // crash → forget + backoff not_before 4
        assert_eq!(
            loop_.aggregator.aggregate_or_fresh_at(2),
            BudgetUsage::new(0, 0),
            "the crashed agent's stale hot reading is gone — no phantom pin (task 031)",
        );

        // At the backoff boundary the re-roll is ADMITTED (not budget-held): the dead
        // sample cannot block the fresh session that would report a decayed reading.
        let r = loop_.tick(4);
        assert_eq!(
            r.rerolls,
            vec![RerollOutcome::Rerolled { agent: "a1".into() }],
            "the crashed agent's stale reading does not block its own re-roll",
        );
        assert_eq!(
            backend.spawns(),
            vec!["a1", "a1"],
            "a fresh session spawned"
        );
    }

    /// TASK 031 finish-criterion (b): an aggregate with NO live contributors reads a
    /// fresh (0,0), never a frozen-high — even though the underlying sample SOURCE
    /// still hands back the departed agent's stale reading (that cache is keeperd's,
    /// cleared only when a new session reports). The aggregator's `is_running` gate,
    /// not the sample source, is what stops a dead reading from pinning admission.
    #[test]
    fn an_all_down_fleet_aggregate_reads_fresh_not_frozen_high() {
        let (mut loop_, _d, backend, _probe) = make(
            vec![member("a1", "qa")],
            vec![q("qa", &[("p1", "queued")])],
            Policy::default(),
        );

        loop_.tick(0); // start a1
        backend.set_budget("a1", hot_budget());
        loop_.tick(1); // a1 (running) contributes its hot reading
        assert_eq!(loop_.aggregator.agent_count(), 1);

        // a1 crashes and stays down. The sample source STILL returns its stale hot
        // reading, but no agent is live this tick, so the aggregate is a clean (0,0).
        backend.set_health("a1", AgentHealth::Exited { code: 1 });
        loop_.tick(2); // crash → a1 forgotten, down
        assert_eq!(
            backend.budget("a1"),
            Some(hot_budget()),
            "the sample source still holds the departed agent's stale reading",
        );
        assert_eq!(
            loop_.aggregator.agent_count(),
            0,
            "no live contributors remain"
        );
        assert_eq!(
            loop_.aggregator.aggregate_or_fresh_at(2),
            BudgetUsage::new(0, 0),
            "an all-down fleet reads fresh, never frozen-high (task 031)",
        );
    }

    /// TASK 037 — the rate-limit timed-resume (the deleted `--auto` governor's
    /// capability). A fleet-of-one trips the 5h window; growlightd captures the
    /// event's `resetsAt` and HOLDS every spawn until that boundary, then resumes on
    /// its own — no human bounce. This is the piece task 031 does NOT cover: 031's
    /// forget stops a dead sample from FREEZING admission forever, but that very
    /// forget makes the post-exit aggregate read a fresh (0,0), which absent this
    /// hold would spin-spawn straight back into the still-exhausted window. Together
    /// they are ONE rule: a parked sample never gates admission (031), but the window
    /// is respected until it actually reopens (037).
    #[test]
    fn a_rate_limited_window_holds_the_reroll_until_reset_then_auto_resumes() {
        let (mut loop_, _d, backend, _probe) = make(
            vec![member("a1", "qa")],
            vec![q("qa", &[("p1", "queued")])],
            Policy::default(),
        );

        // Tick 0: a1 starts.
        loop_.tick(0);
        assert_eq!(backend.spawns(), vec!["a1"]);

        // a1 (running) trips the 5h window: it reads the pool HOT and its
        // `rate_limit_event` carries a `resetsAt` far in the future (tick 100). Step 0
        // folds the hot reading AND captures the reopen boundary into the hold.
        backend.set_budget("a1", hot_budget());
        backend.set_budget_reset("a1", 100);
        let r1 = loop_.tick(1);
        assert_eq!(
            r1.waiting_for_rate_limit_reset,
            Some(100),
            "a running member's tripped-window resetsAt arms the timed hold",
        );

        // a1 exits on a HALTED_RATE_LIMIT baton — parked (down, kept, no backoff/alert).
        // Its budget cell (incl. the resetsAt) is retained until the next spawn.
        backend.set_baton("a1", "HALTED_RATE_LIMIT");
        backend.set_health("a1", AgentHealth::Exited { code: 0 });

        // Tick 10 (long before the reset): a1 is down, so task 031 forgets its sample
        // and the aggregate reads a fresh (0,0) — absent the hold, admission would
        // ADMIT and spin a1 straight back into the exhausted window. The task-037 hold
        // is the ONLY thing keeping it down: no re-roll, no second spawn.
        let r10 = loop_.tick(10);
        assert_eq!(
            loop_.aggregator.aggregate_or_fresh_at(10),
            BudgetUsage::new(0, 0),
            "the parked member's sample is forgotten (task 031) — the aggregate is not the blocker",
        );
        assert_eq!(
            r10.waiting_for_rate_limit_reset,
            Some(100),
            "the hold persists past the member's exit — it survives the task-031 forget",
        );
        // Slice 008 refactor: the hold is now a per-member filter in `workable`,
        // not a fleet-wide short-circuit, so `tick_with` runs and emits
        // `HeldNoWork` for the held member — semantically identical to the pre-
        // slice-008 empty vec, surfacing the hold instead of hiding it.
        assert_eq!(
            r10.rerolls,
            vec![RerollOutcome::HeldNoWork { agent: "a1".into() }],
            "the window-held member is reported as `HeldNoWork`, not re-rolled",
        );
        assert_eq!(
            backend.spawns(),
            vec!["a1"],
            "no spin-spawn into the still-exhausted window",
        );

        // The window resets at tick 100. The fresh session will replace the budget
        // cell, so its reset clears. Admission resumes WITHOUT a restart and a1 re-rolls.
        backend.clear_budget_reset("a1");
        let r100 = loop_.tick(100);
        assert_eq!(
            r100.waiting_for_rate_limit_reset, None,
            "at the window boundary the hold self-clears — the restored --auto timed-resume",
        );
        assert_eq!(
            r100.rerolls,
            vec![RerollOutcome::Rerolled { agent: "a1".into() }],
            "the fleet auto-resumes at the reset — no growlightd bounce",
        );
        assert_eq!(
            backend.spawns(),
            vec!["a1", "a1"],
            "a fresh session spawned once the window reopened",
        );
    }

    /// Admission gates on the cross-agent aggregate (spec §7): the per-field MAX
    /// across the LIVE fleet's readings of the shared pool is what admission sees, so
    /// one running member that saw the pool deeper than the others pushes the
    /// aggregate over the 5h rail and refuses a fresh start. Post-task-031 only
    /// *running* members contribute (a not-yet-started member's injected sample no
    /// longer gates), so the two contributors run first and the gated member is
    /// released behind a cap-raise.
    #[test]
    fn admission_gates_on_the_cross_agent_aggregate() {
        // cap 2: a1 + a2 run and read the pool; a3 waits behind the cap.
        let policy = Policy {
            max_concurrent_agents: 2,
            ..Policy::default()
        };
        let (mut loop_, d, backend, _probe) = make(
            vec![member("a1", "qa"), member("a2", "qb"), member("a3", "qc")],
            vec![
                q("qa", &[("p1", "queued")]),
                q("qb", &[("p2", "queued")]),
                q("qc", &[("p3", "queued")]),
            ],
            policy,
        );

        // Tick 0: a1 + a2 start (cap 2); a3 is held behind the cap.
        assert_eq!(loop_.tick(0).started.len(), 2);
        assert_eq!(backend.spawns(), vec!["a1", "a2"]);

        // Both live: a1 saw the pool under the rail, a2 saw it deeper (88, over). The
        // per-field MAX (88) is the aggregate. Raise the cap so only the budget — not
        // the slot — can hold a3's fresh start.
        backend.set_budget("a1", BudgetUsage::new(50, 10));
        backend.set_budget("a2", BudgetUsage::new(88, 10));
        d.set_policy(Policy {
            max_concurrent_agents: 3,
            ..Policy::default()
        });

        let r = loop_.tick(1);
        assert!(
            r.started.is_empty(),
            "the live fleet aggregate (88) is over the rail"
        );
        assert_eq!(
            r.held_starts,
            vec![HeldStart {
                agent: "a3".into(),
                outcome: StartOutcome::Refused {
                    reason: RefuseReason::Budget5h
                },
            }],
            "a3's fresh start is refused on the shared 5h budget (the max across live a1/a2), not the cap",
        );
        assert_eq!(
            backend.spawn_count(),
            2,
            "nothing new spawns over the budget rail"
        );
    }

    /// A retired agent's stale-hot reading is forgotten, so it stops pinning the
    /// admission aggregate for the remaining fleet (the loop's `forget` on retire,
    /// belt-and-suspenders with the per-tick refresh forgetting stopped agents).
    #[test]
    fn a_retired_hot_agent_no_longer_pins_the_admission_aggregate() {
        // cap 1: a1 runs first, a2 waits behind the cap.
        let policy = Policy {
            max_concurrent_agents: 1,
            ..Policy::default()
        };
        let (mut loop_, d, backend, _probe) = make(
            vec![member("a1", "qa"), member("a2", "qb")],
            vec![q("qa", &[("p1", "queued")]), q("qb", &[("p2", "queued")])],
            policy,
        );
        backend.set_budget("a1", BudgetUsage::new(20, 5)); // cool → a1 admitted
        backend.set_budget("a2", BudgetUsage::new(20, 5));

        // Tick 0: a1 starts (cap 1); a2 is queued behind the cap.
        assert_eq!(loop_.tick(0).started.len(), 1);
        assert_eq!(backend.spawns(), vec!["a1"]);

        // a1 now reads the shared pool HOT (over the rail) — while it is in the
        // fleet its reading pins the aggregate. Then a1 is asked to stop and
        // reaches a clean boundary → it retires, freeing the slot AND leaving the
        // aggregate.
        backend.set_budget("a1", hot_budget());
        d.inner
            .lock()
            .unwrap()
            .control
            .request_stop("a1", StopLevel::AfterSlice);
        backend.set_health("a1", AgentHealth::Exited { code: 0 });
        assert_eq!(loop_.tick(1).retired, vec!["a1".to_string()]);

        // Next tick: a1's hot reading is gone, the aggregate is a2's cool 20, the
        // slot is free → a2 starts. (Had a1's 90 lingered, a2 would be refused.)
        let r = loop_.tick(2);
        assert_eq!(
            r.started,
            vec![Assignment {
                agent: "a2".into(),
                queue: "qb".into(),
                part: "p2".into()
            }],
            "the retired hot agent no longer gates the remaining fleet",
        );
        assert_eq!(backend.spawns(), vec!["a1", "a2"]);
    }

    /// The cross-agent aggregate crossing the single 97% rung fires exactly ONE
    /// usage alert through the loop's owned dispatcher (one GUI hub message + one
    /// audit line); sub-97 readings fire nothing and a later still-hot reading
    /// does not re-announce it (the §9 dedup holds across ticks). The alert body
    /// renders the LIVE aggregate % at fire time (task 031) — here 98, the reading
    /// that crossed the rung — NOT the constant 97 rung the old code always printed.
    #[test]
    fn the_aggregate_crossing_97_alerts_exactly_once_via_the_owned_dispatcher() {
        let (mut loop_, _d, backend, probe) = make(
            vec![member("a1", "qa")],
            vec![q("qa", &[("p1", "queued")])],
            Policy::default(),
        );

        // Below the rung: the usage alert never fires.
        backend.set_budget("a1", BudgetUsage::new(80, 5));
        loop_.tick(0);
        backend.set_budget("a1", BudgetUsage::new(96, 5));
        loop_.tick(1);
        assert_eq!(probe.gui_alerts(), 0, "sub-97 never alerts");
        assert!(probe.log_lines().is_empty(), "no audit line under the rung");

        // Crossing 97 fires once; a later still-over-97 reading re-reaches the rung
        // but the dedup suppresses a repeat.
        backend.set_budget("a1", BudgetUsage::new(98, 5));
        loop_.tick(2);
        backend.set_budget("a1", BudgetUsage::new(99, 5));
        loop_.tick(3);
        assert_eq!(
            probe.gui_alerts(),
            1,
            "exactly one GUI alert across the crossing"
        );
        assert_eq!(
            probe.log_lines(),
            vec!["growlightd alert: 5h budget at 98%".to_string()],
            "exactly one audit line, rendering the LIVE 98% that crossed the rung (task 031)",
        );
    }

    /// Each surfaced crash and each parked (blocked-head) item routes through the
    /// loop's owned dispatcher as its own alert, and a re-surfaced blocked head is
    /// deduped — proving `tick` both RETURNS the report AND dispatches it.
    #[test]
    fn crashes_and_parked_heads_route_through_the_owned_dispatcher() {
        let (mut loop_, _d, backend, probe) = make(
            vec![member("a1", "mine")],
            vec![
                q("mine", &[("p1", "blocked"), ("p2", "queued")]),
                q("other", &[("o1", "queued")]),
            ],
            Policy::default(),
        );

        // Tick 0: a1 pivots off the blocked head onto `other`; the blocked head
        // `p1` is surfaced as parked → dispatched as one BlockedOnHuman alert.
        let r0 = loop_.tick(0);
        assert_eq!(r0.parked, vec![("mine".into(), "p1".into())]);
        assert_eq!(backend.spawns(), vec!["a1"]);

        // a1 then crashes → an AgentCrashed alert is dispatched; the still-blocked
        // `p1` re-surfaces this tick but its alert is suppressed by the dedup.
        backend.set_health("a1", AgentHealth::Exited { code: 1 });
        let r1 = loop_.tick(1);
        assert_eq!(r1.crashes, vec![NotifyEvent::agent_crashed("a1")]);

        // Two distinct alerts fired across the two ticks (blocked p1 + crashed a1),
        // each exactly once.
        assert_eq!(probe.gui_alerts(), 2, "one blocked + one crash alert");
        let lines = probe.log_lines();
        assert_eq!(lines.len(), 2, "exactly two distinct audit lines");
        assert!(lines.iter().any(|l| l.contains("blocked on a human")));
        assert!(lines.iter().any(|l| l.contains("crashed")));
    }

    /// TASK 071 — the tick-level un-block/re-block flow: a standing block pages
    /// once, then its reminders are suppressed; when the item LEAVES the parked
    /// set and later re-blocks, it pages AGAIN immediately (the dispatcher's
    /// reconcile forgot it) — the standing block never re-pages while it stands,
    /// and a fresh block is never swallowed.
    #[test]
    fn an_unblocked_then_reblocked_item_pages_again() {
        let (mut loop_, _d, _backend, _claimer, _queues, probe) = make_claiming(
            vec![member("a1", "mine")],
            vec![q("mine", &[("p1", "blocked"), ("p2", "queued")])],
            Policy::default(),
        );

        // Tick 0: the blocked head pages once (a1 pivots onto p2, which goes
        // `active` in keeperd, so the later snapshots keep it that way).
        let r0 = loop_.tick(0);
        assert_eq!(r0.parked, vec![("mine".into(), "p1".into())]);
        let blocked_lines = |probe: &Probe| {
            probe
                .log_lines()
                .iter()
                .filter(|l| l.contains("blocked on a human"))
                .count()
        };
        assert_eq!(blocked_lines(&probe), 1, "the standing block pages once");

        // Still blocked next tick → suppressed (the ladder holds the reminder).
        let r1 = loop_.tick(60);
        assert_eq!(r1.parked, vec![("mine".into(), "p1".into())]);
        assert_eq!(blocked_lines(&probe), 1, "a standing block never re-pages");

        // The block clears — the human answered, keeperd's snapshot moves on.
        _queues.set(vec![q("mine", &[("p1", "queued"), ("p2", "active")])]);
        let r2 = loop_.tick(120);
        assert!(
            r2.parked.is_empty(),
            "nothing parked once the block cleared"
        );
        assert_eq!(blocked_lines(&probe), 1, "an un-block pages nobody");

        // Re-blocked later: pages again, immediately — the reconcile forgot p1.
        _queues.set(vec![q("mine", &[("p1", "blocked"), ("p2", "active")])]);
        let r3 = loop_.tick(180);
        assert_eq!(r3.parked, vec![("mine".into(), "p1".into())]);
        assert_eq!(
            blocked_lines(&probe),
            2,
            "an un-blocked then re-blocked item pages again: {:?}",
            probe.log_lines(),
        );
    }

    // ---- slice 003: part-claim closes the double-assignment window ----------

    /// Two idle unpinned members in one tick claim DIFFERENT parts — the
    /// intra-tick fallback double-assignment window is closed: the first claim
    /// stamps its part `active` in the working snapshot, so the second member's
    /// `pick` flows past it to the next free queue.
    #[test]
    fn two_unpinned_members_in_one_tick_claim_different_parts() {
        let (mut loop_, _d, backend, claimer, _queues, _probe) = make_claiming(
            vec![
                FleetMember::unpinned(spec("a1")),
                FleetMember::unpinned(spec("a2")),
            ],
            vec![q("qa", &[("p1", "queued")]), q("qb", &[("p2", "queued")])],
            Policy::default(),
        );
        let r = loop_.tick(0);
        assert_eq!(
            r.started,
            vec![
                Assignment {
                    agent: "a1".into(),
                    queue: "qa".into(),
                    part: "p1".into()
                },
                Assignment {
                    agent: "a2".into(),
                    queue: "qb".into(),
                    part: "p2".into()
                },
            ],
            "each unpinned member claims a distinct (queue, part) — never the same",
        );
        assert_eq!(
            claimer.claims(),
            vec![("qa".into(), "p1".into()), ("qb".into(), "p2".into())],
            "both parts were claimed in keeperd, in order, before spawning",
        );
        // Each claim is stamped with the claiming member's agent id, so keeperd's
        // holder-identity CAS (milestone #40) can refuse a different agent's claim
        // of the same part.
        assert_eq!(
            claimer.holders(),
            vec!["a1".to_string(), "a2".to_string()],
            "the claim carries the member's agent id as the holder",
        );
        assert_eq!(backend.spawns(), vec!["a1", "a2"]);
    }

    /// With a single workable part, the first unpinned member claims it and the
    /// second finds nothing — never a double-assignment of the same part.
    #[test]
    fn a_lone_part_is_claimed_once_and_the_second_member_gets_none() {
        let (mut loop_, _d, backend, claimer, _queues, _probe) = make_claiming(
            vec![
                FleetMember::unpinned(spec("a1")),
                FleetMember::unpinned(spec("a2")),
            ],
            vec![q("qa", &[("p1", "queued")])],
            Policy::default(),
        );
        let r = loop_.tick(0);
        assert_eq!(
            r.started,
            vec![Assignment {
                agent: "a1".into(),
                queue: "qa".into(),
                part: "p1".into()
            }],
            "only one member starts on the lone part",
        );
        assert!(
            r.held_starts.is_empty(),
            "the second member simply found nothing workable"
        );
        assert_eq!(
            claimer.claims(),
            vec![("qa".into(), "p1".into())],
            "claimed exactly once"
        );
        assert_eq!(
            backend.spawns(),
            vec!["a1"],
            "no second spawn on the same part"
        );
    }

    /// Cross-tick: a part claimed in one tick (keeperd shows it `active` on the
    /// next snapshot) is skipped by a later tick's pick. a1 claims qa/p1 under a
    /// cap-1 fleet; once the cap lifts, a2 flows PAST the now-`active` qa to the
    /// still-free qb rather than re-resolving to a1's claimed part.
    #[test]
    fn a_claimed_part_is_skipped_by_a_later_tick() {
        let policy = Policy {
            max_concurrent_agents: 1,
            ..Policy::default()
        };
        let (mut loop_, d, backend, claimer, _queues, _probe) = make_claiming(
            vec![
                FleetMember::unpinned(spec("a1")),
                FleetMember::unpinned(spec("a2")),
            ],
            vec![q("qa", &[("p1", "queued")]), q("qb", &[("p2", "queued")])],
            policy,
        );

        // Tick 0 (cap 1): a1 claims + starts on qa/p1; a2 is queued behind the cap
        // (admission queues it before any claim, so a2 claims nothing yet).
        let r0 = loop_.tick(0);
        assert_eq!(
            r0.started,
            vec![Assignment {
                agent: "a1".into(),
                queue: "qa".into(),
                part: "p1".into()
            }],
        );
        assert_eq!(backend.spawns(), vec!["a1"]);
        assert_eq!(
            claimer.claims(),
            vec![("qa".into(), "p1".into())],
            "only a1 claimed in tick 0"
        );

        // Lift the cap; the committed snapshot now shows qa/p1 `active` (a1's
        // claim), so a2's fallback skips qa and takes the still-free qb.
        d.set_policy(Policy {
            max_concurrent_agents: 2,
            ..Policy::default()
        });
        let r1 = loop_.tick(1);
        assert_eq!(
            r1.started,
            vec![Assignment {
                agent: "a2".into(),
                queue: "qb".into(),
                part: "p2".into()
            }],
            "a2 flows past the cross-tick-claimed qa/p1 to the free qb",
        );
        assert_eq!(
            claimer.claims(),
            vec![("qa".into(), "p1".into()), ("qb".into(), "p2".into())],
            "a2 claimed qb/p2 — it never re-claimed a1's qa/p1",
        );
        assert_eq!(backend.spawns(), vec!["a1", "a2"]);
    }

    /// Cross-tick PINNED resume — the §7b double-claim (milestone
    /// `fleet-resume-double-claim`). The gap `a_claimed_part_is_skipped_by_a_later_tick`
    /// MISSES: its peer is UNPINNED, and fallback skips an `active` head
    /// (`scheduler.rs:240`). Here a fallback member `a` claims `qb/p` at tick N and a
    /// member `b` PINNED to `qb` is excluded that tick by `spoken_for`. At tick
    /// N+1 `qb/p` is `active` (a's committed claim) and a PINNED `pick` RESUMES an
    /// `active` head (`scheduler.rs:228`) rather than skipping it — so without seeding
    /// the per-pass dedup set from the LIVE `assignments`, `b` re-resolves to the part
    /// `a` still holds and double-claims it (keeperd's active-claim is idempotent-`Ok`,
    /// `claim.rs:67`). The fleet must yield AT MOST ONE assignment/spawn/claim across
    /// both ticks. (Fails before the loop-layer fix; slice 002 adds keeperd's durable
    /// holder-CAS behind it.)
    #[test]
    fn a_pinned_member_does_not_resume_a_part_a_live_peer_holds() {
        // Fleet order: the fallback member `a` is scheduled before the pinned `b`, so
        // `a` claims qb/p at tick N and `b` is the one excluded by `spoken_for`.
        let (mut loop_, _d, backend, claimer, _queues, _probe) = make_claiming(
            vec![FleetMember::unpinned(spec("a")), member("b", "qb")],
            vec![q("qb", &[("p", "queued")])],
            Policy::default(), // cap 2 — both eligible at tick N; b is held by the dedup, not the cap
        );

        // Tick N: `a` (fallback) claims + starts on qb/p; `b` (pinned qb) picks the
        // same head but it is already claimed THIS tick, so b is excluded and starts
        // nothing — the same-tick guard, already proven.
        let rn = loop_.tick(0);
        assert_eq!(
            rn.started,
            vec![Assignment {
                agent: "a".into(),
                queue: "qb".into(),
                part: "p".into()
            }],
            "tick N: only the fallback member claims the shared head",
        );
        assert_eq!(backend.spawns(), vec!["a"]);
        assert_eq!(
            claimer.claims(),
            vec![("qb".into(), "p".into())],
            "qb/p claimed once at tick N"
        );

        // `a` keeps running — its claim left qb/p `active` on the committed snapshot.
        backend.set_health("a", AgentHealth::Alive { last_active: 0 });

        // Tick N+1: qb/p is now `active`. A PINNED `pick` RESUMES an active head, so
        // without the cross-tick dedup `b` re-resolves to qb/p and double-claims it.
        let rn1 = loop_.tick(1);
        assert!(
            rn1.started.is_empty(),
            "tick N+1: the pinned member must NOT resume the part its live peer holds, got {:?}",
            rn1.started,
        );
        assert_eq!(
            backend.spawn_count(),
            1,
            "exactly one spawn across both ticks (no double-assign)"
        );
        assert_eq!(
            claimer.claims(),
            vec![("qb".into(), "p".into())],
            "qb/p claimed exactly once across both ticks — b never re-claimed a's part",
        );
        assert!(
            !loop_.supervisor.is_registered("b"),
            "b never spawned, so it is not registered"
        );
    }

    /// TASK 068 repro — the 2026-10-16 17:34 sequence. `b` (pinned `psy`) set its
    /// part `deferred` and was still exiting when `a` (pinned `fid`, drained) ran
    /// its fallback: `psy-booking` read `queued`, `a` claimed it, and `b` came back
    /// to "part already claimed". `psy` is reserved for `b` while `b` is live on it
    /// and on the tick it exits, so `b` takes its own queue's next part.
    #[test]
    fn a_fallback_member_does_not_take_a_queue_whose_pinned_member_is_exiting() {
        let (mut loop_, _d, backend, claimer, queues, _probe) = make_claiming(
            vec![member("a", "fid"), member("b", "psy")],
            vec![
                q("fid", &[("f1", "queued")]),
                q(
                    "psy",
                    &[("psy-events", "queued"), ("psy-booking", "queued")],
                ),
            ],
            Policy::default(),
        );
        loop_.tick(0); // a on fid/f1, b on psy/psy-events
        assert_eq!(backend.spawns(), vec!["a", "b"]);

        // a finished fid and exited; b deferred psy-events but is still running.
        queues.set(vec![
            q("fid", &[("f1", "done")]),
            q(
                "psy",
                &[("psy-events", "deferred"), ("psy-booking", "queued")],
            ),
        ]);
        backend.set_health("a", AgentHealth::Exited { code: 0 });
        backend.set_baton("a", "ITEM_COMPLETE");
        backend.set_health("b", AgentHealth::Alive { last_active: 1 });

        let r1 = loop_.tick(1);
        assert!(
            r1.started.is_empty(),
            "the drained member must leave psy to its live pinned member, got {:?}",
            r1.started,
        );

        // b exits. On this very tick a is scheduled first, and psy is still b's.
        backend.set_health("b", AgentHealth::Exited { code: 0 });
        backend.set_baton("b", "ITEM_DEFERRED");
        let r2 = loop_.tick(2);
        assert_eq!(
            r2.started,
            vec![Assignment {
                agent: "b".into(),
                queue: "psy".into(),
                part: "psy-booking".into()
            }],
            "the pinned member takes its own queue's next part",
        );
        assert_eq!(
            claimer.claims(),
            vec![
                ("fid".into(), "f1".into()),
                ("psy".into(), "psy-events".into()),
                ("psy".into(), "psy-booking".into()),
            ],
            "psy-booking is claimed once, by b",
        );
    }

    /// The reservation lapses once the pinned member is busy elsewhere: a member
    /// draining ANOTHER queue cannot take its own queue's next part, so a free
    /// member's fallback still may (task 068 leaves that case as it was).
    #[test]
    fn a_pinned_member_busy_on_another_queue_reserves_nothing() {
        let (mut loop_, _d, backend, _claimer, queues, _probe) = make_claiming(
            vec![member("b", "psy"), member("a", "fid")],
            vec![
                q("psy", &[]),
                q("other", &[("o1", "queued")]),
                q("fid", &[("f1", "queued")]),
            ],
            Policy::default(),
        );
        loop_.tick(0); // b falls back to other/o1; a on fid/f1
        assert_eq!(backend.spawns(), vec!["b", "a"]);

        // New psy work arrives while b is still on other/o1; a finishes fid.
        queues.set(vec![
            q("psy", &[("p1", "queued")]),
            q("other", &[("o1", "active")]),
            q("fid", &[("f1", "done")]),
        ]);
        backend.set_health("b", AgentHealth::Alive { last_active: 1 });
        backend.set_health("a", AgentHealth::Exited { code: 0 });
        backend.set_baton("a", "ITEM_COMPLETE");
        let r = loop_.tick(1);
        assert_eq!(
            r.started,
            vec![Assignment {
                agent: "a".into(),
                queue: "psy".into(),
                part: "p1".into()
            }],
        );
    }

    /// TASK 068 — a pinned member never claims a human-only part. The marker is
    /// read at claim time; the part is skipped (journaled once, left `queued`, no
    /// park, no alert) and the member takes the part behind it.
    #[test]
    fn a_pinned_member_skips_a_human_only_part_for_the_next_one() {
        let (mut loop_, _d, backend, claimer, queues, probe) = make_claiming(
            vec![member("c", "default")],
            vec![q(
                "default",
                &[("queue-v2-scheduling", "queued"), ("068", "queued")],
            )],
            Policy::default(),
        );
        queues.mark_human_only("queue-v2-scheduling");
        let r = loop_.tick(0);
        assert_eq!(
            r.started,
            vec![Assignment {
                agent: "c".into(),
                queue: "default".into(),
                part: "068".into()
            }],
        );
        assert_eq!(
            r.skipped_for_human,
            vec![HeldPart {
                queue: "default".into(),
                part: "queue-v2-scheduling".into(),
                reason: "human-only (> Fleet: no)".into(),
                waits_for: "the human",
            }],
        );
        assert_eq!(claimer.claims(), vec![("default".into(), "068".into())]);
        assert_eq!(backend.spawns(), vec!["c"]);
        assert!(r.parked.is_empty(), "a human-only item is not a block");
        assert_eq!(probe.gui_alerts(), 0, "and pages no one");
    }

    /// TASK 068 repro — the 2026-10-16 sequence: a drained member's fallback walked
    /// into three human-only items in ten minutes, parking and paging each. Now it
    /// claims none of them, and a held part is not re-read or re-journaled on every
    /// tick while its hold is trusted.
    #[test]
    fn a_fallback_member_never_claims_a_human_only_part() {
        let human_only = [
            "queue-v2-scheduling",
            "roadeye-m1-spec-lock",
            "hover-view-sticky",
        ];
        let (mut loop_, _d, backend, claimer, queues, probe) = make_claiming(
            vec![member("a", "fid")],
            vec![
                q("fid", &[("fid-pam", "done")]),
                q("default", &[(human_only[0], "queued")]),
                q("roadeye", &[(human_only[1], "queued")]),
                q("hoverview", &[(human_only[2], "queued")]),
            ],
            Policy::default(),
        );
        for part in human_only {
            queues.mark_human_only(part);
        }
        let r0 = loop_.tick(0);
        assert!(
            r0.started.is_empty(),
            "nothing claimable, got {:?}",
            r0.started
        );
        let skipped: Vec<&str> = r0
            .skipped_for_human
            .iter()
            .map(|h| h.part.as_str())
            .collect();
        assert_eq!(skipped, human_only);
        assert_eq!(backend.spawn_count(), 0);
        assert!(
            claimer.claims().is_empty(),
            "no human-only item was claimed"
        );
        assert!(r0.parked.is_empty());
        assert_eq!(probe.gui_alerts(), 0);

        let reads = queues.marker_reads();
        let r1 = loop_.tick(1);
        assert!(r1.started.is_empty() && r1.skipped_for_human.is_empty());
        assert_eq!(
            queues.marker_reads(),
            reads,
            "a trusted hold is not re-read each tick"
        );
    }

    /// TASK 068 — the marker is per-item and removable: once the owner drops the
    /// line, the item is claimed at the next re-read.
    #[test]
    fn an_item_that_loses_the_marker_is_claimed_at_the_next_recheck() {
        let (mut loop_, _d, _backend, claimer, queues, _probe) = make_claiming(
            vec![FleetMember::unpinned(spec("a"))],
            vec![q("default", &[("h1", "queued")])],
            Policy::default(),
        );
        queues.mark_human_only("h1");
        assert!(loop_.tick(0).started.is_empty());
        queues.clear_marker("h1");
        assert!(
            loop_.tick(HOLD_RECHECK_SECS - 1).started.is_empty(),
            "the hold is trusted until the recheck",
        );
        let r = loop_.tick(HOLD_RECHECK_SECS);
        assert_eq!(
            r.started,
            vec![Assignment {
                agent: "a".into(),
                queue: "default".into(),
                part: "h1".into()
            }],
        );
        assert_eq!(claimer.claims(), vec![("default".into(), "h1".into())]);
    }

    /// TASK 086 — an `active` head no live member holds is never taken. Boot
    /// reconcile resets every `active` item before the first pick, so such a part
    /// is someone else's in-flight work. This test used to assert the opposite
    /// ("the marker never parks work in flight"), which is how member `a` took
    /// `default/067` from a semi-auto session on 2026-10-21.
    #[test]
    fn an_active_part_no_member_holds_is_never_taken() {
        let (mut loop_, _d, _backend, claimer, queues, _probe) = make_claiming(
            vec![member("c", "default")],
            vec![q("default", &[("x", "active")])],
            Policy::default(),
        );
        queues.mark_human_only("x");
        let r = loop_.tick(0);
        assert!(
            r.started.is_empty(),
            "an active part with no fleet holder is not ours: {:?}",
            r.started
        );
        assert_eq!(
            r.foreign_active,
            vec![("default".to_string(), "x".to_string())]
        );
        assert!(r.skipped_for_human.is_empty());
        assert_eq!(
            queues.marker_reads(),
            0,
            "not a claim candidate, so its doc isn't read"
        );
        assert!(claimer.claims().is_empty());

        let r1 = loop_.tick(1);
        assert!(r1.started.is_empty());
        assert!(
            r1.foreign_active.is_empty(),
            "narrated once while it stays active"
        );
    }

    /// TASK 086, the 2026-10-21 shape: a semi-auto session finished `066` and its
    /// self-pull set `067` `active`. The member pinned to `default` must leave it to
    /// the session and pivot to its fallback, as it would for a blocked queue.
    #[test]
    fn a_semi_auto_self_pull_pivots_the_pinned_member_to_fallback() {
        let (mut loop_, _d, _backend, claimer, _queues, _probe) = make_claiming(
            vec![member("a", "default")],
            vec![
                q("default", &[("066", "done"), ("067", "active")]),
                q("qb", &[("p", "queued")]),
            ],
            Policy::default(),
        );
        let r = loop_.tick(0);
        assert_eq!(
            r.started,
            vec![Assignment {
                agent: "a".into(),
                queue: "qb".into(),
                part: "p".into()
            }],
        );
        assert_eq!(
            r.foreign_active,
            vec![("default".to_string(), "067".to_string())]
        );
        assert_eq!(
            claimer.claims(),
            vec![("qb".into(), "p".into())],
            "067 is never claimed"
        );
    }

    /// TASK 086, the same hole from the member's side (report 084's failure mode):
    /// a member exits `ITEM_COMPLETE` but its `set_item_status` never landed, so
    /// the part still reads `active`. The completion drops its assignment, and the
    /// re-claim in the same tick must not relaunch it onto the finished part.
    #[test]
    fn a_completed_part_left_active_is_not_relaunched() {
        let (mut loop_, _d, backend, claimer, queues, _probe) = make_claiming(
            vec![member("a1", "qa")],
            vec![q("qa", &[("p1", "queued")])],
            Policy::default(),
        );
        loop_.tick(0); // claims p1 — the claim leaves it `active`
        assert_eq!(backend.spawn_count(), 1);

        queues.set(vec![q("qa", &[("p1", "active")])]);
        backend.set_health("a1", AgentHealth::Exited { code: 0 });
        backend.set_baton("a1", "ITEM_COMPLETE");
        let r1 = loop_.tick(1);
        assert!(
            r1.started.is_empty(),
            "no relaunch onto the finished part: {:?}",
            r1.started
        );
        assert_eq!(backend.spawn_count(), 1);
        assert_eq!(
            r1.foreign_active,
            vec![("qa".to_string(), "p1".to_string())]
        );

        // Once the status write shows up, the member moves on to the next part.
        queues.set(vec![q("qa", &[("p1", "done"), ("p2", "queued")])]);
        let r2 = loop_.tick(2);
        assert_eq!(
            r2.started,
            vec![Assignment {
                agent: "a1".into(),
                queue: "qa".into(),
                part: "p2".into()
            }],
        );
        assert_eq!(
            claimer.claims().last(),
            Some(&("qa".to_string(), "p2".to_string()))
        );
    }

    /// TASK 068 — `growlight status` lists what the fleet left for the human. The
    /// list holds steady while every member is busy (an expired hold nobody has
    /// re-read is still a hold), and a part leaves it once its queue stops showing
    /// it `queued`.
    #[test]
    fn status_lists_a_held_part_until_it_leaves_the_queue() {
        let (mut loop_, d, _backend, _claimer, queues, _probe) = make_claiming(
            vec![member("c", "default")],
            vec![q("default", &[("h1", "queued"), ("w", "queued")])],
            Policy::default(),
        );
        queues.mark_human_only("h1");
        let held = |d: &Daemon| d.inner.lock().unwrap().held_parts.clone();
        let listed = vec![softfig_ipc::growlightd::HeldPartSummary {
            queue: "default".into(),
            part: "h1".into(),
            reason: "human-only (> Fleet: no)".into(),
        }];

        assert_eq!(loop_.tick(0).started.len(), 1, "c skips h1 and claims w");
        assert_eq!(held(&d), listed);
        let reads = queues.marker_reads();
        loop_.tick(HOLD_RECHECK_SECS + 1);
        assert_eq!(
            queues.marker_reads(),
            reads,
            "c is busy on w, so nobody re-reads h1"
        );
        assert_eq!(held(&d), listed, "and the expired hold stays listed");

        queues.set(vec![q("default", &[("h1", "done"), ("w", "active")])]);
        loop_.tick(HOLD_RECHECK_SECS + 2);
        assert!(
            held(&d).is_empty(),
            "a part no longer queued leaves the list"
        );
    }

    /// A claim failure is fail-closed: admission cleared but the part could not be
    /// claimed, so the agent is NOT spawned (never left running on an unclaimed
    /// part) and the start is held as `ClaimFailed`.
    #[test]
    fn a_failed_claim_is_fail_closed_and_never_spawns() {
        let (mut loop_, _d, backend, claimer, _queues, _probe) = make_claiming(
            vec![FleetMember::unpinned(spec("a1"))],
            vec![q("qa", &[("p1", "queued")])],
            Policy::default(),
        );
        claimer.set_fail(true);
        let r = loop_.tick(0);
        assert!(
            r.started.is_empty(),
            "a start whose claim failed never reports as started"
        );
        assert_eq!(r.held_starts.len(), 1);
        assert!(
            matches!(r.held_starts[0].outcome, StartOutcome::ClaimFailed { .. }),
            "the held start records a fail-closed claim, got {:?}",
            r.held_starts[0].outcome,
        );
        assert_eq!(backend.spawn_count(), 0, "a failed claim spawns nothing");
    }

    /// A backend spawn failure (slice 004: a fail-closed pre-approval generation
    /// failure surfaces as `SpawnError`) is fail-closed AND operator-visible — no
    /// agent is registered, the start is held as `SpawnFailed`, and the loop
    /// dispatches one `AgentCrashed` alert through its owned dispatcher (it was a
    /// silent held-start before slice 004).
    #[test]
    fn a_spawn_failure_is_fail_closed_and_alerts_the_operator() {
        let (mut loop_, _d, backend, probe) = make(
            vec![FleetMember::unpinned(spec("a1"))],
            vec![q("qa", &[("p1", "queued")])],
            Policy::default(),
        );
        backend.set_fail_spawn(true);
        let r = loop_.tick(0);

        assert!(
            r.started.is_empty(),
            "a spawn failure never reports as started"
        );
        assert_eq!(
            backend.spawn_count(),
            1,
            "the spawn was attempted (and failed)"
        );
        assert!(
            matches!(
                r.held_starts.as_slice(),
                [HeldStart {
                    outcome: StartOutcome::SpawnFailed { .. },
                    ..
                }]
            ),
            "the failed start is held SpawnFailed, got {:?}",
            r.held_starts,
        );
        assert!(
            !loop_.supervisor.is_registered("a1"),
            "no doomed agent registered"
        );
        // Operator-visible: exactly one alert reached the GUI hub.
        assert_eq!(
            probe.gui_alerts(),
            1,
            "a spawn failure alerts the operator once"
        );
        assert!(
            probe.log_lines().iter().any(|l| l.contains("a1")),
            "the audit log records the failing agent: {:?}",
            probe.log_lines(),
        );
    }

    /// Two members mis-pinned to the SAME queue never double-assign its head: the
    /// first claims it; the second — whose `pick` would otherwise read the now
    /// `active` head as a *resume* — is excluded by the per-tick claimed set and
    /// gets nothing. (Marking the head `active` alone is not enough here; the
    /// per-tick claimed set is the belt-and-suspenders that closes the resume
    /// collision.)
    #[test]
    fn two_members_pinned_to_one_queue_never_double_assign_its_head() {
        let (mut loop_, _d, backend, claimer, _queues, _probe) = make_claiming(
            vec![member("a1", "qa"), member("a2", "qa")],
            vec![q("qa", &[("p1", "queued")])],
            Policy::default(),
        );
        let r = loop_.tick(0);
        assert_eq!(
            r.started,
            vec![Assignment {
                agent: "a1".into(),
                queue: "qa".into(),
                part: "p1".into()
            }],
            "only the first member claims and starts on the shared head",
        );
        assert_eq!(
            claimer.claims(),
            vec![("qa".into(), "p1".into())],
            "the head is claimed exactly once"
        );
        assert_eq!(
            backend.spawns(),
            vec!["a1"],
            "the mis-pinned peer does not also spawn on p1"
        );
    }

    /// SLICE 002: a fresh start seeds the member's per-member baton from the claimed
    /// `(queue, part)` — so the agent boots WITH its baton, not `(no baton yet)`.
    #[test]
    fn a_fresh_start_seeds_the_per_member_baton_from_the_claimed_part() {
        let (mut loop_, _d, backend, _probe) = make(
            vec![member("a1", "qa")],
            vec![q("qa", &[("p1", "queued")])],
            Policy::default(),
        );

        let r = loop_.tick(0);
        assert_eq!(r.started.len(), 1, "the member starts on its pinned part");
        assert_eq!(
            backend.seeds(),
            vec![("a1".to_string(), "qa".to_string(), "p1".to_string())],
            "the fresh start seeded the per-member baton, reflecting the claimed (queue, part)",
        );
    }

    /// SLICE 002: a re-roll does NOT re-seed — the member carries its own baton
    /// write-back across iterations (the curated-state contract). Only the fresh
    /// start seeds; the continue-status re-roll re-spawns through `Supervisor::tick`,
    /// which never reaches the step-3 seed.
    #[test]
    fn a_re_roll_carries_state_forward_without_re_seeding() {
        let (mut loop_, _d, backend, _probe) = make(
            vec![member("a1", "qa")],
            vec![q("qa", &[("p1", "queued")])],
            Policy::default(),
        );

        loop_.tick(0); // fresh start → one seed
        assert_eq!(backend.seeds().len(), 1, "the fresh start seeded once");

        // a1 exits clean on a continue baton (IN_PROGRESS) → an immediate re-roll.
        backend.set_health("a1", AgentHealth::Exited { code: 0 });
        backend.set_baton("a1", "IN_PROGRESS");
        let r = loop_.tick(1);

        assert_eq!(
            r.rerolls,
            vec![RerollOutcome::Rerolled { agent: "a1".into() }],
            "a continue baton re-rolls the member",
        );
        assert_eq!(backend.spawns(), vec!["a1", "a1"], "the member re-spawned");
        assert_eq!(
            backend.seeds().len(),
            1,
            "the re-roll did NOT re-seed — the member's own write-back carries forward",
        );
    }

    /// SLICE 002 fail-closed: if the per-member baton can't be seeded, the start is
    /// aborted before the keeperd claim (seed-before-claim ordering) — nothing
    /// spawned, nothing claimed (no orphaned `active` part), held as `ClaimFailed`,
    /// retried next tick. A member booting stateless is the bug this slice fixes.
    #[test]
    fn a_seed_failure_is_fail_closed_before_the_claim() {
        let (mut loop_, _d, backend, claimer, _queues, _probe) = make_claiming(
            vec![member("a1", "qa")],
            vec![q("qa", &[("p1", "queued")])],
            Policy::default(),
        );
        backend.set_fail_seed(true);

        let r = loop_.tick(0);
        assert!(
            r.started.is_empty(),
            "a start whose seed failed never reports as started"
        );
        assert!(
            matches!(
                r.held_starts.as_slice(),
                [HeldStart {
                    outcome: StartOutcome::ClaimFailed { .. },
                    ..
                }]
            ),
            "the held start records a fail-closed seed (as ClaimFailed), got {:?}",
            r.held_starts,
        );
        assert_eq!(backend.spawn_count(), 0, "a failed seed spawns nothing");
        assert!(
            claimer.claims().is_empty(),
            "the seed runs BEFORE the claim, so a seed failure never claims the part (no orphan)",
        );
    }

    /// SLICE 001+002 end-to-end: a fresh start seeds, the agent drains the queue and
    /// reports QUEUE_EMPTY, the loop reads that back and retires the member; when new
    /// work appears the re-start seeds AGAIN with the NEW part (a retired member is a
    /// fresh start, not a re-roll).
    #[test]
    fn a_re_start_after_retire_re_seeds_the_new_part() {
        let (mut loop_, _d, backend, _claimer, queues, _probe) = make_claiming(
            vec![member("a1", "qa")],
            vec![q("qa", &[("p1", "queued")])],
            Policy::default(),
        );

        loop_.tick(0); // start a1 on p1, seeding it
        assert_eq!(
            backend.seeds(),
            vec![("a1".into(), "qa".into(), "p1".into())]
        );

        // a1 drained the queue → QUEUE_EMPTY → retire to idle (not re-rolled).
        queues.set(vec![q("qa", &[("p1", "done")])]);
        backend.set_health("a1", AgentHealth::Exited { code: 0 });
        backend.set_baton("a1", "QUEUE_EMPTY");
        assert_eq!(
            loop_.tick(1).retired,
            vec!["a1".to_string()],
            "the member retired"
        );

        // New queued work → a fresh start, which re-seeds with the NEW part.
        queues.set(vec![q("qa", &[("p2", "queued")])]);
        backend.set_health("a1", AgentHealth::Alive { last_active: 2 });
        let r = loop_.tick(2);
        assert_eq!(r.started.len(), 1, "new work re-starts the member");
        assert_eq!(
            backend.seeds(),
            vec![
                ("a1".into(), "qa".into(), "p1".into()),
                ("a1".into(), "qa".into(), "p2".into()),
            ],
            "the re-start (a fresh start) re-seeded with the new part",
        );
    }

    /// SLICE 001 — the headline: a member that exits on an `ITEM_COMPLETE` baton
    /// RELEASES its slot and the orchestrator re-claims its NEXT part the SAME tick
    /// (re-pick + re-seed + re-claim through the fresh-start handshake), with no
    /// member self-pull. Contrast `a_re_start_after_retire_re_seeds_the_new_part`
    /// (QUEUE_EMPTY → drained → idle until new work appears): here the queue still
    /// has work, so continuation happens immediately, in one tick.
    #[test]
    fn an_item_complete_exit_re_claims_the_next_part_the_same_tick() {
        let (mut loop_, _d, backend, claimer, queues, _probe) = make_claiming(
            vec![member("a1", "qa")],
            vec![q("qa", &[("p1", "queued"), ("p2", "queued")])],
            Policy::default(),
        );

        loop_.tick(0); // a1 starts on p1 (claimed `active`, seeded)
        assert_eq!(backend.spawns(), vec!["a1"]);
        assert_eq!(
            backend.seeds(),
            vec![("a1".into(), "qa".into(), "p1".into())]
        );

        // a1 completed p1 (wrote `set_item_status p1 done`) and exited ITEM_COMPLETE.
        // The next snapshot shows p1 done, p2 still queued.
        queues.set(vec![q("qa", &[("p1", "done"), ("p2", "queued")])]);
        backend.set_health("a1", AgentHealth::Exited { code: 0 });
        backend.set_baton("a1", "ITEM_COMPLETE");

        let r = loop_.tick(1);
        assert_eq!(
            r.completed,
            vec!["a1".to_string()],
            "the member released its slot"
        );
        assert!(
            r.rerolls.is_empty(),
            "a completed member is NOT re-rolled — no same-part carry-forward",
        );
        assert_eq!(
            r.started,
            vec![Assignment {
                agent: "a1".into(),
                queue: "qa".into(),
                part: "p2".into()
            }],
            "the orchestrator re-claimed the member's NEXT part the same tick",
        );
        assert_eq!(
            backend.spawns(),
            vec!["a1", "a1"],
            "re-spawned on the new part"
        );
        assert_eq!(
            backend.seeds(),
            vec![
                ("a1".into(), "qa".into(), "p1".into()),
                ("a1".into(), "qa".into(), "p2".into()),
            ],
            "the re-claim re-seeded with the NEW part (a fresh start, not a re-roll carry)",
        );
        assert_eq!(
            claimer.claims(),
            vec![("qa".into(), "p1".into()), ("qa".into(), "p2".into())],
            "p1 claimed at tick 0, p2 re-claimed through the same handshake at tick 1",
        );
    }

    /// SLICE 001 finish criterion: TWO members that exit `ITEM_COMPLETE` in ONE
    /// tick never claim the same next part — continuation flows through the same
    /// `spoken_for` + `mark_claimed` + claim handshake a fresh start uses, so
    /// the double-assignment window the old member-self-pull bypassed stays closed
    /// (intra-tick and cross-tick).
    #[test]
    fn two_members_completing_in_one_tick_never_claim_the_same_next_part() {
        // Two queues so both unpinned members start on distinct parts at tick 0
        // (two members drawing ONE queue is the resume-collision case — only one
        // would start; see `two_unpinned_members_in_one_tick_claim_different_parts`).
        let (mut loop_, _d, backend, claimer, queues, _probe) = make_claiming(
            vec![
                FleetMember::unpinned(spec("a1")),
                FleetMember::unpinned(spec("a2")),
            ],
            vec![q("qa", &[("p1", "queued")]), q("qb", &[("p2", "queued")])],
            Policy::default(), // cap 2
        );

        loop_.tick(0); // a1 → qa/p1, a2 → qb/p2 (distinct parts, proven elsewhere)
        assert_eq!(
            backend.spawn_count(),
            2,
            "both members started on their own part"
        );

        // Both finish in the same window; across BOTH queues only ONE next part
        // (qa/p3) remains workable (qb is drained).
        queues.set(vec![
            q("qa", &[("p1", "done"), ("p3", "queued")]),
            q("qb", &[("p2", "done")]),
        ]);
        for a in ["a1", "a2"] {
            backend.set_health(a, AgentHealth::Exited { code: 0 });
            backend.set_baton(a, "ITEM_COMPLETE");
        }

        let r = loop_.tick(1);
        assert_eq!(r.completed.len(), 2, "both members released their slots");
        assert_eq!(
            r.started.len(),
            1,
            "exactly ONE member re-claims the lone next part — no double-assign",
        );
        assert_eq!(r.started[0].part, "p3");
        assert_eq!(
            claimer.claims().iter().filter(|(_, p)| p == "p3").count(),
            1,
            "the next part was claimed exactly once across the whole run",
        );
        assert_eq!(backend.spawn_count(), 3, "one re-spawn on p3, not two");
    }

    /// SLICE 001: a member that completes its LAST part (`ITEM_COMPLETE` into a now-
    /// drained queue) releases to idle with its slot freed and is NOT re-claimed —
    /// step 3 finds no workable part. New work later re-starts it as a fresh start.
    #[test]
    fn an_item_complete_into_a_drained_queue_releases_and_idles() {
        let (mut loop_, _d, backend, _claimer, queues, _probe) = make_claiming(
            vec![member("a1", "qa")],
            vec![q("qa", &[("p1", "queued")])],
            Policy::default(),
        );

        loop_.tick(0); // a1 on p1
        assert_eq!(backend.spawn_count(), 1);

        // a1 completed its only part → ITEM_COMPLETE into a now-drained queue.
        queues.set(vec![q("qa", &[("p1", "done")])]);
        backend.set_health("a1", AgentHealth::Exited { code: 0 });
        backend.set_baton("a1", "ITEM_COMPLETE");

        let r = loop_.tick(1);
        assert_eq!(r.completed, vec!["a1".to_string()], "released its slot");
        assert!(
            r.started.is_empty(),
            "no next part → idle, slot freed (not re-claimed)"
        );
        assert!(r.rerolls.is_empty());
        assert_eq!(backend.spawn_count(), 1, "no respawn into a drained queue");

        // New queued work → a fresh re-start, which re-seeds the new part.
        queues.set(vec![q("qa", &[("p2", "queued")])]);
        backend.set_health("a1", AgentHealth::Alive { last_active: 2 });
        let r2 = loop_.tick(2);
        assert_eq!(
            r2.started.len(),
            1,
            "new work re-starts the released member"
        );
        assert_eq!(backend.spawns(), vec!["a1", "a1"]);
    }

    /// TASK 042 repro — the incident: a fleet-of-ONE **unpinned** (fallback)
    /// member completes item X (`ITEM_COMPLETE`, X→`done`) with item Y still
    /// `queued` behind it in the SAME (default) queue. It must re-claim Y + spawn.
    /// (The `an_item_complete_exit_re_claims_the_next_part_the_same_tick` sibling
    /// covers only a PINNED member, which resolves through `pick`'s step-1 own-queue
    /// path; an unpinned member resolves through the step-2 fallback scan — the exact
    /// path the 2026-07-07 fleet-of-one stall rode.)
    #[test]
    fn fleet_of_one_unpinned_completes_and_continues_to_next_queued_head() {
        let (mut loop_, _d, backend, claimer, queues, _probe) = make_claiming(
            vec![FleetMember::unpinned(spec("a"))],
            vec![q("default", &[("x", "queued"), ("y", "queued")])],
            Policy::default(),
        );

        loop_.tick(0); // a starts on x (claimed `active`, seeded)
        assert_eq!(
            backend.spawns(),
            vec!["a"],
            "the sole member starts on the head"
        );

        // a completed x (`set_item_status x done`) and exited ITEM_COMPLETE; the
        // next snapshot shows x done, y still queued behind it.
        queues.set(vec![q("default", &[("x", "done"), ("y", "queued")])]);
        backend.set_health("a", AgentHealth::Exited { code: 0 });
        backend.set_baton("a", "ITEM_COMPLETE");

        let r = loop_.tick(1);
        assert_eq!(
            r.completed,
            vec!["a".to_string()],
            "the member released its slot"
        );
        assert_eq!(
            r.started,
            vec![Assignment {
                agent: "a".into(),
                queue: "default".into(),
                part: "y".into()
            }],
            "the fleet-of-one auto-advances to the next queued head (no manual restart)",
        );
        assert_eq!(
            backend.spawns(),
            vec!["a", "a"],
            "re-spawned on the next item"
        );
        assert_eq!(
            claimer.claims(),
            vec![
                ("default".into(), "x".into()),
                ("default".into(), "y".into())
            ],
            "x claimed tick 0, y re-claimed the same handshake tick 1",
        );
    }

    /// TASK 042 repro — the cross-tick latch: the exit is observed a tick BEFORE the
    /// member's own `done` write lands in the drive loop's committed-tip snapshot
    /// (`read_file` reads the tip; a set_item_status commit + the ~1s tick can race).
    /// At the exit tick the head still reads `active`, so the fallback `pick` skips it
    /// (single-active-per-queue anti-starvation) and holds; the very next tick, once
    /// the `done` write lands, it MUST re-claim the freed head. The health cell stays
    /// latched `Exited` across the gap (a real backend only clears it on re-spawn), so
    /// the second-tick poll sees the member already gone (`PollOutcome::Unknown`) and
    /// the re-start must come from step 3, not a re-poll.
    #[test]
    fn fleet_of_one_unpinned_recovers_when_the_done_write_lands_a_tick_late() {
        let (mut loop_, _d, backend, _claimer, queues, _probe) = make_claiming(
            vec![FleetMember::unpinned(spec("a"))],
            vec![q("default", &[("x", "queued"), ("y", "queued")])],
            Policy::default(),
        );

        loop_.tick(0); // a on x (x now `active` in the shared snapshot)
        assert_eq!(backend.spawns(), vec!["a"]);

        // Exit observed, but x's `done` write hasn't landed yet — the snapshot still
        // shows x `active`, y queued behind it.
        backend.set_health("a", AgentHealth::Exited { code: 0 });
        backend.set_baton("a", "ITEM_COMPLETE");
        let r1 = loop_.tick(1);
        assert_eq!(
            r1.completed,
            vec!["a".to_string()],
            "the member released its slot"
        );
        assert!(
            r1.started.is_empty(),
            "the head still reads `active` (done not landed), so the fallback holds",
        );

        // The `done` write lands: x done, y queued. The latched-Exited member is gone
        // from the supervisor, so this re-start comes from step 3.
        queues.set(vec![q("default", &[("x", "done"), ("y", "queued")])]);
        let r2 = loop_.tick(2);
        assert_eq!(
            r2.started,
            vec![Assignment {
                agent: "a".into(),
                queue: "default".into(),
                part: "y".into()
            }],
            "once the freed head is visible the fleet-of-one auto-advances — no stall",
        );
        assert_eq!(
            backend.spawns(),
            vec!["a", "a"],
            "re-spawned on the next item"
        );
    }

    /// TASK 042 finish-criterion 5 (the diagnosability half), end to end: when a
    /// fleet-of-one completes but its next head is not yet visible, the tick both
    /// RECORDS the fresh-start hold + the exit disposition AND narrates them — so the
    /// 2026-07-07 stall (a held fleet-of-one that logged nothing for 4h) is now
    /// diagnosable from the journal. Rides the same cross-tick-latch shape as
    /// `fleet_of_one_unpinned_recovers_when_the_done_write_lands_a_tick_late`.
    #[test]
    fn a_held_fleet_of_one_records_and_narrates_the_hold_and_exit_disposition() {
        let (mut loop_, _d, backend, _claimer, _queues, _probe) = make_claiming(
            vec![FleetMember::unpinned(spec("a"))],
            vec![q("default", &[("x", "queued"), ("y", "queued")])],
            Policy::default(),
        );

        loop_.tick(0); // a starts on x (x `active`)

        // a completed x and exited ITEM_COMPLETE, but its `done` write has not landed
        // — the head still reads `active`, so step 3's fallback pick finds no workable
        // part and holds. Before task 042 that hold was SILENT.
        backend.set_health("a", AgentHealth::Exited { code: 0 });
        backend.set_baton("a", "ITEM_COMPLETE");
        let r = loop_.tick(1);

        assert_eq!(
            r.exit_dispositions,
            vec![ExitDisposition {
                agent: "a".into(),
                baton_status: Some("ITEM_COMPLETE".into()),
                disposition: "completed (item boundary)",
                misrouted: None,
            }],
            "the exit records the observed baton status + disposition (health pass)",
        );
        assert_eq!(
            r.held_fresh,
            vec![HeldFresh {
                agent: "a".into(),
                reason: "no workable part"
            }],
            "the fresh-start hold is recorded, not skipped silently",
        );

        // And it is NARRATED — a held fleet-of-one now names itself in the journal.
        let mut logger = TickLogger::default();
        let lines = logger.lines(&r);
        assert!(
            lines.contains(&"fleet: holding a (no workable part)".to_string()),
            "the held fleet-of-one is narrated: {lines:?}",
        );
        assert!(
            lines.contains(
                &"fleet: a exited — baton ITEM_COMPLETE -> completed (item boundary)".to_string()
            ),
            "the exit disposition is narrated with the observed baton status: {lines:?}",
        );
    }

    // ---- queue v2 scheduling (slice 006) ----
    //
    // The fake-v2-source drive-loop tests the slice's acceptance names: the
    // assignment carries the resolved model, the §3.6 baton copy happens at
    // spawn, the claim op is issued — and the legacy path stays untouched.

    use softfig_ipc::model_choice::{Backend as IpcBackend, Declaration, parse_declaration};
    use softfig_ipc::queue_v2::{EntryKind, EntryStatus, Lane, SliceKind, SliceStatus};

    use crate::fleet::FleetConfig;
    use crate::scheduler_v2::{EntryView, ItemView, ProjectView, TreeView, V2Snapshot};

    /// The scripted v2 source (the slice's "fake-v2-source"): returns the stored
    /// snapshot every `load`, `Absent`, or a quiet (`alert: false`) `Failed` —
    /// the real source's alert-once row is already unit-proven in `v2_source`.
    /// `Clone` so a test keeps a handle to swap the snapshot between ticks (the
    /// holder-overlay test's committed-state flip).
    #[derive(Debug, Clone, Default)]
    struct FakeV2Source {
        cell: Arc<Mutex<Option<V2Snapshot>>>,
        absent: Arc<AtomicBool>,
        failed: Arc<AtomicBool>,
        /// How many times the loop read the source.
        loads: Arc<AtomicUsize>,
    }

    impl FakeV2Source {
        fn with(snapshot: V2Snapshot) -> Self {
            Self {
                cell: Arc::new(Mutex::new(Some(snapshot))),
                ..Self::default()
            }
        }
        fn absent() -> Self {
            Self {
                absent: Arc::new(AtomicBool::new(true)),
                ..Self::default()
            }
        }
        fn loads(&self) -> usize {
            self.loads.load(Ordering::SeqCst)
        }
        /// Replace the scripted snapshot (the next `load`s read it) — the test's
        /// stand-in for the committed state a claim produces.
        fn set(&self, snapshot: V2Snapshot) {
            *self.cell.lock().unwrap() = Some(snapshot);
            self.absent.store(false, Ordering::SeqCst);
            self.failed.store(false, Ordering::SeqCst);
        }
    }

    impl V2QueueSource for FakeV2Source {
        fn load(&mut self) -> V2Load {
            self.loads.fetch_add(1, Ordering::SeqCst);
            if self.failed.load(Ordering::SeqCst) {
                V2Load::Failed {
                    error: crate::v2_source::V2SourceError::Unreadable {
                        rel: "growlight/queue.toml".into(),
                        cause: "scripted".into(),
                    },
                    alert: false,
                }
            } else if self.absent.load(Ordering::SeqCst) {
                V2Load::Absent
            } else {
                V2Load::Snapshot(self.cell.lock().unwrap().clone().expect("scripted"))
            }
        }
    }

    /// A recording [`V2Claimer`] — scriptable to refuse, the fail-closed path.
    #[derive(Debug, Default)]
    struct FakeV2Claimer {
        claims: Mutex<Vec<(String, Option<String>)>>,
        /// The `base` each claim asked keeperd to record, `None` when it asked
        /// for none.
        bases: Mutex<Vec<Option<String>>>,
        fail: AtomicBool,
    }

    impl V2Claimer for FakeV2Claimer {
        fn claim_v2(
            &self,
            entry: &str,
            unit: Option<&str>,
            first: Option<&FirstClaim>,
        ) -> Result<(), String> {
            self.claims
                .lock()
                .unwrap()
                .push((entry.to_string(), unit.map(str::to_string)));
            self.bases
                .lock()
                .unwrap()
                .push(first.map(|f| f.base.clone()));
            if self.fail.load(Ordering::SeqCst) {
                Err("claim refused".into())
            } else {
                Ok(())
            }
        }
    }

    /// The `Arc` shape the loop's `Box<dyn V2Claimer>` holds (same pattern as
    /// `FakeFleet`).
    impl V2Claimer for Arc<FakeV2Claimer> {
        fn claim_v2(
            &self,
            entry: &str,
            unit: Option<&str>,
            first: Option<&FirstClaim>,
        ) -> Result<(), String> {
            (**self).claim_v2(entry, unit, first)
        }
    }

    /// A recording [`V2ItemParker`] — the entry-park the Blocked arm issues,
    /// and the handshake's pause (slice 009), scriptable to fail.
    #[derive(Debug, Default)]
    struct FakeV2Parker {
        parked: Mutex<Vec<String>>,
        paused: Mutex<Vec<String>>,
        fail_pause: AtomicBool,
    }

    impl V2ItemParker for FakeV2Parker {
        fn park_entry_v2(&self, entry: &str) -> Result<(), String> {
            self.parked.lock().unwrap().push(entry.to_string());
            Ok(())
        }
        fn pause_entry_v2(&self, entry: &str) -> Result<(), String> {
            if self.fail_pause.load(Ordering::SeqCst) {
                return Err("keeperd unreachable".into());
            }
            self.paused.lock().unwrap().push(entry.to_string());
            Ok(())
        }
    }

    impl V2ItemParker for Arc<FakeV2Parker> {
        fn park_entry_v2(&self, entry: &str) -> Result<(), String> {
            (**self).park_entry_v2(entry)
        }
        fn pause_entry_v2(&self, entry: &str) -> Result<(), String> {
            (**self).pause_entry_v2(entry)
        }
    }

    /// A recording [`V2RestackEnqueuer`] — the §8 restack enqueue (slice 003),
    /// recording each `(project, stack)` for assertions.
    #[derive(Debug, Default)]
    struct FakeV2RestackEnqueuer {
        enqueued: Mutex<Vec<(String, usize)>>,
        stacks: Mutex<Vec<Vec<RestackBranch>>>,
        refuse: std::sync::atomic::AtomicBool,
    }

    impl V2RestackEnqueuer for FakeV2RestackEnqueuer {
        fn enqueue_restack(
            &self,
            project: &str,
            stack: &[RestackBranch],
        ) -> Result<Option<String>, String> {
            if self.refuse.load(std::sync::atomic::Ordering::Relaxed) {
                return Err("refused".into());
            }
            self.enqueued
                .lock()
                .unwrap()
                .push((project.to_string(), stack.len()));
            self.stacks.lock().unwrap().push(stack.to_vec());
            Ok(Some("001".into()))
        }
    }

    impl V2RestackEnqueuer for Arc<FakeV2RestackEnqueuer> {
        fn enqueue_restack(
            &self,
            project: &str,
            stack: &[RestackBranch],
        ) -> Result<Option<String>, String> {
            (**self).enqueue_restack(project, stack)
        }
    }

    /// A recording [`V2BaseReRecorder`] — the §8 re-record (slice 004),
    /// recording each `(entry, base)` pair for assertions.
    #[derive(Debug, Default)]
    struct FakeV2BaseReRecorder {
        recorded: Mutex<Vec<(String, String)>>,
        settled: Mutex<Vec<String>>,
        refuse: std::sync::atomic::AtomicBool,
    }

    impl V2BaseReRecorder for FakeV2BaseReRecorder {
        fn re_record_bases(
            &self,
            entries: &[(String, String)],
            settled: &[String],
        ) -> Result<(), String> {
            if self.refuse.load(std::sync::atomic::Ordering::Relaxed) {
                return Err("refused".into());
            }
            self.recorded.lock().unwrap().extend_from_slice(entries);
            self.settled.lock().unwrap().extend_from_slice(settled);
            Ok(())
        }
    }

    impl V2BaseReRecorder for Arc<FakeV2BaseReRecorder> {
        fn re_record_bases(
            &self,
            entries: &[(String, String)],
            settled: &[String],
        ) -> Result<(), String> {
            (**self).re_record_bases(entries, settled)
        }
    }

    /// A v2 snapshot with one milestone entry and one queued slice, whose
    /// declared `> Model:` list is `decl` (parsed) — the smallest list
    /// `pick_v2` walks to a slice unit.
    fn v2_milestone(
        entry_id: &str,
        status: EntryStatus,
        slice_id: &str,
        decl: Option<&str>,
    ) -> V2Snapshot {
        let models = decl.map(|d| match parse_declaration(d).unwrap() {
            Declaration::List(list) => list,
            Declaration::Auto => panic!("no auto in a test declaration"),
        });
        V2Snapshot {
            projects: vec![ProjectView {
                name: "softfig".into(),
                repo: "/garden".into(),
                locality: softfig_ipc::queue_v2::RepoLocality::Local,
                main: "main".into(),
            }],
            entries: vec![EntryView {
                id: entry_id.into(),
                kind: EntryKind::Milestone,
                project: "softfig".into(),
                lane: Lane::Normal,
                status,
                after: vec![],
                branch: String::new(),
                claimed: "2026-10-14T00:00Z".into(),
                parent: String::new(),
                base: String::new(),
                follow_ups: 0,
                pending: None,
                fleet: true,
                not_before: None,
                auto_restack: true,
                holder: None,
                models: None,
            }],
            trees: [(
                entry_id.to_string(),
                TreeView {
                    items: vec![ItemView {
                        kind: SliceKind::Slice,
                        id: slice_id.into(),
                        status: SliceStatus::Queued,
                        models,
                        follow_ups: 0,
                    }],
                    models: None,
                },
            )]
            .into_iter()
            .collect(),
            done_ids: BTreeSet::new(),
            now_unix: 0,
            done_branches: Default::default(),
            done_projects: Default::default(),
            re_records_due: Default::default(),
        }
    }

    /// A v2 drive loop over the scripted source + the fakes, with the daemon's
    /// §11 switch set to `v2`. The legacy seams come from [`make_full`] and are
    /// simply never consulted; the per-entry store lives under `entries_dir`.
    #[allow(clippy::type_complexity)]
    fn make_v2(
        fleet: Vec<FleetMember>,
        source: FakeV2Source,
        entries_dir: PathBuf,
        claimer: Arc<FakeV2Claimer>,
        parker: Arc<FakeV2Parker>,
        policy: Policy,
    ) -> (DriveLoop, Daemon, Arc<FakeFleet>, Probe) {
        let (drive, d, backend, _legacy_claimer, _legacy_parker, _queues, probe) =
            make_full(fleet, vec![], policy);
        let mut cfg = FleetConfig::disabled();
        cfg.queue = QueueMode::V2;
        d.set_fleet_config(cfg);
        let drive = drive.with_v2(V2Seams {
            source: Box::new(source),
            entries: FsEntryBatonStore::new(entries_dir, "garden"),
            member_writer: Box::new(Arc::clone(&backend)),
            claimer: Box::new(claimer),
            parker: Box::new(parker),
            restacker: Box::new(FakeV2RestackEnqueuer::default()),
            re_recorder: Box::new(FakeV2BaseReRecorder::default()),
        });
        (drive, d, backend, probe)
    }

    /// An opencode member on the flash roster default, unpinned.
    fn opencode_member(id: &str) -> FleetMember {
        FleetMember::unpinned(spec(id)).with_backend(crate::fleet::MemberBackend::Opencode(
            crate::opencode_backend::ModelSelection::model("deepseek/deepseek-flash"),
        ))
    }

    /// A fresh per-test entry-baton dir under the system temp dir.
    fn v2_entries_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("v2-entries-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        dir
    }

    /// QUEUE-V2-PARITY ROW 6 — the boot dirty-tree guard on both v2 spawn
    /// paths. The fresh start compares against the entry baton's handoff (its
    /// last write), so dirt older than it is silent and dirt newer than it
    /// warns before the spawn; the re-roll compares against the member's
    /// carried baton from the pre-spawn hook. The repo is the one the claim
    /// resolved from the entry's project.
    #[test]
    fn a_v2_spawn_warns_on_dirt_newer_than_the_baton() {
        let t = |secs| std::time::UNIX_EPOCH + std::time::Duration::from_secs(secs);
        let carried_entry = |tag: &str| {
            let dir = v2_entries_dir(tag);
            let store = FsEntryBatonStore::new(&dir, "garden");
            store
                .write("m1", "---\nitem: m1\n---\n# NEXT ACTION\ncarry on\n")
                .unwrap();
            std::fs::File::options()
                .write(true)
                .open(dir.join("m1").join("baton.md"))
                .unwrap()
                .set_modified(t(1_000))
                .unwrap();
            dir
        };
        let snapshot = |status| v2_milestone("m1", status, "001", None);

        // Fresh start, dirt newer than the entry's handoff: warned, then spawned.
        let (loop_, _d, backend, _probe) = make_v2(
            vec![opencode_member("a1")],
            FakeV2Source::with(snapshot(EntryStatus::Queued)),
            carried_entry("row6-newer"),
            Arc::new(FakeV2Claimer::default()),
            Arc::new(FakeV2Parker::default()),
            Policy::default(),
        );
        let repo = Arc::new(ScriptedRepo::default());
        let mut loop_ = loop_.with_repo_probe(Box::new(Arc::clone(&repo)));
        repo.set_dirty("h1", 3, 7, t(1_060));
        let r = loop_.tick(0);
        assert_eq!(
            r.v2_started[0].repo,
            Some(PathBuf::from("/garden")),
            "resolved at claim"
        );
        assert_eq!(
            repo.v2_reads(),
            vec![PathBuf::from("/garden")],
            "the project's repo is probed"
        );
        let warns = backend.warns();
        assert_eq!(warns.len(), 1, "{warns:?}");
        assert!(
            warns[0].1.contains("m1 (a1)")
                && warns[0].1.contains("/garden has 3 uncommitted path(s)")
                && warns[0].1.contains("newer than the baton"),
            "the guard names the entry, the repo, the count and the recency: {warns:?}",
        );
        assert_eq!(
            backend.events(),
            vec!["warn:a1", "spawn:a1"],
            "before the spawn"
        );

        // Fresh start, dirt OLDER than the entry's handoff: the baton knows it.
        let source = FakeV2Source::with(snapshot(EntryStatus::Queued));
        let (loop_, _d, backend, _probe) = make_v2(
            vec![opencode_member("a1")],
            source.clone(),
            carried_entry("row6-older"),
            Arc::new(FakeV2Claimer::default()),
            Arc::new(FakeV2Parker::default()),
            Policy::default(),
        );
        let repo = Arc::new(ScriptedRepo::default());
        let mut loop_ = loop_.with_repo_probe(Box::new(Arc::clone(&repo)));
        repo.set_dirty("h1", 3, 7, t(900));
        loop_.tick(0);
        assert!(
            backend.warns().is_empty(),
            "dirt older than the handoff is not a cut-off session"
        );
        assert_eq!(backend.events(), vec!["spawn:a1"]);

        // The session is cut off by the network, leaving work newer than the
        // member's carried baton: the re-roll warns before it spawns.
        source.set(snapshot(EntryStatus::Active));
        backend.set_baton_mtime("a1", t(1_000));
        repo.set_dirty("h1", 4, 9, t(1_060));
        backend.set_health("a1", AgentHealth::Exited { code: 1 });
        backend.set_stderr("a1", &["error: getaddrinfo ENOTFOUND api.anthropic.com"]);
        let rerolled = (1..40).any(|now| {
            loop_
                .tick(now)
                .rerolls
                .contains(&RerollOutcome::Rerolled { agent: "a1".into() })
        });
        assert!(rerolled, "the member re-rolls");
        assert_eq!(
            backend.events(),
            vec!["spawn:a1", "warn:a1", "spawn:a1"],
            "warned, then spawned"
        );
        assert!(
            backend.warns()[0]
                .1
                .contains("/garden has 4 uncommitted path(s)")
        );
    }

    /// QUEUE-V2-PARITY ROW 6 — a remote entry gives no repo signal, as legacy
    /// gives none for a repo it cannot probe: a claude member (the remote rule
    /// lets it take the entry) spawns with no guard, and nothing is probed —
    /// even under a fresh entry baton, where any local dirt would surface.
    #[test]
    fn a_v2_remote_entry_gets_no_boot_guard() {
        let mut snapshot = v2_milestone("m1", EntryStatus::Queued, "001", None);
        snapshot.projects[0].repo = "otg-travel:/srv/r".into();
        snapshot.projects[0].locality = softfig_ipc::queue_v2::RepoLocality::Remote;
        let (loop_, _d, backend, _probe) = make_v2(
            vec![FleetMember::unpinned(spec("c1"))],
            FakeV2Source::with(snapshot),
            v2_entries_dir("row6-remote"),
            Arc::new(FakeV2Claimer::default()),
            Arc::new(FakeV2Parker::default()),
            Policy::default(),
        );
        let repo = Arc::new(ScriptedRepo::default());
        let mut loop_ = loop_.with_repo_probe(Box::new(Arc::clone(&repo)));
        repo.set_dirty("h1", 3, 7, std::time::UNIX_EPOCH);
        let r = loop_.tick(0);
        assert_eq!(
            r.v2_started.len(),
            1,
            "the claude member takes the remote entry"
        );
        assert_eq!(
            r.v2_started[0].repo, None,
            "a remote repo resolves to no path"
        );
        assert!(repo.v2_reads().is_empty(), "nothing is probed");
        assert!(backend.warns().is_empty());
        assert_eq!(backend.events(), vec!["spawn:c1"]);
    }

    /// QUEUE-V2-PARITY ROW 7 — the task 069 replay for a v2 member: the spin
    /// guard reads the repo the claim resolved, so a session that ends with the
    /// same NEXT ACTION but a moved repo is progress, not a spin. A session
    /// after it that moves nothing parks the entry.
    #[test]
    fn a_v2_member_whose_repo_moves_is_not_parked_as_stuck() {
        let snapshot = |status| v2_milestone("m1", status, "001", None);
        let source = FakeV2Source::with(snapshot(EntryStatus::Queued));
        let parker = Arc::new(FakeV2Parker::default());
        let (loop_, _d, backend, _probe) = make_v2(
            vec![opencode_member("a1")],
            source.clone(),
            v2_entries_dir("row7"),
            Arc::new(FakeV2Claimer::default()),
            Arc::clone(&parker),
            Policy::default(),
        );
        let repo = Arc::new(ScriptedRepo::default());
        let mut loop_ = loop_.with_repo_probe(Box::new(Arc::clone(&repo)));

        loop_.tick(0); // a1 claims m1
        source.set(snapshot(EntryStatus::Active));
        let start_reads = repo.v2_reads().len();

        // Session 1 hands off X on a clean tree.
        repo.set("h1", 0, 0);
        backend.set_health("a1", AgentHealth::Exited { code: 0 });
        backend.set_baton("a1", "IN_PROGRESS");
        backend.set_baton_next_action("a1", "wire the booking form");
        let r1 = loop_.tick(1);
        assert!(r1.v2_parked.is_empty());
        assert_eq!(
            repo.v2_reads()[start_reads..],
            [PathBuf::from("/garden")],
            "one read, of the repo the claim resolved",
        );

        // Session 2 works and ends with no handoff: same NEXT ACTION, 5 files dirty.
        repo.set("h1", 5, 42);
        let r2 = loop_.tick(2);
        assert!(
            r2.v2_parked.is_empty(),
            "the repo moved — progress, not a spin"
        );
        assert!(parker.parked.lock().unwrap().is_empty(), "m1 is not parked");
        assert_eq!(backend.spawn_count(), 3, "a1 re-rolled onto m1");
        assert_eq!(
            repo.v2_reads().len() - start_reads,
            2,
            "one repo read per session exit"
        );

        // Session 3 moves nothing: now it is a spin.
        let r3 = loop_.tick(3);
        assert_eq!(
            r3.v2_parked
                .iter()
                .map(|a| a.entry.as_str())
                .collect::<Vec<_>>(),
            ["m1"]
        );
        assert_eq!(*parker.parked.lock().unwrap(), ["m1"]);
    }

    /// A v2 member with one entry, claimed and live, on a clean repo: the shared
    /// setup for report 170's page tests. Returns the loop, the entry source, the
    /// backend and the probe.
    fn v2_park_page_rig(
        name: &str,
    ) -> (
        DriveLoop,
        FakeV2Source,
        Arc<FakeFleet>,
        Probe,
        Arc<ScriptedRepo>,
    ) {
        let snapshot = |status| v2_milestone("m1", status, "001", None);
        let source = FakeV2Source::with(snapshot(EntryStatus::Queued));
        let (loop_, _d, backend, probe) = make_v2(
            vec![opencode_member("a1")],
            source.clone(),
            v2_entries_dir(name),
            Arc::new(FakeV2Claimer::default()),
            Arc::new(FakeV2Parker::default()),
            Policy::default(),
        );
        let repo = Arc::new(ScriptedRepo::default());
        let mut loop_ = loop_.with_repo_probe(Box::new(Arc::clone(&repo)));
        repo.set("h1", 0, 0);
        loop_.tick(0); // a1 claims m1
        source.set(snapshot(EntryStatus::Active));
        (loop_, source, backend, probe, repo)
    }

    /// Report 170 — a v2 spin park pages as a spin park (069's text, the entry's
    /// own identity), never as "blocked on a human decision".
    #[test]
    fn a_v2_spin_park_pages_as_a_spin_not_a_human_block() {
        let (mut loop_, _source, backend, probe, _repo) = v2_park_page_rig("r170-spin");
        backend.set_health("a1", AgentHealth::Exited { code: 0 });
        backend.set_baton("a1", "IN_PROGRESS");
        backend.set_baton_next_action("a1", "compile it (can't fix)");
        assert!(
            loop_.tick(1).v2_parked.is_empty(),
            "the first repeat only arms the streak"
        );
        let r2 = loop_.tick(2);
        assert_eq!(
            r2.v2_parked
                .iter()
                .map(|a| a.entry.as_str())
                .collect::<Vec<_>>(),
            ["m1"]
        );
        let lines = alert_lines(&probe);
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert!(
            lines[0].contains("`m1` stuck (spin guard): 2 sessions ended"),
            "{lines:?}"
        );
        assert!(
            !lines[0].contains("blocked on a human decision"),
            "{lines:?}"
        );
    }

    /// Report 170 — a member-declared v2 block is a human decision; blocked,
    /// un-blocked, blocked again pages twice (the first identity was reconciled
    /// away when the entry left `blocked`), and while it stands nothing re-pages.
    #[test]
    fn a_v2_block_unblock_reblock_pages_twice() {
        let (mut loop_, source, backend, probe, _repo) = v2_park_page_rig("r170-reblock");
        let human = "growlightd alert: `m1` is blocked on a human decision".to_string();
        let snapshot = |status| v2_milestone("m1", status, "001", None);

        backend.set_health("a1", AgentHealth::Exited { code: 0 });
        backend.set_baton("a1", "BLOCKED_ON_HUMAN");
        assert_eq!(loop_.tick(1).v2_parked.len(), 1);
        source.set(snapshot(EntryStatus::Blocked));
        assert_eq!(alert_lines(&probe), vec![human.clone()]);
        loop_.tick(2);
        loop_.tick(3);
        assert_eq!(alert_lines(&probe).len(), 1, "a standing block stays quiet");

        // The human un-blocks it; a1 re-claims and blocks on it again.
        source.set(snapshot(EntryStatus::Queued));
        loop_.tick(4);
        assert!(loop_.v2_parks.is_empty(), "the park left with the block");
        source.set(snapshot(EntryStatus::Active));
        backend.set_health("a1", AgentHealth::Exited { code: 0 });
        backend.set_baton("a1", "BLOCKED_ON_HUMAN");
        assert_eq!(loop_.tick(5).v2_parked.len(), 1);
        assert_eq!(alert_lines(&probe), vec![human.clone(), human]);
    }

    /// Report 170 — the 071 ladder runs on v2: a standing block pages once inside
    /// the first 30-minute window, then reminds.
    #[test]
    fn a_standing_v2_block_pages_once_over_the_first_window() {
        let (mut loop_, source, backend, probe, _repo) = v2_park_page_rig("r170-window");
        backend.set_health("a1", AgentHealth::Exited { code: 0 });
        backend.set_baton("a1", "BLOCKED_ON_HUMAN");
        loop_.tick(100);
        source.set(v2_milestone("m1", EntryStatus::Blocked, "001", None));
        for now in [101, 600, 1200, 1899] {
            loop_.tick(now);
        }
        assert_eq!(
            alert_lines(&probe).len(),
            1,
            "once inside the 30-minute window"
        );
        loop_.tick(1900);
        assert_eq!(
            alert_lines(&probe).len(),
            2,
            "the first reminder lands at 30 minutes"
        );
    }

    /// Review 061 F5 — a snapshot read that fails freezes the standing park set,
    /// and dispatch used to keep paging it on the 071 ladder: a block the human
    /// resolved during the outage re-paged at 30 minutes and 2 hours. Now the
    /// outage is quiet, the resolved block is forgotten at the next good read,
    /// and a re-block after recovery pages exactly once.
    #[test]
    fn a_v2_snapshot_outage_does_not_replay_a_resolved_park_page() {
        let (mut loop_, source, backend, probe, _repo) = v2_park_page_rig("f5-outage");
        let human = "growlightd alert: `m1` is blocked on a human decision".to_string();
        let snapshot = |status| v2_milestone("m1", status, "001", None);

        backend.set_health("a1", AgentHealth::Exited { code: 0 });
        backend.set_baton("a1", "BLOCKED_ON_HUMAN");
        assert_eq!(loop_.tick(100).v2_parked.len(), 1);
        source.set(snapshot(EntryStatus::Blocked));
        loop_.tick(101);
        assert_eq!(alert_lines(&probe), vec![human.clone()]);

        // queue.toml goes unparseable for over two hours. The ladder's 30-minute
        // and 2-hour reminders must not fire from the frozen set.
        source.failed.store(true, Ordering::SeqCst);
        for now in [200, 1900, 3600, 7400] {
            assert!(
                loop_.tick(now).v2_read_failed,
                "tick {now} read no snapshot"
            );
        }
        assert_eq!(
            alert_lines(&probe),
            vec![human.clone()],
            "an outage pages nothing"
        );

        // The human resolved the block meanwhile; the next good read forgets it.
        source.set(snapshot(EntryStatus::Queued));
        let recovered = loop_.tick(7500);
        assert!(!recovered.v2_read_failed);
        assert!(
            loop_.v2_parks.is_empty(),
            "the resolved park left with the block"
        );
        assert_eq!(
            alert_lines(&probe).len(),
            1,
            "recovery pages nothing either"
        );

        // A re-block after recovery is a new incident and pages once.
        source.set(snapshot(EntryStatus::Active));
        backend.set_health("a1", AgentHealth::Exited { code: 0 });
        backend.set_baton("a1", "BLOCKED_ON_HUMAN");
        assert_eq!(loop_.tick(7600).v2_parked.len(), 1);
        source.set(snapshot(EntryStatus::Blocked));
        loop_.tick(7601);
        assert_eq!(alert_lines(&probe), vec![human.clone(), human]);
    }

    /// Review 061 F5 — the same for a walk stopped at a blocked slice: the
    /// standing `v2_walk_blocked` set does not page through an outage.
    #[test]
    fn a_v2_snapshot_outage_does_not_replay_a_walk_block_page() {
        let blocked = || {
            let mut snapshot = v2_milestone("m1", EntryStatus::Queued, "001", None);
            snapshot.trees.get_mut("m1").unwrap().items[0].status = SliceStatus::Blocked;
            snapshot
        };
        let source = FakeV2Source::with(blocked());
        let (mut loop_, _d, _backend, probe) = make_v2(
            vec![opencode_member("a1")],
            source.clone(),
            v2_entries_dir("f5-walk"),
            Arc::new(FakeV2Claimer::default()),
            Arc::new(FakeV2Parker::default()),
            Policy::default(),
        );
        let walk = "growlightd alert: `m1:001` is blocked on a human decision".to_string();

        loop_.tick(100);
        assert_eq!(alert_lines(&probe), vec![walk.clone()]);
        source.failed.store(true, Ordering::SeqCst);
        for now in [1900, 7400] {
            loop_.tick(now);
        }
        assert_eq!(alert_lines(&probe).len(), 1, "an outage pages nothing");

        // Resolved during the outage, re-blocked after: one fresh page.
        source.set(v2_milestone("m1", EntryStatus::Queued, "001", None));
        loop_.tick(7500);
        source.set(blocked());
        loop_.tick(7600);
        assert_eq!(alert_lines(&probe), vec![walk.clone(), walk]);
    }

    /// Review 061 F5 — a park made on a tick that read no snapshot is new, not
    /// stale: it pages once, stays quiet through the outage, and does not
    /// page again when the next good read confirms the entry `blocked`.
    #[test]
    fn a_park_made_during_a_snapshot_outage_pages_once() {
        let (mut loop_, source, backend, probe, _repo) = v2_park_page_rig("f5-park-in-outage");
        source.failed.store(true, Ordering::SeqCst);
        backend.set_health("a1", AgentHealth::Exited { code: 0 });
        backend.set_baton("a1", "BLOCKED_ON_HUMAN");
        assert_eq!(loop_.tick(100).v2_parked.len(), 1);
        for now in [200, 900] {
            loop_.tick(now);
        }
        assert_eq!(
            alert_lines(&probe).len(),
            1,
            "paged at the park, quiet after"
        );
        source.set(v2_milestone("m1", EntryStatus::Blocked, "001", None));
        loop_.tick(1000); // still inside the ladder's first 30-minute window
        assert_eq!(
            alert_lines(&probe).len(),
            1,
            "the confirming read does not re-page"
        );
        assert_eq!(loop_.v2_parks.len(), 1, "the park stands");
    }

    /// Report 169 — the v2 fallback reservation, end to end: `a` is pinned to an
    /// empty project and falls back, `b` is pinned to `softfig` and is free. The
    /// entry in `softfig` goes to `b` whatever the roster order, and `a` idles.
    #[test]
    fn v2_mode_a_fallback_member_never_takes_a_project_its_free_pinned_member_can() {
        let pinned = |id: &str, pin: &str| {
            FleetMember::pinned(spec(id), pin).with_backend(crate::fleet::MemberBackend::Opencode(
                crate::opencode_backend::ModelSelection::model("deepseek/deepseek-flash"),
            ))
        };
        for roster in [["a", "b"], ["b", "a"]] {
            let fleet = roster
                .iter()
                .map(|id| pinned(id, if *id == "a" { "empty" } else { "softfig" }))
                .collect();
            let (mut loop_, _d, backend, _probe) = make_v2(
                fleet,
                FakeV2Source::with(v2_milestone("m1", EntryStatus::Queued, "001", None)),
                v2_entries_dir(&format!("reserve-{}", roster.join(""))),
                Arc::new(FakeV2Claimer::default()),
                Arc::new(FakeV2Parker::default()),
                Policy::default(),
            );
            let r = loop_.tick(0);
            assert_eq!(
                r.v2_started
                    .iter()
                    .map(|a| a.agent.as_str())
                    .collect::<Vec<_>>(),
                ["b"],
                "roster {roster:?}: only the pinned member starts",
            );
            assert_eq!(backend.spawns(), vec!["b"], "roster {roster:?}");
        }
    }

    /// Two entries in `softfig`, as `(id, lane, status)`, each with one queued
    /// slice, for the reservation tests (review 061 F4).
    fn v2_softfig_entries(rows: [(&str, Lane, EntryStatus); 2]) -> V2Snapshot {
        let [(id1, lane1, status1), (id2, lane2, status2)] = rows;
        let mut snapshot = v2_milestone(id1, status1, "001", None);
        snapshot.entries[0].lane = lane1;
        let mut second = v2_milestone(id2, status2, "001", None);
        second.entries[0].lane = lane2;
        snapshot.entries.append(&mut second.entries);
        snapshot.trees.append(&mut second.trees);
        snapshot
    }

    /// `a` is pinned to an empty project and falls back; `b` is pinned to
    /// `softfig`.
    fn v2_reservation_fleet() -> Vec<FleetMember> {
        let pinned = |id: &str, pin: &str| {
            FleetMember::pinned(spec(id), pin).with_backend(crate::fleet::MemberBackend::Opencode(
                crate::opencode_backend::ModelSelection::model("deepseek/deepseek-flash"),
            ))
        };
        vec![pinned("a", "empty"), pinned("b", "softfig")]
    }

    /// Review 061 F4 (a) — `b` handed off with `continues` (`v2_rolled`) and its
    /// next spawn is rate-limit-held, so step 3 skips it every tick. It cannot
    /// start, so it reserves nothing: `softfig`'s urgent `e2` goes to `a` rather
    /// than waiting out the quota window.
    #[test]
    fn v2_mode_a_held_rolled_member_does_not_reserve_its_project() {
        let source = FakeV2Source::with(v2_softfig_entries([
            ("e1", Lane::Normal, EntryStatus::Active),
            ("e2", Lane::Urgent, EntryStatus::Queued),
        ]));
        let (loop_, _d, backend, _probe) = make_v2(
            v2_reservation_fleet(),
            source,
            v2_entries_dir("reserve-held-roll"),
            Arc::new(FakeV2Claimer::default()),
            Arc::new(FakeV2Parker::default()),
            Policy::default(),
        );
        let holds = Arc::new(Mutex::new(crate::rate_limit_holds::RateLimitHolds::new()));
        holds.lock().unwrap().extend("slot-b", 10_000);
        let mut loop_ = loop_
            .with_profile_resolver(Box::new(ScriptedResolver::new(&[
                ("a", &["slot-a"]),
                ("b", &["slot-b"]),
            ])))
            .with_rate_limit_holds(holds);
        loop_.v2_rolled.insert("b".into(), "e1".into());

        let r = loop_.tick(0);
        assert_eq!(
            r.v2_started
                .iter()
                .map(|s| (s.agent.as_str(), s.entry.as_str()))
                .collect::<Vec<_>>(),
            [("a", "e2")],
            "the held member's project is open to a fallback",
        );
        assert_eq!(backend.spawns(), vec!["a"]);
    }

    /// Review 061 F4 (b) — `b` is live on `softfig`'s urgent `u`; the normal `n`
    /// beside it is not blocked by `u` (the repo rule is normal-lane only). A
    /// member merely live on an entry is busy, not exiting, so `a` takes `n` on
    /// the next tick. While `b` was still free, the first tick reserves the
    /// project for it.
    #[test]
    fn v2_mode_a_member_live_on_an_urgent_entry_does_not_reserve_its_project() {
        let source = FakeV2Source::with(v2_softfig_entries([
            ("u", Lane::Urgent, EntryStatus::Queued),
            ("n", Lane::Normal, EntryStatus::Queued),
        ]));
        let (mut loop_, _d, backend, _probe) = make_v2(
            v2_reservation_fleet(),
            source.clone(),
            v2_entries_dir("reserve-live-urgent"),
            Arc::new(FakeV2Claimer::default()),
            Arc::new(FakeV2Parker::default()),
            Policy::default(),
        );
        let first = loop_.tick(0);
        assert_eq!(
            first
                .v2_started
                .iter()
                .map(|s| (s.agent.as_str(), s.entry.as_str()))
                .collect::<Vec<_>>(),
            [("b", "u")],
            "free and pinned, b takes the urgent entry; a is held off softfig",
        );

        source.set(v2_softfig_entries([
            ("u", Lane::Urgent, EntryStatus::Active),
            ("n", Lane::Normal, EntryStatus::Queued),
        ]));
        let second = loop_.tick(1);
        assert_eq!(
            second
                .v2_started
                .iter()
                .map(|s| (s.agent.as_str(), s.entry.as_str()))
                .collect::<Vec<_>>(),
            [("a", "n")],
            "b is busy on u and reserves nothing, so a takes n",
        );
        assert_eq!(backend.spawns(), vec!["b", "a"]);
    }

    /// Review 061 F4, the guard on the narrowing — a member that just rolled off
    /// `e1` with `continues` (still terminating, so registered) and CAN start
    /// still reserves its project: `e2` waits for it, not for `a`.
    #[test]
    fn v2_mode_a_rolled_member_that_can_start_still_reserves_its_project() {
        let source = FakeV2Source::with(v2_softfig_entries([
            ("e1", Lane::Urgent, EntryStatus::Queued),
            ("e2", Lane::Normal, EntryStatus::Queued),
        ]));
        let (mut loop_, _d, backend, _probe) = make_v2(
            v2_reservation_fleet(),
            source.clone(),
            v2_entries_dir("reserve-rolled"),
            Arc::new(FakeV2Claimer::default()),
            Arc::new(FakeV2Parker::default()),
            Policy::default(),
        );
        assert_eq!(loop_.tick(0).v2_started.len(), 1, "b starts on e1");
        // The handshake's bookkeeping: b keeps e1 (rolled), the entry stays active.
        loop_.v2_assignments.remove("b");
        loop_.v2_rolled.insert("b".into(), "e1".into());
        source.set(v2_softfig_entries([
            ("e1", Lane::Urgent, EntryStatus::Active),
            ("e2", Lane::Normal, EntryStatus::Queued),
        ]));

        let r = loop_.tick(1);
        assert!(
            r.v2_started.is_empty(),
            "a must not take e2: {:?}",
            r.v2_started
        );
        assert_eq!(backend.spawns(), vec!["b"]);
    }

    /// SLICE 006 — the v2 fresh start: `pick_v2` walks to the slice, the claim op
    /// is issued with the `(entry, unit)`, the never-claimed entry's baton is
    /// seeded from the template and copied verbatim into the member's path, and
    /// the spawn carries the unit's resolved `> Model:` — the slice's declaration
    /// (reasoning), NOT the member's roster default (flash).
    #[test]
    fn v2_mode_picks_claims_copies_the_baton_and_spawns_with_the_resolved_model() {
        let entries_dir = std::env::temp_dir().join(format!("v2-entries-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&entries_dir);
        let claimer = Arc::new(FakeV2Claimer::default());
        let parker = Arc::new(FakeV2Parker::default());
        let (mut loop_, _d, backend, _probe) = make_v2(
            vec![opencode_member("a1")],
            FakeV2Source::with(v2_milestone(
                "m1",
                EntryStatus::Queued,
                "001",
                Some("reasoning"),
            )),
            entries_dir.clone(),
            Arc::clone(&claimer),
            Arc::clone(&parker),
            Policy::default(),
        );

        let r = loop_.tick(0);
        assert_eq!(
            r.v2_started,
            vec![V2Assignment {
                agent: "a1".into(),
                entry: "m1".into(),
                unit: Unit::Slice {
                    milestone: "m1".into(),
                    slice: "001".into(),
                },
                resolved_model: ModelChoice::opencode(
                    softfig_ipc::model_choice::DEEPSEEK_REASONING
                ),
                repo: None,
            }],
            "the assignment names the entry, the walked unit, and the resolved model",
        );
        assert!(r.started.is_empty(), "no legacy assignment on a v2 tick");
        // The claim op was issued with the (entry, unit) the pick produced.
        assert_eq!(
            *claimer.claims.lock().unwrap(),
            vec![("m1".to_string(), Some("001".to_string()))],
            "the keeperd claim op is issued before the spawn",
        );
        // The spawn carried the RESOLVED model, not the roster default.
        let specs = backend.spawned_specs();
        assert_eq!(specs.len(), 1, "exactly one spawn: {specs:?}");
        assert_eq!(
            specs[0].model,
            Some(ModelChoice::opencode(
                softfig_ipc::model_choice::DEEPSEEK_REASONING
            )),
            "the unit's declared reasoning model overrides the flash roster default",
        );
        // The §3.6 copy: the never-claimed entry was seeded from the template
        // (with no §8 base line — the first claim resolved no branch/base here)
        // and the SAME contents written to the member path.
        let seeded = std::fs::read_to_string(entries_dir.join("m1").join("baton.md"))
            .expect("the entry baton was seeded");
        assert!(
            seeded.contains("item: m1"),
            "the seed is the entry's baton: {seeded}"
        );
        assert!(
            !seeded.contains("FIRST STEP"),
            "no §8 base line rides the seed when the first claim resolves none: {seeded}"
        );
        let writes = backend.member_writes();
        assert_eq!(writes.len(), 1, "one member write: {writes:?}");
        assert_eq!(writes[0].0, "a1", "copied into the member's own path");
        assert_eq!(
            writes[0].1, seeded,
            "the member's baton is a verbatim copy of the entry baton",
        );
    }

    /// A claude member with its own roster model + effort (claude-model-select
    /// slice 003), unpinned.
    fn claude_member_with(id: &str, model: Option<&str>, effort: Option<&str>) -> FleetMember {
        FleetMember::unpinned(spec(id)).with_backend(crate::fleet::MemberBackend::Claude {
            model: model.map(str::to_string),
            effort: effort.map(str::to_string),
        })
    }

    /// claude-model-select slice 003 — precedence over claude: the unit's
    /// `> Model: claude:<id>` declaration overrides the member's roster
    /// (`claude:opus effort=high`), reaching the spawn as a per-spawn
    /// `ModelChoice` override. When the item declares none, the roster is the
    /// §6.4 default — and `None` on both means harness default (no override).
    #[test]
    fn v2_mode_a_claude_members_precedence_is_item_then_roster_then_default() {
        // ---- 1. Item declaration overrides the roster.
        let entries_dir =
            std::env::temp_dir().join(format!("v2-entries-cms-item-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&entries_dir);
        let (mut loop_, _d, backend, _probe) = make_v2(
            vec![claude_member_with("c1", Some("opus"), Some("high"))],
            FakeV2Source::with(v2_milestone(
                "m1",
                EntryStatus::Queued,
                "001",
                Some("claude:haiku"),
            )),
            entries_dir,
            Arc::new(FakeV2Claimer::default()),
            Arc::new(FakeV2Parker::default()),
            Policy::default(),
        );
        let r = loop_.tick(0);
        assert_eq!(r.v2_started.len(), 1, "the claude member starts: {r:?}");
        assert_eq!(
            r.v2_started[0].resolved_model,
            ModelChoice::claude_on(Some("haiku".into()), None),
            "item declaration wins",
        );
        let specs = backend.spawned_specs();
        assert_eq!(
            specs[0].model,
            Some(ModelChoice::claude_on(Some("haiku".into()), None)),
            "the spawn carries the item's claude:haiku, not the roster's opus+high",
        );

        // ---- 2. No item declaration → the roster's (opus, high) is the default.
        let entries_dir =
            std::env::temp_dir().join(format!("v2-entries-cms-roster-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&entries_dir);
        let (mut loop_, _d, backend, _probe) = make_v2(
            vec![claude_member_with("c1", Some("opus"), Some("high"))],
            FakeV2Source::with(v2_milestone("m1", EntryStatus::Queued, "001", None)),
            entries_dir,
            Arc::new(FakeV2Claimer::default()),
            Arc::new(FakeV2Parker::default()),
            Policy::default(),
        );
        let r = loop_.tick(0);
        assert_eq!(r.v2_started.len(), 1);
        assert_eq!(
            r.v2_started[0].resolved_model,
            ModelChoice::claude_on(Some("opus".into()), Some("high".into())),
            "no item declaration → the roster is the §6.4 default",
        );
        let specs = backend.spawned_specs();
        assert_eq!(
            specs[0].model,
            Some(ModelChoice::claude_on(
                Some("opus".into()),
                Some("high".into())
            )),
            "the spawn carries the roster's claude:opus effort=high",
        );

        // ---- 3. Neither roster nor item → harness default (no override).
        let entries_dir =
            std::env::temp_dir().join(format!("v2-entries-cms-default-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&entries_dir);
        let (mut loop_, _d, backend, _probe) = make_v2(
            vec![claude_member_with("c1", None, None)],
            FakeV2Source::with(v2_milestone("m1", EntryStatus::Queued, "001", None)),
            entries_dir,
            Arc::new(FakeV2Claimer::default()),
            Arc::new(FakeV2Parker::default()),
            Policy::default(),
        );
        let r = loop_.tick(0);
        assert_eq!(r.v2_started.len(), 1);
        let specs = backend.spawned_specs();
        assert_eq!(
            specs[0].model, None,
            "a bare claude member with no roster/item declaration carries no override — \
             byte-identical to the pre-slice-003 invocation",
        );
    }

    /// SLICE 006 — a claude member runs claude: the resolved choice is `claude`
    /// whatever the declared list's opencode entries, and the spawn carries no
    /// model override (claude's model is the harness's own).
    #[test]
    fn v2_mode_a_claude_member_runs_claude() {
        let entries_dir =
            std::env::temp_dir().join(format!("v2-entries-claude-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&entries_dir);
        let claimer = Arc::new(FakeV2Claimer::default());
        let (mut loop_, _d, backend, _probe) = make_v2(
            vec![FleetMember::unpinned(spec("c1"))], // claude backend, the legacy default
            FakeV2Source::with(v2_milestone(
                "m1",
                EntryStatus::Queued,
                "001",
                Some("claude, reasoning"),
            )),
            entries_dir,
            Arc::clone(&claimer),
            Arc::new(FakeV2Parker::default()),
            Policy::default(),
        );

        let r = loop_.tick(0);
        assert_eq!(
            r.v2_started.len(),
            1,
            "the claude member is assigned: {r:?}"
        );
        let assignment = &r.v2_started[0];
        assert_eq!(
            assignment.resolved_model.backend,
            IpcBackend::Claude,
            "the first backend-runnable entry is claude",
        );
        let specs = backend.spawned_specs();
        assert_eq!(specs.len(), 1);
        assert_eq!(
            specs[0].model, None,
            "a claude member carries no model override (claude's model is the harness's own)",
        );
    }

    /// SLICE 006 — a claim failure aborts the spawn fail-closed: nothing spawned,
    /// no assignment recorded, the start held for the next tick.
    #[test]
    fn v2_mode_a_failed_claim_aborts_the_spawn() {
        let claimer = Arc::new(FakeV2Claimer::default());
        claimer.fail.store(true, Ordering::SeqCst);
        let (mut loop_, _d, backend, _probe) = make_v2(
            vec![opencode_member("a1")],
            FakeV2Source::with(v2_milestone("m1", EntryStatus::Queued, "001", None)),
            std::env::temp_dir().join(format!("v2-entries-fail-{}", std::process::id())),
            Arc::clone(&claimer),
            Arc::new(FakeV2Parker::default()),
            Policy::default(),
        );

        let r = loop_.tick(0);
        assert!(r.v2_started.is_empty(), "no assignment on a refused claim");
        assert_eq!(backend.spawn_count(), 0, "no spawn on a refused claim");
        assert_eq!(r.held_starts.len(), 1, "the start is held, not dropped");
        assert!(
            matches!(r.held_starts[0].outcome, StartOutcome::ClaimFailed { .. }),
            "held as a claim failure: {:?}",
            r.held_starts[0].outcome,
        );
    }

    /// V3 — a persistent claim error surfaces with its reason and backs off: the
    /// failing entry is not re-picked (and re-failed) every tick, the journal line
    /// names why, and past the alert streak the human is paged. A claim that then
    /// succeeds clears the backoff.
    /// A real repo for the §8 scan: `main`, a branch `feat/one` cut from it,
    /// then `main` amended so `feat/one`'s recorded base is abandoned (a stale
    /// stack). Returns the repo and the original main commit (the recorded base).
    fn stale_stack_repo(track: bool) -> (tempfile::TempDir, String) {
        fn git(repo: &std::path::Path, args: &[&str]) -> String {
            let out = std::process::Command::new("git")
                .args([
                    "-c",
                    "user.name=t",
                    "-c",
                    "user.email=t@t",
                    "-c",
                    "commit.gpgsign=false",
                ])
                .arg("-C")
                .arg(repo)
                .args(args)
                .output()
                .expect("run git");
            assert!(out.status.success(), "git {args:?}");
            String::from_utf8(out.stdout).unwrap().trim().to_string()
        }
        let dir = tempfile::tempdir().unwrap();
        let repo = dir.path();
        git(repo, &["init", "-q", "-b", "main"]);
        std::fs::write(repo.join("a.txt"), "base\n").unwrap();
        git(repo, &["add", "."]);
        git(repo, &["commit", "-q", "-m", "base"]);
        let base = git(repo, &["rev-parse", "main"]);
        git(repo, &["checkout", "-q", "-b", "feat/one"]);
        std::fs::write(repo.join("one.txt"), "one\n").unwrap();
        git(repo, &["add", "."]);
        git(repo, &["commit", "-q", "-m", "one"]);
        git(repo, &["checkout", "-q", "main"]);
        if track {
            git(
                repo,
                &["update-ref", "refs/remotes/origin/feat/one", "feat/one"],
            );
            git(
                repo,
                &["remote", "add", "origin", "https://example.invalid/origin"],
            );
            git(
                repo,
                &["branch", "--set-upstream-to", "origin/feat/one", "feat/one"],
            );
        }
        std::fs::write(repo.join("a.txt"), "amended\n").unwrap();
        git(repo, &["add", "."]);
        git(repo, &["commit", "-q", "--amend", "-m", "main rewritten"]);
        (dir, base)
    }

    /// A snapshot with one local project at `repo` and one claimed normal entry
    /// on `feat/one`, whose recorded base is `base`.
    fn restack_snapshot(repo: &std::path::Path, base: &str) -> V2Snapshot {
        V2Snapshot {
            projects: vec![ProjectView {
                name: "softfig".into(),
                repo: repo.display().to_string(),
                locality: softfig_ipc::queue_v2::RepoLocality::of(
                    &repo.display().to_string(),
                    None,
                ),
                main: "main".into(),
            }],
            entries: vec![EntryView {
                id: "one".into(),
                kind: EntryKind::Task,
                project: "softfig".into(),
                lane: Lane::Normal,
                status: EntryStatus::Active,
                after: vec![],
                branch: "feat/one".into(),
                claimed: "2026-10-14T00:00Z".into(),
                parent: String::new(),
                base: base.into(),
                follow_ups: 0,
                pending: None,
                fleet: true,
                not_before: None,
                auto_restack: true,
                holder: None,
                models: None,
            }],
            trees: BTreeMap::new(),
            done_ids: BTreeSet::new(),
            done_branches: Default::default(),
            now_unix: 0,
            done_projects: Default::default(),
            re_records_due: Default::default(),
        }
    }

    /// Swap `loop_`'s re-recorder for a spy the test can read.
    fn spy_re_recorder(loop_: &mut DriveLoop) -> Arc<FakeV2BaseReRecorder> {
        let rec = Arc::new(FakeV2BaseReRecorder::default());
        loop_.v2.as_mut().unwrap().re_recorder = Box::new(Arc::clone(&rec));
        rec
    }

    fn v2_loop_with_restacker(enq: &Arc<FakeV2RestackEnqueuer>) -> DriveLoop {
        let (mut loop_, _d, _backend, _probe) = make_v2(
            vec![opencode_member("a1")],
            FakeV2Source::with(v2_milestone("m1", EntryStatus::Queued, "001", None)),
            std::env::temp_dir().join(format!("v2-entries-restack-{}", std::process::id())),
            Arc::new(FakeV2Claimer::default()),
            Arc::new(FakeV2Parker::default()),
            Policy::default(),
        );
        loop_.v2.as_mut().unwrap().restacker = Box::new(Arc::clone(enq));
        loop_
    }

    /// [`restack_snapshot`] with a second project on the same repo, whose entry
    /// `two` is on `branch`, recorded on top of `feat/one`.
    fn two_project_snapshot(repo: &std::path::Path, base: &str, branch: &str) -> V2Snapshot {
        let mut snapshot = restack_snapshot(repo, base);
        snapshot.projects.push(ProjectView {
            name: "mirror".into(),
            repo: repo.display().to_string(),
            locality: softfig_ipc::queue_v2::RepoLocality::Local,
            main: "main".into(),
        });
        let mut two = snapshot.entries[0].clone();
        two.id = "two".into();
        two.project = "mirror".into();
        two.branch = branch.into();
        two.parent = "one".into();
        two.claimed = "2026-10-15T00:00Z".into();
        snapshot.entries.push(two);
        snapshot
    }

    fn git_in(repo: &std::path::Path, args: &[&str]) {
        let ok = std::process::Command::new("git")
            .args([
                "-c",
                "user.name=t",
                "-c",
                "user.email=t@t",
                "-c",
                "commit.gpgsign=false",
            ])
            .arg("-C")
            .arg(repo)
            .args(args)
            .output()
            .expect("run git")
            .status
            .success();
        assert!(ok, "git {args:?}");
    }

    /// §8: two projects on one repo are one stack, whichever one the scan
    /// starts from, so they get one restack that covers both.
    #[test]
    fn v2_two_projects_on_one_repo_share_one_restack() {
        let (dir, base) = stale_stack_repo(false);
        git_in(dir.path(), &["branch", "feat/two", "feat/one"]);
        let snapshot = two_project_snapshot(dir.path(), &base, "feat/two");
        let enq = Arc::new(FakeV2RestackEnqueuer::default());
        let mut loop_ = v2_loop_with_restacker(&enq);

        let mut blocked = Vec::new();
        loop_.scan_restacks(&snapshot, None, &mut blocked);
        assert_eq!(
            *enq.enqueued.lock().unwrap(),
            vec![("softfig".to_string(), 2)]
        );

        enq.enqueued.lock().unwrap().clear();
        loop_.scan_restacks(&snapshot, Some("mirror"), &mut blocked);
        assert_eq!(
            *enq.enqueued.lock().unwrap(),
            vec![("softfig".to_string(), 2)],
            "a scan from the second project is the same stack",
        );
    }

    /// A row in the sibling project holds a due re-record back, as one in the
    /// project itself does: it is the repo's one row, and its doc still needs the
    /// bases.
    #[test]
    fn v2_a_due_re_record_waits_for_a_restack_row_of_a_project_on_the_same_repo() {
        let (dir, base) = stale_stack_repo(false);
        let mut snapshot = restack_snapshot(dir.path(), &base);
        snapshot.projects.push(ProjectView {
            name: "mirror".into(),
            repo: dir.path().display().to_string(),
            locality: softfig_ipc::queue_v2::RepoLocality::Local,
            main: "main".into(),
        });
        let mut restack = snapshot.entries[0].clone();
        restack.id = "073".into();
        restack.kind = EntryKind::Restack;
        restack.project = "mirror".into();
        restack.lane = Lane::Urgent;
        restack.status = EntryStatus::Blocked;
        restack.branch = String::new();
        restack.claimed = String::new();
        snapshot.entries.insert(0, restack);
        let enq = Arc::new(FakeV2RestackEnqueuer::default());
        let mut loop_ = v2_loop_with_restacker(&enq);
        let rec = spy_re_recorder(&mut loop_);

        loop_.re_record_restack(
            &mut snapshot,
            "softfig",
            &["072".to_string()],
            &mut Vec::new(),
        );

        assert!(
            rec.settled.lock().unwrap().is_empty(),
            "the live row holds it back"
        );
    }

    /// The re-record of a restack covers the repo's stack: a branch of the
    /// sibling project moved with it, so its base moves too.
    #[test]
    fn v2_a_re_record_moves_the_base_of_a_project_on_the_same_repo() {
        let (dir, base) = stale_stack_repo(false);
        let repo = dir.path();
        git_in(repo, &["checkout", "-q", "-b", "feat/two"]);
        std::fs::write(repo.join("two.txt"), "two\n").unwrap();
        git_in(repo, &["add", "."]);
        git_in(repo, &["commit", "-q", "-m", "two"]);
        git_in(repo, &["checkout", "-q", "main"]);
        let mut snapshot = two_project_snapshot(repo, &base, "feat/two");
        snapshot.entries[1].parent = String::new();
        let enq = Arc::new(FakeV2RestackEnqueuer::default());
        let mut loop_ = v2_loop_with_restacker(&enq);
        let rec = spy_re_recorder(&mut loop_);

        loop_.re_record_restack(
            &mut snapshot,
            "softfig",
            &["072".to_string()],
            &mut Vec::new(),
        );

        let recorded = rec.recorded.lock().unwrap();
        assert!(recorded.iter().any(|(id, _)| id == "two"), "{recorded:?}");
    }

    /// V1: a stale stack whose branch tracks an upstream is NOT auto-enqueued —
    /// the loop never rewrites a pushed branch — and the human is alerted.
    #[test]
    fn v2_mode_withholds_a_restack_over_an_upstream_branch_and_alerts() {
        let (dir, base) = stale_stack_repo(true);
        let enq = Arc::new(FakeV2RestackEnqueuer::default());
        let mut loop_ = v2_loop_with_restacker(&enq);

        let mut blocked = Vec::new();
        loop_.scan_restacks(&restack_snapshot(dir.path(), &base), None, &mut blocked);

        assert!(
            enq.enqueued.lock().unwrap().is_empty(),
            "no restack is enqueued over a pushed branch",
        );
        assert_eq!(
            blocked,
            vec!["restack softfig: feat/one tracks an upstream".to_string()]
        );
        let r = TickReport {
            v2_restack_blocked: blocked,
            ..TickReport::default()
        };
        let lines = TickLogger::default().lines(&r);
        assert!(
            lines
                .iter()
                .any(|l| l.contains("feat/one") && l.contains("upstream")),
            "the journal names the branch: {lines:?}",
        );
    }

    /// V20: a failed enqueue says so when it starts and when it ends, however
    /// many scans it fails in between.
    #[test]
    fn v2_mode_a_failing_restack_enqueue_logs_once_per_edge() {
        let (dir, base) = stale_stack_repo(false);
        let enq = Arc::new(FakeV2RestackEnqueuer::default());
        enq.refuse.store(true, std::sync::atomic::Ordering::Relaxed);
        let mut loop_ = v2_loop_with_restacker(&enq);
        let snapshot = restack_snapshot(dir.path(), &base);
        let mut blocked = Vec::new();

        loop_.scan_restacks(&snapshot, None, &mut blocked);
        loop_.scan_restacks(&snapshot, None, &mut blocked);
        assert_eq!(
            std::mem::take(&mut loop_.v2_fail_soft.lines),
            ["restack enqueue for softfig failed (refused); will retry"],
        );

        enq.refuse
            .store(false, std::sync::atomic::Ordering::Relaxed);
        loop_.scan_restacks(&snapshot, None, &mut blocked);
        loop_.scan_restacks(&snapshot, None, &mut blocked);
        assert_eq!(
            loop_.v2_fail_soft.lines,
            ["restack enqueue for softfig recovered"]
        );
    }

    /// V20: a repo git can't read fails its scan, and the tick's report carries
    /// that to the journal, once.
    #[test]
    fn v2_mode_a_failing_restack_scan_reaches_the_journal_once() {
        let nowhere = tempfile::tempdir().unwrap();
        let (mut loop_, _d, _backend, _probe) = make_v2(
            vec![opencode_member("a1")],
            FakeV2Source::with(restack_snapshot(nowhere.path(), "base")),
            std::env::temp_dir().join(format!("v2-entries-failsoft-{}", std::process::id())),
            Arc::new(FakeV2Claimer::default()),
            Arc::new(FakeV2Parker::default()),
            Policy::default(),
        );

        let report = loop_.tick(500);
        assert_eq!(report.v2_fail_soft.len(), 1, "{:?}", report.v2_fail_soft);
        assert!(report.v2_fail_soft[0].starts_with("restack scan of softfig failed ("));
        let lines = TickLogger::default().lines(&report);
        assert!(
            lines.contains(&format!("fleet: {}", report.v2_fail_soft[0])),
            "{lines:?}"
        );

        loop_.restack_boot_done = false; // the next scan, as a handoff would ask for
        assert!(loop_.tick(501).v2_fail_soft.is_empty());
    }

    /// V20: the re-record retries every tick, so it can't log every tick.
    #[test]
    fn v2_mode_a_failing_re_record_logs_once_per_edge() {
        let (dir, base) = stale_stack_repo(false);
        let enq = Arc::new(FakeV2RestackEnqueuer::default());
        let mut loop_ = v2_loop_with_restacker(&enq);
        let rec = spy_re_recorder(&mut loop_);
        rec.refuse.store(true, std::sync::atomic::Ordering::Relaxed);
        let mut snapshot = restack_snapshot(dir.path(), &base);
        let due = vec!["r1".to_string()];

        loop_.re_record_restack(&mut snapshot, "softfig", &due, &mut Vec::new());
        loop_.re_record_restack(&mut snapshot, "softfig", &due, &mut Vec::new());
        assert_eq!(
            std::mem::take(&mut loop_.v2_fail_soft.lines),
            ["base re-record for softfig failed (refused); will retry"],
        );

        // The write landed but its reply was lost: nothing is due, and nothing
        // reported success. The project's next failure must still be heard.
        loop_.v2_fail_soft.retain_re_records(|_| false);
        assert_eq!(
            std::mem::take(&mut loop_.v2_fail_soft.lines),
            ["base re-record for softfig recovered"],
        );
        loop_.re_record_restack(&mut snapshot, "softfig", &due, &mut Vec::new());
        assert_eq!(
            loop_.v2_fail_soft.lines.len(),
            1,
            "{:?}",
            loop_.v2_fail_soft.lines
        );
    }

    /// V20: a pause that failed is retried every tick, silently until it lands.
    #[test]
    fn v2_mode_a_failing_pause_logs_once_per_edge() {
        let enq = Arc::new(FakeV2RestackEnqueuer::default());
        let mut loop_ = v2_loop_with_restacker(&enq);
        let parker = Arc::new(FakeV2Parker::default());
        loop_.v2.as_mut().unwrap().parker = Box::new(Arc::clone(&parker));
        parker.fail_pause.store(true, Ordering::SeqCst);

        loop_.pause_v2_entry("m1", "a1", &mut TickReport::default());
        loop_.retry_v2_pauses();
        assert_eq!(
            std::mem::take(&mut loop_.v2_fail_soft.lines),
            ["pause of v2 m1 failed (keeperd unreachable); will retry"],
        );

        parker.fail_pause.store(false, Ordering::SeqCst);
        loop_.retry_v2_pauses();
        assert_eq!(loop_.v2_fail_soft.lines, ["pause of v2 m1 recovered"]);
    }

    /// V13: restack scans of one repo within a tick share git's answers — the
    /// scan at claim and the scan at a handshake do not each re-run the probe.
    #[test]
    fn v2_mode_scans_of_one_repo_in_a_tick_spawn_git_once() {
        let (dir, base) = stale_stack_repo(false);
        let enq = Arc::new(FakeV2RestackEnqueuer::default());
        let mut loop_ = v2_loop_with_restacker(&enq);
        let snapshot = restack_snapshot(dir.path(), &base);
        loop_.git_probes.begin_tick(500);

        let mut blocked = Vec::new();
        loop_.scan_restacks(&snapshot, None, &mut blocked);
        let first = loop_.git_probes.spawned(dir.path());
        assert!(first > 0, "the first scan ran git");
        loop_.scan_restacks(&snapshot, Some("softfig"), &mut blocked);
        loop_.scan_restacks(&snapshot, Some("softfig"), &mut blocked);
        assert_eq!(
            loop_.git_probes.spawned(dir.path()),
            first,
            "later scans in the tick are answered from the first",
        );

        loop_.git_probes.begin_tick(501);
        loop_.scan_restacks(&snapshot, None, &mut blocked);
        assert_eq!(
            loop_.git_probes.spawned(dir.path()),
            first,
            "a new tick asks git again"
        );
    }

    /// V13: a git that never answers costs the tick one overall deadline, not a
    /// kill per call, and the next scan in the tick does not wait again.
    #[test]
    fn v2_mode_scan_of_a_hung_repo_is_bounded_and_enqueues_nothing() {
        let (dir, base) = stale_stack_repo(false);
        let tools = tempfile::tempdir().unwrap();
        let (slow_git, _) = crate::git_probe::tests::fake_git(tools.path(), "30");
        let enq = Arc::new(FakeV2RestackEnqueuer::default());
        let mut loop_ = v2_loop_with_restacker(&enq);
        loop_.git_probes = ProbeCache::with(Duration::from_millis(300), slow_git);
        let snapshot = restack_snapshot(dir.path(), &base);
        loop_.git_probes.begin_tick(500);

        let started = std::time::Instant::now();
        let mut blocked = Vec::new();
        loop_.scan_restacks(&snapshot, None, &mut blocked);
        loop_.scan_restacks(&snapshot, Some("softfig"), &mut blocked);
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "{:?}",
            started.elapsed()
        );
        assert!(enq.enqueued.lock().unwrap().is_empty());
        assert!(blocked.is_empty());
    }

    /// The control: the same stale stack with no upstream is enqueued as before.
    #[test]
    fn v2_mode_still_enqueues_a_restack_over_local_branches() {
        let (dir, base) = stale_stack_repo(false);
        let enq = Arc::new(FakeV2RestackEnqueuer::default());
        let mut loop_ = v2_loop_with_restacker(&enq);

        let mut blocked = Vec::new();
        loop_.scan_restacks(&restack_snapshot(dir.path(), &base), None, &mut blocked);

        assert_eq!(
            *enq.enqueued.lock().unwrap(),
            vec![("softfig".to_string(), 1)]
        );
        assert!(blocked.is_empty(), "{blocked:?}");
    }

    /// The backstop: a branch that gained an upstream mid-restack is reported at
    /// re-record time too, instead of the loop returning silently.
    #[test]
    fn v2_mode_re_record_over_an_upstream_branch_alerts_instead_of_returning_silently() {
        let (dir, base) = stale_stack_repo(true);
        let enq = Arc::new(FakeV2RestackEnqueuer::default());
        let mut loop_ = v2_loop_with_restacker(&enq);
        let rec = spy_re_recorder(&mut loop_);

        let mut blocked = Vec::new();
        let due = ["r".to_string()];
        loop_.re_record_restack(
            &mut restack_snapshot(dir.path(), &base),
            "softfig",
            &due,
            &mut blocked,
        );

        assert_eq!(
            blocked,
            vec!["restack softfig: feat/one tracks an upstream".to_string()]
        );
        // Waiting changes nothing for a pushed branch, so the row stops being due.
        assert!(rec.recorded.lock().unwrap().is_empty());
        assert_eq!(*rec.settled.lock().unwrap(), due);
    }

    /// A remote repo runs no git, so its row settles at once with nothing moved.
    #[test]
    fn v2_mode_re_record_settles_a_remote_repo_with_nothing_moved() {
        let enq = Arc::new(FakeV2RestackEnqueuer::default());
        let mut loop_ = v2_loop_with_restacker(&enq);
        let rec = spy_re_recorder(&mut loop_);
        let mut snapshot = restack_snapshot(std::path::Path::new("/tmp"), "abc");
        snapshot.projects[0].repo = "ssh://host/repo.git".into();

        let due = ["r".to_string()];
        loop_.re_record_restack(&mut snapshot, "softfig", &due, &mut Vec::new());

        assert!(rec.recorded.lock().unwrap().is_empty());
        assert_eq!(*rec.settled.lock().unwrap(), due);
    }

    /// A refused write leaves the list as it was, so the row stays due and the
    /// snapshot keeps the base the list still holds.
    #[test]
    fn v2_mode_a_refused_re_record_patches_nothing() {
        let (dir, base) = stale_stack_repo(false);
        let enq = Arc::new(FakeV2RestackEnqueuer::default());
        let mut loop_ = v2_loop_with_restacker(&enq);
        let rec = spy_re_recorder(&mut loop_);
        rec.refuse.store(true, std::sync::atomic::Ordering::Relaxed);
        let mut snapshot = restack_snapshot(dir.path(), &base);
        let git = |args: &[&str]| {
            let out = std::process::Command::new("git")
                .args([
                    "-c",
                    "user.name=t",
                    "-c",
                    "user.email=t@t",
                    "-c",
                    "commit.gpgsign=false",
                ])
                .arg("-C")
                .arg(dir.path())
                .args(args)
                .output()
                .unwrap();
            assert!(out.status.success(), "git {args:?}");
            String::from_utf8(out.stdout).unwrap().trim().to_string()
        };
        let main = git(&["rev-parse", "main"]);
        git(&["rebase", "-q", "--onto", "main", &base, "feat/one"]);
        git(&["checkout", "-q", "main"]);

        let due = ["r".to_string()];
        loop_.re_record_restack(&mut snapshot, "softfig", &due, &mut Vec::new());
        assert_eq!(
            snapshot.entries[0].base, base,
            "the list still holds the old base"
        );

        rec.refuse
            .store(false, std::sync::atomic::Ordering::Relaxed);
        loop_.re_record_restack(&mut snapshot, "softfig", &due, &mut Vec::new());
        assert_eq!(
            snapshot.entries[0].base, main,
            "the retry lands and patches"
        );
        assert_eq!(*rec.settled.lock().unwrap(), due);
    }

    /// V4: a restack session killed mid-rebase leaves a stack worktree in
    /// `rebase-merge`; the re-record records nothing and tells the human which
    /// worktree it is.
    #[test]
    fn v2_mode_re_record_mid_rebase_alerts_and_records_nothing() {
        let (dir, base) = stale_stack_repo(false);
        let repo = dir.path();
        let git = |args: &[&str]| {
            std::process::Command::new("git")
                .args([
                    "-c",
                    "user.name=t",
                    "-c",
                    "user.email=t@t",
                    "-c",
                    "commit.gpgsign=false",
                ])
                .arg("-C")
                .arg(repo)
                .args(args)
                .output()
                .expect("run git")
        };
        std::fs::write(repo.join("one.txt"), "main\n").unwrap();
        assert!(git(&["add", "."]).status.success());
        assert!(git(&["commit", "-q", "-m", "main moved"]).status.success());
        assert!(
            !git(&["rebase", "main", "feat/one"]).status.success(),
            "stops on the conflict"
        );

        let enq = Arc::new(FakeV2RestackEnqueuer::default());
        let mut loop_ = v2_loop_with_restacker(&enq);
        let rec = spy_re_recorder(&mut loop_);
        let mut blocked = Vec::new();
        let due = ["r".to_string()];
        let mut snapshot = restack_snapshot(repo, &base);
        loop_.re_record_restack(&mut snapshot, "softfig", &due, &mut blocked);

        assert_eq!(blocked.len(), 1, "{blocked:?}");
        assert!(
            blocked[0].starts_with("restack softfig: worktree ")
                && blocked[0].ends_with(" is mid-rebase; bases not re-recorded"),
            "{blocked:?}",
        );

        // The row stays due, so the retry every tick must not alert again.
        loop_.re_record_restack(&mut snapshot, "softfig", &due, &mut blocked);
        assert_eq!(blocked.len(), 1, "one alert, not one per tick: {blocked:?}");
        assert!(rec.settled.lock().unwrap().is_empty(), "still due");

        // The rebase ends, and the retry finishes the job.
        assert!(git(&["rebase", "--abort"]).status.success());
        loop_.re_record_restack(&mut snapshot, "softfig", &due, &mut blocked);
        assert_eq!(*rec.settled.lock().unwrap(), due);
    }

    #[test]
    fn v2_mode_a_persistent_claim_failure_backs_off_and_surfaces_its_reason() {
        let claimer = Arc::new(FakeV2Claimer::default());
        claimer.fail.store(true, Ordering::SeqCst);
        let (mut loop_, _d, backend, _probe) = make_v2(
            vec![opencode_member("a1")],
            FakeV2Source::with(v2_milestone("m1", EntryStatus::Queued, "001", None)),
            std::env::temp_dir().join(format!("v2-entries-backoff-{}", std::process::id())),
            Arc::clone(&claimer),
            Arc::new(FakeV2Parker::default()),
            Policy::default(),
        );

        let r = loop_.tick(0);
        assert_eq!(r.v2_claim_failures.len(), 1, "{r:?}");
        let f = &r.v2_claim_failures[0];
        assert_eq!((f.entry.as_str(), f.streak), ("m1", 1));
        assert_eq!(f.reason, "claim refused", "the reason rides the report");
        assert_eq!(f.retry_secs, v2_claim_backoff_secs(1));
        let mut logger = TickLogger::default();
        let lines = logger.lines(&r);
        assert!(
            lines
                .iter()
                .any(|l| l.contains("m1") && l.contains("claim refused")),
            "the journal line names the reason: {lines:?}",
        );

        // The next tick, inside the backoff: no claim is attempted.
        let r = loop_.tick(1);
        assert_eq!(
            claimer.claims.lock().unwrap().len(),
            1,
            "no re-claim while backing off"
        );
        assert!(r.v2_claim_failures.is_empty());
        assert_eq!(r.held_fresh.len(), 1);
        assert_eq!(r.held_fresh[0].reason, "claim backing off");

        // Past the backoff the claim is retried, and the delay grows.
        let r = loop_.tick(v2_claim_backoff_secs(1) + 1);
        assert_eq!(
            claimer.claims.lock().unwrap().len(),
            2,
            "retried after the backoff"
        );
        assert_eq!(r.v2_claim_failures[0].streak, 2);
        assert!(r.v2_claim_failures[0].retry_secs > v2_claim_backoff_secs(1));
        assert_eq!(backend.spawn_count(), 0);

        // A claim that lands clears the backoff.
        claimer.fail.store(false, Ordering::SeqCst);
        let r = loop_.tick(1_000);
        assert_eq!(r.v2_started.len(), 1, "{r:?}");
        assert!(
            loop_.v2_claim_backoff.is_empty(),
            "success clears the backoff"
        );
    }

    /// F7: an entry that leaves the list takes its backoff and model-override
    /// rows with it; a live entry's rows stay.
    #[test]
    fn v2_mode_an_archived_entry_leaves_no_side_table_rows() {
        let claimer = Arc::new(FakeV2Claimer::default());
        claimer.fail.store(true, Ordering::SeqCst);
        let source = FakeV2Source::with(v2_milestone("m1", EntryStatus::Queued, "001", None));
        let (mut loop_, _d, _backend, _probe) = make_v2(
            vec![opencode_member("a1")],
            source.clone(),
            std::env::temp_dir().join(format!("v2-entries-prune-{}", std::process::id())),
            Arc::clone(&claimer),
            Arc::new(FakeV2Parker::default()),
            Policy::default(),
        );
        loop_.tick(0);
        assert!(
            loop_.v2_claim_backoff.contains_key("m1"),
            "preamble: m1 backs off"
        );
        let unit = Unit::Slice {
            milestone: "m1".into(),
            slice: "001".into(),
        };
        let model = ModelChoice::claude();
        for entry in ["m1", "m2"] {
            loop_
                .v2_model_overrides
                .push((entry.into(), unit.clone(), model.clone()));
        }

        // m1 is archived: the list now carries only m2.
        source.set(v2_milestone("m2", EntryStatus::Queued, "001", None));
        loop_.tick(1);
        assert!(
            !loop_.v2_claim_backoff.contains_key("m1"),
            "{:?}",
            loop_.v2_claim_backoff
        );
        assert_eq!(
            loop_
                .v2_model_overrides
                .iter()
                .map(|(entry, _, _)| entry.as_str())
                .collect::<Vec<_>>(),
            vec!["m2"],
        );
    }

    /// SLICE 006 — an `Absent` v2 source (no `queue.toml`) schedules nothing,
    /// and a v2-mode daemon whose loop was never given seams schedules nothing
    /// either — both fail-closed, never a legacy fallback.
    #[test]
    fn v2_mode_an_absent_source_schedules_nothing() {
        let (mut loop_, _d, backend, _probe) = make_v2(
            vec![opencode_member("a1")],
            FakeV2Source::absent(),
            std::env::temp_dir().join(format!("v2-entries-absent-{}", std::process::id())),
            Arc::new(FakeV2Claimer::default()),
            Arc::new(FakeV2Parker::default()),
            Policy::default(),
        );

        let r = loop_.tick(0);
        assert!(
            r.v2_started.is_empty(),
            "nothing scheduled with no v2 state"
        );
        assert_eq!(backend.spawn_count(), 0, "no spawn with no v2 state");

        // Seams never installed (a v2-mode daemon, a legacy-built loop): the same
        // fail-closed silence — no panic, no legacy fallback.
        let (mut loop2, _d2, backend2, _probe2) = {
            let (drive, d, b, _c, _q, probe) =
                make_claiming(vec![opencode_member("a1")], vec![], Policy::default());
            (drive, d, b, probe)
        };
        let mut cfg = FleetConfig::disabled();
        cfg.queue = QueueMode::V2;
        _d2.set_fleet_config(cfg);
        let r2 = loop2.tick(0);
        assert!(
            r2.v2_started.is_empty(),
            "no seams ⇒ nothing scheduled from v2"
        );
        assert_eq!(
            backend2.spawn_count(),
            0,
            "never a legacy fallback under v2"
        );
    }

    /// SLICE 006 — the holder overlay: an `active` entry whose member is still
    /// registered reads as HELD to every other member (slice 003's contract for
    /// 006), so a second member's pick skips it instead of double-claiming.
    #[test]
    fn v2_mode_an_entry_held_by_a_registered_member_is_not_repicked() {
        let entries_dir =
            std::env::temp_dir().join(format!("v2-entries-holder-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&entries_dir);
        // The source starts with the entry `queued`; after a1's claim the test
        // flips it to `active` (the committed state) and the overlay must make a2
        // skip it.
        let source = FakeV2Source::with(v2_milestone("m1", EntryStatus::Queued, "001", None));
        let (mut loop_, _d, _backend, _probe) = make_v2(
            vec![opencode_member("a1"), opencode_member("a2")],
            source.clone(),
            entries_dir,
            Arc::new(FakeV2Claimer::default()),
            Arc::new(FakeV2Parker::default()),
            Policy::default(),
        );

        let first = loop_.tick(0);
        assert_eq!(first.v2_started.len(), 1, "a1 starts on the queued entry");
        // The committed state after a1's claim: the entry is `active`.
        source.set(v2_milestone("m1", EntryStatus::Active, "001", None));
        let second = loop_.tick(1);
        assert!(
            second.v2_started.is_empty(),
            "a2 must not re-pick a1's active entry: {:?}",
            second.v2_started,
        );
        assert!(
            second
                .held_fresh
                .iter()
                .any(|h| h.agent == "a2" && h.reason == "no workable unit"),
            "a2 is held, naming itself: {:?}",
            second.held_fresh,
        );
    }

    /// Queue-v2-parity slice 002, row 2: a `fleet = false` entry shows under
    /// `growlight status`'s `held:` in v2 mode, from the same hold rule the pick
    /// applies. The v2 list replaces whatever was there (a legacy list from
    /// before a mode flip), and lifting the hold drops the row at the next read.
    #[test]
    fn v2_mode_status_lists_a_human_only_entry_until_the_hold_is_lifted() {
        let entries_dir =
            std::env::temp_dir().join(format!("v2-entries-held-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&entries_dir);
        let human_only = |status| {
            let mut snapshot = v2_milestone("m1", status, "001", None);
            snapshot.entries[0].fleet = false;
            snapshot
        };
        let source = FakeV2Source::with(human_only(EntryStatus::Queued));
        let (mut loop_, d, _backend, _probe) = make_v2(
            vec![opencode_member("a1")],
            source.clone(),
            entries_dir,
            Arc::new(FakeV2Claimer::default()),
            Arc::new(FakeV2Parker::default()),
            Policy::default(),
        );
        let held = |d: &Daemon| d.inner.lock().unwrap().held_parts.clone();
        d.record_held_parts(vec![softfig_ipc::growlightd::HeldPartSummary {
            queue: "default".into(),
            part: "stale".into(),
            reason: "human-only (> Fleet: no)".into(),
        }]);

        assert!(loop_.tick(0).v2_started.is_empty(), "a1 never claims m1");
        assert_eq!(
            held(&d),
            vec![softfig_ipc::growlightd::HeldPartSummary {
                queue: "softfig".into(),
                part: "m1".into(),
                reason: "human-only (fleet = false)".into(),
            }],
            "m1 is listed, and the legacy row is gone",
        );

        // A `blocked` entry is not a hold: it is ineligible on its status.
        source.set(human_only(EntryStatus::Blocked));
        loop_.tick(1);
        assert_eq!(held(&d), vec![], "a blocked entry is not listed as held");

        // The owner lifts the hold: the row drops and a1 takes the entry.
        source.set(v2_milestone("m1", EntryStatus::Queued, "001", None));
        assert_eq!(loop_.tick(2).v2_started.len(), 1, "a1 claims the freed m1");
        assert_eq!(held(&d), vec![], "nothing is held any more");
    }

    /// Queue-v2-parity slice 003, row 3: a `queued` entry before its
    /// `not_before` is listed under `held:` with the time as written, read off
    /// the tick's own clock. The tick at the time lists nothing and claims it.
    #[test]
    fn v2_mode_status_lists_a_not_yet_entry_until_its_start_time() {
        const START: &str = "2026-10-31 02:00 -04:00";
        let at = softfig_ipc::fleet::parse_not_before(START).expect("valid start time");
        let entries_dir =
            std::env::temp_dir().join(format!("v2-entries-not-yet-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&entries_dir);
        let mut snapshot = v2_milestone("m1", EntryStatus::Queued, "001", None);
        snapshot.entries[0].not_before = Some(START.into());
        let source = FakeV2Source::with(snapshot);
        let (mut loop_, d, _backend, _probe) = make_v2(
            vec![opencode_member("a1")],
            source,
            entries_dir,
            Arc::new(FakeV2Claimer::default()),
            Arc::new(FakeV2Parker::default()),
            Policy::default(),
        );
        let held = |d: &Daemon| d.inner.lock().unwrap().held_parts.clone();

        assert!(
            loop_.tick(at - 1).v2_started.is_empty(),
            "a1 waits for m1's time"
        );
        assert_eq!(
            held(&d),
            vec![softfig_ipc::growlightd::HeldPartSummary {
                queue: "softfig".into(),
                part: "m1".into(),
                reason: format!("not yet (not_before {START})"),
            }],
        );

        assert_eq!(
            loop_.tick(at).v2_started.len(),
            1,
            "a1 claims m1 at its time"
        );
        assert_eq!(held(&d), vec![], "nothing is held any more");
    }

    /// Review R1 — a growlightd restart: the new loop has no v2 assignments, the
    /// boot reaper killed every member scope, and the committed state still
    /// reads the entry `active` with its slice `active`. No running member holds
    /// it, so the first free member resumes it (keeperd's re-claim of an active
    /// unit is idempotent). It used to read `Held` to every member forever,
    /// stranding the entry and its repo.
    #[test]
    fn v2_mode_after_a_restart_an_orphaned_active_entry_is_resumed() {
        let entries_dir =
            std::env::temp_dir().join(format!("v2-entries-orphan-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&entries_dir);
        let mut snapshot = v2_milestone("m1", EntryStatus::Active, "001", None);
        snapshot.trees.get_mut("m1").unwrap().items[0].status = SliceStatus::Active;
        let claimer = Arc::new(FakeV2Claimer::default());
        let (mut loop_, _d, _backend, _probe) = make_v2(
            vec![opencode_member("a1")],
            FakeV2Source::with(snapshot),
            entries_dir,
            Arc::clone(&claimer),
            Arc::new(FakeV2Parker::default()),
            Policy::default(),
        );

        let report = loop_.tick(0);
        assert_eq!(
            report
                .v2_started
                .iter()
                .map(|a| (a.agent.as_str(), a.entry.as_str()))
                .collect::<Vec<_>>(),
            vec![("a1", "m1")],
            "the orphan is resumed, not held: {:?}",
            report.held_fresh,
        );
        assert_eq!(
            *claimer.claims.lock().unwrap(),
            vec![("m1".to_string(), Some("001".to_string()))],
            "the re-claim names the entry's active unit",
        );
    }

    /// Review R3 — §2: a walk stopped at a human-`blocked` slice makes the entry
    /// ineligible, and growlightd alerts ONCE. The block lands on the report on
    /// the tick it is first seen and stays quiet while it persists; once the
    /// walk moves on, the next block is a new incident and alerts again.
    #[test]
    fn v2_mode_a_blocked_walk_alerts_once_per_incident() {
        let entries_dir =
            std::env::temp_dir().join(format!("v2-entries-walk-blocked-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&entries_dir);
        let blocked = || {
            let mut snapshot = v2_milestone("m1", EntryStatus::Queued, "001", None);
            snapshot.trees.get_mut("m1").unwrap().items[0].status = SliceStatus::Blocked;
            snapshot
        };
        let source = FakeV2Source::with(blocked());
        let (mut loop_, _d, _backend, _probe) = make_v2(
            vec![opencode_member("a1")],
            source.clone(),
            entries_dir,
            Arc::new(FakeV2Claimer::default()),
            Arc::new(FakeV2Parker::default()),
            Policy::default(),
        );

        let first = loop_.tick(0);
        assert_eq!(
            first.v2_walk_blocked,
            vec!["m1:001".to_string()],
            "alerted on first sight"
        );
        assert!(
            first.v2_started.is_empty(),
            "the stopped entry is ineligible"
        );
        assert!(
            loop_.tick(1).v2_walk_blocked.is_empty(),
            "a persisting block stays quiet"
        );

        // The human unblocks the slice: the walk moves on, the memory clears.
        source.set(v2_milestone("m1", EntryStatus::Queued, "001", None));
        assert!(loop_.tick(2).v2_walk_blocked.is_empty());
        source.set(blocked());
        assert_eq!(
            loop_.tick(3).v2_walk_blocked,
            vec!["m1:001".to_string()],
            "a new block is a new incident",
        );
    }

    /// SLICE 006 — a v2 member exiting on a human-block parks its ENTRY (the v2
    /// `queue_v2_set_status(entry, blocked)`), recorded on the report for the
    /// journal — the v2 twin of the legacy item-park.
    #[test]
    fn v2_mode_a_human_block_exit_parks_the_entry() {
        let entries_dir =
            std::env::temp_dir().join(format!("v2-entries-blocked-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&entries_dir);
        let parker = Arc::new(FakeV2Parker::default());
        let source = FakeV2Source::with(v2_milestone("m1", EntryStatus::Queued, "001", None));
        let (mut loop_, _d, backend, _probe) = make_v2(
            vec![opencode_member("a1")],
            source.clone(),
            entries_dir,
            Arc::new(FakeV2Claimer::default()),
            Arc::clone(&parker),
            Policy::default(),
        );

        let first = loop_.tick(0);
        assert_eq!(first.v2_started.len(), 1, "a1 starts");
        // The member exits on a human-block: terminal status on its baton. The
        // committed state models keeperd's park write: the entry reads `blocked`.
        backend.set_baton("a1", "BLOCKED_ON_HUMAN");
        backend.set_health("a1", AgentHealth::Exited { code: 0 });
        source.set(v2_milestone("m1", EntryStatus::Blocked, "001", None));
        let second = loop_.tick(1);
        assert_eq!(
            second.v2_parked,
            vec![V2Assignment {
                agent: "a1".into(),
                entry: "m1".into(),
                unit: Unit::Slice {
                    milestone: "m1".into(),
                    slice: "001".into(),
                },
                resolved_model: ModelChoice::opencode(softfig_ipc::model_choice::DEEPSEEK_FLASH),
                repo: None,
            }],
            "the released member's assignment is recorded as parked",
        );
        assert_eq!(
            *parker.parked.lock().unwrap(),
            vec!["m1".to_string()],
            "the entry is parked via the keeperd set_status op",
        );
    }

    // ---- queue v2 member verbs (slice 008) ----

    /// SLICE 008 — the member verbs validate against the LIVE assignment the
    /// drive loop mirrors to the daemon, over a fresh read of the v2 list; a
    /// non-member is refused; and a refusal leaves the session running — the
    /// fake backend's member is neither killed, re-rolled nor re-spawned, and
    /// keeps its assignment. (A pass is validation only: the handshake's
    /// execution half is not built, so it too leaves the session alone.)
    #[test]
    fn v2_member_verbs_validate_against_the_live_assignment_and_a_refusal_leaves_the_session_running()
     {
        use softfig_ipc::growlightd::{
            MEMBER_VERB_REFUSED, MemberVerbReply, RefusalCode, op as gop,
        };
        use softfig_ipc::queue_v2::{
            Entry, Project, QUEUE_FILE, QueueToml, SliceItem, SlicesToml, slices_file,
        };
        use softfig_ipc::{Request, Response};

        // The garden as keeperd's claim left it: m1 active, its slice 001 active.
        let root = std::env::temp_dir().join(format!("v2-member-verbs-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let write = |rel: &str, content: String| {
            let path = root.join(rel);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, content).unwrap();
        };
        write(
            QUEUE_FILE,
            QueueToml::new(
                vec![Project {
                    name: "softfig".into(),
                    repo: "/garden".into(),
                    main: "main".into(),
                }],
                vec![Entry {
                    id: "m1".into(),
                    kind: EntryKind::Milestone,
                    title: "m1".into(),
                    project: "softfig".into(),
                    lane: Lane::Normal,
                    status: EntryStatus::Active,
                    after: vec![],
                    added: "2026-10-14T00:00:00Z".into(),
                    branch: "feat/m1".into(),
                    parent: String::new(),
                    base: String::new(),
                    claimed: "2026-10-14T00:01:00Z".into(),
                    follow_ups: 0,
                    pending_status: None,
                    auto_restack: true,
                    fleet: true,
                    not_before: None,
                }],
            )
            .to_toml()
            .unwrap(),
        );
        write(
            &slices_file("m1"),
            SlicesToml::new(
                "m1".into(),
                vec![SliceItem {
                    kind: SliceKind::Slice,
                    id: "001".into(),
                    status: SliceStatus::Active,
                    follow_ups: Some(0),
                }],
            )
            .to_toml()
            .unwrap(),
        );

        let entries_dir = root.join("entries");
        let (mut loop_, d, backend, _probe) = make_v2(
            vec![opencode_member("a1")],
            FakeV2Source::with(v2_milestone("m1", EntryStatus::Queued, "001", None)),
            entries_dir,
            Arc::new(FakeV2Claimer::default()),
            Arc::new(FakeV2Parker::default()),
            Policy::default(),
        );
        d.inner.lock().unwrap().config.garden_root = root.clone();

        assert!(
            d.v2_assignment("a1").is_none(),
            "nothing assigned before the first tick"
        );
        let r = loop_.tick(0);
        assert_eq!(r.v2_started.len(), 1, "a1 is spawned on m1/001: {r:?}");
        assert_eq!(
            d.v2_assignment("a1").as_ref(),
            r.v2_started.first(),
            "the tick mirrors its assignment for the verbs",
        );

        let call = |member: Option<&str>, verb: &str, args: serde_json::Value| -> MemberVerbReply {
            let mut envelope = serde_json::json!({ "args": args });
            if let Some(member) = member {
                envelope["member"] = member.into();
            }
            match crate::server::member_verb(&d, &Request::new(verb, envelope)) {
                Response::Ok { data, .. } => serde_json::from_value(data).unwrap(),
                Response::Err { error, .. } => panic!("{verb}: transport error {error}"),
            }
        };
        let baton = "---\nstatus: IN_PROGRESS\nitem: m1\n---\n# NEXT ACTION\nnext\n";

        // A non-member, and a member holding no assignment, are refused.
        let reply = call(
            None,
            gop::GROWLIGHT_COMPLETE_SLICE,
            serde_json::json!({ "summary": "s", "baton": baton }),
        );
        assert_eq!(reply.code, Some(RefusalCode::NotAMember));
        let reply = call(
            Some("a9"),
            gop::GROWLIGHT_COMPLETE_SLICE,
            serde_json::json!({ "summary": "s", "baton": baton }),
        );
        assert_eq!(reply.code, Some(RefusalCode::NotYourSession));

        // a1's own call, refused on its reason …
        let reply = call(
            Some("a1"),
            gop::GROWLIGHT_ADD_FOLLOW_UP_SESSION,
            serde_json::json!({ "reason": "out_of_coffee", "baton": baton }),
        );
        assert_eq!(reply.state, MEMBER_VERB_REFUSED);
        assert_eq!(reply.code, Some(RefusalCode::UnknownReason));

        // … and the session keeps running: the next tick neither kills, rolls,
        // nor re-spawns a1, and its assignment stands.
        let r = loop_.tick(1);
        assert!(r.v2_started.is_empty(), "no new spawn: {r:?}");
        assert!(
            r.exit_dispositions.is_empty() && r.rerolls.is_empty() && r.retired.is_empty(),
            "{r:?}"
        );
        assert_eq!(backend.spawned_specs().len(), 1, "still the one spawn");
        assert_eq!(backend.kill_count(), 0, "nothing killed");
        assert!(d.v2_assignment("a1").is_some(), "a1 still holds m1/001");

        // A well-formed call validates against the live assignment; with no
        // handshake seams installed it can't commit, so it errors and the
        // session keeps its assignment (slice 009's fail-closed path).
        let envelope =
            serde_json::json!({ "member": "a1", "args": { "summary": "s", "baton": baton } });
        match crate::server::member_verb(&d, &Request::new(gop::GROWLIGHT_COMPLETE_SLICE, envelope))
        {
            Response::Err { error, .. } => assert!(error.contains("no handshake seams"), "{error}"),
            Response::Ok { data, .. } => panic!("committed without seams: {data}"),
        }
        assert!(d.v2_assignment("a1").is_some(), "a1 still holds m1/001");
        let _ = std::fs::remove_dir_all(&root);
    }

    // ---- queue v2 handshake execution (slice 009) ----
    //
    // The fake-backend tests the slice's acceptance names. The loop and the
    // server read the SAME temp garden through the real v2 source, keeperd is
    // a recording spy, and the test plays keeperd's commit by rewriting the
    // files the spy's ops would have changed.

    use crate::member_handoff::tests::SpyKeeper;
    use crate::member_handoff::{HandoffSeams, KeeperOp};
    use softfig_ipc::growlightd::{
        MEMBER_VERB_OK, MemberVerbReply, NextUnit, RefusalCode, op as gop,
    };
    use softfig_ipc::queue_v2::{
        ArchivedEntry, Entry, FinalStatus, Project, QUEUE_ARCHIVE_FILE, QUEUE_FILE,
        QueueArchiveToml, QueueToml, SliceItem, SlicesToml, slices_file,
    };
    use softfig_ipc::verbs::DaemonStatusArg;

    /// A throwaway garden the v2 source reads.
    struct TestGarden {
        root: PathBuf,
        /// A real git repo (at `root/repo`, one `main` commit) so the §8
        /// first-claim stack computation (queue-v2-git slice 002) can resolve
        /// `main` when a `Queued` entry is first claimed.
        repo: PathBuf,
    }

    impl TestGarden {
        fn new(tag: &str) -> Self {
            let root =
                std::env::temp_dir().join(format!("v2-handshake-{tag}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&root);
            std::fs::create_dir_all(&root).unwrap();
            let repo = root.join("repo");
            std::fs::create_dir_all(&repo).unwrap();
            let git = |args: &[&str]| {
                let ok = std::process::Command::new("git")
                    .args([
                        "-c",
                        "user.name=t",
                        "-c",
                        "user.email=t@t",
                        "-c",
                        "commit.gpgsign=false",
                    ])
                    .arg("-C")
                    .arg(&repo)
                    .args(args)
                    .stdout(std::process::Stdio::null())
                    .stderr(std::process::Stdio::null())
                    .status()
                    .expect("run git")
                    .success();
                assert!(ok, "git {args:?}");
            };
            git(&["init", "-q", "-b", "main"]);
            std::fs::write(repo.join("a.txt"), "base\n").unwrap();
            git(&["add", "."]);
            git(&["commit", "-q", "-m", "base"]);
            Self { root, repo }
        }
        fn main_tip(&self) -> String {
            let out = std::process::Command::new("git")
                .arg("-C")
                .arg(&self.repo)
                .args(["rev-parse", "main"])
                .output()
                .expect("run git");
            String::from_utf8(out.stdout).unwrap().trim().to_string()
        }
        /// Commit on `main` and return the new tip.
        fn advance_main(&self) -> String {
            let ok = std::process::Command::new("git")
                .args([
                    "-c",
                    "user.name=t",
                    "-c",
                    "user.email=t@t",
                    "-c",
                    "commit.gpgsign=false",
                ])
                .arg("-C")
                .arg(&self.repo)
                .args(["commit", "-q", "--allow-empty", "-m", "moved"])
                .status()
                .expect("run git")
                .success();
            assert!(ok, "git commit");
            self.main_tip()
        }
        fn write(&self, rel: &str, content: &str) {
            let path = self.root.join(rel);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, content).unwrap();
        }
        /// `queue.toml` with these rows, all in project `softfig`.
        fn queue(&self, entries: Vec<Entry>) {
            self.queue_in(&self.repo, entries);
        }
        /// [`Self::queue`] with project `softfig` naming `repo`.
        fn queue_in(&self, repo: &Path, entries: Vec<Entry>) {
            let project = Project {
                name: "softfig".into(),
                repo: repo.display().to_string(),
                main: "main".into(),
            };
            self.write(
                QUEUE_FILE,
                &QueueToml::new(vec![project], entries).to_toml().unwrap(),
            );
        }
        /// `m`'s `slices.toml`: `(id, status, follow_ups)` in order.
        fn slices(&self, m: &str, items: &[(&str, SliceStatus, u64)]) {
            let items = items
                .iter()
                .map(|(id, status, follow_ups)| SliceItem {
                    kind: SliceKind::Slice,
                    id: (*id).into(),
                    status: *status,
                    follow_ups: Some(*follow_ups),
                })
                .collect();
            self.write(
                &slices_file(m),
                &SlicesToml::new(m.into(), items).to_toml().unwrap(),
            );
        }
        /// `m`'s `slices.toml` with slices and sub-milestones mixed:
        /// `(kind, id, status, follow_ups)`, a sub's count ignored.
        fn tree(&self, m: &str, items: &[(SliceKind, &str, SliceStatus, u64)]) {
            let items = items
                .iter()
                .map(|(kind, id, status, follow_ups)| SliceItem {
                    kind: *kind,
                    id: (*id).into(),
                    status: *status,
                    follow_ups: (*kind == SliceKind::Slice).then_some(*follow_ups),
                })
                .collect();
            self.write(
                &slices_file(m),
                &SlicesToml::new(m.into(), items).to_toml().unwrap(),
            );
        }
    }

    impl Drop for TestGarden {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.root);
        }
    }

    fn row(id: &str, kind: EntryKind, lane: Lane, status: EntryStatus) -> Entry {
        Entry {
            id: id.into(),
            kind,
            title: id.into(),
            project: "softfig".into(),
            lane,
            status,
            after: vec![],
            added: "2026-10-14T00:00:00Z".into(),
            branch: format!("feat/{id}"),
            parent: String::new(),
            base: String::new(),
            claimed: if status == EntryStatus::Queued {
                String::new()
            } else {
                "2026-10-14T00:01:00Z".into()
            },
            follow_ups: 0,
            pending_status: None,
            auto_restack: true,
            fleet: true,
            not_before: None,
        }
    }

    fn milestone_row(id: &str, status: EntryStatus) -> Entry {
        row(id, EntryKind::Milestone, Lane::Normal, status)
    }

    /// A v2 loop over the garden's real v2 source, with the server-side
    /// handshake seams installed over a spy keeper; both sides share one
    /// entry-baton store.
    #[allow(clippy::type_complexity)]
    fn make_handshake(
        fleet: Vec<FleetMember>,
        garden: &TestGarden,
    ) -> (
        DriveLoop,
        Daemon,
        Arc<FakeFleet>,
        Arc<FakeV2Claimer>,
        Arc<FakeV2Parker>,
        Arc<SpyKeeper>,
    ) {
        let (drive, d, backend, _legacy_claimer, _legacy_parker, _queues, _probe) =
            make_full(fleet, vec![], Policy::default());
        let mut cfg = FleetConfig::disabled();
        cfg.queue = QueueMode::V2;
        d.set_fleet_config(cfg);
        d.inner.lock().unwrap().config.garden_root = garden.root.clone();
        let entries = garden.root.join("entries");
        let claimer = Arc::new(FakeV2Claimer::default());
        let parker = Arc::new(FakeV2Parker::default());
        let drive = drive.with_v2(V2Seams {
            source: Box::new(crate::v2_source::V2Source::new(garden.root.clone())),
            entries: FsEntryBatonStore::new(entries.clone(), "garden"),
            member_writer: Box::new(Arc::clone(&backend)),
            claimer: Box::new(Arc::clone(&claimer)),
            parker: Box::new(Arc::clone(&parker)),
            restacker: Box::new(FakeV2RestackEnqueuer::default()),
            re_recorder: Box::new(FakeV2BaseReRecorder::default()),
        });
        let keeper = Arc::new(SpyKeeper::default());
        let mut d = d;
        d.v2_handoff = Some(Arc::new(HandoffSeams {
            keeper: Box::new(Arc::clone(&keeper)),
            entries: FsEntryBatonStore::new(entries, "garden"),
        }));
        (drive, d, backend, claimer, parker, keeper)
    }

    /// Call a member verb as `member` through the server's handler.
    fn verb_call(d: &Daemon, member: &str, verb: &str, args: serde_json::Value) -> MemberVerbReply {
        let envelope = serde_json::json!({ "member": member, "args": args });
        match crate::server::member_verb(d, &softfig_ipc::Request::new(verb, envelope)) {
            softfig_ipc::Response::Ok { data, .. } => serde_json::from_value(data).unwrap(),
            softfig_ipc::Response::Err { error, .. } => panic!("{verb}: transport error {error}"),
        }
    }

    fn handoff_baton(item: &str, status: &str, next: &str) -> String {
        format!("---\nstatus: {status}\nitem: {item}\n---\n# NEXT ACTION\n{next}\n")
    }

    /// SLICE 009 — complete_slice end to end: the server commits (the session
    /// log, then the slice `done`), stores the baton as the entry's and replies
    /// `ok` with the next unit; a repeat call is refused (the session no longer
    /// holds the work); the loop lets the live session finish its turn inside
    /// the grace, kills it once the grace runs out, and step 3 re-picks the
    /// member onto the entry's next slice with the stored baton copied in.
    #[test]
    fn v2_complete_slice_commits_stores_the_baton_and_rolls_after_the_grace() {
        let garden = TestGarden::new("complete-slice");
        garden.queue(vec![milestone_row("m1", EntryStatus::Queued)]);
        garden.slices(
            "m1",
            &[
                ("001", SliceStatus::Queued, 0),
                ("002", SliceStatus::Queued, 0),
            ],
        );
        let (mut loop_, d, backend, claimer, parker, keeper) =
            make_handshake(vec![opencode_member("a1")], &garden);

        let r = loop_.tick(0);
        assert_eq!(r.v2_started.len(), 1, "a1 starts on m1/001: {r:?}");
        // keeperd's claim, as the files show it.
        garden.queue(vec![milestone_row("m1", EntryStatus::Active)]);
        garden.slices(
            "m1",
            &[
                ("001", SliceStatus::Active, 0),
                ("002", SliceStatus::Queued, 0),
            ],
        );

        let baton = handoff_baton("m1", "IN_PROGRESS", "start slice 002");
        let reply = verb_call(
            &d,
            "a1",
            gop::GROWLIGHT_COMPLETE_SLICE,
            serde_json::json!({ "summary": "built 001", "baton": baton }),
        );
        assert_eq!(
            reply,
            MemberVerbReply::ok(
                gop::GROWLIGHT_COMPLETE_SLICE,
                "m1",
                "001",
                Some(NextUnit {
                    entry: "m1".into(),
                    unit: "002".into()
                }),
                vec![],
            ),
        );
        assert_eq!(
            *keeper.ops.lock().unwrap(),
            vec![
                KeeperOp::SessionLog {
                    entry: "m1".into(),
                    unit: Some("001".into()),
                    line: "completed · deepseek/deepseek-flash · member a1 · $? · built 001".into(),
                },
                KeeperOp::SetStatus {
                    entry: "m1".into(),
                    unit: Some("001".into()),
                    new: DaemonStatusArg::Done,
                },
            ],
            "the commit: the session log first, then the slice done",
        );
        assert_eq!(
            std::fs::read_to_string(garden.root.join("entries/m1/baton.md")).unwrap(),
            baton,
            "the verb's baton is the entry's now",
        );
        let again = verb_call(
            &d,
            "a1",
            gop::GROWLIGHT_COMPLETE_SLICE,
            serde_json::json!({ "summary": "again", "baton": baton }),
        );
        assert_eq!(again.code, Some(RefusalCode::NotYourSession), "{again:?}");
        // keeperd's commit, as the files show it.
        garden.slices(
            "m1",
            &[
                ("001", SliceStatus::Done, 0),
                ("002", SliceStatus::Queued, 0),
            ],
        );

        // The agent is still ending its turn: inside the grace, nothing happens.
        backend.set_health("a1", AgentHealth::Alive { last_active: 1 });
        let r = loop_.tick(1);
        assert!(r.v2_handoffs.is_empty() && r.v2_started.is_empty(), "{r:?}");
        assert_eq!(backend.kill_count(), 0);
        assert!(
            d.v2_assignment("a1").is_none(),
            "the handed-off session is not re-mirrored"
        );

        // The grace runs out: the session is killed and a1 re-picked onto m1/002.
        let r = loop_.tick(1 + crate::fleet::DEFAULT_ROLL_GRACE_SECS as i64);
        assert_eq!(
            backend.kill_count(),
            1,
            "the lingering session is terminated"
        );
        assert_eq!(r.v2_handoffs.len(), 1, "{r:?}");
        assert!(r.v2_handoffs[0].killed);
        assert!(
            r.v2_paused.is_empty(),
            "a1 resumed its own entry: nothing paused"
        );
        assert!(parker.paused.lock().unwrap().is_empty());
        assert_eq!(
            r.v2_started
                .iter()
                .map(|a| (a.agent.as_str(), a.entry.as_str(), v2_unit_label(&a.unit)))
                .collect::<Vec<_>>(),
            vec![("a1", "m1", "slice 002".to_string())],
        );
        assert_eq!(
            claimer.claims.lock().unwrap().last(),
            Some(&("m1".to_string(), Some("002".to_string())))
        );
        assert_eq!(
            backend.member_writes().last(),
            Some(&("a1".to_string(), baton.clone())),
            "the stored baton is copied into the member's path at the re-spawn",
        );
        assert_eq!(
            d.v2_assignment("a1").map(|a| a.unit),
            Some(Unit::Slice {
                milestone: "m1".into(),
                slice: "002".into(),
            })
        );
    }

    /// SLICE 009 — follow-ups count across successive handshakes (§7): each
    /// counted follow-up writes the unit's count + 1 from the committed state,
    /// the member resumes the same slice after its session exits, and the
    /// second handshake counts on from the first.
    #[test]
    fn v2_follow_ups_count_across_successive_handshakes() {
        let garden = TestGarden::new("follow-ups");
        garden.queue(vec![milestone_row("m1", EntryStatus::Queued)]);
        garden.slices("m1", &[("001", SliceStatus::Queued, 0)]);
        let (mut loop_, d, backend, claimer, _parker, keeper) =
            make_handshake(vec![opencode_member("a1")], &garden);
        loop_.tick(0);
        garden.queue(vec![milestone_row("m1", EntryStatus::Active)]);

        for (round, now) in [(1u64, 1i64), (2, 2)] {
            garden.slices("m1", &[("001", SliceStatus::Active, round - 1)]);
            let reply = verb_call(
                &d,
                "a1",
                gop::GROWLIGHT_ADD_FOLLOW_UP_SESSION,
                serde_json::json!({
                    "reason": "context_full",
                    "baton": handoff_baton("m1", "IN_PROGRESS", "keep going"),
                }),
            );
            assert_eq!(reply.state, MEMBER_VERB_OK, "{reply:?}");
            assert_eq!(
                reply.next,
                Some(NextUnit {
                    entry: "m1".into(),
                    unit: "001".into()
                })
            );
            assert_eq!(
                keeper.ops.lock().unwrap().last(),
                Some(&KeeperOp::FollowUps {
                    entry: "m1".into(),
                    unit: Some("001".into()),
                    count: round,
                }),
                "handshake {round} counts {round}",
            );
            // The session exits on its own; a1 resumes the same slice.
            backend.set_health("a1", AgentHealth::Exited { code: 0 });
            let r = loop_.tick(now);
            assert_eq!(r.v2_handoffs.len(), 1, "{r:?}");
            assert!(!r.v2_handoffs[0].killed, "an exited session is not killed");
            assert_eq!(r.v2_started.len(), 1, "a1 resumes m1/001: {r:?}");
            assert!(r.crashes.is_empty() && r.rerolls.is_empty(), "{r:?}");
            backend.set_health("a1", AgentHealth::Alive { last_active: now });
        }
        assert_eq!(backend.kill_count(), 0);
        assert_eq!(
            claimer.claims.lock().unwrap().as_slice(),
            vec![("m1".to_string(), Some("001".to_string())); 3].as_slice(),
            "the first claim, then two idempotent re-claims of the same slice",
        );
    }

    /// SLICE 009 — preemption at the handshake (§9): an urgent entry queued
    /// while a1 works takes a1 at its next verb, and the entry it rolled from
    /// becomes `paused` (its repo slot and counter kept) rather than staying
    /// `active` with nobody running it.
    #[test]
    fn v2_urgent_work_preempts_at_the_handshake_and_pauses_the_rolled_entry() {
        let garden = TestGarden::new("preempt");
        garden.queue(vec![milestone_row("m1", EntryStatus::Queued)]);
        garden.slices("m1", &[("001", SliceStatus::Queued, 0)]);
        let (mut loop_, d, backend, claimer, parker, _keeper) =
            make_handshake(vec![opencode_member("a1")], &garden);
        loop_.tick(0);
        // m1 is claimed; an urgent task arrives meanwhile (urgent rows lead the file).
        garden.queue(vec![
            row("070", EntryKind::Task, Lane::Urgent, EntryStatus::Queued),
            milestone_row("m1", EntryStatus::Active),
        ]);
        garden.slices("m1", &[("001", SliceStatus::Active, 0)]);

        let reply = verb_call(
            &d,
            "a1",
            gop::GROWLIGHT_ADD_FOLLOW_UP_SESSION,
            serde_json::json!({
                "reason": "context_full",
                "baton": handoff_baton("m1", "IN_PROGRESS", "resume 001"),
            }),
        );
        assert_eq!(reply.state, MEMBER_VERB_OK, "{reply:?}");
        backend.set_health("a1", AgentHealth::Exited { code: 0 });
        let r = loop_.tick(1);

        assert_eq!(
            *parker.paused.lock().unwrap(),
            vec!["m1".to_string()],
            "the rolled entry pauses"
        );
        assert_eq!(r.v2_paused, vec![("a1".to_string(), "m1".to_string())]);
        assert_eq!(
            r.v2_started
                .iter()
                .map(|a| (a.entry.as_str(), &a.unit))
                .collect::<Vec<_>>(),
            vec![("070", &Unit::Entry)],
            "the urgent task runs",
        );
        assert_eq!(
            claimer.claims.lock().unwrap().last(),
            Some(&("070".to_string(), None))
        );
    }

    /// V18: a first claim failed and left its seed behind, then the stack moved
    /// before the retry. The baton the member boots from names the base the
    /// landing claim records, and nothing else in the stored seed changes.
    #[test]
    fn v2_a_retried_first_claim_rewrites_the_seeds_base_line() {
        let garden = TestGarden::new("retry-base");
        garden.queue(vec![milestone_row("m1", EntryStatus::Queued)]);
        garden.slices("m1", &[("001", SliceStatus::Queued, 0)]);
        let (mut loop_, _d, backend, claimer, _parker, _keeper) =
            make_handshake(vec![opencode_member("a1")], &garden);
        let stored = garden.root.join("entries/m1/baton.md");

        claimer.fail.store(true, Ordering::SeqCst);
        let r = loop_.tick(0);
        assert_eq!(r.v2_claim_failures.len(), 1, "{r:?}");
        let old = garden.main_tip();
        let seeded = std::fs::read_to_string(&stored).expect("the failed attempt seeded");
        assert!(
            seeded.contains(&format!("create feat/m1 from {old}")),
            "{seeded}"
        );

        let new = garden.advance_main();
        claimer.fail.store(false, Ordering::SeqCst);
        let r = loop_.tick(1_000);
        assert_eq!(r.v2_started.len(), 1, "{r:?}");

        assert_eq!(
            claimer.bases.lock().unwrap().last(),
            Some(&Some(new.clone())),
            "the landing claim records the moved base",
        );
        let baton = std::fs::read_to_string(&stored).unwrap();
        assert_eq!(baton, seeded.replace(&old, &new), "only the line changes");
        let writes = backend.member_writes();
        assert_eq!(
            writes.last().unwrap().1,
            baton,
            "the member boots from the rewritten baton"
        );
    }

    /// Report 171: the entry's branch already exists with work on it. The first
    /// claim records the merge-base and seeds `resume <branch>` — never `create`,
    /// which would invite a `checkout -B` over the branch's commits.
    #[test]
    fn v2_a_first_claim_of_an_existing_branch_seeds_resume_not_create() {
        let garden = TestGarden::new("existing-branch");
        let base = garden.main_tip();
        for args in [
            &["checkout", "-q", "-b", "feat/m1"][..],
            &["commit", "-q", "--allow-empty", "-m", "work"][..],
            &["checkout", "-q", "main"][..],
        ] {
            let ok = std::process::Command::new("git")
                .args([
                    "-c",
                    "user.name=t",
                    "-c",
                    "user.email=t@t",
                    "-c",
                    "commit.gpgsign=false",
                ])
                .arg("-C")
                .arg(&garden.repo)
                .args(args)
                .status()
                .expect("run git")
                .success();
            assert!(ok, "git {args:?}");
        }
        garden.advance_main();
        garden.queue(vec![milestone_row("m1", EntryStatus::Queued)]);
        garden.slices("m1", &[("001", SliceStatus::Queued, 0)]);
        let (mut loop_, _d, backend, claimer, _parker, _keeper) =
            make_handshake(vec![opencode_member("a1")], &garden);

        let r = loop_.tick(0);
        assert_eq!(r.v2_started.len(), 1, "{r:?}");
        assert_eq!(
            claimer.bases.lock().unwrap().last(),
            Some(&Some(base)),
            "the claim records the branch's merge-base with main",
        );
        let baton = std::fs::read_to_string(garden.root.join("entries/m1/baton.md")).unwrap();
        assert!(baton.contains("# FIRST STEP\nresume feat/m1\n"), "{baton}");
        assert!(!baton.contains("create "), "no create line: {baton}");
        assert_eq!(backend.member_writes().last().unwrap().1, baton);
    }

    /// Report 171: a project whose repo is not a git repo fails the claim with a
    /// reason that names the entry and the path, and backs off like any failed
    /// claim — no spawn, and no claim written.
    #[test]
    fn v2_a_first_claim_in_a_non_repo_project_names_it_and_backs_off() {
        let garden = TestGarden::new("non-repo");
        let plain = garden.root.join("not-a-repo");
        std::fs::create_dir_all(&plain).unwrap();
        garden.queue_in(&plain, vec![milestone_row("m1", EntryStatus::Queued)]);
        garden.slices("m1", &[("001", SliceStatus::Queued, 0)]);
        let (mut loop_, _d, backend, claimer, _parker, _keeper) =
            make_handshake(vec![opencode_member("a1")], &garden);

        let r = loop_.tick(0);
        assert_eq!(r.v2_claim_failures.len(), 1, "{r:?}");
        let f = &r.v2_claim_failures[0];
        assert!(f.reason.contains("m1"), "{}", f.reason);
        assert!(
            f.reason.contains(&plain.display().to_string()),
            "{}",
            f.reason
        );
        assert!(f.reason.contains("not a git repository"), "{}", f.reason);
        assert!(
            claimer.bases.lock().unwrap().is_empty(),
            "nothing was claimed"
        );
        assert_eq!(backend.spawn_count(), 0);

        let r = loop_.tick(1);
        assert!(
            r.v2_claim_failures.is_empty(),
            "backing off, not retried every tick: {r:?}"
        );
    }

    /// V18: a restack has no branch, so its seed tells the session to create
    /// none. The store and the member's copy both go without the line.
    #[test]
    fn v2_a_restack_seed_names_no_branch_to_create() {
        let mut restack = row("072", EntryKind::Restack, Lane::Urgent, EntryStatus::Queued);
        restack.branch = String::new();
        let garden = TestGarden::new("restack-seed");
        garden.queue(vec![restack]);
        let (mut loop_, _d, backend, claimer, _parker, _keeper) =
            make_handshake(vec![opencode_member("a1")], &garden);

        let r = loop_.tick(0);
        assert_eq!(r.v2_started.len(), 1, "{r:?}");
        assert_eq!(
            *claimer.bases.lock().unwrap(),
            vec![None],
            "a restack records no base"
        );
        let baton = std::fs::read_to_string(garden.root.join("entries/072/baton.md")).unwrap();
        assert!(baton.contains("item: 072"), "{baton}");
        for gone in ["create ", "<branch>", "<base>", "# FIRST STEP"] {
            assert!(!baton.contains(gone), "{gone:?} in {baton}");
        }
        assert_eq!(backend.member_writes().last().unwrap().1, baton);
    }

    /// V18's other half: keeperd records a base only on a `queued` or `paused`
    /// row with no `claimed`, so no other claim may touch the baton's line, even
    /// though main moved. A resume keeps it, and so does an `active` row that
    /// never recorded a claim, which also asks keeperd to record nothing.
    #[test]
    fn v2_a_claim_that_records_no_base_leaves_the_baton_alone() {
        let unclaimed_active = {
            let mut r = milestone_row("m1", EntryStatus::Active);
            r.claimed = String::new();
            r
        };
        for (tag, entry, slice) in [
            (
                "resume",
                milestone_row("m1", EntryStatus::Paused),
                SliceStatus::Queued,
            ),
            ("active", unclaimed_active, SliceStatus::Active),
        ] {
            let garden = TestGarden::new(&format!("keep-base-{tag}"));
            garden.queue(vec![entry]);
            garden.slices("m1", &[("001", slice, 0)]);
            let (mut loop_, _d, backend, claimer, _parker, _keeper) =
                make_handshake(vec![opencode_member("a1")], &garden);
            let stored = "---\nstatus: IN_PROGRESS\nitem: m1\n---\n# NEXT ACTION\ngo\n\n\
                          # FIRST STEP\ncreate feat/m1 from recorded\n";
            garden.write("entries/m1/baton.md", stored);
            garden.advance_main();

            let r = loop_.tick(0);
            assert_eq!(r.v2_started.len(), 1, "{tag}: {r:?}");
            assert_eq!(*claimer.bases.lock().unwrap(), vec![None], "{tag}");
            let baton = std::fs::read_to_string(garden.root.join("entries/m1/baton.md")).unwrap();
            assert_eq!(baton, stored, "{tag}");
            assert_eq!(backend.member_writes().last().unwrap().1, stored, "{tag}");
        }
    }

    /// F2 + V8, over a real two-member loop: the restack a drop leaves is not
    /// picked while the child's session lives, even across its re-roll. When
    /// the child hands off the restack runs alone, and normal work resumes
    /// after it, with no deadlock at any tick.
    #[test]
    fn v2_a_restack_waits_for_the_active_child_then_normal_work_resumes() {
        let restack = |status| {
            let mut r = row("072", EntryKind::Restack, Lane::Urgent, status);
            r.branch = String::new();
            r
        };
        let task = |status| row("071", EntryKind::Task, Lane::Normal, status);
        let started = |r: &TickReport| {
            r.v2_started
                .iter()
                .map(|a| a.entry.clone())
                .collect::<Vec<_>>()
        };
        let garden = TestGarden::new("restack-waits");
        garden.queue(vec![
            task(EntryStatus::Queued),
            milestone_row("m2", EntryStatus::Queued),
        ]);
        garden.slices("m2", &[("001", SliceStatus::Queued, 0)]);
        let (mut loop_, d, backend, claimer, parker, _keeper) =
            make_handshake(vec![opencode_member("a1"), opencode_member("a2")], &garden);
        let r = loop_.tick(0);
        assert_eq!(started(&r), vec!["071".to_string()], "{r:?}");

        // The drop's one write: the child runs on, its restack row leads.
        garden.queue(vec![
            restack(EntryStatus::Queued),
            task(EntryStatus::Active),
            milestone_row("m2", EntryStatus::Queued),
        ]);
        let r = loop_.tick(1);
        assert!(
            r.v2_started.is_empty(),
            "a2 stays free, a1 holds the child: {r:?}"
        );

        // A re-roll is not a hand-off: the child keeps going, unpaused.
        let reply = verb_call(
            &d,
            "a1",
            gop::GROWLIGHT_ADD_FOLLOW_UP_SESSION,
            serde_json::json!({
                "reason": "context_full",
                "baton": handoff_baton("071", "IN_PROGRESS", "resume"),
            }),
        );
        assert_eq!(reply.state, MEMBER_VERB_OK, "{reply:?}");
        backend.set_health("a1", AgentHealth::Exited { code: 0 });
        let r = loop_.tick(2);
        assert_eq!(started(&r), vec!["071".to_string()], "{r:?}");
        assert!(
            parker.paused.lock().unwrap().is_empty(),
            "the restack preempts nothing"
        );

        // The child hands off, and the restack takes the repo.
        let reply = verb_call(
            &d,
            "a1",
            gop::GROWLIGHT_COMPLETE_ENTRY,
            serde_json::json!({
                "outcome": "done",
                "summary": "finished",
                "baton": handoff_baton("071", "ITEM_COMPLETE", "done"),
            }),
        );
        assert_eq!(reply.state, MEMBER_VERB_OK, "{reply:?}");
        garden.queue(vec![
            restack(EntryStatus::Queued),
            milestone_row("m2", EntryStatus::Queued),
        ]);
        backend.set_health("a1", AgentHealth::Exited { code: 0 });
        let r = loop_.tick(3);
        assert_eq!(
            started(&r),
            vec!["072".to_string()],
            "the restack, and only it: {r:?}"
        );
        let holder = r.v2_started[0].agent.clone();

        // While it runs, the other member is free and m2 still waits.
        garden.queue(vec![
            restack(EntryStatus::Active),
            milestone_row("m2", EntryStatus::Queued),
        ]);
        let r = loop_.tick(4);
        assert!(r.v2_started.is_empty(), "{r:?}");

        // The restack finishes, and normal work resumes.
        let reply = verb_call(
            &d,
            &holder,
            gop::GROWLIGHT_COMPLETE_ENTRY,
            serde_json::json!({
                "outcome": "done",
                "summary": "restacked",
                "baton": handoff_baton("072", "ITEM_COMPLETE", "done"),
            }),
        );
        assert_eq!(reply.state, MEMBER_VERB_OK, "{reply:?}");
        garden.queue(vec![milestone_row("m2", EntryStatus::Queued)]);
        backend.set_health(&holder, AgentHealth::Exited { code: 0 });
        let r = loop_.tick(5);
        assert_eq!(started(&r), vec!["m2".to_string()], "{r:?}");
        let claims = claimer.claims.lock().unwrap();
        assert_eq!(
            claims
                .iter()
                .map(|(entry, _)| entry.as_str())
                .collect::<Vec<_>>(),
            vec!["071", "071", "072", "m2"],
            "one claim each, in order",
        );
    }

    /// `git` in the garden's repo, asserting it worked; returns its stdout.
    fn garden_git(garden: &TestGarden, args: &[&str]) -> String {
        let out = std::process::Command::new("git")
            .args([
                "-c",
                "user.name=t",
                "-c",
                "user.email=t@t",
                "-c",
                "commit.gpgsign=false",
            ])
            .arg("-C")
            .arg(&garden.repo)
            .args(args)
            .output()
            .expect("run git");
        assert!(out.status.success(), "git {args:?}");
        String::from_utf8(out.stdout).unwrap().trim().to_string()
    }

    /// One commit adding `file`, on whatever is checked out; returns its hash.
    fn garden_commit(garden: &TestGarden, file: &str) -> String {
        std::fs::write(garden.repo.join(file), "x\n").unwrap();
        garden_git(garden, &["add", "."]);
        garden_git(garden, &["commit", "-q", "-m", file]);
        garden_git(garden, &["rev-parse", "HEAD"])
    }

    /// `feat/one` off `main` and `feat/two` off it, then `main` moved under
    /// both. Returns the rows and `feat/one`'s tip before any restack.
    fn stale_garden_stack(garden: &TestGarden) -> (Vec<Entry>, String) {
        let base = garden_git(garden, &["rev-parse", "main"]);
        garden_git(garden, &["checkout", "-q", "-b", "feat/one"]);
        let one_tip = garden_commit(garden, "one.txt");
        garden_git(garden, &["checkout", "-q", "-b", "feat/two"]);
        garden_commit(garden, "two.txt");
        garden_git(garden, &["checkout", "-q", "main"]);
        garden_commit(garden, "urgent.txt");
        let mut one = row("one", EntryKind::Task, Lane::Normal, EntryStatus::Blocked);
        one.branch = "feat/one".into();
        one.base = base;
        let mut two = row("two", EntryKind::Task, Lane::Normal, EntryStatus::Blocked);
        two.branch = "feat/two".into();
        two.parent = "one".into();
        two.base = one_tip.clone();
        two.claimed = "2026-10-14T00:02:00Z".into();
        (vec![one, two], one_tip)
    }

    /// What a restack session does to [`stale_garden_stack`]'s branches.
    fn restack_garden_stack(garden: &TestGarden, one_tip: &str) {
        garden_git(garden, &["rebase", "-q", "main", "feat/one"]);
        garden_git(
            garden,
            &["rebase", "-q", "--onto", "feat/one", one_tip, "feat/two"],
        );
        garden_git(garden, &["checkout", "-q", "main"]);
    }

    /// `queue-archive.toml` holding restack row `id`, finished `done`.
    fn archive_restack(garden: &TestGarden, id: &str, re_record_due: bool) {
        let mut row = row(id, EntryKind::Restack, Lane::Urgent, EntryStatus::Active);
        row.branch = String::new();
        let archived = ArchivedEntry {
            row,
            finished: "2026-10-15T00:00:00Z".into(),
            final_status: FinalStatus::Done,
            reason: None,
            re_record_due,
        };
        let archive = QueueArchiveToml::new(vec![archived]);
        garden.write(QUEUE_ARCHIVE_FILE, &archive.to_toml().unwrap());
    }

    /// V17's acceptance: one real move fires one restack across every tick that
    /// follows, and a claim scan in the re-record's own tick adds no second one.
    /// Detection judges containment, not the recorded base (`8feb7b1`), so this
    /// holds without the snapshot patch: it pins the behaviour, and it is
    /// `v2_a_follow_up_restack_carries_the_re_recorded_bases` that tests the patch.
    #[test]
    fn v2_one_real_move_fires_one_restack_and_no_follow_up_across_ticks() {
        let garden = TestGarden::new("one-restack");
        let (rows, one_tip) = stale_garden_stack(&garden);
        garden.queue(rows.clone());
        let (mut loop_, _d, _backend, _claimer, _parker, _keeper) =
            make_handshake(vec![opencode_member("a1")], &garden);
        let enq = Arc::new(FakeV2RestackEnqueuer::default());
        loop_.v2.as_mut().unwrap().restacker = Box::new(Arc::clone(&enq));
        let rec = spy_re_recorder(&mut loop_);

        loop_.tick(0);
        assert_eq!(
            *enq.enqueued.lock().unwrap(),
            vec![("softfig".to_string(), 2)]
        );

        // The session restacks and completes: its row is archived, still due.
        // A queued entry is claimed in the same tick the re-record runs in.
        restack_garden_stack(&garden, &one_tip);
        archive_restack(&garden, "072", true);
        let mut with_three = rows.clone();
        with_three.push(row(
            "three",
            EntryKind::Task,
            Lane::Normal,
            EntryStatus::Queued,
        ));
        garden.queue(with_three);
        let r = loop_.tick(1);
        assert_eq!(r.v2_started.len(), 1, "the claim scan ran this tick: {r:?}");

        let main = garden_git(&garden, &["rev-parse", "main"]);
        let one = garden_git(&garden, &["rev-parse", "feat/one"]);
        assert_eq!(
            *rec.recorded.lock().unwrap(),
            vec![
                ("one".to_string(), main.clone()),
                ("two".to_string(), one.clone())
            ],
        );
        assert_eq!(*rec.settled.lock().unwrap(), vec!["072".to_string()]);

        // keeperd's write: the new bases, and the row no longer due.
        let mut landed = rows;
        landed[0].base = main;
        landed[1].base = one;
        garden.queue(landed);
        archive_restack(&garden, "072", false);
        loop_.tick(2);
        loop_.tick(3);
        assert_eq!(
            enq.enqueued.lock().unwrap().len(),
            1,
            "no spurious follow-up"
        );
        assert_eq!(rec.settled.lock().unwrap().len(), 1, "one re-record");
    }

    /// V17's acceptance: the trigger is on the archive row, so a loop that never
    /// saw the claim or the completion still re-records.
    #[test]
    fn v2_a_restart_between_the_restack_and_its_re_record_still_re_records() {
        let garden = TestGarden::new("restart-re-record");
        let (rows, one_tip) = stale_garden_stack(&garden);
        restack_garden_stack(&garden, &one_tip);
        garden.queue(rows);
        archive_restack(&garden, "072", true);

        let (mut loop_, _d, _backend, _claimer, _parker, _keeper) = make_handshake(vec![], &garden);
        let rec = spy_re_recorder(&mut loop_);
        loop_.tick(0);

        assert_eq!(rec.recorded.lock().unwrap().len(), 2);
        assert_eq!(*rec.settled.lock().unwrap(), vec!["072".to_string()]);
    }

    /// V17: `outcome = deferred` leaves the row live for the human's verdict, so
    /// nothing is re-recorded until that row is finished `done`.
    #[test]
    fn v2_a_deferred_restack_re_records_only_once_it_is_done() {
        let restack = |status| {
            let mut r = row("072", EntryKind::Restack, Lane::Urgent, status);
            r.branch = String::new();
            r
        };
        let garden = TestGarden::new("deferred-re-record");
        let (rows, one_tip) = stale_garden_stack(&garden);
        restack_garden_stack(&garden, &one_tip);
        let list = |status| {
            let mut list = vec![restack(status)];
            list.extend(rows.clone());
            list
        };
        garden.queue(list(EntryStatus::Queued));
        let (mut loop_, d, backend, _claimer, _parker, _keeper) =
            make_handshake(vec![opencode_member("a1")], &garden);
        let rec = spy_re_recorder(&mut loop_);
        let r = loop_.tick(0);
        assert_eq!(r.v2_started.len(), 1, "{r:?}");

        garden.queue(list(EntryStatus::Active));
        let reply = verb_call(
            &d,
            "a1",
            gop::GROWLIGHT_COMPLETE_ENTRY,
            serde_json::json!({
                "outcome": "deferred",
                "summary": "needs a look",
                "deferred_tests": [{ "what": "check", "expected": "fine" }],
                "baton": handoff_baton("072", "ITEM_DEFERRED", "wait"),
            }),
        );
        assert_eq!(reply.state, MEMBER_VERB_OK, "{reply:?}");
        garden.queue(list(EntryStatus::Deferred));
        backend.set_health("a1", AgentHealth::Exited { code: 0 });
        loop_.tick(1);
        loop_.tick(2);
        assert!(
            rec.recorded.lock().unwrap().is_empty(),
            "deferred is not done"
        );

        // The human's `done` archives the row, and that is what triggers it.
        garden.queue(rows.clone());
        archive_restack(&garden, "072", true);
        loop_.tick(3);
        assert_eq!(rec.recorded.lock().unwrap().len(), 2);
    }

    /// V17: a completed entry's row has left the list, and its handoff scan still
    /// has to find the repo.
    #[test]
    fn v2_a_completed_entry_still_gets_its_handoff_scan() {
        let task = |status| row("071", EntryKind::Task, Lane::Normal, status);
        let garden = TestGarden::new("handoff-scan");
        garden.queue(vec![task(EntryStatus::Queued)]);
        let (mut loop_, d, backend, _claimer, _parker, _keeper) =
            make_handshake(vec![opencode_member("a1")], &garden);
        let enq = Arc::new(FakeV2RestackEnqueuer::default());
        loop_.v2.as_mut().unwrap().restacker = Box::new(Arc::clone(&enq));
        let r = loop_.tick(0);
        assert_eq!(r.v2_started.len(), 1, "{r:?}");
        assert!(
            enq.enqueued.lock().unwrap().is_empty(),
            "nothing is stale at boot"
        );

        // The stack goes stale while 071 runs, and only its handoff can see it.
        let (rows, _) = stale_garden_stack(&garden);
        let mut list = vec![task(EntryStatus::Active)];
        list.extend(rows.clone());
        garden.queue(list);
        let reply = verb_call(
            &d,
            "a1",
            gop::GROWLIGHT_COMPLETE_ENTRY,
            serde_json::json!({
                "outcome": "done",
                "summary": "finished",
                "baton": handoff_baton("071", "ITEM_COMPLETE", "done"),
            }),
        );
        assert_eq!(reply.state, MEMBER_VERB_OK, "{reply:?}");

        garden.queue(rows);
        let archived = ArchivedEntry {
            row: task(EntryStatus::Active),
            finished: "2026-10-15T00:00:00Z".into(),
            final_status: FinalStatus::Done,
            reason: None,
            re_record_due: false,
        };
        garden.write(
            QUEUE_ARCHIVE_FILE,
            &QueueArchiveToml::new(vec![archived]).to_toml().unwrap(),
        );
        backend.set_health("a1", AgentHealth::Exited { code: 0 });
        loop_.tick(1);

        assert_eq!(
            *enq.enqueued.lock().unwrap(),
            vec![("softfig".to_string(), 2)]
        );
    }

    /// The boot scan has passed and no entry has handed off, so only the claim
    /// can see a stack that went stale since (review 044 V22).
    #[test]
    fn v2_a_claim_scans_the_claimed_entrys_repo() {
        let garden = TestGarden::new("claim-scan");
        garden.queue(vec![]);
        let (mut loop_, _d, _backend, _claimer, _parker, _keeper) =
            make_handshake(vec![opencode_member("a1")], &garden);
        let enq = Arc::new(FakeV2RestackEnqueuer::default());
        loop_.v2.as_mut().unwrap().restacker = Box::new(Arc::clone(&enq));
        let r = loop_.tick(0);
        assert!(r.v2_started.is_empty(), "{r:?}");
        assert!(
            enq.enqueued.lock().unwrap().is_empty(),
            "the boot scan found nothing"
        );

        let (rows, _) = stale_garden_stack(&garden);
        let mut list = vec![row(
            "071",
            EntryKind::Task,
            Lane::Normal,
            EntryStatus::Queued,
        )];
        list.extend(rows);
        garden.queue(list);
        let r = loop_.tick(1);

        assert_eq!(r.v2_started.len(), 1, "{r:?}");
        assert_eq!(
            *enq.enqueued.lock().unwrap(),
            vec![("softfig".to_string(), 2)]
        );
    }

    /// A live restack row holds a due re-record back: a drop's child keeps a base
    /// it needs until the rewrite lands, and it already contains `main`.
    #[test]
    fn v2_a_due_re_record_waits_for_a_live_restack_row() {
        let garden = TestGarden::new("re-record-waits");
        let (rows, one_tip) = stale_garden_stack(&garden);
        restack_garden_stack(&garden, &one_tip);
        let mut restack = row(
            "073",
            EntryKind::Restack,
            Lane::Urgent,
            EntryStatus::Blocked,
        );
        restack.branch = String::new();
        let mut list = vec![restack];
        list.extend(rows.clone());
        garden.queue(list);
        archive_restack(&garden, "072", true);
        let (mut loop_, _d, _backend, _claimer, _parker, _keeper) = make_handshake(vec![], &garden);
        let rec = spy_re_recorder(&mut loop_);

        loop_.tick(0);
        assert!(
            rec.settled.lock().unwrap().is_empty(),
            "the live row holds it back"
        );
        assert!(rec.recorded.lock().unwrap().is_empty());

        garden.queue(rows);
        loop_.tick(1);
        assert_eq!(*rec.settled.lock().unwrap(), vec!["072".to_string()]);
    }

    /// `main` moved again while the restack ran: the follow-up is real, and the
    /// doc it renders must carry the re-recorded bases, not the pre-rebase ones
    /// (the old `feat/one` tip is no longer in `feat/two`, so a step from it
    /// would replay `feat/one`'s commits).
    #[test]
    fn v2_a_follow_up_restack_carries_the_re_recorded_bases() {
        let garden = TestGarden::new("follow-up-bases");
        let (rows, one_tip) = stale_garden_stack(&garden);
        restack_garden_stack(&garden, &one_tip);
        garden_commit(&garden, "urgent-two.txt");
        garden.queue(rows);
        archive_restack(&garden, "072", true);
        let (mut loop_, _d, _backend, _claimer, _parker, _keeper) = make_handshake(vec![], &garden);
        let enq = Arc::new(FakeV2RestackEnqueuer::default());
        loop_.v2.as_mut().unwrap().restacker = Box::new(Arc::clone(&enq));
        let rec = spy_re_recorder(&mut loop_);

        loop_.tick(0);

        // `feat/one` isn't on the new `main`, so only `feat/two` re-records.
        let one = garden_git(&garden, &["rev-parse", "feat/one"]);
        assert_eq!(
            *rec.recorded.lock().unwrap(),
            vec![("two".to_string(), one.clone())]
        );
        let stacks = enq.stacks.lock().unwrap();
        assert_eq!(stacks.len(), 1, "{stacks:?}");
        let two = stacks[0].iter().find(|b| b.branch == "feat/two").unwrap();
        assert_eq!(two.base, one, "not the pre-rebase {one_tip}");
    }

    /// SLICE 009 — a pause whose keeperd write fails is retried every tick,
    /// and until it lands the entry stays held by the member that moved on, so
    /// it never sits `active` with nobody allowed to take it.
    #[test]
    fn v2_a_failed_pause_is_retried_and_the_entry_stays_held_meanwhile() {
        let garden = TestGarden::new("pause-retry");
        garden.queue(vec![milestone_row("m1", EntryStatus::Queued)]);
        garden.slices("m1", &[("001", SliceStatus::Queued, 0)]);
        let (mut loop_, d, backend, _claimer, parker, _keeper) =
            make_handshake(vec![opencode_member("a1"), opencode_member("a2")], &garden);
        loop_.tick(0);
        garden.queue(vec![
            row("070", EntryKind::Task, Lane::Urgent, EntryStatus::Queued),
            milestone_row("m1", EntryStatus::Active),
        ]);
        garden.slices("m1", &[("001", SliceStatus::Active, 0)]);
        let reply = verb_call(
            &d,
            "a1",
            gop::GROWLIGHT_ADD_FOLLOW_UP_SESSION,
            serde_json::json!({
                "reason": "context_full",
                "baton": handoff_baton("m1", "IN_PROGRESS", "resume"),
            }),
        );
        assert_eq!(reply.state, MEMBER_VERB_OK);
        parker.fail_pause.store(true, Ordering::SeqCst);
        backend.set_health("a1", AgentHealth::Exited { code: 0 });
        let r = loop_.tick(1);
        assert!(r.v2_paused.is_empty(), "the pause did not land: {r:?}");
        let starts: Vec<(&str, &str)> = r
            .v2_started
            .iter()
            .map(|a| (a.agent.as_str(), a.entry.as_str()))
            .collect();
        assert_eq!(
            starts,
            vec![("a1", "070")],
            "a1 takes the urgent task; a2 can't take m1"
        );

        let r = loop_.tick(2);
        assert!(
            r.v2_started.is_empty(),
            "m1 is still held for the pending pause: {r:?}"
        );
        parker.fail_pause.store(false, Ordering::SeqCst);
        loop_.tick(3);
        assert_eq!(
            *parker.paused.lock().unwrap(),
            vec!["m1".to_string()],
            "the retry lands"
        );
        // keeperd's pause, as the files show it: any member may resume it now.
        garden.queue(vec![
            row("070", EntryKind::Task, Lane::Urgent, EntryStatus::Active),
            milestone_row("m1", EntryStatus::Paused),
        ]);
        let r = loop_.tick(4);
        assert_eq!(
            r.v2_started
                .iter()
                .map(|a| (a.agent.as_str(), a.entry.as_str()))
                .collect::<Vec<_>>(),
            vec![("a2", "m1")],
        );
    }

    /// SLICE 009 — the paused-on-backend-mismatch path (§6.3 step 5, §6.4): a
    /// `model_change` to a model the opencode member can't run leaves the entry
    /// `paused` and the member idle; the next tick a free claude member takes
    /// it, on the requested model.
    #[test]
    fn v2_a_model_change_to_another_backend_pauses_the_entry_for_a_member_of_that_backend() {
        let garden = TestGarden::new("mismatch");
        garden.queue(vec![milestone_row("m1", EntryStatus::Queued)]);
        garden.slices("m1", &[("001", SliceStatus::Queued, 0)]);
        garden.write(
            "growlight/backlog/milestones/m1/slices/001-work.md",
            "# 001-work\n\n> Model: flash, claude\n\nwork\n",
        );
        let claude_member = FleetMember::unpinned(spec("b1"));
        let (mut loop_, d, backend, _claimer, parker, _keeper) =
            make_handshake(vec![opencode_member("a1"), claude_member], &garden);
        let r = loop_.tick(0);
        assert_eq!(
            r.v2_started
                .iter()
                .map(|a| a.agent.as_str())
                .collect::<Vec<_>>(),
            vec!["a1"],
            "a1 (first in the roster) runs the slice on flash; b1 waits",
        );
        garden.queue(vec![milestone_row("m1", EntryStatus::Active)]);
        garden.slices("m1", &[("001", SliceStatus::Active, 0)]);

        let reply = verb_call(
            &d,
            "a1",
            gop::GROWLIGHT_ADD_FOLLOW_UP_SESSION,
            serde_json::json!({
                "reason": "model_change",
                "model": "claude",
                "baton": handoff_baton("m1", "IN_PROGRESS", "finish on claude"),
            }),
        );
        assert_eq!(reply.state, MEMBER_VERB_OK, "{reply:?}");
        backend.set_health("a1", AgentHealth::Exited { code: 0 });
        let r = loop_.tick(1);
        assert_eq!(
            *parker.paused.lock().unwrap(),
            vec!["m1".to_string()],
            "paused on the mismatch"
        );
        assert!(
            r.v2_started.is_empty(),
            "a1 can't run claude and nothing else is open: {r:?}"
        );
        assert!(
            r.held_fresh.iter().any(|h| h.agent == "a1"),
            "a1 idles: {:?}",
            r.held_fresh
        );

        // keeperd's pause, as the files show it: the claude member takes it.
        garden.queue(vec![milestone_row("m1", EntryStatus::Paused)]);
        let r = loop_.tick(2);
        assert_eq!(
            r.v2_started
                .iter()
                .map(|a| (a.agent.as_str(), a.resolved_model.clone()))
                .collect::<Vec<_>>(),
            vec![("b1", ModelChoice::claude())],
            "a free member of the requested backend resumes it",
        );
    }

    /// SLICE 009 — `growlight_block` (§6.6): the entry blocks, the reason
    /// reaches the human as an alert, and the member is released with nothing
    /// held or paused.
    #[test]
    fn v2_block_blocks_the_entry_alerts_and_releases_the_member() {
        let garden = TestGarden::new("block");
        garden.queue(vec![milestone_row("m1", EntryStatus::Queued)]);
        garden.slices("m1", &[("001", SliceStatus::Queued, 0)]);
        let (mut loop_, d, backend, _claimer, parker, keeper) =
            make_handshake(vec![opencode_member("a1")], &garden);
        loop_.tick(0);
        garden.queue(vec![milestone_row("m1", EntryStatus::Active)]);
        garden.slices("m1", &[("001", SliceStatus::Active, 0)]);

        let reply = verb_call(
            &d,
            "a1",
            gop::GROWLIGHT_BLOCK,
            serde_json::json!({
                "kind": "human",
                "reason": "which license?",
                "baton": handoff_baton("m1", "BLOCKED_ON_HUMAN", "ask"),
            }),
        );
        assert_eq!(reply.state, MEMBER_VERB_OK);
        assert_eq!(reply.next, None, "a blocked entry leaves active work");
        assert_eq!(
            keeper.ops.lock().unwrap().last(),
            Some(&KeeperOp::SetStatus {
                entry: "m1".into(),
                unit: None,
                new: DaemonStatusArg::Blocked,
            })
        );
        garden.queue(vec![milestone_row("m1", EntryStatus::Blocked)]);
        backend.set_health("a1", AgentHealth::Exited { code: 0 });
        let r = loop_.tick(1);
        assert_eq!(
            r.v2_handoffs[0].alert.as_deref(),
            Some("m1 (human: which license?)")
        );
        assert!(r.v2_started.is_empty() && r.v2_paused.is_empty(), "{r:?}");
        assert!(parker.paused.lock().unwrap().is_empty());
    }

    /// SLICE 010 — the cap's full path on a milestone slice (§7), end to end:
    /// the 6th follow-up is refused `cap_reached` with the session left up;
    /// the agent files the rest as a sub-milestone, which keeperd places in
    /// front of the parent's remaining items with the slice `split`; the
    /// member re-picks into the sub's first slice, runs it and its close-out,
    /// and the sub's close-out completes the SUB (never the entry), so the
    /// member rolls on into the parent's next slice.
    #[test]
    fn v2_a_capped_slice_files_a_sub_milestone_that_runs_next_then_closes_into_its_parent() {
        use SliceKind::{Slice as S, Sub};
        let garden = TestGarden::new("sub-milestone");
        garden.queue(vec![milestone_row("m1", EntryStatus::Queued)]);
        garden.slices(
            "m1",
            &[
                ("001", SliceStatus::Queued, 0),
                ("002", SliceStatus::Queued, 0),
            ],
        );
        let (mut loop_, d, backend, claimer, parker, keeper) =
            make_handshake(vec![opencode_member("a1")], &garden);
        loop_.tick(0);
        garden.queue(vec![milestone_row("m1", EntryStatus::Active)]);
        // Slice 001 has spent the cap.
        garden.slices(
            "m1",
            &[
                ("001", SliceStatus::Active, 5),
                ("002", SliceStatus::Queued, 0),
            ],
        );

        let reply = verb_call(
            &d,
            "a1",
            gop::GROWLIGHT_ADD_FOLLOW_UP_SESSION,
            serde_json::json!({
                "reason": "context_full",
                "baton": handoff_baton("m1", "IN_PROGRESS", "again"),
            }),
        );
        assert_eq!(reply.code, Some(RefusalCode::CapReached), "{reply:?}");
        assert!(
            reply
                .message
                .unwrap()
                .contains("growlight_add_sub_milestone")
        );
        assert!(
            keeper.ops.lock().unwrap().is_empty(),
            "a refusal writes nothing"
        );
        assert!(
            d.v2_assignment("a1").is_some(),
            "and the session keeps its work"
        );

        let baton = handoff_baton("m1", "IN_PROGRESS", "start the sub");
        let reply = verb_call(
            &d,
            "a1",
            gop::GROWLIGHT_ADD_SUB_MILESTONE,
            serde_json::json!({
                "slug": "rest",
                "title": "The rest of 001",
                "mission": "finish the parser",
                "finish_criteria": "- [ ] it parses",
                "slices": [{ "slug": "finish", "title": "Finish", "body": "the remaining work" }],
                "baton": baton,
            }),
        );
        assert_eq!(reply.state, MEMBER_VERB_OK, "{reply:?}");
        assert_eq!(
            reply.next,
            Some(NextUnit {
                entry: "m1/rest".into(),
                unit: "001".into()
            })
        );
        let ops = keeper.ops.lock().unwrap().clone();
        assert_eq!(ops.len(), 2, "{ops:?}");
        assert!(
            matches!(&ops[0], KeeperOp::SessionLog { entry, unit: Some(u), line }
                if entry == "m1" && u == "001" && line.starts_with("split · ")),
            "{ops:?}"
        );
        assert!(
            matches!(&ops[1], KeeperOp::AddSub { milestone, slice, slug, at_end: false, .. }
                if milestone == "m1" && slice == "001" && slug == "rest"),
            "{ops:?}"
        );
        // keeperd's commit, as the files show it.
        garden.tree(
            "m1",
            &[
                (S, "001", SliceStatus::Split, 5),
                (Sub, "rest", SliceStatus::Queued, 0),
                (S, "002", SliceStatus::Queued, 0),
            ],
        );
        garden.slices("m1/rest", &[("001", SliceStatus::Queued, 0)]);

        backend.set_health("a1", AgentHealth::Exited { code: 0 });
        let r = loop_.tick(1);
        assert_eq!(
            r.v2_started
                .iter()
                .map(|a| (a.entry.as_str(), &a.unit))
                .collect::<Vec<_>>(),
            vec![(
                "m1",
                &Unit::Slice {
                    milestone: "m1/rest".into(),
                    slice: "001".into()
                }
            )],
            "the sub runs next",
        );
        assert_eq!(
            claimer.claims.lock().unwrap().last(),
            Some(&("m1/rest".to_string(), Some("001".to_string())))
        );
        assert_eq!(
            backend.member_writes().last(),
            Some(&("a1".to_string(), baton)),
            "the sub shares the entry's baton"
        );

        // The sub's slice completes: its close-out is next.
        garden.slices("m1/rest", &[("001", SliceStatus::Active, 0)]);
        let reply = verb_call(
            &d,
            "a1",
            gop::GROWLIGHT_COMPLETE_SLICE,
            serde_json::json!({ "summary": "finished", "baton": handoff_baton("m1", "IN_PROGRESS", "close the sub") }),
        );
        assert_eq!(
            reply.next,
            Some(NextUnit {
                entry: "m1/rest".into(),
                unit: "close-out".into()
            })
        );
        garden.slices("m1/rest", &[("001", SliceStatus::Done, 0)]);
        backend.set_health("a1", AgentHealth::Exited { code: 0 });
        let r = loop_.tick(2);
        assert_eq!(
            r.v2_started[0].unit,
            Unit::CloseOut {
                milestone: "m1/rest".into()
            }
        );

        // The sub's close-out completes the sub; the entry runs on.
        keeper.ops.lock().unwrap().clear();
        let reply = verb_call(
            &d,
            "a1",
            gop::GROWLIGHT_COMPLETE_ENTRY,
            serde_json::json!({
                "outcome": "done",
                "summary": "the parser is done",
                "baton": handoff_baton("m1", "IN_PROGRESS", "start 002"),
            }),
        );
        assert_eq!(reply.state, MEMBER_VERB_OK, "{reply:?}");
        assert_eq!(
            reply.next,
            Some(NextUnit {
                entry: "m1".into(),
                unit: "002".into()
            })
        );
        assert_eq!(
            keeper.ops.lock().unwrap().last(),
            Some(&KeeperOp::SetStatus {
                entry: "m1".into(),
                unit: Some("rest".into()),
                new: DaemonStatusArg::Done,
            }),
            "the sub's item closes; nothing archives the entry",
        );
        garden.tree(
            "m1",
            &[
                (S, "001", SliceStatus::Split, 5),
                (Sub, "rest", SliceStatus::Done, 0),
                (S, "002", SliceStatus::Queued, 0),
            ],
        );
        backend.set_health("a1", AgentHealth::Exited { code: 0 });
        let r = loop_.tick(3);
        assert_eq!(
            r.v2_started
                .iter()
                .map(|a| (a.entry.as_str(), &a.unit))
                .collect::<Vec<_>>(),
            vec![(
                "m1",
                &Unit::Slice {
                    milestone: "m1".into(),
                    slice: "002".into()
                }
            )],
        );
        assert!(
            parker.paused.lock().unwrap().is_empty(),
            "the member never left its entry"
        );
    }

    // ------------------------------------------------------------------
    // Slice 008 finish-check tests — per-profile admission (B3/S4).
    //
    // These prove the four properties the slice promises: a `rejected` on one
    // claude-login slot does not halt a sibling pooled on a different slot;
    // every pool slot held is a HOLD, not an `AgentCrashed` page; a restart
    // with exhausted per-profile files stays quiet; and no pools anywhere
    // reduces exactly to the pre-slice-008 fleet-wide hold.
    // ------------------------------------------------------------------

    /// Scripted [`ProfileResolver`] for the slice-008 tests — the drive-loop
    /// test fixture does not know about `ClaudeFlavor::profiles`, so a test
    /// just scripts `agent → admission profile set` directly. An unlisted
    /// agent reads back as `AssumeHomeProfile`'s default (`["home"]`),
    /// matching the back-compat case so a mixed test can keep most members on
    /// the default and single out the ones it cares about.
    #[derive(Debug, Default, Clone)]
    struct ScriptedResolver {
        pools: std::collections::BTreeMap<String, Vec<String>>,
    }

    impl ScriptedResolver {
        fn new(entries: &[(&str, &[&str])]) -> Self {
            let pools = entries
                .iter()
                .map(|(agent, slots)| {
                    (
                        (*agent).to_string(),
                        slots.iter().map(|s| (*s).to_string()).collect(),
                    )
                })
                .collect();
            Self { pools }
        }
    }

    impl ProfileResolver for ScriptedResolver {
        fn admission_profiles(&self, agent: &str) -> Vec<String> {
            self.pools
                .get(agent)
                .cloned()
                .unwrap_or_else(|| vec!["home".to_string()])
        }
    }

    /// Finish-check 1 — a `rejected` on one slot never halts a sibling pooled
    /// on a different slot. a1 is unpooled on slot1 and reports the window
    /// `rejected` with `resets_at = 100`; d1 is pooled on [slot1,slot2] and
    /// keeps running. a1's exit is held (`HeldNoWork` — the per-member filter
    /// substituting the retired fleet-wide `rate_limited` short-circuit),
    /// while d1 is not held by anything — the whole point of slice 008.
    #[test]
    fn a_on_slot1_rejected_leaves_d_pool_slot1_slot2_admitted_on_slot2() {
        let (mut loop_, _d, backend, _probe) = make(
            vec![member("a1", "qa"), member("d1", "qd")],
            vec![q("qa", &[("pa", "queued")]), q("qd", &[("pd", "queued")])],
            Policy::default(),
        );
        // a1 is unpooled on slot1; d1 is pooled on [slot1, slot2].
        loop_ = loop_.with_profile_resolver(Box::new(ScriptedResolver::new(&[
            ("a1", &["slot1"]),
            ("d1", &["slot1", "slot2"]),
        ])));
        backend.set_profile_tag("a1", Some("slot1"));
        // d1's current session is reading from slot1 (what the live backend
        // reports through `ClaudeBackend::active_profile`); the trip is a1's
        // alone, so this tag never contributes to the hold.
        backend.set_profile_tag("d1", Some("slot1"));

        // Tick 0: both start.
        loop_.tick(0);
        assert_eq!(backend.spawns(), vec!["a1", "d1"]);

        // a1 trips the 5h window with `resets_at = 100` on slot1 and exits
        // on `HALTED_RATE_LIMIT`. d1 stays alive (Healthy) and keeps running.
        backend.set_budget("a1", hot_budget());
        backend.set_budget_reset("a1", 100);
        backend.set_baton("a1", "HALTED_RATE_LIMIT");
        backend.set_health("a1", AgentHealth::Exited { code: 0 });
        backend.set_health("d1", AgentHealth::Alive { last_active: 1 });

        let r = loop_.tick(1);
        assert_eq!(
            r.waiting_for_rate_limit_reset,
            Some(100),
            "slot1's hold shows the earliest reopen; the surface is unchanged",
        );
        // a1 is the only down candidate — and it is held, not re-rolled.
        assert_eq!(
            r.rerolls,
            vec![RerollOutcome::HeldNoWork { agent: "a1".into() }],
            "a1 (slot1-only) is held by slot1's `resets_at`; nothing re-rolls",
        );
        // d1 was never halted — no spawn attempted (it is still running),
        // no `HeldForAdmission`, no `SpawnFailed`, no `AgentCrashed`. The
        // pre-slice-008 fleet-wide `rate_limited` short-circuit would have
        // forbidden every spawn from either member on this tick; the slice
        // isolates the hold to slot1.
        assert_eq!(
            backend.spawns(),
            vec!["a1", "d1"],
            "no re-roll of either — a1 is held, d1 is still running",
        );
    }

    /// Finish-check 2 — every slot in the pool is held → the member holds
    /// without an `AgentCrashed` page and without a crash-backoff bump. The
    /// hold is a HOLD, not a crash: `RerollOutcome::HeldNoWork` (zero
    /// `AgentCrashed`, zero `SpawnFailed`) and no spawn.
    #[test]
    fn every_pool_slot_held_holds_the_member_with_no_agent_crashed() {
        let (mut loop_, _d, backend, probe) = make(
            vec![member("a1", "qa")],
            vec![q("qa", &[("pa", "queued")])],
            Policy::default(),
        );
        loop_ = loop_.with_profile_resolver(Box::new(ScriptedResolver::new(&[(
            "a1",
            &["slot1", "slot2"],
        )])));
        backend.set_profile_tag("a1", Some("slot1"));

        // Tick 0: a1 starts.
        loop_.tick(0);
        assert_eq!(backend.spawns(), vec!["a1"]);

        // a1 reports a `rejected` on slot1. Then (same wall-second, as if
        // the next member's wire error carried its own) a1 reports on slot2.
        // Both windows end up in the hold map; the member is now fully held.
        backend.set_budget("a1", hot_budget());
        backend.set_budget_reset("a1", 100);
        backend.set_baton("a1", "HALTED_RATE_LIMIT");
        backend.set_health("a1", AgentHealth::Exited { code: 0 });
        // Tick 1 — slot1 is held.
        loop_.tick(1);
        // Tick 2 — switch the tag to slot2 and re-report. This simulates the
        // sibling spawn on slot2 that then also tripped. The hold map now
        // carries both slots.
        backend.set_profile_tag("a1", Some("slot2"));
        backend.set_budget_reset("a1", 200);
        let r2 = loop_.tick(2);
        // slot2's hold is later, so the earliest reopen is still slot1.
        assert_eq!(r2.waiting_for_rate_limit_reset, Some(100));

        // Tick 5 (long before the earliest reset) — the member is fully
        // held: HeldNoWork, no SpawnFailed, no AgentCrashed.
        let r5 = loop_.tick(5);
        assert_eq!(
            r5.rerolls,
            vec![RerollOutcome::HeldNoWork { agent: "a1".into() }],
            "both slots held ⇒ HeldNoWork, never SpawnFailed",
        );
        assert_eq!(
            backend.spawns(),
            vec!["a1"],
            "no second spawn — no crash-into-exhaustion loop",
        );
        // The alerts hub must not have carried an `AgentCrashed` page.
        let mut alerts = Vec::new();
        while let Ok(ev) = probe.alerts.try_recv() {
            alerts.push(ev);
        }
        assert!(
            alerts
                .iter()
                .all(|a| !format!("{a:?}").contains("AgentCrashed")),
            "no `AgentCrashed` page for a rate-held member (B3/S4): {alerts:?}",
        );
    }

    /// Slice 009 F1+F2 — the re-roll side of `StartOutcome::Hold`. A member
    /// whose pool's picker stalls on the re-roll:
    /// - surfaces as `HeldForSlot`, not `SpawnFailed`;
    /// - never pages `AgentCrashed` (the alert dispatcher's `SpawnFailed`
    ///   check sees no entry to fire on);
    /// - extends `rate_limit_holds` ONLY for the slots the picker carried in
    ///   the payload (F2): a pre-filtered held slot keeps its own, earlier
    ///   `until` instead of being pushed forward to the surviving slot's
    ///   longer `until_at`.
    #[test]
    fn reroll_into_exhausted_pool_holds_quietly_and_extends_only_the_stalled_slot() {
        let holds = Arc::new(Mutex::new(crate::rate_limit_holds::RateLimitHolds::new()));
        // slot1 held at t=10_000 (the "pre-filtered" slot in the real picker);
        // slot2 unheld, armed as the Stall payload (the "survivor").
        holds.lock().unwrap().extend("slot1", 10_000);

        let (mut loop_, _d, backend, probe) = make(
            vec![member("a1", "qa")],
            vec![q("qa", &[("p1", "queued")])],
            Policy::default(),
        );
        loop_ = loop_
            .with_profile_resolver(Box::new(ScriptedResolver::new(&[(
                "a1",
                &["slot1", "slot2"],
            )])))
            .with_rate_limit_holds(Arc::clone(&holds));
        backend.set_profile_tag("a1", Some("slot2"));

        // Tick 0: a1 starts cleanly (no hold scripted yet).
        loop_.tick(0);
        assert_eq!(backend.spawns(), vec!["a1"]);

        // Clean continue-exit → re-roll candidate on the next tick.
        backend.set_baton("a1", "IN_PROGRESS");
        backend.set_health("a1", AgentHealth::Exited { code: 0 });

        // Arm the backend's re-roll spawn to Stall with slots=["slot2"] only,
        // reset=50_000 (longer than slot1's own 10_000 hold). This is the
        // F2-corrected shape: before the fix the error site would have
        // carried the whole pool, so this test would see slot1's hold
        // monotonically pushed from 10_000 to 50_000.
        backend.set_spawn_hold(Some((vec!["slot2".to_string()], Some(50_000))));

        let r1 = loop_.tick(1);

        // F1 — the re-roll surfaces as `HeldForSlot`, never `SpawnFailed`.
        assert!(
            r1.rerolls.iter().any(
                |o| matches!(o, RerollOutcome::HeldForSlot { agent, slots, until }
                    if agent == "a1"
                        && slots == &vec!["slot2".to_string()]
                        && *until == Some(50_000))
            ),
            "the re-roll's Stall surfaces as HeldForSlot: {:?}",
            r1.rerolls,
        );
        assert!(
            !r1.rerolls
                .iter()
                .any(|o| matches!(o, RerollOutcome::SpawnFailed { .. })),
            "a Hold does NOT collapse to SpawnFailed: {:?}",
            r1.rerolls,
        );

        // F1 — no `AgentCrashed` alert dispatched (the dispatcher's
        // `SpawnFailed` check has no entry to page on).
        let mut alerts = Vec::new();
        while let Ok(ev) = probe.alerts.try_recv() {
            alerts.push(ev);
        }
        assert!(
            alerts
                .iter()
                .all(|a| !format!("{a:?}").contains("AgentCrashed")),
            "no `AgentCrashed` page for a pool-stall re-roll (slice 009 F1): {alerts:?}",
        );

        // F1 — slot2's hold was extended by the drive-loop handler.
        // F2 — slot1's hold stayed at its own 10_000 (the Stall payload
        // carried only slot2, so the pre-filtered slot was not pushed
        // forward to slot2's longer reset).
        let h = holds.lock().unwrap();
        assert_eq!(
            h.held_until("slot1"),
            Some(10_000),
            "slot1's hold was NOT extended by slot2's longer reset (slice 009 F2)",
        );
        assert_eq!(
            h.held_until("slot2"),
            Some(50_000),
            "slot2's hold was extended to the Stall's `until` (slice 009 F1)",
        );
    }

    /// Finish-check 3 — restart with per-profile holds already active stays
    /// quiet: no page, no crash, no per-tick spawn. This exercises the LIVE
    /// seed path (claude-login-pool-wiring slice 002 M-B part 1): write
    /// `usage.by-profile/slot1.json` with a `rejected` + future `resets_at`,
    /// point the loop at the dir via
    /// [`with_usage_by_profile_dir`](DriveLoop::with_usage_by_profile_dir),
    /// and verify the first tick's admission already short-circuits via the
    /// seeded hold without a hand-extend.
    #[test]
    fn restart_with_exhausted_per_profile_files_holds_quietly() {
        use softfig_ipc::usage::{RateLimits, RateWindow, UsageSnapshot};
        let tmp = tempfile::tempdir().unwrap();
        // Write slot1's on-disk reading: `rejected` 5h window with
        // `resets_at = 500` (ahead of the first few ticks, which run at t=0..3).
        UsageSnapshot {
            context_window: None,
            rate_limits: RateLimits {
                five_hour: RateWindow {
                    used_percentage: None,
                    resets_at: Some(500),
                    status: Some("rejected".into()),
                },
                seven_day: RateWindow::default(),
            },
            ts: 0.0,
            profile: None,
        }
        .write_atomic(&crate::profile_budget::profile_budget_path(
            tmp.path(),
            "slot1",
        ))
        .unwrap();

        let (mut loop_, _d, backend, probe) = make(
            vec![member("a1", "qa")],
            vec![q("qa", &[("pa", "queued")])],
            Policy::default(),
        );
        loop_ = loop_
            .with_profile_resolver(Box::new(ScriptedResolver::new(&[("a1", &["slot1"])])))
            .with_usage_by_profile_dir(Some(tmp.path().to_path_buf()));

        // Three consecutive ticks under the hold — the first tick's
        // seed_from_disk pulls slot1.json into the hold map BEFORE admission
        // reads it, so admission skips a1 immediately.
        for t in 0..3 {
            let r = loop_.tick(t);
            assert_eq!(r.waiting_for_rate_limit_reset, Some(500));
            // No spawn ever happens.
            assert!(backend.spawns().is_empty(), "no spawn under a seeded hold");
            // No alerts page.
            let mut alerts = Vec::new();
            while let Ok(ev) = probe.alerts.try_recv() {
                alerts.push(ev);
            }
            assert!(alerts.is_empty(), "quiet hold emits no alerts: {alerts:?}");
        }
    }

    /// Slice 002 M-B part 1 — a cold restart with `rejected` on disk seeds
    /// the hold BEFORE admission runs, so the first tick's admission check
    /// is already a quiet hold. The headline symptom the slice removes: zero
    /// `AgentCrashed` pages, zero `SpawnFailed` outcomes, zero spawns.
    #[test]
    fn seed_from_disk_quiets_the_first_tick_after_a_restart() {
        use softfig_ipc::usage::{RateLimits, RateWindow, UsageSnapshot};
        let tmp = tempfile::tempdir().unwrap();
        UsageSnapshot {
            context_window: None,
            rate_limits: RateLimits {
                five_hour: RateWindow {
                    used_percentage: None,
                    resets_at: Some(2_000),
                    status: Some("rejected".into()),
                },
                seven_day: RateWindow::default(),
            },
            ts: 0.0,
            profile: None,
        }
        .write_atomic(&crate::profile_budget::profile_budget_path(
            tmp.path(),
            "slot1",
        ))
        .unwrap();

        let (mut loop_, _d, backend, probe) = make(
            vec![member("a1", "qa")],
            vec![q("qa", &[("pa", "queued")])],
            Policy::default(),
        );
        loop_ = loop_
            .with_profile_resolver(Box::new(ScriptedResolver::new(&[("a1", &["slot1"])])))
            .with_usage_by_profile_dir(Some(tmp.path().to_path_buf()));

        let r = loop_.tick(0);
        // Admission's hold-sum surface shows slot1's `resets_at`, so the
        // seed landed before step 3 ran.
        assert_eq!(
            r.waiting_for_rate_limit_reset,
            Some(2_000),
            "first-tick seed from disk extends the hold BEFORE admission",
        );
        // No spawn ever started on the exhausted slot — admission's
        // `member_fully_held` short-circuit held a1 without reaching the
        // picker. No `held_starts` from the picker's quiet-stall path either:
        // the hold check lands first.
        assert!(backend.spawns().is_empty(), "no spawn on a held slot");
        assert!(
            !r.held_starts
                .iter()
                .any(|h| matches!(h.outcome, StartOutcome::Hold { .. })
                    || matches!(h.outcome, StartOutcome::SpawnFailed { .. })),
            "no Hold/SpawnFailed in held_starts — the hold short-circuit ran first: {:?}",
            r.held_starts,
        );
        // No alerts page.
        let mut alerts = Vec::new();
        while let Ok(ev) = probe.alerts.try_recv() {
            alerts.push(ev);
        }
        assert!(
            alerts.is_empty(),
            "quiet seeded hold emits no alerts: {alerts:?}"
        );
    }

    /// Slice 002 M-B part 1 — a live-updated per-slot file reaches admission
    /// within one re-scan window. Start with an empty dir, write
    /// `slot1.json` with `rejected`, drive
    /// [`RESCAN_USAGE_BY_PROFILE_EVERY_TICKS`] ticks, and verify the hold
    /// landed quietly before admission tried to spawn on slot1.
    #[test]
    fn live_write_reaches_the_hold_within_a_rescan_window() {
        use softfig_ipc::usage::{RateLimits, RateWindow, UsageSnapshot};
        let tmp = tempfile::tempdir().unwrap();

        let (mut loop_, _d, backend, probe) = make(
            vec![member("a1", "qa")],
            vec![q("qa", &[("pa", "queued")])],
            Policy::default(),
        );
        loop_ = loop_
            .with_profile_resolver(Box::new(ScriptedResolver::new(&[("a1", &["slot1"])])))
            .with_usage_by_profile_dir(Some(tmp.path().to_path_buf()));

        // Tick 0 — the dir is empty: no hold, a1 is admitted and spawns.
        loop_.tick(0);
        assert_eq!(backend.spawns(), vec!["a1"]);

        // Mid-run: an external writer (slice 009's per-slot capture, or the
        // interactive statusline) lands a `rejected` reading on slot1 with
        // `resets_at` way out ahead of the test's horizon.
        UsageSnapshot {
            context_window: None,
            rate_limits: RateLimits {
                five_hour: RateWindow {
                    used_percentage: None,
                    resets_at: Some(1_000_000),
                    status: Some("rejected".into()),
                },
                seven_day: RateWindow::default(),
            },
            ts: 0.0,
            profile: None,
        }
        .write_atomic(&crate::profile_budget::profile_budget_path(
            tmp.path(),
            "slot1",
        ))
        .unwrap();

        // Mark a1 Down so step 3 would try to re-roll it (the fresh-start
        // path, where admission would hit the picker). We've already ticked
        // once (counter is 1), so to land on the next multiple of N (10) we
        // tick through to `rescan_tick_count % N == 0` again — i.e. up to
        // tick 10.
        backend.set_health("a1", AgentHealth::Exited { code: 0 });
        backend.set_baton("a1", "ITEM_COMPLETE");
        let mut saw_rescan = false;
        for t in 1..=RESCAN_USAGE_BY_PROFILE_EVERY_TICKS as i64 {
            let r = loop_.tick(t);
            if r.waiting_for_rate_limit_reset == Some(1_000_000) {
                saw_rescan = true;
                break;
            }
        }
        assert!(
            saw_rescan,
            "the periodic re-scan picked up the live-written slot1.json \
             within one N-tick window",
        );
        // No `AgentCrashed` alerts fired through the whole run.
        let mut alerts = Vec::new();
        while let Ok(ev) = probe.alerts.try_recv() {
            alerts.push(ev);
        }
        assert!(
            alerts
                .iter()
                .all(|a| !format!("{a:?}").contains("AgentCrashed")),
            "live-write hold is quiet, no AgentCrashed: {alerts:?}",
        );
    }

    /// Slice 002 M-B part 1 — a `rejected` on disk with `resets_at = null`
    /// is NOT seeded as a time-pinned hold (there is no concrete instant to
    /// pin against). The admission picker still sees the same stale file via
    /// `pool_headroom` → `headroom_from`, where the §9 staleness bound
    /// ([`STALE_FLOOR_SECS`]) folds the fossil to full after six hours. This
    /// test exercises the pure headroom contract — the hold map stays empty.
    #[test]
    fn seed_from_disk_leaves_null_resets_at_to_the_staleness_bound() {
        use softfig_ipc::usage::{RateLimits, RateWindow, UsageSnapshot};
        let tmp = tempfile::tempdir().unwrap();
        UsageSnapshot {
            context_window: None,
            rate_limits: RateLimits {
                five_hour: RateWindow {
                    used_percentage: None,
                    resets_at: None,
                    status: Some("rejected".into()),
                },
                seven_day: RateWindow::default(),
            },
            ts: 0.0,
            profile: None,
        }
        .write_atomic(&crate::profile_budget::profile_budget_path(
            tmp.path(),
            "slot1",
        ))
        .unwrap();

        // Seed the hold map directly through the public verb (also exercised
        // by the drive loop's first tick). A null `resets_at` MUST NOT
        // populate a hold entry: the drive-loop Hold path owns the staleness
        // bound (part 2), not the seed.
        let holds = crate::rate_limit_holds::RateLimitHolds::seed_from_disk(tmp.path(), 0);
        assert!(
            !holds.any_held(),
            "null resets_at leaves the seed empty — the staleness bound is \
             the picker's job via §9's `STALE_FLOOR_SECS`",
        );
        // And the §9 staleness bound still folds the fossil to full once the
        // sample's own age crosses it: `headroom_from` on the saved sample at
        // `now = STALE_FLOOR_SECS + 1` reads as full (unused), not as 0.
        let snap = softfig_ipc::usage::UsageSnapshot::load(
            &crate::profile_budget::profile_budget_path(tmp.path(), "slot1"),
        )
        .unwrap()
        .unwrap();
        let hr = crate::profile_budget::headroom_from(
            Some(&snap),
            crate::profile_budget::STALE_FLOOR_SECS + 1,
        );
        assert_eq!(
            hr,
            crate::profile_budget::Headroom::full(),
            "post-6h fossil folds to full — the admission picker reopens on its own",
        );
    }

    /// Finish-check 4 — no pools anywhere ≡ the pre-slice-008 fleet-wide
    /// hold. Every member defaults to `["home"]`, the step-0 observes an
    /// untagged sample folding into `home`, and admission reads exactly as it
    /// did before the switcher.
    #[test]
    fn no_pools_anywhere_equals_the_old_global_hold() {
        let (mut loop_, _d, backend, _probe) = make(
            vec![member("a1", "qa"), member("b1", "qb")],
            vec![q("qa", &[("pa", "queued")]), q("qb", &[("pb", "queued")])],
            Policy::default(),
        );
        // Deliberately NO `with_profile_resolver` — every member reads
        // `["home"]` through `AssumeHomeProfile`. Neither member tags its
        // samples (default `None` from `set_profile_tag`).
        loop_.tick(0);
        assert_eq!(backend.spawns(), vec!["a1", "b1"]);

        // a1 reports a `rejected`; its untagged reading folds into `home`
        // → every member is now fully held on `home` (the pre-switcher
        // behaviour: one `rejected` halts the fleet).
        backend.set_budget("a1", hot_budget());
        backend.set_budget_reset("a1", 100);
        backend.set_baton("a1", "HALTED_RATE_LIMIT");
        backend.set_health("a1", AgentHealth::Exited { code: 0 });
        backend.set_baton("b1", "IN_PROGRESS");
        backend.set_health("b1", AgentHealth::Exited { code: 0 });

        let r = loop_.tick(1);
        assert_eq!(r.waiting_for_rate_limit_reset, Some(100));
        // Both members held — exactly the pre-slice-008 "every member waits
        // for the window reset" behaviour.
        let mut held: Vec<&str> = r
            .rerolls
            .iter()
            .filter_map(|o| match o {
                RerollOutcome::HeldNoWork { agent } => Some(agent.as_str()),
                _ => None,
            })
            .collect();
        held.sort();
        assert_eq!(
            held,
            vec!["a1", "b1"],
            "home-fallback keys the hold on `home` and halts every member — regression guard",
        );
        let rerolled: Vec<&str> = r
            .rerolls
            .iter()
            .filter_map(|o| match o {
                RerollOutcome::Rerolled { agent } => Some(agent.as_str()),
                _ => None,
            })
            .collect();
        assert!(
            rerolled.is_empty(),
            "no member re-rolls while `home` is held",
        );
        assert_eq!(
            backend.spawns(),
            vec!["a1", "b1"],
            "no re-spawn into the exhausted window",
        );
    }

    /// Slice 001 M-A finish-check 1 (review 048) — an `allowed_warning` on
    /// slot1 must NOT halt a sibling pooled on slot2. a1 is unpooled on
    /// slot1 and reports a 90% 5h reading WITHOUT `rejected` (so the
    /// per-slot HOLD layer plays no part — only the budget fold does); d1
    /// is pooled on [slot1, slot2] with its session reading from slot2.
    /// On tick 1 d1 exits clean on `IN_PROGRESS` → re-roll candidate; the
    /// per-profile fold at the admission call keys on d1's slot2 profile
    /// (fresh) and admits the roll. The pre-M-A fleet-wide fold would see
    /// slot1's 90% and refuse `Intent::Roll` with `Budget5h`.
    #[test]
    fn a_warning_on_slot1_admits_d_pool_rolling_on_slot2() {
        let (mut loop_, _d, backend, _probe) = make(
            vec![member("a1", "qa"), member("d1", "qd")],
            vec![q("qa", &[("pa", "queued")]), q("qd", &[("pd", "queued")])],
            Policy::default(),
        );
        loop_ = loop_.with_profile_resolver(Box::new(ScriptedResolver::new(&[
            ("a1", &["slot1"]),
            ("d1", &["slot1", "slot2"]),
        ])));
        backend.set_profile_tag("a1", Some("slot1"));
        backend.set_profile_tag("d1", Some("slot2"));

        // Tick 0: both start — no readings yet, every profile folds fresh.
        loop_.tick(0);
        assert_eq!(backend.spawns(), vec!["a1", "d1"]);

        // a1 reports a hot 5h reading (90%) tagged slot1 and keeps running.
        // Deliberately NO `set_budget_reset`: a `allowed_warning` carries no
        // `rejected` boundary, so step-0 extends no hold on slot1 — the
        // budget fold is the only rail that could refuse d1 here.
        backend.set_budget("a1", hot_budget());
        backend.set_health("a1", AgentHealth::Alive { last_active: 1 });
        // d1 clean-exits on a continue status → the supervisor queues a
        // re-roll, which admission must gate per-profile for d1 (slot2 is
        // fresh), not fleet-wide (slot1 is 90%).
        backend.set_baton("d1", "IN_PROGRESS");
        backend.set_health("d1", AgentHealth::Exited { code: 0 });

        let r = loop_.tick(1);

        let rerolled: Vec<&str> = r
            .rerolls
            .iter()
            .filter_map(|o| match o {
                RerollOutcome::Rerolled { agent } => Some(agent.as_str()),
                _ => None,
            })
            .collect();
        assert_eq!(
            rerolled,
            vec!["d1"],
            "d1 (slot2) is admitted — a1's slot1 90% must not fold into slot2's view",
        );
        // No `HeldForAdmission { Budget5h }` on this tick — that is the
        // fleet-wide-fold symptom the slice retires.
        for o in &r.rerolls {
            if let RerollOutcome::HeldForAdmission { agent, decision } = o {
                let d = format!("{decision:?}");
                assert!(
                    !d.contains("Budget5h"),
                    "{agent}: unexpected Budget5h refuse — fleet-wide fold leaked ({d})",
                );
            }
        }
        let spawns = backend.spawns();
        assert_eq!(
            spawns.iter().filter(|s| **s == *"d1").count(),
            2,
            "d1 spawned at tick 0 (fresh) and again at tick 1 (re-roll): {spawns:?}",
        );
    }

    /// Slice 001 M-A finish-check 2 — regression. With no `profile_pool`
    /// anywhere, every reading is untagged and every member resolves to
    /// `"home"`, so the per-profile fold is byte-identical to the
    /// fleet-wide fold for the same sample set. The back-compat key is
    /// what lets admission read exactly as it did pre-switcher when no
    /// slot is configured. Pure unit shape over `UsageAggregator`.
    #[test]
    fn no_pools_per_profile_fold_equals_fleet_wide() {
        let mut agg = UsageAggregator::new();
        // Two untagged readings (the pre-switcher sample shape — `profile`
        // is `None`), with non-equal pcts so the per-field max is
        // observable from either column.
        agg.observe(UsageSample::new(
            "a".to_string(),
            BudgetUsage::new(40, 10),
            0,
        ));
        agg.observe(UsageSample::new(
            "b".to_string(),
            BudgetUsage::new(20, 50),
            0,
        ));

        assert_eq!(
            agg.aggregate_or_fresh_for_profile_at("home", 0),
            agg.aggregate_or_fresh_at(0),
            "untagged readings fold identically on `home` and fleet-wide",
        );
        assert_eq!(
            agg.aggregate_or_fresh_for_profile_at("home", 0),
            BudgetUsage::new(40, 50),
            "per-field max over the two readings — the admission governor's input",
        );
        // An unused profile key sees the SAME untagged readings (they fold
        // into every profile's view by the `is_none_or` include rule), so
        // a slot with no reading of its own still inherits the fleet-wide
        // view — the `home` back-compat invariant generalises.
        assert_eq!(
            agg.aggregate_or_fresh_for_profile_at("unused-slot", 0),
            agg.aggregate_or_fresh_at(0),
            "an unseen profile inherits the untagged (pre-switcher) readings",
        );
    }

    // ---- claude-login-pool-wiring slice 004 (M-E): park ITEM on ModelRefused +
    //      per-tick reconcile on roster/item edit ----------------------------

    /// A claude member whose spec also lifts the roster model/effort — matches
    /// what [`crate::fleet::FleetMemberConfig::to_member`] builds in production,
    /// so slice-004's latch at park time sees the same `spec.model` the real
    /// loop would. Different from `claude_member_with`, which only sets the
    /// roster side (useful for v2 picks that resolve freshly each tick).
    fn claude_member_prod(id: &str, model: Option<&str>, effort: Option<&str>) -> FleetMember {
        let base = AgentSpec::new(
            id,
            format!("/cfg/{id}/loop.json"),
            format!("/cfg/{id}/mcp.json"),
        );
        let spec = if model.is_some() || effort.is_some() {
            base.with_model(ModelChoice::claude_on(
                model.map(str::to_string),
                effort.map(str::to_string),
            ))
        } else {
            base
        };
        FleetMember::unpinned(spec).with_backend(crate::fleet::MemberBackend::Claude {
            model: model.map(str::to_string),
            effort: effort.map(str::to_string),
        })
    }

    /// Drive the member to a `ModelRefused` exit on `agent`'s current session —
    /// latch a stdout `StreamError::ModelRefused`, flip health to a non-zero
    /// `Exited`, and leave no baton (so the clean-exit path is not reached).
    fn drive_model_refused(backend: &Arc<FakeFleet>, agent: &str) {
        backend.set_stream_error(
            agent,
            crate::agent_harness::StreamError {
                kind: crate::agent_harness::StreamErrorKind::ModelRefused,
                text: "model refused: model_not_found (claude:claude-bogus-9-9)".into(),
                resets_at: None,
            },
        );
        backend.set_health(agent, AgentHealth::Exited { code: 1 });
    }

    /// SLICE 004 M-E — the ModelRefused arm now PARKS THE ITEM (not just the
    /// member) and RELEASES the slot. The member is dropped from
    /// [`DriveLoop::assignments`], the parker gets the (queue, part) write,
    /// the supervisor stays registered with `last_refused_model` latched, and
    /// the single alert fires exactly once. Replaces the pre-slice-004 shape
    /// where the item lingered `active` behind a parked member.
    #[test]
    fn model_refused_parks_the_item_and_frees_the_member_slot() {
        let (mut loop_, _d, backend, _claimer, parker, queues, probe) = make_full(
            vec![claude_member_prod("c1", Some("claude-bogus-9-9"), None)],
            vec![q("qa", &[("p1", "queued")])],
            Policy::default(),
        );
        // Tick 0: c1 starts on qa/p1 (declared bogus roster model).
        let r0 = loop_.tick(0);
        assert_eq!(r0.started.len(), 1, "c1 starts on p1");
        assert_eq!(backend.spawns(), vec!["c1"]);
        // Drain any `started` subscribe events so the slice-003 "single alert"
        // assertion below reads only what the ModelRefused tick fired.
        let _ = probe.gui_alerts();

        // Session dies on a `model_not_found` result → ModelRefused.
        drive_model_refused(&backend, "c1");
        let r1 = loop_.tick(1);

        // The slot is freed: the member is no longer in `assignments`, and
        // the item is `blocked`/`parked` in the shared snapshot (what keeperd
        // would commit via `park_item`).
        assert_eq!(parker.parks(), vec![("qa".into(), "p1".into())]);
        assert_eq!(
            classify_queue(queues.snapshot.lock().unwrap().queue("qa").unwrap()),
            QueueState::Blocked("p1".into()),
            "the parker's write marks the part blocked for the next snapshot",
        );
        assert_eq!(
            loop_.supervisor.agents_in_model_refused_park(),
            vec!["c1".to_string()],
            "c1 is parked on a model refusal",
        );
        assert_eq!(
            loop_.supervisor.refused_model("c1"),
            Some(&ModelChoice::claude_on(
                Some("claude-bogus-9-9".into()),
                None
            )),
            "the latch records the exact choice the backend refused",
        );
        assert_eq!(
            r1.crashes.len(),
            1,
            "exactly one ModelRefused alert fires on park (slice-003 single-alert shape)",
        );
        // Two GUI alerts for this tick: the ModelRefused crash + the
        // BlockedOnHuman the item park raised. Both describe DIFFERENT things,
        // so the "not spammy" constraint is on the SAME alert not re-firing —
        // asserted on the reconcile tick below.
        let _ = probe.gui_alerts();

        // A later tick stays silent on the member alert: the reconcile does
        // NOT re-emit a ModelRefused crash, and the parker is not re-written.
        let r2 = loop_.tick(2);
        assert!(r2.crashes.is_empty(), "reconcile does NOT re-alert");
        assert_eq!(parker.parks().len(), 1, "no re-park");
    }

    /// SLICE 004 M-E — editing the item's `> Model:` to a value the member
    /// CAN run un-parks the member on the next tick (no daemon restart). The
    /// reconcile reads the item doc fresh through [`QueueSource::read_item_doc`]
    /// and compares the resolved choice to the latched refused one; a
    /// difference clears the park (resets `not_before = now`) and updates the
    /// stored spec so the next re-roll spawns with the fresh model. A single
    /// re-read with no doc change does NOT un-park — the invariant the
    /// slice-003 single alert depends on.
    #[test]
    fn item_model_edit_unparks_the_member_on_next_tick() {
        let (mut loop_, _d, backend, claimer, _parker, queues, _probe) = make_full(
            vec![claude_member_prod("c1", Some("claude-bogus-9-9"), None)],
            vec![q("qa", &[("p1", "queued")])],
            Policy::default(),
        );
        loop_.tick(0);
        drive_model_refused(&backend, "c1");
        loop_.tick(1);
        assert_eq!(
            loop_.supervisor.agents_in_model_refused_park(),
            vec!["c1".to_string()],
            "preamble: c1 is parked",
        );

        // Tick 2: no doc change — the park must survive the re-read (same
        // undeclared resolution → same roster default → same latched refusal).
        let r2 = loop_.tick(2);
        assert_eq!(
            loop_.supervisor.agents_in_model_refused_park(),
            vec!["c1".to_string()],
            "an idle reconcile does NOT spuriously un-park",
        );
        assert!(
            !r2.rerolls
                .iter()
                .any(|o| matches!(o, RerollOutcome::Rerolled { agent } if agent == "c1")),
            "the still-parked member is not re-rolled either",
        );

        // The human edits the item doc, setting `> Model:` to a valid choice.
        queues.set_item_doc("p1", "# p1\n\n> Model: claude:claude-opus-5-5\n");
        let spawns_before = backend.spawns();
        let claims_before = claimer.claims();

        // Tick 3: the reconcile reads the new doc, resolves to a different
        // model, and **releases the member** (slice 008, growlight report
        // 090). Step 3 in the SAME tick sees c1 unregistered; `p1` is
        // `blocked` from the park, so no legacy workable part exists and
        // the member holds with no workable work rather than claiming a
        // stale baton through step 2. The re-roll (step 2) therefore never
        // touches c1 either.
        let r3 = loop_.tick(3);
        assert!(
            loop_.supervisor.agents_in_model_refused_park().is_empty(),
            "c1 is un-parked by the item-doc edit",
        );
        assert!(
            loop_.supervisor.refused_model("c1").is_none(),
            "the latch is cleared when the park lifts",
        );
        assert!(
            !loop_.supervisor.is_registered("c1"),
            "slice 008: the un-park releases the member — no stale baton re-roll",
        );
        assert_eq!(
            backend.spawns(),
            spawns_before,
            "slice 008: a `blocked` legacy item does NOT spawn a new session",
        );
        assert_eq!(
            claimer.claims(),
            claims_before,
            "no new claim: p1 stays blocked, and nothing else is queued",
        );
        assert!(
            !r3.rerolls
                .iter()
                .any(|o| matches!(o, RerollOutcome::Rerolled { agent } if agent == "c1")),
            "slice 008 invariant: the un-park tick's rerolls never contain the released agent",
        );
    }

    /// SLICE 004 M-E — editing the ROSTER's model to a valid value un-parks
    /// the member the same way an item-doc edit does: the §6.4 resolver's
    /// member-default branch reads the roster, so any change there reaches
    /// the reconcile through the live fleet. Simulated here by replacing
    /// [`DriveLoop::fleet`] (what a daemon rebuild on a config change
    /// produces); the reconcile reads it fresh each tick.
    #[test]
    fn roster_model_edit_unparks_the_member_on_next_tick() {
        let (mut loop_, _d, backend, claimer, _parker, _queues, _probe) = make_full(
            vec![claude_member_prod("c1", Some("claude-bogus-9-9"), None)],
            vec![q("qa", &[("p1", "queued")])],
            Policy::default(),
        );
        loop_.tick(0);
        drive_model_refused(&backend, "c1");
        loop_.tick(1);
        assert_eq!(
            loop_.supervisor.agents_in_model_refused_park(),
            vec!["c1".to_string()],
            "preamble: c1 is parked on claude-bogus-9-9",
        );
        let spawns_before = backend.spawns();
        let claims_before = claimer.claims();

        // The human edits config/growlight.toml to flip c1's roster model to
        // a valid id; a daemon rebuild would re-assemble the fleet, which is
        // simulated here by replacing the loop's live fleet view.
        loop_.fleet = vec![claude_member_prod("c1", Some("claude-opus-5-5"), None)];

        // Tick 2: the reconcile re-reads the live roster through
        // `member.backend.roster_model()`, resolves to the new choice, and
        // **releases the member** (slice 008, growlight report 090). Step 3
        // in the SAME tick sees c1 unregistered; `p1` is `blocked` from the
        // park, so no legacy workable part exists and the member holds. No
        // stale baton re-roll (step 2 never touches an unregistered agent).
        let r2 = loop_.tick(2);
        assert!(
            loop_.supervisor.agents_in_model_refused_park().is_empty(),
            "c1 is un-parked by the roster edit",
        );
        assert!(
            loop_.supervisor.refused_model("c1").is_none(),
            "the latch is cleared when the park lifts",
        );
        assert!(
            !loop_.supervisor.is_registered("c1"),
            "slice 008: the un-park releases the member — no stale baton re-roll",
        );
        assert_eq!(
            backend.spawns(),
            spawns_before,
            "slice 008: a `blocked` legacy item does NOT spawn a new session",
        );
        assert_eq!(
            claimer.claims(),
            claims_before,
            "no new claim: p1 stays blocked, and nothing else is queued",
        );
        assert!(
            !r2.rerolls
                .iter()
                .any(|o| matches!(o, RerollOutcome::Rerolled { agent } if agent == "c1")),
            "slice 008 invariant: the un-park tick's rerolls never contain the released agent",
        );
    }

    // ---- claude-login-pool-wiring slice 005 (M-F): fix slice-004's reconcile
    //      for v2-mode members (code-review 049 F1) ----------------------------
    //
    // The slice-004 ModelRefused arm populated `model_refused_items` only in
    // the legacy branch; the v2 branch's park/pause ran but never latched the
    // entry id, so reconcile hit the defensive un-park and silently cleared
    // the park while leaving the stored (refused) `spec.model` intact —
    // admission re-admitted, re-spawned on the refused model, re-latched, re-
    // parked. A tight spawn/park loop every N ticks, masked by the 30-min
    // alert cooldown; token/credit burn is per tick.
    //
    // Slice 005 carries a v2 variant in the latch map and dispatches reconcile
    // on it, walking the entry's live `next_unit` chain the same way admission
    // does (`resolve_v2_model`). The defensive un-park is also removed — a
    // missing latch now leaves the park alive until the next roster rebuild.

    /// A claude member for v2 tests — identical to [`claude_member_prod`] in
    /// shape (the member spec/backend does not vary by queue mode), named
    /// explicitly per the slice-005 spec so the v2 test's claude helper is
    /// mnemonic alongside the legacy one.
    fn claude_member_v2_prod(id: &str, model: Option<&str>, effort: Option<&str>) -> FleetMember {
        claude_member_prod(id, model, effort)
    }

    /// The v2 twin of `drive_model_refused` — same scripted exit on the
    /// FakeFleet health/stream state, included for symmetry (the arm's v2
    /// branch reads the same health classifier as the legacy branch).
    fn drive_v2_model_refused(backend: &Arc<FakeFleet>, agent: &str) {
        drive_model_refused(backend, agent);
    }

    /// SLICE 005 M-F — the v2 branch of the `ModelRefused` arm pauses the
    /// entry, drops the v2 assignment AND latches a `V2 { entry }` sibling
    /// in `model_refused_items` so the per-tick reconcile knows which chain
    /// to re-walk. On a stable tick with the entry's `> Model:` unchanged,
    /// the reconcile finds the same chain-resolved choice as the latched
    /// refusal, so the park stays alive, no second alert fires, and the
    /// member does NOT re-spawn — the regression slice 004 lost.
    #[test]
    fn v2_model_refused_parks_entry_latches_v2_and_stable_tick_keeps_the_park() {
        // A unique entries dir per test — a sibling slice-006 pattern.
        let entries_dir =
            std::env::temp_dir().join(format!("v2-entries-slice005-stable-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&entries_dir);
        let claimer = Arc::new(FakeV2Claimer::default());
        let parker = Arc::new(FakeV2Parker::default());
        let source = FakeV2Source::with(v2_milestone(
            "m1",
            EntryStatus::Queued,
            "001",
            // No slice `> Model:` → resolve_v2_model falls to the member
            // default (claude roster "claude-bogus-9-9"), which is what the
            // backend will refuse.
            None,
        ));
        let (mut loop_, _d, backend, probe) = make_v2(
            vec![claude_member_v2_prod("c1", Some("claude-bogus-9-9"), None)],
            source.clone(),
            entries_dir.clone(),
            Arc::clone(&claimer),
            Arc::clone(&parker),
            Policy::default(),
        );

        // Tick 0: c1 spawns on m1/001 with the resolved bogus model.
        let r0 = loop_.tick(0);
        assert_eq!(r0.v2_started.len(), 1, "c1 starts on m1/001");
        assert_eq!(backend.spawns(), vec!["c1"]);
        assert_eq!(
            loop_.v2_assignments.get("c1").map(|a| a.entry.as_str()),
            Some("m1"),
            "c1 holds the entry in v2_assignments",
        );
        let _ = probe.gui_alerts();

        // Session dies on model_not_found → ModelRefused arm fires.
        drive_v2_model_refused(&backend, "c1");
        let r1 = loop_.tick(1);

        // The v2 half ran: the entry is paused through keeperd, and c1 is
        // dropped from v2_assignments. The LEGACY park (parker.parks / the
        // legacy snapshot) was NOT written — this is a v2 flow.
        assert_eq!(
            *parker.paused.lock().unwrap(),
            vec!["m1".to_string()],
            "pause_v2_entry ran on the v2 branch of ModelRefused",
        );
        assert!(
            !loop_.v2_assignments.contains_key("c1"),
            "v2_assignments.remove ran — the slot is freed",
        );
        // The new v2 latch — review 049 F1's fix. Was absent in slice 004.
        assert_eq!(
            loop_.model_refused_items.get("c1"),
            Some(&ModelRefusedPart::V2 {
                entry: "m1".to_string()
            }),
            "the park latches the entry id as a V2 variant (slice 005)",
        );
        assert_eq!(
            loop_.supervisor.agents_in_model_refused_park(),
            vec!["c1".to_string()],
            "c1 is parked at the supervisor",
        );
        assert_eq!(
            loop_.supervisor.refused_model("c1"),
            Some(&ModelChoice::claude_on(
                Some("claude-bogus-9-9".into()),
                None
            )),
            "the latch records the exact choice the backend refused",
        );
        assert_eq!(
            r1.crashes.len(),
            1,
            "exactly one ModelRefused alert fires on park (slice-003 single-alert shape)",
        );
        let _ = probe.gui_alerts();
        let spawns_after_park = backend.spawns();

        // Tick 2: a stable reconcile tick with the entry unchanged. The v2
        // reconcile walks `next_unit` on the live snapshot (slice `001`'s
        // models=None) → member default → same bogus choice → park stays
        // alive. The regression slice 004 lost: with slice 004's silent
        // defensive un-park on a missed latch, the park would have cleared
        // here, admission would have re-rolled c1 on the refused model, and
        // the park would have re-fired next tick — a per-tick re-spawn loop.
        let r2 = loop_.tick(2);
        assert_eq!(
            loop_.supervisor.agents_in_model_refused_park(),
            vec!["c1".to_string()],
            "the park survives a stable reconcile tick (no silent un-park)",
        );
        assert_eq!(
            loop_.model_refused_items.get("c1"),
            Some(&ModelRefusedPart::V2 {
                entry: "m1".to_string()
            }),
            "the v2 latch is intact — reconcile does not clear it",
        );
        assert!(
            r2.crashes.is_empty(),
            "no second ModelRefused alert on the stable tick",
        );
        assert_eq!(
            backend.spawns(),
            spawns_after_park,
            "no re-spawn — the loop that review 049 F1 named cannot form",
        );
        assert_eq!(
            parker.paused.lock().unwrap().len(),
            1,
            "no re-pause of the entry on the stable tick",
        );
    }

    /// SLICE 005 M-F — editing the slice's `> Model:` to a value the member
    /// CAN run un-parks the v2 member on the next tick (no daemon restart).
    /// The reconcile re-loads the v2 snapshot, walks the entry's current
    /// next unit, and compares the chain-resolved choice to the latched
    /// refusal — a difference clears the park and refreshes the stored spec
    /// so the re-roll spawns on the fresh model.
    #[test]
    fn v2_item_model_edit_unparks_the_member_on_next_tick() {
        let entries_dir = std::env::temp_dir().join(format!(
            "v2-entries-slice005-item-edit-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&entries_dir);
        let claimer = Arc::new(FakeV2Claimer::default());
        let parker = Arc::new(FakeV2Parker::default());
        let source = FakeV2Source::with(v2_milestone("m1", EntryStatus::Queued, "001", None));
        let (mut loop_, _d, backend, _probe) = make_v2(
            vec![claude_member_v2_prod("c1", Some("claude-bogus-9-9"), None)],
            source.clone(),
            entries_dir.clone(),
            Arc::clone(&claimer),
            Arc::clone(&parker),
            Policy::default(),
        );
        loop_.tick(0);
        drive_v2_model_refused(&backend, "c1");
        loop_.tick(1);
        assert_eq!(
            loop_.supervisor.agents_in_model_refused_park(),
            vec!["c1".to_string()],
            "preamble: c1 is parked",
        );

        // The human edits the slice doc, setting `> Model:` to a valid
        // claude choice. In production the v2 source re-reads it on the
        // next load; here the test flips the scripted snapshot.
        source.set(v2_milestone(
            "m1",
            EntryStatus::Paused,
            "001",
            Some("claude:claude-opus-5-5"),
        ));

        let spawns_before = backend.spawns();
        let claims_before: Vec<_> = claimer.claims.lock().unwrap().clone();

        // Tick 2: the reconcile walks `next_unit` → the slice's new declared
        // list → `claude:claude-opus-5-5`, which differs from the latched
        // refused choice, so the member is **released** (slice 008). Step 3
        // in the SAME tick picks the paused entry (c1 is its own pauser,
        // the overlay carries that preference) through a **real claim** on
        // `("m1", Some("001"))` and spawns on the fresh model.
        let r2 = loop_.tick(2);
        assert!(
            loop_.supervisor.agents_in_model_refused_park().is_empty(),
            "c1 is un-parked by the slice-doc edit",
        );
        assert!(
            loop_.supervisor.refused_model("c1").is_none(),
            "the latch is cleared when the park lifts",
        );
        assert!(
            !loop_.model_refused_items.contains_key("c1"),
            "the v2 latch is dropped alongside the park clear",
        );
        assert!(
            !r2.rerolls
                .iter()
                .any(|o| matches!(o, RerollOutcome::Rerolled { agent } if agent == "c1")),
            "slice 008 invariant: no stale-baton re-roll on the un-park tick",
        );
        let claims_after: Vec<_> = claimer.claims.lock().unwrap().clone();
        assert_eq!(
            claims_before.len(),
            1,
            "preamble: one claim recorded at tick 0"
        );
        assert_eq!(
            claims_after.len(),
            2,
            "slice 008: step 3 re-claims the paused entry through keeperd on the un-park tick",
        );
        assert_eq!(
            claims_after[1],
            ("m1".to_string(), Some("001".to_string())),
            "slice 008: the fresh claim names the edited slice unit",
        );
        assert_eq!(
            loop_.v2_assignments.get("c1").map(|a| a.entry.as_str()),
            Some("m1"),
            "slice 008: a fresh v2 assignment carries the resumed entry (not stale from pre-park)",
        );
        assert_eq!(
            backend.spawned_specs().last().and_then(|s| s.model.clone()),
            Some(ModelChoice::claude_on(Some("claude-opus-5-5".into()), None)),
            "slice 008: the un-park tick's spawn carries the live-resolved model",
        );
        assert_eq!(
            backend.spawns().len(),
            spawns_before.len() + 1,
            "slice 008: exactly one new spawn on the un-park tick",
        );
    }

    /// SLICE 005 M-F — editing the ROSTER's model to a valid value un-parks
    /// the v2 member on the next tick (the same shape as the slice-004
    /// legacy roster-edit case, routed through the v2 reconcile branch).
    /// Simulated by replacing [`DriveLoop::fleet`] (what a daemon rebuild on
    /// a config change produces); the reconcile reads it fresh each tick.
    #[test]
    fn v2_roster_model_edit_unparks_the_member_on_next_tick() {
        let entries_dir =
            std::env::temp_dir().join(format!("v2-entries-slice005-roster-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&entries_dir);
        let claimer = Arc::new(FakeV2Claimer::default());
        let parker = Arc::new(FakeV2Parker::default());
        let source = FakeV2Source::with(v2_milestone("m1", EntryStatus::Queued, "001", None));
        let (mut loop_, _d, backend, _probe) = make_v2(
            vec![claude_member_v2_prod("c1", Some("claude-bogus-9-9"), None)],
            source.clone(),
            entries_dir.clone(),
            Arc::clone(&claimer),
            Arc::clone(&parker),
            Policy::default(),
        );
        loop_.tick(0);
        drive_v2_model_refused(&backend, "c1");
        loop_.tick(1);
        assert_eq!(
            loop_.supervisor.agents_in_model_refused_park(),
            vec!["c1".to_string()],
            "preamble: c1 is parked on claude-bogus-9-9",
        );

        // The human edits config/growlight.toml to flip c1's roster model
        // to a valid id; a daemon rebuild simulates as replacing the live
        // fleet view.
        loop_.fleet = vec![claude_member_v2_prod("c1", Some("claude-opus-5-5"), None)];
        let spawns_before = backend.spawns();
        let claims_before: Vec<_> = claimer.claims.lock().unwrap().clone();

        // Tick 2: the v2 reconcile walks `next_unit` (slice still undeclared)
        // → member default from the live roster → claude:claude-opus-5-5,
        // which differs from the latched refusal, so the member is
        // **released** (slice 008). Step 3 in the SAME tick picks the
        // paused entry (c1's own pauser overlay) through a **real claim**
        // on `("m1", Some("001"))` and spawns on the fresh roster default.
        let r2 = loop_.tick(2);
        assert!(
            loop_.supervisor.agents_in_model_refused_park().is_empty(),
            "c1 is un-parked by the roster edit",
        );
        assert!(
            loop_.supervisor.refused_model("c1").is_none(),
            "the latch is cleared when the park lifts",
        );
        assert!(
            !loop_.model_refused_items.contains_key("c1"),
            "the v2 latch is dropped alongside the park clear",
        );
        assert!(
            !r2.rerolls
                .iter()
                .any(|o| matches!(o, RerollOutcome::Rerolled { agent } if agent == "c1")),
            "slice 008 invariant: no stale-baton re-roll on the un-park tick",
        );
        let claims_after: Vec<_> = claimer.claims.lock().unwrap().clone();
        assert_eq!(
            claims_before.len(),
            1,
            "preamble: one claim recorded at tick 0"
        );
        assert_eq!(
            claims_after.len(),
            2,
            "slice 008: step 3 re-claims the paused entry through keeperd on the un-park tick",
        );
        assert_eq!(
            claims_after[1],
            ("m1".to_string(), Some("001".to_string())),
            "slice 008: the fresh claim names the resumed slice unit",
        );
        assert_eq!(
            loop_.v2_assignments.get("c1").map(|a| a.entry.as_str()),
            Some("m1"),
            "slice 008: a fresh v2 assignment carries the resumed entry",
        );
        assert_eq!(
            backend.spawned_specs().last().and_then(|s| s.model.clone()),
            Some(ModelChoice::claude_on(Some("claude-opus-5-5".into()), None)),
            "slice 008: the un-park tick's spawn carries the live-resolved roster default",
        );
        assert_eq!(
            backend.spawns().len(),
            spawns_before.len() + 1,
            "slice 008: exactly one new spawn on the un-park tick",
        );
    }

    /// SLICE 006 (code-review 050 F2) — if the per-tick reconcile finds a
    /// parked agent with no latch in `model_refused_items`, it journals one
    /// line and leaves the park alive. The slice-004 defensive un-park is
    /// what review-049 F1 silently rode on; this pins the slice-005 shape so
    /// a refactor that reverts to a clear-and-release lands red on the gate.
    #[test]
    fn model_refused_no_latch_keeps_the_park() {
        let entries_dir = std::env::temp_dir().join(format!(
            "v2-entries-slice006-no-latch-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&entries_dir);
        let claimer = Arc::new(FakeV2Claimer::default());
        let parker = Arc::new(FakeV2Parker::default());
        let source = FakeV2Source::with(v2_milestone("m1", EntryStatus::Queued, "001", None));
        let (mut loop_, _d, backend, _probe) = make_v2(
            vec![claude_member_v2_prod("c1", Some("claude-bogus-9-9"), None)],
            source.clone(),
            entries_dir.clone(),
            Arc::clone(&claimer),
            Arc::clone(&parker),
            Policy::default(),
        );
        loop_.tick(0);
        drive_v2_model_refused(&backend, "c1");
        loop_.tick(1);
        assert_eq!(
            loop_.supervisor.agents_in_model_refused_park(),
            vec!["c1".to_string()],
            "preamble: c1 is parked",
        );
        let spawns_after_park = backend.spawns();

        // Simulate the "no latch" condition: `model_refused_items` is empty
        // while the supervisor still reports c1 parked (the exact shape
        // slice 005 made observable instead of silently clearing).
        loop_.model_refused_items.remove("c1");

        // Tick 2: reconcile hits the no-latch guard; park stays alive, no
        // re-spawn, no second alert.
        let r2 = loop_.tick(2);
        assert_eq!(
            loop_.supervisor.agents_in_model_refused_park(),
            vec!["c1".to_string()],
            "the no-latch guard keeps the park alive",
        );
        assert!(
            !loop_.model_refused_items.contains_key("c1"),
            "the latch remains absent — reconcile does not fabricate one",
        );
        assert!(
            r2.crashes.is_empty(),
            "no second ModelRefused alert on the guarded tick",
        );
        assert_eq!(
            backend.spawns(),
            spawns_after_park,
            "no re-spawn — the review-049 F1 loop cannot form",
        );
    }

    /// SLICE 006 (code-review 050 F2), re-pinned by SLICE 007 (050 F1 shape
    /// a) — if the per-tick reconcile's v2 snapshot load returns `Absent`
    /// (the v2 TOML vanished between the park and this tick), the park falls
    /// through to the member default. Here that default IS the refusal (the
    /// roster's `claude-bogus-9-9`, unedited), so the park stays alive and
    /// the latch is intact. The un-park twin is
    /// `v2_model_refused_snapshot_fail_falls_through_to_member_default_and_unparks_when_different`.
    #[test]
    fn v2_model_refused_snapshot_absent_keeps_the_park_when_member_default_is_the_refusal() {
        let entries_dir = std::env::temp_dir().join(format!(
            "v2-entries-slice006-snapshot-absent-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&entries_dir);
        let claimer = Arc::new(FakeV2Claimer::default());
        let parker = Arc::new(FakeV2Parker::default());
        let source = FakeV2Source::with(v2_milestone("m1", EntryStatus::Queued, "001", None));
        let (mut loop_, _d, backend, _probe) = make_v2(
            vec![claude_member_v2_prod("c1", Some("claude-bogus-9-9"), None)],
            source.clone(),
            entries_dir.clone(),
            Arc::clone(&claimer),
            Arc::clone(&parker),
            Policy::default(),
        );
        loop_.tick(0);
        drive_v2_model_refused(&backend, "c1");
        loop_.tick(1);
        assert_eq!(
            loop_.supervisor.agents_in_model_refused_park(),
            vec!["c1".to_string()],
            "preamble: c1 is parked",
        );
        let spawns_after_park = backend.spawns();

        // Force the next load to return V2Load::Absent — the v2 TOML
        // disappearing between park and reconcile.
        source.absent.store(true, Ordering::SeqCst);

        // Tick 2: v2_snapshot resolves to None → the v2-latched park falls
        // through to member_default = the refused bogus id → park stays
        // alive, latch intact.
        let r2 = loop_.tick(2);
        assert_eq!(
            loop_.supervisor.agents_in_model_refused_park(),
            vec!["c1".to_string()],
            "member_default is the refusal, so the snapshot-absent fall-through keeps the park",
        );
        assert_eq!(
            loop_.model_refused_items.get("c1"),
            Some(&ModelRefusedPart::V2 {
                entry: "m1".to_string()
            }),
            "the v2 latch is intact — reconcile does not clear it",
        );
        assert!(
            r2.crashes.is_empty(),
            "no second ModelRefused alert on the guarded tick",
        );
        assert_eq!(
            backend.spawns(),
            spawns_after_park,
            "no re-spawn while the snapshot is absent",
        );
    }

    /// F7: a tick with a v2 park reads the v2 source once, shared by the
    /// park's reconcile and the v2 scheduling pass.
    #[test]
    fn v2_mode_a_tick_with_a_v2_park_reads_the_source_once() {
        let entries_dir =
            std::env::temp_dir().join(format!("v2-entries-f7-one-read-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&entries_dir);
        let source = FakeV2Source::with(v2_milestone("m1", EntryStatus::Queued, "001", None));
        let (mut loop_, _d, backend, _probe) = make_v2(
            vec![claude_member_v2_prod("c1", Some("claude-bogus-9-9"), None)],
            source.clone(),
            entries_dir,
            Arc::new(FakeV2Claimer::default()),
            Arc::new(FakeV2Parker::default()),
            Policy::default(),
        );
        loop_.tick(0);
        drive_v2_model_refused(&backend, "c1");
        loop_.tick(1);
        assert_eq!(
            loop_.supervisor.agents_in_model_refused_park(),
            vec!["c1".to_string()],
            "preamble: c1 is parked on m1",
        );

        let before = source.loads();
        loop_.tick(2);
        assert_eq!(source.loads() - before, 1, "one read per tick");
    }

    /// SLICE 006 (code-review 050 F2), re-pinned by SLICE 007 (050 F1 shape
    /// a) — if the latched v2 entry is absent from the live snapshot
    /// (archived / completed between park and tick), the reconcile falls
    /// through to the member default. That default IS the refusal here, so
    /// the park stays alive, the latch is intact and nothing re-spawns.
    #[test]
    fn v2_model_refused_entry_archived_falls_through_to_member_default_and_keeps_park_when_same() {
        let entries_dir = std::env::temp_dir().join(format!(
            "v2-entries-slice006-entry-archived-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&entries_dir);
        let claimer = Arc::new(FakeV2Claimer::default());
        let parker = Arc::new(FakeV2Parker::default());
        let source = FakeV2Source::with(v2_milestone("m1", EntryStatus::Queued, "001", None));
        let (mut loop_, _d, backend, _probe) = make_v2(
            vec![claude_member_v2_prod("c1", Some("claude-bogus-9-9"), None)],
            source.clone(),
            entries_dir.clone(),
            Arc::clone(&claimer),
            Arc::clone(&parker),
            Policy::default(),
        );
        loop_.tick(0);
        drive_v2_model_refused(&backend, "c1");
        loop_.tick(1);
        assert_eq!(
            loop_.supervisor.agents_in_model_refused_park(),
            vec!["c1".to_string()],
            "preamble: c1 is parked on m1",
        );
        let spawns_after_park = backend.spawns();

        // Replace the live snapshot with a different entry id so the
        // latched m1 is absent — archive / complete between park and tick.
        source.set(v2_milestone("m2", EntryStatus::Queued, "001", None));

        // Tick 2: reconcile walks the entries, finds no m1, falls through to
        // member_default = the refused bogus id; park stays alive, latch
        // intact.
        let r2 = loop_.tick(2);
        assert_eq!(
            loop_.supervisor.agents_in_model_refused_park(),
            vec!["c1".to_string()],
            "member_default is the refusal, so the entry-absent fall-through keeps the park",
        );
        assert_eq!(
            loop_.model_refused_items.get("c1"),
            Some(&ModelRefusedPart::V2 {
                entry: "m1".to_string()
            }),
            "the v2 latch is intact — reconcile does not clear it",
        );
        assert!(
            r2.crashes.is_empty(),
            "no second ModelRefused alert on the guarded tick",
        );
        assert_eq!(
            backend.spawns(),
            spawns_after_park,
            "no re-spawn while the entry is absent",
        );
    }

    /// SLICE 007 (code-review 050 F1, shape a) — when the v2 reconcile's
    /// snapshot load returns `Failed`, the park falls through to the
    /// member's roster default (parity with the legacy branch's undeclared
    /// case) and un-parks iff that default differs from the latched refused
    /// `ModelChoice`. Slice 005 `continue`d here and kept the park alive
    /// whatever the roster resolved to. The keep-park twin is
    /// `v2_model_refused_snapshot_absent_keeps_the_park_when_member_default_is_the_refusal`.
    #[test]
    fn v2_model_refused_snapshot_fail_falls_through_to_member_default_and_unparks_when_different() {
        let entries_dir = std::env::temp_dir().join(format!(
            "v2-entries-slice007-snapshot-fail-fallthrough-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&entries_dir);
        let claimer = Arc::new(FakeV2Claimer::default());
        let parker = Arc::new(FakeV2Parker::default());
        let source = FakeV2Source::with(v2_milestone("m1", EntryStatus::Queued, "001", None));
        let (mut loop_, _d, backend, _probe) = make_v2(
            vec![claude_member_v2_prod("c1", Some("claude-bogus-9-9"), None)],
            source.clone(),
            entries_dir.clone(),
            Arc::clone(&claimer),
            Arc::clone(&parker),
            Policy::default(),
        );
        loop_.tick(0);
        drive_v2_model_refused(&backend, "c1");
        loop_.tick(1);
        assert_eq!(
            loop_.supervisor.agents_in_model_refused_park(),
            vec!["c1".to_string()],
            "preamble: c1 is parked on claude-bogus-9-9",
        );
        let spawns_after_park = backend.spawns();

        // Force the next load to return a quiet V2Load::Failed — an
        // unreadable v2 file between park and reconcile.
        source.failed.store(true, Ordering::SeqCst);

        // The roster is edited: c1's default model moves to a VALID id that
        // DIFFERS from the latched refusal (parity with the slice-005
        // roster-edit test's shape).
        loop_.fleet = vec![claude_member_v2_prod("c1", Some("claude-opus-5-5"), None)];
        let claims_before: Vec<_> = claimer.claims.lock().unwrap().clone();

        // Tick 2: the v2 reconcile's snapshot-unavailable branch falls
        // through to `member_default` from the live roster →
        // claude:claude-opus-5-5, which differs from the latched refusal
        // (claude-bogus-9-9), so the member is **released** (slice 008).
        // Step 3 does not run while the snapshot is unreadable, so no new
        // claim and no new spawn — the release stands until the snapshot
        // comes back.
        let r2 = loop_.tick(2);
        assert!(
            loop_.supervisor.agents_in_model_refused_park().is_empty(),
            "shape (a): c1 is un-parked by the roster edit even on snapshot-fail",
        );
        assert!(
            loop_.supervisor.refused_model("c1").is_none(),
            "shape (a): the latch is cleared when the park lifts",
        );
        assert!(
            !loop_.model_refused_items.contains_key("c1"),
            "shape (a): the v2 latch is dropped alongside the park clear",
        );
        assert!(
            r2.crashes.is_empty(),
            "no second ModelRefused alert on the un-park tick",
        );
        assert!(
            !r2.rerolls
                .iter()
                .any(|o| matches!(o, RerollOutcome::Rerolled { agent } if agent == "c1")),
            "slice 008 invariant: no stale-baton re-roll on the un-park tick",
        );
        assert!(
            !loop_.supervisor.is_registered("c1"),
            "slice 008: the un-park releases the member while the snapshot is unreadable",
        );
        assert_eq!(
            backend.spawns(),
            spawns_after_park,
            "no re-spawn on the un-park tick itself (the next tick re-rolls on the fresh model)",
        );
        assert_eq!(
            claimer.claims.lock().unwrap().clone(),
            claims_before,
            "slice 008: no new claim while the snapshot is unreadable",
        );

        // Once the v2 TOML is readable again, step 3 picks m1 (still queued
        // in the restored snapshot), claims it fresh, and spawns on the
        // live-resolved roster default. Clear the scripted exit so the
        // fresh session polls healthy.
        source.failed.store(false, Ordering::SeqCst);
        backend.clear_stream_error("c1");
        backend.clear_health("c1");

        let _r3 = loop_.tick(3);
        let claims_after: Vec<_> = claimer.claims.lock().unwrap().clone();
        assert_eq!(
            claims_after.len(),
            claims_before.len() + 1,
            "slice 008: step 3 claims a fresh unit once the snapshot comes back",
        );
        assert_eq!(
            claims_after.last().unwrap(),
            &("m1".to_string(), Some("001".to_string())),
            "slice 008: the fresh claim lands on the live-snapshot entry",
        );
        assert_eq!(
            loop_.v2_assignments.get("c1").map(|a| a.entry.as_str()),
            Some("m1"),
            "slice 008: v2_assignments carries the freshly claimed entry",
        );
        assert_eq!(
            backend.spawned_specs().last().and_then(|s| s.model.clone()),
            Some(ModelChoice::claude_on(Some("claude-opus-5-5".into()), None)),
            "slice 008: the fresh spawn carries the live-resolved roster default",
        );
    }

    /// SLICE 007 (code-review 050 F1, shape a) — the strand F1 named: the
    /// latched entry is archived between park and reconcile AND the roster
    /// default moves to a valid id. The entry-absent branch falls through to
    /// that default, which differs from the refusal, so the park clears.
    /// Slice 005 `continue`d here and left the member at
    /// `not_before = i64::MAX` with no entry left to edit. What the freed
    /// member runs next is the shared un-park → step-2 re-roll path, which
    /// the slice-005 un-park tests also leave unasserted (growlight report
    /// filed 2026-10-28).
    #[test]
    fn v2_model_refused_entry_archived_falls_through_to_member_default_and_unparks_when_different()
    {
        let entries_dir = std::env::temp_dir().join(format!(
            "v2-entries-slice007-entry-archived-unpark-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&entries_dir);
        let claimer = Arc::new(FakeV2Claimer::default());
        let parker = Arc::new(FakeV2Parker::default());
        let source = FakeV2Source::with(v2_milestone("m1", EntryStatus::Queued, "001", None));
        let (mut loop_, _d, backend, _probe) = make_v2(
            vec![claude_member_v2_prod("c1", Some("claude-bogus-9-9"), None)],
            source.clone(),
            entries_dir.clone(),
            Arc::clone(&claimer),
            Arc::clone(&parker),
            Policy::default(),
        );
        loop_.tick(0);
        drive_v2_model_refused(&backend, "c1");
        loop_.tick(1);
        assert_eq!(
            loop_.supervisor.agents_in_model_refused_park(),
            vec!["c1".to_string()],
            "preamble: c1 is parked on m1",
        );

        // m1 is archived (the live snapshot carries only m2) and the roster
        // default moves to a valid id.
        source.set(v2_milestone("m2", EntryStatus::Queued, "001", None));
        loop_.fleet = vec![claude_member_v2_prod("c1", Some("claude-opus-5-5"), None)];
        let spawns_before = backend.spawns();
        let claims_before: Vec<_> = claimer.claims.lock().unwrap().clone();

        // Tick 2: entry-absent falls through to member_default =
        // claude-opus-5-5 ≠ the refusal → the member is **released** (slice
        // 008). Step 3 in the SAME tick picks m2 (the only queued entry
        // left) through a real claim and spawns on the fresh roster default.
        let r2 = loop_.tick(2);
        assert!(
            loop_.supervisor.agents_in_model_refused_park().is_empty(),
            "shape (a): the archived-entry park clears once the default moves",
        );
        assert!(
            loop_.supervisor.refused_model("c1").is_none(),
            "the latch is cleared when the park lifts",
        );
        assert!(
            !loop_.model_refused_items.contains_key("c1"),
            "the v2 latch is dropped alongside the park clear",
        );
        assert!(
            r2.crashes.is_empty(),
            "no second ModelRefused alert on the un-park tick",
        );
        assert!(
            !r2.rerolls
                .iter()
                .any(|o| matches!(o, RerollOutcome::Rerolled { agent } if agent == "c1")),
            "slice 008 invariant: no stale-baton re-roll on the un-park tick",
        );
        let claims_after: Vec<_> = claimer.claims.lock().unwrap().clone();
        assert_eq!(
            claims_before.len(),
            1,
            "preamble: one claim recorded at tick 0 on m1"
        );
        assert_eq!(
            claims_after.len(),
            2,
            "slice 008: step 3 claims a fresh entry on the un-park tick",
        );
        assert_eq!(
            claims_after[1],
            ("m2".to_string(), Some("001".to_string())),
            "slice 008: the archived latched entry is NOT re-claimed — the freed member moves to m2",
        );
        assert_eq!(
            loop_.v2_assignments.get("c1").map(|a| a.entry.as_str()),
            Some("m2"),
            "slice 008: v2_assignments carries the member's next entry, not the archived m1",
        );
        assert_eq!(
            backend.spawned_specs().last().and_then(|s| s.model.clone()),
            Some(ModelChoice::claude_on(Some("claude-opus-5-5".into()), None)),
            "slice 008: the un-park tick's spawn carries the live-resolved roster default",
        );
        assert_eq!(
            backend.spawns().len(),
            spawns_before.len() + 1,
            "slice 008: exactly one new spawn on the un-park tick",
        );
    }

    /// SLICE 008 (growlight report 090) — the invariant across every un-park
    /// cause: the reconcile releases the member, so step 2 (re-roll) never
    /// touches it on the un-park tick and no stale per-member baton re-roll
    /// hits the keeperd claim-less path the report described. Pins the
    /// legacy case; the v2 cases pin the same invariant inline (the three
    /// slice-005/007 v2 un-park tests each carry an `r2.rerolls` assertion).
    #[test]
    fn un_park_release_never_lets_step_2_re_roll_the_freed_agent() {
        let (mut loop_, _d, backend, _claimer, _parker, queues, _probe) = make_full(
            vec![claude_member_prod("c1", Some("claude-bogus-9-9"), None)],
            vec![q("qa", &[("p1", "queued")])],
            Policy::default(),
        );
        loop_.tick(0);
        drive_model_refused(&backend, "c1");
        loop_.tick(1);
        assert!(
            loop_.supervisor.is_registered("c1"),
            "preamble: c1 is registered + parked at the supervisor",
        );

        // Edit the item doc so the reconcile's `differs` branch fires.
        queues.set_item_doc("p1", "# p1\n\n> Model: claude:claude-opus-5-5\n");

        let r2 = loop_.tick(2);
        // No step-2 outcome of ANY kind for the released agent — a
        // `Rerolled`, a `HeldForBackoff`, a `HeldNoWork`, a
        // `HeldForAdmission`, or a `SpawnFailed` on `c1` would all read as
        // the stale-baton path report 090 named.
        for outcome in &r2.rerolls {
            let (RerollOutcome::Rerolled { agent }
            | RerollOutcome::HeldForBackoff { agent, .. }
            | RerollOutcome::HeldNoWork { agent }
            | RerollOutcome::HeldForAdmission { agent, .. }
            | RerollOutcome::SpawnFailed { agent, .. }
            | RerollOutcome::HeldForSlot { agent, .. }) = outcome;
            assert_ne!(
                agent, "c1",
                "slice 008 invariant: the released agent never appears in rerolls",
            );
        }
        assert!(
            !loop_.supervisor.is_registered("c1"),
            "the un-park releases the member at the supervisor layer",
        );
        assert!(
            loop_.supervisor.refused_model("c1").is_none(),
            "the latch is dropped alongside the release",
        );
        assert!(
            !loop_.stopped.contains("c1"),
            "the release uses `supervisor.retire`, NOT `DriveLoop::retire`: \
             the agent is NOT permanently stopped (step 3 of a later tick may pick it)",
        );
    }

    /// SLICE 008 (growlight report 090) — the slice-007 interaction the
    /// report named: the latched v2 entry is still PAUSED and the SAME unit
    /// still declares the refused model, but the snapshot briefly fails →
    /// member_default moves off the refusal → release. When the snapshot
    /// comes back, step 3 re-picks the still-paused entry, re-resolves to
    /// the still-refused model, and the member spawns + re-parks (ONE extra
    /// spawn + ONE re-alert, inside the slice-003 single-alert cooldown's
    /// scope since the registration is new). Pins the counts the slice-008
    /// doc flagged for step 7c follow-up.
    #[test]
    fn v2_model_refused_release_then_snapshot_restore_respawns_the_still_refused_model() {
        let entries_dir = std::env::temp_dir().join(format!(
            "v2-entries-slice008-interaction-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&entries_dir);
        let claimer = Arc::new(FakeV2Claimer::default());
        let parker = Arc::new(FakeV2Parker::default());
        // The slice declares `claude:claude-bogus-9-9` directly (the item
        // declaration is what the member default would also resolve to;
        // what matters is that after a release, step 3 re-resolves to the
        // still-refused choice).
        let source = FakeV2Source::with(v2_milestone(
            "m1",
            EntryStatus::Queued,
            "001",
            Some("claude:claude-bogus-9-9"),
        ));
        let (mut loop_, _d, backend, _probe) = make_v2(
            vec![claude_member_v2_prod("c1", Some("claude-opus-5-5"), None)],
            source.clone(),
            entries_dir.clone(),
            Arc::clone(&claimer),
            Arc::clone(&parker),
            Policy::default(),
        );

        // Tick 0: c1 spawns on m1/001 with the slice's declared bogus model
        // (overrides the opus-5-5 roster default).
        let r0 = loop_.tick(0);
        assert_eq!(r0.v2_started.len(), 1, "c1 starts on m1/001");
        assert_eq!(
            r0.v2_started[0].resolved_model,
            ModelChoice::claude_on(Some("claude-bogus-9-9".into()), None),
            "the slice's declared bogus model overrides the opus roster default",
        );

        drive_v2_model_refused(&backend, "c1");
        let r1 = loop_.tick(1);
        assert_eq!(r1.crashes.len(), 1, "the first ModelRefused alert fires");

        // Transient v2 snapshot failure for the un-park tick. The slice's
        // `> Model:` is unchanged — the item still declares the refused
        // choice; only the live snapshot is briefly unreadable.
        source.failed.store(true, Ordering::SeqCst);

        // Clear the scripted exit so the next spawn polls healthy — we
        // care about the re-park on the FOLLOWING tick, not the one that
        // scripted the first exit.
        backend.clear_stream_error("c1");
        backend.clear_health("c1");

        let spawns_after_park = backend.spawns();

        // Tick 2: snapshot-fail → member_default (opus-5-5) ≠ refused
        // (bogus-9-9) → release. Step 3 does not run (snapshot unreadable).
        let r2 = loop_.tick(2);
        assert!(
            loop_.supervisor.agents_in_model_refused_park().is_empty(),
            "the member is released by the snapshot-fail / default-moves branch",
        );
        assert!(
            !loop_.supervisor.is_registered("c1"),
            "the release deregisters the member",
        );
        assert_eq!(
            backend.spawns(),
            spawns_after_park,
            "no new spawn while the snapshot is unreadable (v2 step 3 does not run)",
        );
        assert!(
            r2.crashes.is_empty(),
            "no second ModelRefused alert on the release tick",
        );

        // Snapshot restored. The item still declares the refused model —
        // nothing on the device changed to resolve it.
        source.failed.store(false, Ordering::SeqCst);

        // Tick 3: step 3 picks m1 (still queued since the release never
        // paused it this run; the overlay's prior v2_paused_by[m1] was
        // pruned when the snapshot flipped to failed → absent-entry
        // semantics for the pauser). pick → resolve → claim →
        // spawn on claude-bogus-9-9. No model refused yet (the new
        // instance has not polled an exit).
        let r3 = loop_.tick(3);
        assert_eq!(
            backend.spawns().len(),
            spawns_after_park.len() + 1,
            "slice 008 interaction: exactly ONE extra spawn once the snapshot comes back",
        );
        assert_eq!(
            backend.spawned_specs().last().and_then(|s| s.model.clone()),
            Some(ModelChoice::claude_on(
                Some("claude-bogus-9-9".into()),
                None
            )),
            "the fresh spawn still carries the refused model — nothing resolved it",
        );
        // No second alert on this tick: the scripted stream error is
        // cleared, so the new session is healthy from the backend's
        // perspective. Re-driving `drive_v2_model_refused` would re-park on
        // tick 4 (not pinned here — the step-7c report tracks whether a
        // tight re-park would re-alert inside the cooldown).
        assert!(
            r3.crashes.is_empty(),
            "no second ModelRefused alert while the fresh session is healthy",
        );
    }

    // ---- growlight-schedule slice 003: the window gate ----

    /// A fixed local zone for the schedule tests, or a fixed failure.
    #[derive(Debug)]
    struct FixedZone(Result<softfig_ipc::tz::Zone, String>);
    impl ZoneSource for FixedZone {
        fn zone(&mut self) -> Result<&softfig_ipc::tz::Zone, String> {
            self.0.as_ref().map_err(Clone::clone)
        }
    }

    /// 10:00 and 12:00 UTC on day 0 — the edges of the test window.
    const OPEN: i64 = 10 * 3600;
    const CLOSE: i64 = 12 * 3600;
    const DAY: i64 = 86_400;

    /// Give `d` a fleet config whose `[schedule]` is `body` (on a one-member
    /// roster `a1`, which only the member filters validate against).
    fn set_schedule(d: &Daemon, body: &str) {
        let toml = format!("[[fleet]]\nagent = \"a1\"\n[schedule]\n{body}");
        d.set_fleet_config(crate::fleet::FleetConfig::from_growlight_toml(&toml).unwrap());
    }

    /// A one-member loop on `qa = rows`, scheduled `10:00-12:00` daily in UTC.
    #[allow(clippy::type_complexity)]
    fn make_scheduled(
        rows: &[(&str, &str)],
        body: &str,
    ) -> (
        DriveLoop,
        Arc<FakeFleet>,
        Arc<FakeClaimer>,
        Arc<FixedQueues>,
    ) {
        let (loop_, d, backend, claimer, queues, _probe) = make_claiming(
            vec![member("a1", "qa")],
            vec![q("qa", rows)],
            Policy::default(),
        );
        set_schedule(&d, body);
        let loop_ = loop_.with_zone(Box::new(FixedZone(Ok(softfig_ipc::tz::Zone::utc()))));
        (loop_, backend, claimer, queues)
    }

    const WINDOW: &str = "enabled = true\nwindows = [\"10:00-12:00\"]\n";

    #[test]
    fn a_closed_schedule_holds_a_fresh_start_and_a_late_open_admits_on_wake() {
        let (mut loop_, backend, claimer, _q) = make_scheduled(&[("p1", "queued")], WINDOW);

        let r0 = loop_.tick(0);
        assert!(backend.spawns().is_empty(), "closed: no fresh start");
        assert!(claimer.claims().is_empty(), "closed: no claim");
        assert_eq!(
            r0.schedule_held,
            vec![("a1".to_string(), HoldReason::OutsideWindow)]
        );
        assert_eq!(
            r0.schedule_edge.as_deref(),
            Some("schedule: closed (no window open)")
        );
        // `tasks` defaults on (the interim table's meaning), so a1 looked for a
        // due timed item and found none — narrated as the schedule, not as an
        // empty queue.
        assert_eq!(r0.held_fresh.len(), 1);
        assert_eq!(
            r0.held_fresh[0].reason,
            "outside the schedule window (no due timed item)"
        );

        let r1 = loop_.tick(1);
        assert_eq!(r1.schedule_edge, None, "one line per edge, not per tick");

        // Suspend: the device sleeps through 10:00 and wakes at 11:00. The
        // window opens late, on that tick — no catch-up, no lost start.
        let r = loop_.tick(OPEN + 3600);
        assert_eq!(backend.spawns(), vec!["a1"]);
        assert_eq!(claimer.claims(), vec![("qa".to_string(), "p1".to_string())]);
        assert!(r.schedule_held.is_empty());
        assert_eq!(
            r.schedule_edge.as_deref(),
            Some("schedule: window daily 10:00-12:00 opened")
        );
    }

    #[test]
    fn a_backward_clock_step_across_a_close_does_not_reopen_the_window() {
        let (mut loop_, _backend, _claimer, _q) = make_scheduled(&[], WINDOW);
        assert_eq!(loop_.tick(OPEN + 60).schedule_held, vec![]);
        let r = loop_.tick(CLOSE + 1200);
        assert_eq!(
            r.schedule_edge.as_deref(),
            Some("schedule: window daily 10:00-12:00 closed")
        );
        // NTP pulls the clock back to 11:50, inside the window it just closed:
        // the close stands, and the journal sees no second edge.
        let r = loop_.tick(CLOSE - 600);
        assert_eq!(
            r.schedule_held,
            vec![("a1".to_string(), HoldReason::OutsideWindow)]
        );
        assert_eq!(r.schedule_edge, None);
        // The next day's window opens as usual.
        let r = loop_.tick(DAY + OPEN);
        assert!(r.schedule_held.is_empty());
        assert_eq!(
            r.schedule_edge.as_deref(),
            Some("schedule: window daily 10:00-12:00 opened")
        );
    }

    #[test]
    fn a_running_member_finishes_across_the_close_and_is_not_rerolled_until_reopen() {
        let (mut loop_, backend, _claimer, _q) = make_scheduled(&[("p1", "queued")], WINDOW);
        loop_.tick(OPEN);
        assert_eq!(backend.spawn_count(), 1);

        // The close: a1 is mid-iteration and keeps running — nothing is killed.
        let r = loop_.tick(CLOSE);
        assert_eq!(
            r.schedule_edge.as_deref(),
            Some("schedule: window daily 10:00-12:00 closed")
        );
        assert_eq!(
            backend.kill_count(),
            0,
            "a close finishes the iteration, it kills nothing"
        );
        assert_eq!(backend.spawn_count(), 1);

        // a1 hands off and exits after the close: held, not re-rolled.
        backend.set_health("a1", AgentHealth::Exited { code: 0 });
        backend.set_baton("a1", "IN_PROGRESS");
        backend.set_baton_next_action("a1", "the next step");
        let r = loop_.tick(CLOSE + 60);
        assert_eq!(
            r.rerolls,
            vec![RerollOutcome::HeldNoWork { agent: "a1".into() }]
        );
        assert_eq!(backend.spawn_count(), 1, "no re-roll while closed");
        let r = loop_.tick(CLOSE + 120);
        assert_eq!(backend.spawn_count(), 1, "still none a tick later");
        assert!(r.crashes.is_empty());

        // Next day's window: a1 resumes its own part.
        let r = loop_.tick(DAY + OPEN);
        assert_eq!(
            r.rerolls,
            vec![RerollOutcome::Rerolled { agent: "a1".into() }]
        );
        assert_eq!(backend.spawn_count(), 2);
    }

    #[test]
    fn a_member_running_past_its_close_grace_is_flagged_overrun_once_and_never_killed() {
        let (loop_, d, backend, _claimer, _queues, _probe) = make_claiming(
            vec![member("a1", "qa")],
            vec![q("qa", &[("p1", "queued")])],
            Policy::default(),
        );
        set_schedule(&d, &format!("{WINDOW}close_grace_minutes = 30\n"));
        let mut loop_ = loop_.with_zone(Box::new(FixedZone(Ok(softfig_ipc::tz::Zone::utc()))));
        let reason = |d: &Daemon| {
            let summary = d
                .inner
                .lock()
                .unwrap()
                .schedule_summary
                .clone()
                .expect("recorded");
            summary
                .held_members
                .iter()
                .map(|h| (h.agent.clone(), h.reason.clone()))
                .collect::<Vec<_>>()
        };
        let mut tick = |at: i64| {
            backend.set_health("a1", AgentHealth::Alive { last_active: at });
            loop_.tick(at)
        };
        tick(OPEN);
        assert_eq!(backend.spawn_count(), 1);
        assert!(reason(&d).is_empty(), "open: nobody held");

        assert!(
            tick(CLOSE).schedule_overrun.is_empty(),
            "the close starts the clock"
        );
        assert!(
            tick(CLOSE + 30 * 60).schedule_overrun.is_empty(),
            "the grace itself is not past it"
        );
        assert_eq!(
            tick(CLOSE + 30 * 60 + 1).schedule_overrun,
            vec!["a1".to_string()]
        );
        assert_eq!(
            reason(&d),
            vec![("a1".to_string(), crate::schedule::OVERRUN.to_string())]
        );
        assert!(
            tick(CLOSE + 3600).schedule_overrun.is_empty(),
            "one flag per overrun"
        );
        assert_eq!(
            backend.kill_count(),
            0,
            "an overrun is information, never a kill"
        );

        // a1 hands off: the clock stops and status shows the window again.
        backend.set_health("a1", AgentHealth::Exited { code: 0 });
        backend.set_baton("a1", "IN_PROGRESS");
        backend.set_baton_next_action("a1", "the next step");
        loop_.tick(CLOSE + 3660);
        assert_eq!(
            reason(&d),
            vec![("a1".to_string(), "outside window".to_string())]
        );
    }

    #[test]
    fn a_claude_only_window_holds_an_opencode_member_with_not_in_window() {
        let (loop_, d, backend, claimer, _queues, _probe) = make_claiming(
            vec![
                member("a1", "qa"),
                member("b1", "qb").with_backend(crate::fleet::MemberBackend::Opencode(
                    crate::opencode_backend::ModelSelection::model("deepseek/deepseek-flash"),
                )),
            ],
            vec![q("qa", &[("p1", "queued")]), q("qb", &[("p2", "queued")])],
            Policy::default(),
        );
        set_schedule(
            &d,
            "enabled = true\n[[schedule.window]]\nstart = \"10:00\"\nend = \"12:00\"\nbackends = [\"claude\"]\n",
        );
        let mut loop_ = loop_.with_zone(Box::new(FixedZone(Ok(softfig_ipc::tz::Zone::utc()))));

        let r = loop_.tick(OPEN);
        assert_eq!(
            backend.spawns(),
            vec!["a1"],
            "only the claude member starts"
        );
        assert_eq!(claimer.claims(), vec![("qa".to_string(), "p1".to_string())]);
        assert_eq!(
            r.schedule_held,
            vec![("b1".to_string(), HoldReason::NotInWindow)]
        );

        // Outside the window both are held, for the other reason.
        let r = loop_.tick(CLOSE);
        assert_eq!(
            r.schedule_held,
            vec![
                ("a1".to_string(), HoldReason::OutsideWindow),
                ("b1".to_string(), HoldReason::OutsideWindow),
            ],
        );
        assert_eq!(backend.spawns(), vec!["a1"]);
    }

    #[test]
    fn a_pool_at_its_weekly_reserve_holds_the_member_even_in_an_open_window() {
        let runtime = tempfile::tempdir().unwrap();
        let by_profile = runtime.path().join("usage.by-profile");
        std::fs::create_dir_all(&by_profile).unwrap();
        let (loop_, backend, _claimer, _q) = make_scheduled(
            &[("p1", "queued")],
            &format!("{WINDOW}reserve_weekly_pct = {{ \"*\" = 10 }}\n"),
        );
        let mut loop_ = loop_.with_usage_by_profile_dir(Some(by_profile));
        // a1 follows `home`; the shared reading (no `profile` ⇒ home) is at 95%.
        let reading = |used: Option<u8>| softfig_ipc::usage::UsageSnapshot {
            rate_limits: softfig_ipc::usage::RateLimits {
                seven_day: softfig_ipc::usage::RateWindow {
                    used_percentage: used,
                    resets_at: Some(DAY),
                    status: None,
                },
                ..Default::default()
            },
            ..Default::default()
        };
        let shared = runtime.path().join(crate::fleet::USAGE_FILE);
        reading(Some(95)).write_atomic(&shared).unwrap();
        let r = loop_.tick(OPEN);
        assert!(
            backend.spawns().is_empty(),
            "the reserve holds inside the window"
        );
        assert_eq!(
            r.schedule_held,
            vec![("a1".to_string(), HoldReason::Reserve)]
        );
        assert_eq!(
            *loop_.reserve_held.lock().unwrap(),
            BTreeSet::from(["home".to_string()])
        );

        // The same reading without a percentage can't vouch: not held.
        reading(None).write_atomic(&shared).unwrap();
        let r = loop_.tick(OPEN + 60);
        assert!(r.schedule_held.is_empty());
        assert_eq!(backend.spawns(), vec!["a1"]);
        assert!(loop_.reserve_held.lock().unwrap().is_empty());
    }

    #[test]
    fn a_disabled_schedule_gates_nothing_and_reads_no_zone() {
        let (loop_, d, backend, _probe) = make(
            vec![member("a1", "qa")],
            vec![q("qa", &[("p1", "queued")])],
            Policy::default(),
        );
        set_schedule(&d, "enabled = false\nwindows = [\"10:00-12:00\"]\n");
        // An unreadable zone would hold everyone — if it were read.
        let mut loop_ = loop_.with_zone(Box::new(FixedZone(Err("no zone".into()))));
        let r = loop_.tick(0);
        assert_eq!(backend.spawns(), vec!["a1"]);
        assert!(r.schedule_held.is_empty());
        assert_eq!(r.schedule_edge, None);
    }

    #[test]
    fn an_unreadable_zone_closes_an_enabled_schedule() {
        let (loop_, d, backend, _probe) = make(
            vec![member("a1", "qa")],
            vec![q("qa", &[("p1", "queued")])],
            Policy::default(),
        );
        set_schedule(&d, "enabled = true\nwindows = [\"00:00-00:00\"]\n");
        let mut loop_ = loop_.with_zone(Box::new(FixedZone(Err("no zone".into()))));
        let r = loop_.tick(OPEN);
        assert!(
            backend.spawns().is_empty(),
            "fail-closed: no start without local time"
        );
        assert_eq!(
            r.schedule_held,
            vec![("a1".to_string(), HoldReason::ZoneUnreadable)]
        );
        assert_eq!(
            r.schedule_edge.as_deref(),
            Some("schedule: closed (local time unreadable)")
        );
    }

    #[test]
    fn a_due_timed_item_is_admitted_while_closed_only_with_tasks_on() {
        let rows = [("p0", "queued"), ("p1", "queued")];
        let timed = "> Not before: 2020-01-01 00:00 Z\n";
        let future = "> Not before: 2999-01-01 00:00 Z\n";

        // tasks = true: a1 rolls past the untimed p0 to the due timed p1.
        let (mut loop_, backend, claimer, queues) =
            make_scheduled(&rows, &format!("{WINDOW}tasks = true\n"));
        queues.set_item_doc("p1", timed);
        let r = loop_.tick(0);
        assert_eq!(claimer.claims(), vec![("qa".to_string(), "p1".to_string())]);
        assert_eq!(backend.spawns(), vec!["a1"]);
        assert_eq!(
            r.schedule_held,
            vec![("a1".to_string(), HoldReason::OutsideWindow)]
        );
        assert!(
            r.skipped_for_human.is_empty(),
            "the window view is private, never announced"
        );

        // A timed item that is not yet due opens nothing.
        let (mut loop_, backend, _c, queues) =
            make_scheduled(&rows, &format!("{WINDOW}tasks = true\n"));
        queues.set_item_doc("p1", future);
        let r = loop_.tick(0);
        assert!(backend.spawns().is_empty());
        assert_eq!(r.held_fresh.len(), 1, "narrated as a schedule hold");
        assert_eq!(
            r.held_fresh[0].reason,
            "outside the schedule window (no due timed item)"
        );

        // tasks = false: the due timed item waits for the window too.
        let (mut loop_, backend, claimer, queues) =
            make_scheduled(&rows, &format!("{WINDOW}tasks = false\n"));
        queues.set_item_doc("p1", timed);
        loop_.tick(0);
        assert!(claimer.claims().is_empty());
        assert!(backend.spawns().is_empty());
    }

    #[test]
    fn a_timed_only_member_resumes_its_own_part_only_if_that_part_is_due_timed() {
        let body = format!("{WINDOW}tasks = true\n");
        // Its part is a due timed item: the exit after the close re-rolls.
        let (mut loop_, backend, _c, queues) = make_scheduled(&[("p1", "queued")], &body);
        queues.set_item_doc("p1", "> Not before: 2020-01-01 00:00 Z\n");
        loop_.tick(OPEN);
        backend.set_health("a1", AgentHealth::Exited { code: 0 });
        backend.set_baton("a1", "IN_PROGRESS");
        backend.set_baton_next_action("a1", "the next step");
        let r = loop_.tick(CLOSE + 60);
        assert_eq!(
            r.rerolls,
            vec![RerollOutcome::Rerolled { agent: "a1".into() }]
        );

        // An untimed part: held like any closed member.
        let (mut loop_, backend, _c, _q) = make_scheduled(&[("p1", "queued")], &body);
        loop_.tick(OPEN);
        backend.set_health("a1", AgentHealth::Exited { code: 0 });
        backend.set_baton("a1", "IN_PROGRESS");
        backend.set_baton_next_action("a1", "the next step");
        let r = loop_.tick(CLOSE + 60);
        assert_eq!(
            r.rerolls,
            vec![RerollOutcome::HeldNoWork { agent: "a1".into() }]
        );
    }

    #[test]
    fn the_schedule_edge_reaches_the_journal() {
        let mut logger = TickLogger::default();
        let r = TickReport {
            schedule_edge: Some("schedule: window daily 10:00-12:00 opened".into()),
            ..TickReport::default()
        };
        assert!(
            logger
                .lines(&r)
                .contains(&"schedule: window daily 10:00-12:00 opened".to_string())
        );
        assert!(logger.lines(&TickReport::default()).is_empty());
    }

    #[test]
    fn the_v2_schedule_gate_mirrors_the_admission() {
        let entry = |id: &str, not_before: Option<&str>, fleet: bool| EntryView {
            not_before: not_before.map(str::to_string),
            fleet,
            ..v2_milestone(id, EntryStatus::Queued, "001", None)
                .entries
                .remove(0)
        };
        let entries = [
            entry("arrived", Some("2026-11-08 09:00 Z"), true),
            entry("at-now", Some("2026-11-08 12:00 Z"), true),
            entry("future", Some("2026-11-09 00:00 Z"), true),
            entry("untimed", None, true),
            entry("typo", Some("soon"), true),
            entry("human", Some("2026-11-08 09:00 Z"), false),
        ];
        let now = softfig_ipc::fleet::parse_not_before("2026-11-08 12:00 Z").unwrap();
        assert_eq!(
            v2_schedule_gate(Admission::Open, &entries, now),
            ScheduleGate::Open
        );
        assert_eq!(
            v2_schedule_gate(Admission::Held(HoldReason::Reserve), &entries, now),
            ScheduleGate::Held,
        );
        assert_eq!(
            v2_schedule_gate(Admission::TimedOnly, &entries, now),
            ScheduleGate::TimedOnly {
                due: ["arrived".to_string(), "at-now".to_string()].into()
            },
            "due: a start time that parses and has arrived, on an entry the fleet may take",
        );
    }

    /// growlight-schedule step 0, the v2 timed gate: outside its window with
    /// `tasks = true`, a member claims the v2 entry whose `not_before` has
    /// arrived, and not the one whose start time is still ahead, though that
    /// one comes first in the file.
    #[test]
    fn a_closed_v2_member_with_tasks_on_claims_only_the_arrived_timed_entry() {
        // Midnight UTC is outside the daily 10:00-12:00 window.
        let now = softfig_ipc::fleet::parse_not_before("2026-11-08 00:00 Z").unwrap();
        let mut snapshot = v2_milestone("arrived", EntryStatus::Queued, "001", None);
        snapshot.entries[0].not_before = Some("2026-11-07 09:00 Z".into());
        let mut future = snapshot.entries[0].clone();
        future.id = "future".into();
        future.not_before = Some("2026-11-09 00:00 Z".into());
        let tree = snapshot.trees["arrived"].clone();
        snapshot.trees.insert("future".into(), tree);
        snapshot.entries.insert(0, future);
        let claimer = Arc::new(FakeV2Claimer::default());
        let (loop_, d, backend, _probe) = make_v2(
            vec![opencode_member("a1")],
            FakeV2Source::with(snapshot),
            v2_entries_dir("timed-gate"),
            Arc::clone(&claimer),
            Arc::new(FakeV2Parker::default()),
            Policy::default(),
        );
        let toml = format!("queue = \"v2\"\n[schedule]\n{WINDOW}tasks = true\n");
        d.set_fleet_config(FleetConfig::from_growlight_toml(&toml).unwrap());
        let mut loop_ = loop_.with_zone(Box::new(FixedZone(Ok(softfig_ipc::tz::Zone::utc()))));

        let r = loop_.tick(now);
        assert_eq!(
            r.schedule_held,
            vec![("a1".to_string(), HoldReason::OutsideWindow)],
            "closed"
        );
        assert_eq!(
            *claimer.claims.lock().unwrap(),
            vec![("arrived".to_string(), Some("001".to_string()))]
        );
        assert_eq!(backend.spawns(), vec!["a1"]);
    }
}
