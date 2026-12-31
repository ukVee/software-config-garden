//! growlightd's wire contract — the op names and reply payloads its clients
//! (the CLI, the iced GUI, the phone) speak over its own Unix socket.
//!
//! growlightd is the multi-agent orchestrator daemon
//! (`meta/spec-growlight-orchestrator.md` §2/§13): a *separate* process from
//! keeperd that owns the agent fleet. It reuses the shared JSON-Lines envelope
//! ([`Request`](softfig_protocol_keeperd::Request) /
//! [`Response`](softfig_protocol_keeperd::Response) /
//! [`ErrorKind`](softfig_protocol_keeperd::ErrorKind)) — the same
//! "keeperd-style" framing — but on a distinct socket with its own verbs. These
//! live here (not in `softfig-keeperd`) for the same reason the keeperd verbs do:
//! the wire types are shared by the daemon and every client, so neither side has
//! to depend on the other's crate.
//!
//! Phase 1 (slice 001) defines only `status` + `shutdown`; later slices add the
//! observe/control/coordinate families (spec §13).

use serde::{Deserialize, Serialize};

/// growlightd op names. Distinct namespace from the keeperd [`op`](softfig_protocol_keeperd::op)
/// module even where the string coincides (`status`) — they ride different
/// sockets.
pub mod op {
    // Rustdoc only: the op docs below link the sibling arg and reply types by bare name.
    #[cfg(doc)]
    use super::*;

    /// `status() -> FleetStatusReply`. Fleet + per-agent snapshot. Always
    /// answerable. Phase-1 fleet is empty (no agents yet).
    pub const STATUS: &str = "status";
    /// `shutdown() -> {}`. Orderly daemon teardown. The ack is flushed before
    /// the accept loop winds down (ack-before-teardown, mirroring keeperd).
    pub const SHUTDOWN: &str = "shutdown";
    /// release-pipeline slice 002: the ops growlightd serves whatever the
    /// caller's build, so a client of another build can still see the fleet's
    /// state and stop it.
    pub const LIFECYCLE: &[&str] = &[STATUS, SHUTDOWN];
    /// `subscribe() -> stream<`[`Event`]`>`. The one *streaming* verb (spec §13
    /// Observe): instead of a single [`Response`](softfig_protocol_keeperd::Response), the daemon holds the
    /// connection open and writes newline-framed [`Event`] JSON objects as they
    /// occur, until the client disconnects or the daemon stops. Clients decode
    /// each line as an [`Event`], not a [`Response`](softfig_protocol_keeperd::Response).
    pub const SUBSCRIBE: &str = "subscribe";
    /// `baton(`[`BatonArgs`]`) -> `[`BatonReply`]. Read-only: the LIVE runtime
    /// baton (the loop's carried state). The runtime baton lives OUTSIDE the
    /// garden today (`$XDG_CONFIG_HOME/softfig/growlight/`), so keeperd's garden
    /// read verbs can't reach it — this verb is the bridge. No `agent` → the
    /// fleet/legacy single-agent runtime baton (`<growlight>/baton.md`);
    /// `agent:"a"` → that member's `<growlight>/agents/<id>/baton.md`. A missing
    /// file soft-fails to an empty `text` (the runtime may have no baton yet on a
    /// disarmed / freshly-`init`ed fleet), never an error, never a panic.
    ///
    /// **Transitional bridge** (milestone `growlight-tui-detail-pane`
    /// `## Forward-compat`): when the growlight runtime becomes a FUSE-mounted
    /// garden chain, the baton is served as a plain garden read at the mount path
    /// and this verb retires — the client's read-resolver re-points, no UI change.
    /// So it is deliberately a thin read, not a control/observe surface to build on.
    pub const BATON: &str = "baton";

    // --- Control family (spec §13 Control / §8 pings & control). Every control
    // verb is ONE-SHOT (a single `Response`); only `subscribe` streams.
    // The state they set is *intent* the future drive loop reads at safe
    // handoff boundaries — there is no native mid-session injection (spec §8).

    /// `pause() -> `[`PausedReply`]. Flip the fleet admission gate on: the
    /// scheduler admits no new/rolling agents until `resume`. Idempotent.
    pub const PAUSE: &str = "pause";
    /// `resume() -> `[`PausedReply`]. Clear the admission gate. Idempotent.
    pub const RESUME: &str = "resume";
    /// `stop_after_slice(`[`StopAfterSliceArgs`]`) -> `[`StopReply`]. Record a
    /// graceful "shut down after the current slice" boundary intent for one
    /// agent (spec §8 level 1) — the drive loop honours it at the next handoff.
    pub const STOP_AFTER_SLICE: &str = "stop_after_slice";
    /// `force_stop(`[`ForceStopArgs`]`) -> `[`StopReply`]. The leveled stop
    /// (spec §8): `after_slice`/`after_iteration` record boundary intent;
    /// `hard_kill` interrupts immediately via the kill-safety path.
    pub const FORCE_STOP: &str = "force_stop";
    /// `inject_message(`[`InjectMessageArgs`]`) -> `[`InjectReply`]. Queue a
    /// message onto an agent's boundary-async inject lane — delivered at the
    /// agent's NEXT baton, never mid-iteration (spec §8).
    pub const INJECT_MESSAGE: &str = "inject_message";
    /// `set_policy(`[`SetPolicyArgs`]`) -> `[`PolicySummary`]. Replace the active
    /// per-device policy — the GUI tweak-knobs panel (budgets,
    /// `max_concurrent_agents`, active queues; spec §11/§13 Control). The reply
    /// echoes the applied [`PolicySummary`].
    ///
    /// **Wire contract only, for now.** The string + args live here so every
    /// client (the iced GUI's knobs panel) is ready, but **the daemon handler
    /// arrives with the admission governor (phase 6)**: today the policy is a
    /// startup config field (`config.policy`), and the live surface a runtime
    /// `set_policy` mutates is the governor's — which is the deferred phase-6
    /// wiring. Until then growlightd answers `unknown op`. This mirrors the
    /// bus/coordinate types defined here ahead of their producers.
    pub const SET_POLICY: &str = "set_policy";
    /// `set_resources(`[`SetResourcesArgs`]`) -> `[`SetResourcesReply`]. Adjust the
    /// GENTLE per-agent build-resource caps LIVE (peer-isolation slice 003): the
    /// human tunes a running fleet's throttle without editing a file + cycling the
    /// daemon. A **partial** update — each omitted knob leaves the current value
    /// untouched (the merge is onto the live caps, never a full replace).
    ///
    /// **Throttle, not kill (locked decision, human direction 2026-06-28).** The
    /// args carry ONLY the three SOFT knobs (`build_jobs` / `memory_high` /
    /// `cpu_weight`); there is deliberately **no** hard-cap knob on the wire — a
    /// `MemoryMax`-style OOM-kill cap is structurally unreachable, and an
    /// out-of-range soft value is **rejected** (not clamped), like
    /// [`SetPolicyArgs`]. So a live change can only ever slow a build, never abort
    /// the one an agent is blocked on.
    ///
    /// **Now vs next-spawn.** `memory_high`/`cpu_weight` are scope properties
    /// applied to every RUNNING agent scope immediately
    /// (`systemctl --user set-property --runtime …`); `build_jobs`
    /// (`CARGO_BUILD_JOBS`) is an env var, so it only affects the NEXT spawn. The
    /// reply names which caps took effect now vs at next spawn.
    pub const SET_RESOURCES: &str = "set_resources";
    /// `resume_item(`[`ResumeItemArgs`]`) -> `[`ResumeItemReply`]. Un-block a
    /// human-blocked backlog item (`blocked → queued`) so the scheduler re-picks
    /// it — the inverse of the drive loop's item-park (fleet-member-model slice
    /// 003). **Distinct from [`RESUME`]**, which clears the fleet-wide admission
    /// gate; this acts on ONE queue item. growlightd reads the item's current
    /// status from keeperd and only un-blocks a currently-`blocked` item (the
    /// guard — a missing / non-blocked / ambiguous item comes back as an error),
    /// then flips it via keeperd's `set_item_status` (reusing the `item_status_set`
    /// commit intent; no new intent). One-shot.
    pub const RESUME_ITEM: &str = "resume_item";

    // --- Coordinate family (spec §13 Coordinate / §4c leases). Agent-facing:
    // these are the arbitrated shared-action verbs (spec §14, also reachable via
    // MCP). growlightd grants/queues/denies; a granted restart is performed by
    // the DAEMON, never by an agent.

    /// `request_lease(`[`RequestLeaseArgs`]`) -> `[`LeaseReply`]. Request a lease
    /// over a shared resource/action (spec §4c). Free → granted; held by another
    /// → queued (FIFO); held by the requester → idempotently granted. A granted
    /// lease over a thrash-flagged target clears that flag (§4d ladder rung 2).
    pub const REQUEST_LEASE: &str = "request_lease";
    /// `release_lease(`[`ReleaseLeaseArgs`]`) -> `[`LeaseReply`]. Release a lease
    /// the caller holds; the head waiter (if any) is promoted to holder. A
    /// release by a non-holder is refused.
    pub const RELEASE_LEASE: &str = "release_lease";
    /// `request_restart(`[`RequestRestartArgs`]`) -> `[`RestartReply`]. Ask
    /// growlightd to restart another agent (spec §4c/§8). Arbitrated through a
    /// restart lease over the target: granted → the DAEMON performs the kill
    /// under the kill-safety discipline; already in flight → queued; targeting
    /// the requester itself → denied (use `force_stop`).
    pub const REQUEST_RESTART: &str = "request_restart";

    // --- Member verbs (spec-growlight-queue §6.1–§6.6). Agent-facing, reached
    // MCP → keeperd → growlightd like the leases. Each one's args are a
    // [`MemberCall`] whose `member` softfig-mcp fills from `SOFTFIG_MEMBER`,
    // never from a tool argument; the reply is a [`MemberVerbReply`]. A
    // refusal leaves the calling session running (§6.3).

    /// `growlight_add_follow_up_session(`[`MemberCall`]`<`[`AddFollowUpSessionArgs`]`>)`
    /// — end the session early with a §5 roll reason (§6.1).
    pub const GROWLIGHT_ADD_FOLLOW_UP_SESSION: &str =
        crate::verbs::op::GROWLIGHT_ADD_FOLLOW_UP_SESSION;
    /// `growlight_complete_slice(`[`MemberCall`]`<`[`CompleteSliceArgs`]`>)` —
    /// the current slice is done (§6.2).
    pub const GROWLIGHT_COMPLETE_SLICE: &str = crate::verbs::op::GROWLIGHT_COMPLETE_SLICE;
    /// `growlight_complete_entry(`[`MemberCall`]`<`[`CompleteEntryArgs`]`>)` —
    /// close out a milestone, task or restack, `done` or `deferred` (§6.5).
    pub const GROWLIGHT_COMPLETE_ENTRY: &str = crate::verbs::op::GROWLIGHT_COMPLETE_ENTRY;
    /// `growlight_block(`[`MemberCall`]`<`[`BlockArgs`]`>)` — park the entry on
    /// a human decision or a stuck end (§6.6).
    pub const GROWLIGHT_BLOCK: &str = crate::verbs::op::GROWLIGHT_BLOCK;
    /// `growlight_add_sub_milestone(`[`MemberCall`]`<`[`AddSubMilestoneArgs`]`>)`
    /// — file the slice's remaining work as a sub-milestone (§7).
    pub const GROWLIGHT_ADD_SUB_MILESTONE: &str = crate::verbs::op::GROWLIGHT_ADD_SUB_MILESTONE;

    // A member's two §6.8 slice verbs (spec-growlight-queue §6.7), relayed
    // keeperd→growlightd like the member verbs: keeperd forwards a
    // member-stamped `slice_insert` / `slice_update` here as a [`MemberCall`]
    // around the human verb's own args, growlightd holds it to the member's own
    // current entry (and a slice body to the subset rule), then issues the
    // human verb to keeperd itself and relays keeperd's reply verbatim.

    /// `member_slice_insert(`[`MemberCall`]`<`[`SliceInsertArgs`](softfig_protocol_keeperd::verbs::SliceInsertArgs)`>)`.
    pub const MEMBER_SLICE_INSERT: &str = "member_slice_insert";
    /// `member_slice_update(`[`MemberCall`]`<`[`SliceUpdateArgs`](softfig_protocol_keeperd::verbs::SliceUpdateArgs)`>)`
    /// — `move` only.
    pub const MEMBER_SLICE_UPDATE: &str = "member_slice_update";

    /// `queue_pick(`[`QueuePickArgs`]`) -> `[`QueuePickReply`]. Read-only
    /// (spec-growlight-queue §6.9 `queue pick`): what `pick_v2` assigns a
    /// member now over the live v2 list, and why each skipped entry was
    /// skipped. growlightd answers it because `pick_v2` and the v2 source live
    /// there (queue-v2-scheduling finding 6). No `member` → an unpinned member
    /// on the roster's default backend (claude); a roster member → its pin,
    /// backend and resume preference. The drive loop's runtime holders are
    /// overlaid as its own pick sees them. No v2 list → `list: false`.
    pub const QUEUE_PICK: &str = "queue_pick";

    /// `queue_show() -> `[`QueueShowReply`]. Read-only (spec-growlight-queue
    /// §6.9 `growlight status` / `queue show`): the live v2 list reduced to
    /// what the human surfaces render — both lanes' entries, the per-repo
    /// stack with its live git-stack annotations (which branches are still
    /// open, via slice 001's stack model), and the §3.5 session log. growlightd
    /// answers it because the stack model and the read-only git surface live
    /// there (queue-v2-git slice 006). No v2 list -> `list: false`.
    pub const QUEUE_SHOW: &str = "queue_show";

    /// `queue_live() -> `[`QueueLiveReply`]. Read-only: the v2 entries a live
    /// session holds right now (report 172). keeperd asks it before it reads an
    /// `active` entry as running, so a human `drop` / `done` / repair of an entry
    /// nothing holds is not trapped behind a status no one will ever clear.
    /// Answered from the drive loop's published holds plus the claims in flight,
    /// never from a git or file read.
    pub const QUEUE_LIVE: &str = "queue_live";

    /// The five member verbs, in spec order.
    pub const MEMBER_VERBS: [&str; 5] = [
        GROWLIGHT_ADD_FOLLOW_UP_SESSION,
        GROWLIGHT_COMPLETE_SLICE,
        GROWLIGHT_COMPLETE_ENTRY,
        GROWLIGHT_BLOCK,
        GROWLIGHT_ADD_SUB_MILESTONE,
    ];
}

/// Reply to `status`: the orchestrator's own state, the garden root it derived
/// from keeperd, the active per-device policy, and the (phase-1: empty) fleet.
/// `PartialEq` is what growlightd's state feed compares to decide whether an
/// [`Event::FleetStatus`] frame is due.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FleetStatusReply {
    /// "running" or "stopping".
    pub state: String,
    /// Garden root growlightd derived from the keeperd `status` handshake
    /// (never a literal path — spec §12).
    pub garden_root: String,
    /// growlightd's own IPC protocol version (the shared [`PROTOCOL_VERSION`](softfig_protocol_keeperd::PROTOCOL_VERSION)).
    pub protocol_version: u8,
    /// release-pipeline slice 002: growlightd's build
    /// (`softfig_client::compat::binary_version`). `None` from a growlightd that
    /// predates the stamp; `#[serde(default)]` keeps its replies parseable.
    #[serde(default)]
    pub binary_version: Option<String>,
    /// The active per-device policy (budget thresholds + concurrency cap).
    pub policy: PolicySummary,
    /// The GENTLE per-agent build-resource caps the next spawned agent's scope is
    /// throttled with (peer-isolation slice 002/003) — the live default
    /// `set_resources` mutates. Surfaced so `growlight resources show` (and
    /// `status`) can report the current throttle. Additive (`#[serde(default)]`)
    /// so a pre-field decoder reads it back as all-`None`.
    #[serde(default)]
    pub build_caps: BuildCapsSummary,
    /// Whether the fleet admission gate is engaged (`pause`/`resume`, spec §8).
    /// Additive (`#[serde(default)]`) so a pre-control client/decoder that never
    /// sent this field still parses — it reads back as `false` (not paused).
    #[serde(default)]
    pub paused: bool,
    /// Whether the in-garden `config/growlight.toml` `fleet_enabled` gate is on
    /// (config-in-garden milestone). Distinct from `paused`: `fleet_enabled` is
    /// the config-level arm/disarm (off ⇒ growlightd assembled no drive loop at
    /// all), `paused` is the runtime admission gate over an armed fleet. Additive
    /// (`#[serde(default)]`) so a pre-field decoder reads it back as `false`.
    #[serde(default)]
    pub fleet_enabled: bool,
    /// Which queue model the §11 switch selects (`config/growlight.toml` `queue`):
    /// `legacy` or `v2`, as read at boot. Reported whether or not the fleet is
    /// armed. Additive (`#[serde(default)]`): an older growlightd sends nothing,
    /// and a pre-field decoder reads it back as empty, not as `legacy`.
    #[serde(default)]
    pub queue: String,
    /// The configured roster from `config/growlight.toml` (`[[fleet]]` members),
    /// in config order — surfaced so `growlight status` lists the fleet even when
    /// the gate is off (the agents haven't spawned). Additive/defaulted for wire
    /// back-compat. Distinct from `agents` (the *live* per-agent runtime state).
    #[serde(default)]
    pub roster: Vec<FleetMemberSummary>,
    /// Per-agent summaries — one row per roster member of an **armed** fleet,
    /// carrying its live lifecycle, its backend, and its metered spend
    /// (opencode-fleet-backend slice 006). Empty while the fleet is disarmed:
    /// nothing is assembled then, so there is no live state to report and
    /// [`roster`](Self::roster) is the whole truth. A client that wants a count of
    /// *running* members filters on [`AgentSummary::running`] — an armed-but-idle
    /// member is a row here without being live.
    #[serde(default)]
    pub agents: Vec<AgentSummary>,
    /// The transient-scope unit names of every CURRENTLY-RUNNING agent —
    /// generation-suffixed `growlight-agent-<id>-<gen>.scope` (peer-isolation
    /// hardening slice 002/006). Surfaced so `growlight resources show` prints the
    /// REAL running units instead of reconstructing a name (which the per-spawn
    /// generation made impossible). Empty when no agents are running. Additive
    /// (`#[serde(default)]`) for wire back-compat.
    #[serde(default)]
    pub live_scopes: Vec<String>,
    /// The `queued` parts the fleet is leaving for the human (task 068): each item
    /// whose doc carries a `> Fleet:` marker other than `yes`, with the skip reason
    /// the drive loop journaled. A hold parks nothing and pages no one, so this list
    /// is where it shows. Empty while the fleet is disarmed. Additive
    /// (`#[serde(default)]`) for wire back-compat.
    #[serde(default)]
    pub held: Vec<HeldPartSummary>,
    /// The `[schedule]` as the drive loop last evaluated it (growlight-schedule
    /// spec §3.8). `None` when no schedule is enabled, or the fleet is
    /// disarmed (no loop evaluates one). Additive and skipped when absent, so
    /// an older peer reads and writes the reply it always did.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub schedule: Option<ScheduleSummary>,
}

/// The `[schedule]` block of [`FleetStatusReply`] (growlight-schedule §3.8).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScheduleSummary {
    /// Is any window open for any member?
    #[serde(default)]
    pub open: bool,
    /// Labels of the windows open now, e.g. `daily 23:00-07:00 [claude]`.
    #[serde(default)]
    pub current_windows: Vec<String>,
    /// The next open or close edge, Unix seconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_edge: Option<i64>,
    /// [`next_edge`](Self::next_edge) in local time, e.g. `2026-10-31 23:00 -04:00`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_edge_local: Option<String>,
    /// The local zone's name, or `unreadable: <why>` (the schedule is then
    /// closed to everyone).
    #[serde(default)]
    pub zone: String,
    /// Members the schedule holds, with why.
    #[serde(default)]
    pub held_members: Vec<ScheduleHeld>,
    /// Items waiting on their `> Not before:` time.
    #[serde(default)]
    pub held_items: Vec<String>,
    /// The weekly reserve of every slot in a member's admission pool.
    #[serde(default)]
    pub reserve: Vec<ReserveSummary>,
    /// The budget projection per pool (slice 008): one row per slot and
    /// [`PoolProjection::window`].
    #[serde(default)]
    pub projection: Vec<PoolProjection>,
}

/// One member the schedule holds ([`ScheduleSummary::held_members`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScheduleHeld {
    pub agent: String,
    /// `outside window`, `backend not in window`, `reserve`,
    /// `local time unreadable`, or `overrun` — still running more than
    /// `close_grace_minutes` past its window's close (information only:
    /// nothing is killed).
    pub reason: String,
}

/// One claude-login slot's weekly reserve ([`ScheduleSummary::reserve`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReserveSummary {
    pub slot: String,
    /// The share of the week kept back, `0..=100`. `0` keeps nothing.
    pub reserve_pct: u8,
    /// The slot's vouchable 7d used percentage. `None` when no reading can
    /// vouch for one, or the slot keeps no reserve (it is not read then).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub used_7d_pct: Option<u8>,
    /// No new spawn on this slot until its 7d window resets.
    #[serde(default)]
    pub held: bool,
    /// When the 7d window resets, Unix seconds, if the reading said.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resets_at: Option<i64>,
}

/// One pool's budget projection ([`ScheduleSummary::projection`], slice 008):
/// when one of a slot's rate windows is projected to reach `target_pct`, as a
/// range over the recent burn rates, never a point (§3.11).
///
/// No cap time and `resets_first == false` is `unknown`: fewer than two
/// vouchable samples in the current window. An older peer sends neither
/// `window` nor `target_pct`; it never sent a projection either.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PoolProjection {
    pub slot: String,
    /// `5h` or `7d` — the window projected to its full cap — or `reserve`,
    /// the 7d window projected to its reserve threshold (`100 − reserve`).
    #[serde(default)]
    pub window: String,
    /// The used percentage the projection runs to.
    #[serde(default)]
    pub target_pct: u8,
    /// The earliest Unix time the window is projected to reach `target_pct`
    /// (the fastest recent burn).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cap_at_earliest: Option<i64>,
    /// The latest Unix time (the slowest recent burn). `None` beside an
    /// earliest time: the slowest burn reaches no cap before the reset.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cap_at_latest: Option<i64>,
    /// When the window resets, Unix seconds, if the readings said.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resets_at: Option<i64>,
    /// Even the fastest recent burn reaches no cap before the window resets.
    #[serde(default)]
    pub resets_first: bool,
}

/// One configured roster member echoed in [`FleetStatusReply::roster`] — the
/// agent id + its optional pinned queue, as declared in `config/growlight.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FleetMemberSummary {
    /// The agent's work-stream id (the `@`-stripped name).
    pub agent: String,
    /// The queue this member is pinned to, or `None` for a fallback-only member.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pin: Option<String>,
}

/// One part in [`FleetStatusReply::held`]: the fleet skipped it at claim time and
/// left it `queued` for the human (task 068).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeldPartSummary {
    /// The queue the part sits in.
    pub queue: String,
    /// The part's queue id (milestone slug or task NNN).
    pub part: String,
    /// The one-line skip reason, e.g. `human-only (> Fleet: no)`.
    pub reason: String,
}

/// Per-agent line in [`FleetStatusReply::agents`] — one row per ARMED roster
/// member, carrying the live lifecycle plus which backend serves it and (for a
/// metered backend) what it has spent.
///
/// ## Why spend is an `Option` and there is no per-member reserve field
///
/// The two provider postures are not two values of one field, they are two
/// different accountings, and the surface has to say which one a member is under
/// or it misleads:
///
/// - A **claude** member draws on the Anthropic *subscription* pool. Its cost is
///   the shared 5h/7d reserve — a FLEET-level reading
///   ([`FleetStatusReply::policy`]'s halt rails gate it), not a per-member number
///   — so `spend` is [`None`]. `None` reads as "not metered", which is the truth;
///   a `0` would read as "metered, spent nothing", which is false.
/// - An **opencode** member is metered per step. Its cost IS a per-member number
///   and nothing it does touches the subscription reserve, so it carries
///   `Some(spend)` and the surface shows that instead.
///
/// Deliberately there is no per-member reserve/5h field to be empty: that gauge
/// was never per-member, and rendering an empty one against a metered member is
/// exactly the "looks broken" bug the accounting slice exists to remove.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentSummary {
    /// Stable agent id (queue/work-stream tag).
    pub id: String,
    /// Coarse lifecycle label for display (e.g. "idle", "running", "exited",
    /// "crashed (1)"). Human-facing — never matched on across the wire; that is
    /// what [`running`](Self::running) is for.
    pub status: String,
    /// Whether this member has a LIVE child right now. The machine-readable twin
    /// of [`status`](Self::status), so a client counts running agents without
    /// string-matching a display label (an armed-but-idle member is a row here
    /// and must not be counted as running). Additive/defaulted for wire
    /// back-compat.
    #[serde(default)]
    pub running: bool,
    /// Which backend serves this member — `"claude"` or `"opencode"`. From the
    /// configured roster, so it is known even before the member first spawns.
    /// Defaults to `"claude"` for a pre-field decoder, which is what every member
    /// was before the backend became plural.
    #[serde(default = "default_backend")]
    pub backend: String,
    /// The model/variant this member is pinned to, when its backend pins one
    /// (`"deepseek/deepseek-flash"`, or `"<model> (<variant>)"`). [`None`] for
    /// claude — the model rides the harness there and is not growlightd's to
    /// name. Always `Some` for an opencode member: a member with no model is
    /// refused at fleet parse (opencode-v2-repin slice 002).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    /// This member's accumulated metered spend, or [`None`] when its backend is
    /// not metered (see the type docs). Never `Some(0)` for a subscription member.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spend: Option<AgentSpendSummary>,
    /// The claude-login profile slot this member's last spawn ran under
    /// (`claude-login-switcher` slices 003, 007). `Some(name)` on a claude
    /// member that this daemon has spawned (pooled or following `active`;
    /// `home` included), or whose pool pin file resolves; `None` otherwise
    /// (opencode, pre-first-spawn, or pin unreadable). Additive and defaulted
    /// for wire back-compat.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile: Option<String>,
}

/// The default [`AgentSummary::backend`] for a decoder that predates the field:
/// `"claude"`, the only backend that existed then.
fn default_backend() -> String {
    BACKEND_CLAUDE.to_string()
}

/// [`AgentSummary::backend`] for a `claude -p` member.
pub const BACKEND_CLAUDE: &str = "claude";
/// [`AgentSummary::backend`] for an `opencode run` member.
pub const BACKEND_OPENCODE: &str = "opencode";

impl AgentSummary {
    /// A row for a member on the default (claude, unmetered) backend: an id, a
    /// display label, and whether it is live. [`on_opencode`](Self::on_opencode)
    /// re-points it at a metered backend.
    pub fn new(id: impl Into<String>, status: impl Into<String>, running: bool) -> Self {
        Self {
            id: id.into(),
            status: status.into(),
            running,
            backend: BACKEND_CLAUDE.to_string(),
            model: None,
            spend: None,
            profile: None,
        }
    }

    /// Attach the claude-login profile slot name this member's last spawn ran
    /// under (`claude-login-switcher` slice 003). Builder-shape so a row that
    /// chains after [`new`](Self::new) or [`on_opencode`](Self::on_opencode)
    /// stays readable.
    #[must_use]
    pub fn with_profile(mut self, profile: Option<String>) -> Self {
        self.profile = profile;
        self
    }

    /// Re-point this row at the `opencode` backend, on `model` (its pinned
    /// model/variant label, or `None` for opencode's own default) and carrying
    /// `spend`.
    pub fn on_opencode(mut self, model: Option<String>, spend: AgentSpendSummary) -> Self {
        self.backend = BACKEND_OPENCODE.to_string();
        self.model = model;
        self.spend = Some(spend);
        self
    }
}

/// One metered member's accumulated session cost, as carried on
/// [`AgentSummary::spend`].
///
/// **Session-scoped and in-memory.** These counters live in the backend's cells
/// and are lost on a growlightd restart — deliberately: there is no per-event
/// spend log on this device (eMMC wear). A durable rollup, if ever wanted, belongs
/// in the garden's snapshots, not here.
///
/// **Accounting, not a gate — and that is deliberate.** Nothing enforces a limit
/// on this number. The spend *cap* and its enforcement, the metered-provider 429
/// `retry-after` hold, and per-provider pool separation are all spec-agents §7
/// phase 4. This type is the data phase 4 arrives to rather than has to backfill;
/// a reader finding no cap here has found a stub, not an oversight.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct AgentSpendSummary {
    /// Accumulated cost in micro-USD (1e-6 USD). Integer, not a float: the cost
    /// is accumulated in fixed point so a long run of sub-cent steps cannot drift.
    pub micro_usd: u64,
    /// Completed model steps billed into `micro_usd`.
    pub steps: u64,
}

impl AgentSpendSummary {
    /// Render as the operator-facing dollar amount, e.g. `$0.14`. Rounds to the
    /// cent for display only — `micro_usd` stays the authority. A non-zero spend
    /// below half a cent renders `$0.00`, which is honest at this precision; the
    /// step count alongside it is what shows the member is actually working.
    pub fn dollars(&self) -> String {
        format!("${:.2}", self.micro_usd as f64 / 1_000_000.0)
    }
}

/// The per-device policy growlightd runs under, echoed in `status`. Mirrors
/// [`PROTOCOL_VERSION`](softfig_protocol_keeperd::PROTOCOL_VERSION)-stable budget knobs from spec §7 plus the §17
/// concurrency cap; the GUI's tweak panel (spec §11) edits these.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub struct PolicySummary {
    /// Max agents the device runs at once (spec §7/§17; default ~2).
    pub max_concurrent_agents: u32,
    /// Context-window % at which an agent finishes its atomic step then rolls.
    pub ctx_roll_pct: u8,
    /// Context-window % at which an agent hands off immediately.
    pub ctx_handoff_pct: u8,
    /// 5h rolling-reserve % at which admission halts new/rolling agents.
    pub session_5h_halt_pct: u8,
    /// 7d rolling-reserve % halt threshold.
    pub session_7d_halt_pct: u8,
}

// ---------------------------------------------------------------------------
// Observe read family (transitional). `baton` args + reply — the one out-of-garden
// runtime read. Retires when the runtime is a mounted garden chain (see
// [`op::BATON`] / milestone `growlight-tui-detail-pane` `## Forward-compat`).
// ---------------------------------------------------------------------------

/// Args for `baton`: which baton to read. `None` → the fleet/legacy single-agent
/// runtime baton; `Some(id)` → that fleet member's per-member baton. The single
/// optional field is skipped on the wire when absent, so a bare `{}` reads the
/// default baton.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BatonArgs {
    /// The fleet member whose per-member baton to read, or `None` for the
    /// fleet/legacy single-agent runtime baton.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent: Option<String>,
}

/// Reply to `baton`: the baton that was read, echoing which one and where it
/// lives. `agent` mirrors the request (`None` = the default runtime baton); `path`
/// is the resolved file path; `text` is its contents, or **empty** when the file
/// is absent (the documented soft-fail — a missing runtime baton is not an error).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BatonReply {
    /// The member this baton is for, or `None` for the default runtime baton —
    /// echoes [`BatonArgs::agent`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent: Option<String>,
    /// The resolved path the baton was read from (present even when absent, so the
    /// client can report *which* file was empty).
    pub path: String,
    /// The baton contents, or empty when the file does not exist (soft-fail).
    pub text: String,
}

/// One frame of the `subscribe` event stream (spec §13 Observe / §12 runtime
/// leverage). Internally tagged on `type` so a client matches on a single field
/// and new variants stay backward-compatible.
///
/// Producers arrive across phases: agent deltas + budgets with the
/// fleet (concurrency/admission milestones), leases with the scheduler, and
/// [`Event::BusMessage`] with the coordination-bus milestone.
///
/// The stream opens with a snapshot: a new subscriber's first frame is
/// [`Event::FleetStatus`], then [`Event::Baton`], then the live events. After
/// that both state frames are published again whenever what they carry changes,
/// each as the whole reply (never a diff), so a dropped frame heals on the next
/// change and a repeated one does no harm.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Event {
    /// A stream-json delta from one agent's `claude -p` run — the GUI's
    /// "what's it thinking now" source (spec §12). Carries one assistant-text,
    /// tool-call, or thinking-block fragment.
    AgentDelta {
        /// The agent (work-stream) the delta came from.
        agent: String,
        /// Which kind of stream-json block this fragment is.
        kind: AgentDeltaKind,
        /// The fragment text (assistant prose, a tool-call rendering, or a
        /// thinking-block excerpt).
        text: String,
    },
    /// An agent's (or the fleet's) budget reading changed — drives the GUI
    /// gauges (spec §7). Context % is per-agent (`agent: Some`), and such a
    /// frame leaves a field it does not carry unchanged. The fleet-wide frame
    /// (`agent: None`, report 207) always describes both rolling windows: each is
    /// the highest vouchable reading across the fleet's slots, and a missing one
    /// means no reading can vouch for it, so a client clears that window. It is
    /// sent when it changes and in the `subscribe` snapshot.
    BudgetChanged {
        /// The agent this reading is for, or `None` for a fleet-wide (account
        /// pool) update.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        agent: Option<String>,
        /// Context-window occupancy %, when this update carries one.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        ctx_pct: Option<u8>,
        /// 5h rolling-reserve %, when this update carries one.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        session_5h_pct: Option<u8>,
        /// 7d rolling-reserve %, when this update carries one.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        session_7d_pct: Option<u8>,
    },
    /// A shared-action lease changed hands (spec §4c — arrives with the
    /// scheduler milestone).
    LeaseChanged {
        /// The lease key (the shared resource / action being arbitrated).
        lease: String,
        /// The agent now holding the lease, or `None` if it was released.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        holder: Option<String>,
        /// Coarse lease state, e.g. "granted", "released", "waiting".
        state: String,
    },
    /// A message on the coordination bus (spec §13 Coordinate), bridged from
    /// keeperd's bus, or one of growlightd's own alerts.
    BusMessage {
        /// Sender — an agent id, or "human".
        from: String,
        /// Recipient — an agent id, "all", or "human".
        to: String,
        /// Message class (e.g. "note", "question", "alert").
        kind: String,
        /// The message body.
        body: String,
        /// The keeperd bus message number, so a client that also tails the bus
        /// can skip a frame it already has. `None` for growlightd's own alerts,
        /// which never touch the bus. Additive and skipped when absent, so an
        /// older frame still decodes.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        number: Option<u32>,
    },
    /// The whole `status` reply, sent first on every subscription and again
    /// whenever it changes. Boxed because the reply dwarfs every other variant.
    FleetStatus {
        /// The reply `status` would give right now.
        status: Box<FleetStatusReply>,
    },
    /// The default runtime baton (`agent = None`), sent first on every
    /// subscription (after [`Event::FleetStatus`]) and again whenever the file
    /// changes.
    Baton {
        /// The reply `baton` with no `agent` would give right now.
        baton: BatonReply,
    },
}

impl Event {
    /// Construct an [`Event::AgentDelta`] — the common producer path (the
    /// stream-json tailer) and the one tests script.
    pub fn agent_delta(
        agent: impl Into<String>,
        kind: AgentDeltaKind,
        text: impl Into<String>,
    ) -> Self {
        Event::AgentDelta {
            agent: agent.into(),
            kind,
            text: text.into(),
        }
    }

    /// Construct an [`Event::BusMessage`] — the coordination-bus producer path
    /// the growlightd bus bridge fans onto `subscribe` (and the §9 alert hook
    /// rides the same stream, an alert being just `kind == "alert"`). `kind` is
    /// the chat wire token passed straight through as the class; `from`/`to` are
    /// the bus addresses with the `@` sigil stripped (`@all` → `all`,
    /// `@human` → `human`) to match this variant's documented address form.
    pub fn bus_message(
        from: impl Into<String>,
        to: impl Into<String>,
        kind: impl Into<String>,
        body: impl Into<String>,
    ) -> Self {
        Event::BusMessage {
            from: from.into(),
            to: to.into(),
            kind: kind.into(),
            body: body.into(),
            number: None,
        }
    }

    /// [`Event::bus_message`] for a message bridged off keeperd's bus, carrying
    /// its bus `number`.
    pub fn bus_message_numbered(
        number: u32,
        from: impl Into<String>,
        to: impl Into<String>,
        kind: impl Into<String>,
        body: impl Into<String>,
    ) -> Self {
        Event::BusMessage {
            from: from.into(),
            to: to.into(),
            kind: kind.into(),
            body: body.into(),
            number: Some(number),
        }
    }
}

/// Which stream-json block an [`Event::AgentDelta`] carries — the three kinds
/// `claude -p --output-format stream-json` makes observable (spec §12).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AgentDeltaKind {
    /// Assistant-visible prose.
    Assistant,
    /// A tool invocation.
    ToolCall,
    /// A thinking-block fragment.
    Thinking,
}

// ---------------------------------------------------------------------------
// Control family (spec §8 / §13 Control). Args + replies for the one-shot
// pause/resume/stop/inject verbs. All boundary-async: a stop or inject sets
// *intent* the drive loop honours at the next handoff, never mid-iteration.
// ---------------------------------------------------------------------------

/// The three levels of `force_stop` (spec §8).
///
/// The first two are **boundary intents** the drive loop honours at a safe
/// handoff; [`StopLevel::HardKill`] is the escape hatch that interrupts
/// **immediately** and therefore must ride the kill-safety discipline (take the
/// child handle out under the daemon lock, then SIGKILL OUTSIDE it — the keeperd
/// `force_release_mount` / commit-from-memory lesson, incident 20260622).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StopLevel {
    /// Graceful: stop after the agent finishes its current slice (spec §8 #1).
    AfterSlice,
    /// Graceful: stop after the agent finishes its current iteration (§8 #2).
    AfterIteration,
    /// Immediate: kill the `claude -p` child now and (later) re-roll it (§8 #3).
    HardKill,
}

impl StopLevel {
    /// Whether this level acts immediately (only [`StopLevel::HardKill`]) rather
    /// than recording a boundary intent the drive loop reads at the next handoff.
    pub fn is_immediate(self) -> bool {
        matches!(self, StopLevel::HardKill)
    }
}

/// Args for `stop_after_slice`: the agent to wind down after its current slice.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StopAfterSliceArgs {
    /// The target agent (work-stream) id.
    pub agent: String,
}

/// Args for `force_stop`: the agent and the [`StopLevel`] to apply.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ForceStopArgs {
    /// The target agent (work-stream) id.
    pub agent: String,
    /// Which stop level to apply.
    pub level: StopLevel,
}

/// Args for `inject_message`: the agent and the message to queue onto its
/// boundary-async inject lane (delivered at its NEXT baton, spec §8).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InjectMessageArgs {
    /// The target agent (work-stream) id.
    pub agent: String,
    /// The message body to deliver at the agent's next handoff.
    pub message: String,
}

/// Args for `set_policy`: the full replacement [`PolicySummary`] the GUI
/// tweak-knobs panel applies (spec §11/§13). The whole policy is sent (not a
/// diff) so the wire op is idempotent and order-free; the reply echoes the
/// applied [`PolicySummary`]. (The daemon handler is deferred to the
/// admission-governor phase — see [`op::SET_POLICY`].)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SetPolicyArgs {
    /// The policy to apply, replacing the running one.
    pub policy: PolicySummary,
}

/// The wire projection of the GENTLE per-agent build-resource caps (peer-isolation
/// slice 002/003): the SOFT throttle applied to each agent's transient systemd
/// scope. Echoed by `status` (the live default) and `set_resources` (the value
/// after a change). Each field is `Option` because any single cap may be left
/// unset (`None` ⇒ that systemd property / env var is simply not set on the
/// scope). There is deliberately **no** hard-cap field — the throttle-not-kill
/// invariant is structural.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BuildCapsSummary {
    /// `CARGO_BUILD_JOBS` — the parallel-`rustc` ceiling (env var ⇒ next spawn).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cargo_build_jobs: Option<u32>,
    /// `MemoryHigh` — the SOFT memory throttle (a systemd memory value, e.g.
    /// `"3G"`). Applied live to running scopes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory_high: Option<String>,
    /// `CPUWeight` — the deprioritizing CPU weight (1..=10000). Applied live.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu_weight: Option<u32>,
    /// `CPUQuota` — the hard CPU-time ceiling (a systemd percentage, e.g.
    /// `"50%"`). Still a throttle. Read from the config at spawn.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu_quota: Option<String>,
    /// `RUST_TEST_THREADS` — test threads per libtest binary (env var ⇒ next
    /// spawn).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub test_threads: Option<u32>,
}

/// Args for `set_resources`: a **partial** adjustment of the live build-resource
/// caps (peer-isolation slice 003). Each field is `Option`: `Some` sets that knob,
/// `None` leaves the current value untouched (the merge is onto the live caps).
/// The three knobs are all SOFT throttles — there is no hard-cap knob, so the
/// verb cannot express an OOM-kill cap (throttle-not-kill, by construction). An
/// out-of-range value is rejected by the daemon, never clamped.
///
/// Note (slice 008): `None` here = *leave untouched* — the OPPOSITE of the persist
/// [`GrowlightSetResourcesArgs`](softfig_protocol_keeperd::verbs::GrowlightSetResourcesArgs), where `None` = *remove the key*.
/// They never cross: growlightd applies this partial live merge, then persists the
/// FULL merged caps (all `Some`) through that other verb.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SetResourcesArgs {
    /// New `CARGO_BUILD_JOBS` (must be ≥ 1). Env var ⇒ takes effect at NEXT spawn.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub build_jobs: Option<u32>,
    /// New `MemoryHigh` SOFT throttle (a non-empty systemd memory value). Applied
    /// to every running agent scope immediately.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory_high: Option<String>,
    /// New `CPUWeight` (must be 1..=10000). Applied to running scopes immediately.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu_weight: Option<u32>,
}

/// Reply to `set_resources`: the caps after the merge, plus the now-vs-next-spawn
/// surface (slice 003; reporting corrected in hardening slice 004). The surface is
/// derived from the operator's **delta** (the knobs actually sent) and the **real**
/// live push outcome, NOT the full merged caps or the configured roster:
/// `applied_live` names the changed scope properties that landed on ≥1 running
/// scope (a subset of `{"MemoryHigh","CPUWeight"}`); `next_spawn` names the changed
/// caps that take effect only at the next spawn (`"CARGO_BUILD_JOBS"`, plus
/// `MemoryHigh`/`CPUWeight` when no running scope took them); `scopes_targeted`
/// lists the genuinely RUNNING agent scope units the live `set-property` was
/// attempted on (N), and `scopes_applied` is how many of those actually took it (M)
/// — the CLI renders `applied on M of N scope(s)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SetResourcesReply {
    /// The build-resource caps after applying the partial update.
    pub build_caps: BuildCapsSummary,
    /// The changed scope properties that landed LIVE on ≥1 running scope (subset of
    /// `MemoryHigh` / `CPUWeight`), in a stable order. Empty when the operator didn't
    /// change a live prop, or when no running scope took the push.
    #[serde(default)]
    pub applied_live: Vec<String>,
    /// The changed caps that take effect only at the NEXT spawn: `CARGO_BUILD_JOBS`
    /// (always, when `build_jobs` changed) and any changed `MemoryHigh`/`CPUWeight`
    /// no running scope took (e.g. a disarmed fleet).
    #[serde(default)]
    pub next_spawn: Vec<String>,
    /// The genuinely RUNNING agent scope units the live `set-property` was attempted
    /// on (N). Empty when no agents are running. (No longer the configured roster.)
    #[serde(default)]
    pub scopes_targeted: Vec<String>,
    /// How many of `scopes_targeted` the live `set-property` actually succeeded on
    /// (M ≤ N) — distinguishes full success, partial success, and "targeted but all
    /// failed" (N > 0, M == 0) from "no scopes targeted" (N == 0).
    #[serde(default)]
    pub scopes_applied: usize,
}

/// Reply to `pause` / `resume`: the resulting admission-gate state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PausedReply {
    /// `true` after `pause`, `false` after `resume`.
    pub paused: bool,
}

/// Reply to `stop_after_slice` / `force_stop`: which agent + level was applied,
/// and whether it acted immediately (`hard_kill`) or recorded a boundary intent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StopReply {
    /// The agent the stop was applied to.
    pub agent: String,
    /// The level applied.
    pub level: StopLevel,
    /// `true` if it acted now (`hard_kill`); `false` if it recorded a boundary
    /// intent the drive loop honours at the next handoff.
    pub immediate: bool,
    /// Whether the stop actually terminated a live child. For an immediate
    /// `hard_kill` this is `true` iff a running agent was found and killed —
    /// `false` reports a NO-OP kill (no live agent behind the id), so the
    /// operator is never told a runaway was killed when nothing was. Always
    /// `false` for a boundary stop (`after_slice` / `after_iteration`), which
    /// records an intent and terminates nothing now. `#[serde(default)]` so an
    /// older daemon's reply (no field) decodes as "not performed" across a
    /// `daemon cycle` version skew.
    #[serde(default)]
    pub performed: bool,
}

/// Reply to `inject_message`: the agent and its inject-lane depth after the
/// append (how many messages are now queued for the agent's next baton).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InjectReply {
    /// The agent the message was queued for.
    pub agent: String,
    /// Number of messages now waiting in the agent's inject lane.
    pub queued: usize,
}

/// Args for `resume_item`: the backlog item to un-block, and an optional `queue`
/// to disambiguate when the same id exists in more than one queue. Omit `queue`
/// to let growlightd resolve the id across every queue (unique today) — an
/// ambiguous id with no `queue` comes back as a `BadArgs` error.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResumeItemArgs {
    /// The blocked item's queue id (milestone slug or task `NNN`).
    pub item: String,
    /// Which queue the item lives in, or `None` to resolve it across all queues.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub queue: Option<String>,
}

/// Reply to `resume_item`: which item in which queue was un-blocked, its
/// resulting status (always `"queued"`), and whether THIS call performed the
/// flip (`resumed: true`) or the item was already `queued` — an idempotent no-op
/// (`resumed: false`). A missing / non-blocked / ambiguous item is reported as a
/// `Response::Err` (the guard), not this reply.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResumeItemReply {
    /// The item the resume acted on.
    pub item: String,
    /// The queue the item was resolved in.
    pub queue: String,
    /// The item's status after the call — `"queued"`.
    pub status: String,
    /// `true` if this call flipped `blocked → queued`; `false` if it was already
    /// `queued` (idempotent no-op).
    pub resumed: bool,
}

// ---------------------------------------------------------------------------
// Coordinate family (spec §4c leases / §13 Coordinate / §14 MCP). Args + the
// shared `LeaseReply` for `request_lease`/`release_lease`, plus the restart
// verb's args + reply. `state` is a documented string (matching
// [`Event::LeaseChanged`]'s `state`) so a new outcome never needs a wire-enum
// version bump.
// ---------------------------------------------------------------------------

/// Args for `request_lease`: the requesting agent and the lease key (the shared
/// resource/action — for a contended garden section, the thrash target label
/// `"path §heading"`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RequestLeaseArgs {
    /// The requesting agent (work-stream) id.
    pub agent: String,
    /// The lease key naming the shared resource/action being arbitrated.
    pub key: String,
}

/// Args for `release_lease`: the holder releasing the lease and the key.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReleaseLeaseArgs {
    /// The agent releasing the lease (must be the current holder).
    pub agent: String,
    /// The lease key being released.
    pub key: String,
}

/// Reply to `request_lease` / `release_lease`: the key, the resulting `state`,
/// the holder after the call, and (when queued) the caller's 1-based wait slot.
///
/// `state` is one of `"granted"` (the caller now holds it), `"waiting"` (queued
/// behind the holder), `"released"` (the caller released; `holder` is the
/// promoted waiter or `None` if now free), or `"denied"` (refused — e.g. a
/// release by a non-holder; `reason` explains).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LeaseReply {
    /// The lease key this reply concerns.
    pub key: String,
    /// Coarse outcome: `granted` | `waiting` | `released` | `denied`.
    pub state: String,
    /// The lease holder after the call (the caller on `granted`; the promoted
    /// waiter or `None` on `released`; the existing holder on `waiting`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub holder: Option<String>,
    /// The caller's 1-based slot in the wait queue, present only when `waiting`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub position: Option<usize>,
    /// Why the request was denied, present only when `state == "denied"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// Args for `request_restart`: who is asking and which agent to restart.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RequestRestartArgs {
    /// The agent requesting the restart.
    pub requester: String,
    /// The agent to restart (must differ from `requester` — self-restart is
    /// denied; use `force_stop`).
    pub target: String,
}

/// Reply to `request_restart`: the target, the outcome `state`, and whether the
/// daemon actually killed a live child.
///
/// `state` is `"restarted"` (the restart lease was granted and the DAEMON
/// performed the kill), `"queued"` (another restart of the same target is in
/// flight — the caller waits), or `"denied"` (refused — e.g. a self-restart;
/// `reason` explains).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RestartReply {
    /// The agent the restart was requested for.
    pub target: String,
    /// Coarse outcome: `restarted` | `queued` | `denied`.
    pub state: String,
    /// Whether a live child was present and killed by the daemon. `false` when
    /// queued/denied, and (in production today) when no agent is live behind the
    /// target — the arbitration still ran.
    pub performed: bool,
    /// Why the request was denied, present only when `state == "denied"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

// ---------------------------------------------------------------------------
// Member verbs (spec-growlight-queue §5–§7). The args are what a member's model
// supplies; [`MemberCall`] wraps them with the identity softfig-mcp read from
// its launch env. `deny_unknown_fields` on every args type: a typo'd or
// smuggled key is refused at parse rather than dropped.
// ---------------------------------------------------------------------------

/// The envelope every member verb travels in: the caller's identity beside the
/// model-supplied arguments, never inside them. `member` is filled by
/// softfig-mcp from `SOFTFIG_MEMBER` (`softfig-ipc::MemberIdentity`); `None` = the
/// caller is not a member session, which growlightd refuses `not_a_member`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MemberCall<A> {
    /// The calling member's roster id, from the MCP server's launch env.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub member: Option<String>,
    /// The verb's own arguments, as the model supplied them.
    pub args: A,
}

/// A new slice a member files: `new_slice` on a `new_scope` follow-up (§6.1)
/// and each of a sub-milestone's slices (§7). The body follows §6.7: it may
/// declare `> Model:` only as a subset of what the slice would inherit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NewSliceArgs {
    /// `[a-z0-9-]+`; the slice's filename address (`NNN-<slug>.md`).
    pub slug: String,
    /// The slice heading title.
    pub title: String,
    /// The slice's plan/spec markdown body.
    pub body: String,
}

/// `growlight_add_follow_up_session` (§6.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AddFollowUpSessionArgs {
    /// One of the §5 roll reasons ([`RollReason`]). A string on the wire so an
    /// unknown value reaches growlightd and is refused `unknown_reason`, not
    /// lost to a parse error.
    pub reason: String,
    /// The full next baton.
    pub baton: String,
    /// The next session's model spec (`parse_model_spec` grammar); omitted =
    /// keep the current model. Required for `model_change`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    /// The next session's reasoning level (e.g. `none | low | high | max`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub variant: Option<String>,
    /// Required iff `reason = new_scope`; refused otherwise.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub new_slice: Option<NewSliceArgs>,
}

/// `growlight_complete_slice` (§6.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CompleteSliceArgs {
    /// One line on what the slice finished (the session log).
    pub summary: String,
    /// The baton for whatever runs next.
    pub baton: String,
}

/// `growlight_complete_entry`'s outcome (§6.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EntryOutcome {
    /// Built and verified: the row moves to the archive.
    Done,
    /// Awaits the human's manual verification (`deferred_tests`).
    Deferred,
}

/// `growlight_complete_entry` (§6.5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CompleteEntryArgs {
    pub outcome: EntryOutcome,
    /// One line (the session log).
    pub summary: String,
    /// Required iff `outcome = deferred`: each pending manual test.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deferred_tests: Option<Vec<crate::verbs::DeferredTestSpec>>,
    /// A short terminal baton (`ITEM_COMPLETE` / `ITEM_DEFERRED`).
    pub baton: String,
}

/// `growlight_block`'s kind (§6.6).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BlockKind {
    /// Protocol step 4/3b's `BLOCKED_ON_HUMAN`.
    Human,
    /// Protocol step 6's `STUCK`, and the end of a cap with nowhere to split.
    Stuck,
}

/// `growlight_block` (§6.6).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BlockArgs {
    pub kind: BlockKind,
    /// What blocks (the session log and @human on the bus).
    pub reason: String,
    /// The baton to resume from once unblocked.
    pub baton: String,
}

/// `growlight_add_sub_milestone` (§7).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AddSubMilestoneArgs {
    pub slug: String,
    pub title: String,
    pub mission: String,
    pub finish_criteria: String,
    /// At least one.
    pub slices: Vec<NewSliceArgs>,
    /// `true` appends the sub at the END of the parent's list instead of the
    /// front.
    #[serde(default)]
    pub do_not_prioritize: bool,
    /// The baton for whatever runs next.
    pub baton: String,
}

/// The §5 roll reasons — a closed list. Anything else is `unknown_reason`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RollReason {
    ContextFull,
    McpUpdated,
    DaemonRestarted,
    SessionFault,
    ModelChange,
    NewScope,
    Preempted,
}

impl RollReason {
    /// Every reason, in the §5 table's order.
    pub const ALL: [RollReason; 7] = [
        RollReason::ContextFull,
        RollReason::McpUpdated,
        RollReason::DaemonRestarted,
        RollReason::SessionFault,
        RollReason::ModelChange,
        RollReason::NewScope,
        RollReason::Preempted,
    ];

    /// The wire name (`context_full`, …).
    pub fn as_str(self) -> &'static str {
        match self {
            RollReason::ContextFull => "context_full",
            RollReason::McpUpdated => "mcp_updated",
            RollReason::DaemonRestarted => "daemon_restarted",
            RollReason::SessionFault => "session_fault",
            RollReason::ModelChange => "model_change",
            RollReason::NewScope => "new_scope",
            RollReason::Preempted => "preempted",
        }
    }

    /// Parse a wire name exactly; `None` is `unknown_reason`.
    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|r| r.as_str() == s)
    }

    /// Whether the roll adds 1 to the unit's follow-ups (§5, §7): every reason
    /// but `preempted`, and `preempted` too unless growlightd told this member
    /// that urgent work is waiting (§9's `urgent_waiting`) — `told_to_yield`.
    /// §5 exempts the reason because growlightd asked for the roll; a
    /// `preempted` nobody asked for is the member's own claim, and exempting
    /// it would make the cap optional (queue-v2-scheduling review R2).
    pub fn counts_toward_cap(self, told_to_yield: bool) -> bool {
        self != RollReason::Preempted || !told_to_yield
    }
}

impl std::fmt::Display for RollReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The §6.3 refusal codes — a closed list. A refusal leaves the calling session
/// running so the agent can correct itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RefusalCode {
    UnknownReason,
    NotAMember,
    NotYourSession,
    CapReached,
    DepthLimit,
    ModelNotAllowed,
    BadBaton,
    MissingNewSlice,
    NewSliceNotAllowed,
    TaskHasNoSlices,
    OpenItems,
    FieldNotAllowed,
    /// A semi loop's roll verb whose stamp names no open loop (report 203):
    /// closed, never minted, or a baton naming another loop.
    NotASemiLoop,
    /// A semi loop's handed-on baton names an item another open loop claims
    /// (report 203, ruling 6).
    EntryClaimedBySemi,
}

impl RefusalCode {
    /// Every code, in §6.3's listing order.
    pub const ALL: [RefusalCode; 14] = [
        RefusalCode::UnknownReason,
        RefusalCode::NotAMember,
        RefusalCode::NotYourSession,
        RefusalCode::CapReached,
        RefusalCode::DepthLimit,
        RefusalCode::ModelNotAllowed,
        RefusalCode::BadBaton,
        RefusalCode::MissingNewSlice,
        RefusalCode::NewSliceNotAllowed,
        RefusalCode::TaskHasNoSlices,
        RefusalCode::OpenItems,
        RefusalCode::FieldNotAllowed,
        RefusalCode::NotASemiLoop,
        RefusalCode::EntryClaimedBySemi,
    ];

    /// The wire name (`cap_reached`, …).
    pub fn as_str(self) -> &'static str {
        match self {
            RefusalCode::UnknownReason => "unknown_reason",
            RefusalCode::NotAMember => "not_a_member",
            RefusalCode::NotYourSession => "not_your_session",
            RefusalCode::CapReached => "cap_reached",
            RefusalCode::DepthLimit => "depth_limit",
            RefusalCode::ModelNotAllowed => "model_not_allowed",
            RefusalCode::BadBaton => "bad_baton",
            RefusalCode::MissingNewSlice => "missing_new_slice",
            RefusalCode::NewSliceNotAllowed => "new_slice_not_allowed",
            RefusalCode::TaskHasNoSlices => "task_has_no_slices",
            RefusalCode::OpenItems => "open_items",
            RefusalCode::FieldNotAllowed => "field_not_allowed",
            RefusalCode::NotASemiLoop => "not_a_semi_loop",
            RefusalCode::EntryClaimedBySemi => "entry_claimed_by_semi",
        }
    }
}

impl std::fmt::Display for RefusalCode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The `not_a_member` refusal text, shared by softfig-mcp (which refuses a
/// non-member before any socket) and growlightd (which refuses an envelope
/// with no `member`), so both say the same thing.
pub const NOT_A_MEMBER_MESSAGE: &str = "this session is not a fleet member session (no \
     SOFTFIG_MEMBER), so it has no growlight_* verbs — a semi-auto or human-directed session \
     hands off with its baton as before";

/// [`MemberVerbReply::state`] when a check refused the call.
pub const MEMBER_VERB_REFUSED: &str = "refused";
/// [`MemberVerbReply::state`] when the handshake ran (§6.3 step 3): keeperd
/// committed the state change, the baton is stored as the entry's, and the
/// session ends — the agent ends its turn, and growlightd terminates it on
/// exit or after `roll_grace_secs`.
pub const MEMBER_VERB_OK: &str = "ok";

/// What runs next for the handed-off entry (§6.3 step 3's `next`): the unit's
/// milestone identity (`"<parent>/<sub>"` for a sub-milestone's slice, else
/// the entry id) and the unit (a slice id, `close-out`, or `entry`). The
/// member that runs it is pick's choice (step 5), so this names the work, not
/// the worker.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NextUnit {
    pub entry: String,
    pub unit: String,
}

/// Args for [`op::QUEUE_PICK`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct QueuePickArgs {
    /// A roster member's id. `None` picks for an unpinned member on the
    /// roster's default backend.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub member: Option<String>,
}

/// Reply to [`op::QUEUE_PICK`]: who the pick ran for, the assignment, and every
/// skipped entry with its reason.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QueuePickReply {
    /// `false`: the garden has no v2 list (`queue.toml` is absent), so there is
    /// nothing to show (§3.4) and `picked`/`skips` are empty.
    pub list: bool,
    /// The roster member the pick ran for; `None` = an unpinned member.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub member: Option<String>,
    /// The member's pinned project.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pin: Option<String>,
    /// The member's backend: `claude` | `opencode`.
    pub backend: String,
    /// The assignment; `None` when nothing is workable for this member.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub picked: Option<QueuePickAssignment>,
    /// Every entry examined and not picked, in list (file) order.
    #[serde(default)]
    pub skips: Vec<QueuePickSkip>,
}

/// The entry and unit `pick_v2` assigns (§2, §4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QueuePickAssignment {
    /// The top-level entry id.
    pub entry: String,
    /// The unit, for a reader: `slice 002 of m1` (a sub-milestone's slice
    /// names `m1/sub`), `the close-out of m1`, or `the entry itself` for a
    /// task or restack.
    pub unit: String,
    /// The unit's chain-resolved `> Model:` list, comma-separated; `None` =
    /// undeclared, so the member default runs it (§6.4).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub declared: Option<String>,
}

/// One skipped entry and why.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QueuePickSkip {
    pub entry: String,
    /// The reason's stable slug (`repo_held`, `held`, `blocked_walk`, …).
    pub reason: String,
    /// What the reason means, for a reader.
    pub detail: String,
}

/// One entry in the [`QueueShowReply`] list, in file (list) order. Fields
/// are the TOML wire names (rendered verbatim), so the surfaces never re-word
/// a status or lane the writer owns.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QueueShowEntry {
    pub id: String,
    pub kind: String,
    pub project: String,
    pub lane: String,
    pub status: String,
    pub after: Vec<String>,
    pub branch: String,
    pub base: String,
    pub claimed: String,
    /// A human status change recorded on an `active` entry and waiting for the
    /// session's next handshake (§6.8), as its wire word. Absent when none is
    /// pending, and on a reply from a daemon that predates the field — so a
    /// surface that shows only `status` reads a blocked-but-still-`active`
    /// entry as plain `active`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_status: Option<String>,
    /// The live git-stack annotation: this entry's branch is an *open* stack
    /// candidate (started and — for a local repo — not yet merged into `main`).
    /// `false` for a never-claimed entry, a restack (no branch), or a local
    /// branch already fast-forwarded into `main`.
    pub open: bool,
    /// This entry has a started branch in a repo whose stack could not be read
    /// ([`QueueProjectStack::stack_unknown`]), so `open` says nothing about it:
    /// a surface must not render that `false` as merged. Absent when `open` is
    /// an answer, and on a reply from a daemon that predates the field.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub open_unknown: bool,
    /// The row's `fleet` field (§3.1): `false` holds the entry for the human.
    /// Absent when `true`, as in the TOML, and on a reply from a daemon that
    /// predates the field — which reads as no hold shown, not as human-only.
    #[serde(
        default = "crate::queue_v2::fleet_default",
        skip_serializing_if = "crate::queue_v2::is_fleet_default"
    )]
    pub fleet: bool,
    /// The row's `auto_restack` field (§8): `false` holds the entry's branch out
    /// of the loop's automatic restack (a first claim that resumed an existing
    /// branch writes it). Absent when `true`, and on a reply from a daemon that
    /// predates the field — which reads as no annotation, not as held out.
    #[serde(
        default = "crate::queue_v2::fleet_default",
        skip_serializing_if = "crate::queue_v2::is_fleet_default"
    )]
    pub auto_restack: bool,
    /// The row's `not_before` start time (§3.1), as written. Absent when none,
    /// and on a reply from a daemon that predates the field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub not_before: Option<String>,
    /// The entry's own doc's `> Fleet:` line value, as written (`Some("")` for
    /// a line with no value), or `None` when the doc carries no such line or
    /// could not be read. Under v2 the line holds nothing — the TOML is the only
    /// source of a hold — so this is carried only for
    /// [`doc_hold_warning`](Self::doc_hold_warning). Always `None` on an archive
    /// row.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub doc_fleet: Option<String>,
    /// The entry's own doc's `> Not before:` line value, as written; `None` as
    /// for [`doc_fleet`](Self::doc_fleet).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub doc_not_before: Option<String>,
}

impl QueueShowEntry {
    /// The §2 holds as the surfaces print them beside the status
    /// ([`crate::queue_v2::hold_annotation`]).
    pub fn hold_annotation(&self) -> String {
        crate::queue_v2::hold_annotation(self.fleet, self.not_before.as_deref(), self.auto_restack)
    }

    /// One line when the entry's doc carries a `> Fleet:` or `> Not before:`
    /// line that disagrees with the entry, `None` otherwise. A human who writes
    /// `> Fleet: no` by habit gets no hold under v2, and this is what tells
    /// them. A doc without the lines never disagrees: a new v2 doc doesn't carry
    /// them. A `> Fleet:` value reads as the legacy reader reads it
    /// ([`crate::fleet::holds`]), and two start times that parse are compared as
    /// instants, so `Z` and `+00:00` agree.
    pub fn doc_hold_warning(&self) -> Option<String> {
        let mut parts = Vec::new();
        if let Some(line) = &self.doc_fleet
            && crate::fleet::holds(line) == self.fleet
        {
            let (fix, now) = if self.fleet {
                (
                    format!("softfig growlight queue fleet {} no", self.id),
                    "fleet = true",
                )
            } else {
                (
                    format!("softfig growlight queue fleet {} yes", self.id),
                    "fleet = false",
                )
            };
            parts.push(format!(
                "`> Fleet: {line}` but the entry has {now} (to match the line: `{fix}`)"
            ));
        }
        if let Some(line) = &self.doc_not_before {
            let parse = crate::fleet::parse_not_before;
            let same = match self.not_before.as_deref() {
                Some(at) => match (parse(line), parse(at)) {
                    (Ok(a), Ok(b)) => a == b,
                    _ => line.trim() == at.trim(),
                },
                None => false,
            };
            if !same {
                let now = match &self.not_before {
                    Some(at) => format!("not_before = \"{at}\""),
                    None => "no not_before".to_string(),
                };
                parts.push(format!(
                    "`> Not before: {line}` but the entry has {now} (to match the line: \
                     `softfig growlight queue not-before {} \"{line}\"`)",
                    self.id
                ));
            }
        }
        if parts.is_empty() {
            return None;
        }
        Some(format!(
            "warning: {}: its doc says {} — under queue v2 only the entry holds, so the doc \
             line does nothing; set the entry, or delete the line",
            self.id,
            parts.join("; and "),
        ))
    }
}

/// One branch of a repo's open stack, in claim order (oldest first) — the §8
/// "stack per repo" a human reads to spot a pin.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QueueStackBranch {
    /// The entry that owns the branch.
    pub entry: String,
    pub branch: String,
    /// The recorded `parent` (`""` = `main`).
    pub parent: String,
    /// The recorded `base` (the cut-from commit, local; the branch name, remote).
    pub base: String,
    pub claimed: String,
}

/// One repo's stack, as [`QueueShowReply`] carries it (§8: the stack is per
/// repo).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QueueProjectStack {
    /// The project naming this repo, or all of them, comma-joined in table
    /// order. `main` is the first one's.
    pub name: String,
    pub repo: String,
    pub main: String,
    /// `true` when growlightd ran read-only git here (a local path); `false`
    /// for a `host:path` remote, where list state stands in and every claimed
    /// entry is a candidate (§8).
    pub local: bool,
    /// The still-open branches in claim order; empty when the stack is empty
    /// (the next branch cuts from `main`).
    pub stack: Vec<QueueStackBranch>,
    /// Why this repo's stack could not be read (a wedged repo past the probe
    /// deadline, a path that isn't a repo). An empty `stack` then means "not
    /// known", not "empty". Absent when the stack was read, and on a reply from
    /// a daemon that predates the field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stack_unknown: Option<String>,
}

/// One unit's §3.5 session-log lines, verbatim (`- <ts> · …`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QueueShowSession {
    /// The top-level entry id.
    pub entry: String,
    /// The sub-milestone identity (`<entry>/<sub>`) when the unit sits in a
    /// sub-tree, where a slice NNN can repeat one in the parent. `None` for the
    /// entry's own tree, and on a reply from a daemon that predates the field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tree: Option<String>,
    /// The slice NNN, or `None` for the entry's own close-out / task / restack
    /// doc.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unit: Option<String>,
    /// The garden-relative doc the lines were read from.
    pub path: String,
    /// The `## Sessions` lines, in the order written.
    #[serde(default)]
    pub lines: Vec<String>,
}

/// One slice item of a milestone's `slices.toml` tree (§3.3), as the surface
/// reply carries it — the `id` (the `NNN`, or a sub-milestone slug) + `kind` +
/// `status` the TUI's expanded milestone renders and its `slice_update` action
/// addresses. The slice-list half of §6.9's "expands to its slice list".
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QueueShowSlice {
    /// `slice`: the `NNN` of `slices/NNN-<slug>.md`; `sub`: the sub-milestone slug.
    pub id: String,
    /// The item kind, verbatim (`slice` | `sub`).
    pub kind: String,
    /// The item status, verbatim (`queued` | `active` | `done` | `split` |
    /// `blocked` | `deferred`).
    pub status: String,
}

/// One milestone's slice tree (`slices.toml` items in file order, §3.3), as
/// [`QueueShowReply`] carries it so a surface can expand an entry to its slice
/// list without a second read. `milestone` is a top-level id, or `"<parent>/<sub>"`
/// for a sub-milestone.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QueueShowTree {
    pub milestone: String,
    #[serde(default)]
    pub slices: Vec<QueueShowSlice>,
}

/// Reply to [`op::QUEUE_LIVE`]: the v2 entry ids a live member holds now — a
/// running session, a claim whose spawn has not landed, or a handoff still in
/// flight. An `active` entry absent from this list has no holder. A fleet that
/// is not armed holds nothing, so the list is empty.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct QueueLiveReply {
    pub held: Vec<String>,
}

/// Reply to [`op::QUEUE_SHOW`]: the live v2 list and its annotations, for the
/// `growlight status` and `queue show` surfaces (§6.9).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QueueShowReply {
    /// `false`: no `queue.toml` — there is no v2 list to show (§3.4), and the
    /// other fields are empty.
    pub list: bool,
    /// One row per project, each with its open stack.
    #[serde(default)]
    pub projects: Vec<QueueProjectStack>,
    /// One row per entry, in file (list) order.
    #[serde(default)]
    pub entries: Vec<QueueShowEntry>,
    /// The archive rows (§3.2), in the order they left the list. Each row's
    /// `status` carries its `final_status` (`done` | `dropped`) and `lane` is
    /// empty (archive rows have no lane); `open` is always `false`. The TUI's
    /// collapsed archive section (§6.9) renders these.
    #[serde(default)]
    pub archived: Vec<QueueShowEntry>,
    /// The §3.5 session-log lines across the list's units.
    #[serde(default)]
    pub sessions: Vec<QueueShowSession>,
    /// Each live milestone's slice tree (§3.3), in file order — the "expands to
    /// its slice list" half of §6.9, carried so the TUI needs no second read on
    /// expand. A sub-milestone's identity is `"<parent>/<sub>"`.
    #[serde(default)]
    pub trees: Vec<QueueShowTree>,
}

/// Reply to a member verb. `state` is a documented string (like
/// [`LeaseReply::state`]) so the handshake's states join it without a
/// wire-enum bump: [`MEMBER_VERB_OK`] (the handoff committed; `next` names
/// what runs next for the entry, absent when the entry left the active work —
/// completed, deferred or blocked) or [`MEMBER_VERB_REFUSED`] (`code` +
/// `message` say why; the session keeps running). Slice 010 retired the
/// interim `validated` state: every verb now executes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemberVerbReply {
    /// The verb this reply answers.
    pub verb: String,
    /// `ok` | `refused`.
    pub state: String,
    /// The refusal code, present only when refused.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<RefusalCode>,
    /// What to correct, present only when refused.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    /// The caller's entry (milestone identity), when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entry: Option<String>,
    /// The caller's unit — a slice id, `close-out`, or the entry itself
    /// (`entry`) — when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unit: Option<String>,
    /// `ok` only: what runs next for the entry; absent when the entry is no
    /// longer active work.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next: Option<NextUnit>,
    /// `ok` only: bookkeeping writes that failed after the handoff committed
    /// (the handoff stands; growlightd's journal carries the same lines).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

impl MemberVerbReply {
    /// A refusal of `verb` with `code`.
    pub fn refused(verb: &str, code: RefusalCode, message: impl Into<String>) -> Self {
        Self {
            verb: verb.to_string(),
            state: MEMBER_VERB_REFUSED.to_string(),
            code: Some(code),
            message: Some(message.into()),
            entry: None,
            unit: None,
            next: None,
            warnings: Vec::new(),
        }
    }

    /// `verb` handed off `entry`'s `unit` (§6.3 step 3): `next` is what runs
    /// next for the entry, `warnings` any bookkeeping write that failed after
    /// the commit.
    pub fn ok(
        verb: &str,
        entry: impl Into<String>,
        unit: impl Into<String>,
        next: Option<NextUnit>,
        warnings: Vec<String>,
    ) -> Self {
        Self {
            verb: verb.to_string(),
            state: MEMBER_VERB_OK.to_string(),
            code: None,
            message: None,
            entry: Some(entry.into()),
            unit: Some(unit.into()),
            next,
            warnings,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A read stack leaves the unknown fields off the wire, and a reply from a
    /// daemon that predates them still decodes as "the answer is known".
    #[test]
    fn stack_unknown_fields_are_absent_when_known_and_tolerated_when_missing() {
        let project: QueueProjectStack = serde_json::from_value(serde_json::json!({
            "name": "p", "repo": "~/p", "main": "main", "local": true, "stack": [],
        }))
        .unwrap();
        assert_eq!(project.stack_unknown, None);
        assert!(
            serde_json::to_value(&project)
                .unwrap()
                .get("stack_unknown")
                .is_none()
        );

        let entry: QueueShowEntry = serde_json::from_value(serde_json::json!({
            "id": "e", "kind": "task", "project": "p", "lane": "normal", "status": "active",
            "after": [], "branch": "feat/e", "base": "", "claimed": "", "open": false,
        }))
        .unwrap();
        assert!(!entry.open_unknown);
        assert!(
            serde_json::to_value(&entry)
                .unwrap()
                .get("open_unknown")
                .is_none()
        );
    }

    /// An older daemon's entry carries no hold fields: it decodes as no hold
    /// (not as human-only) with no doc lines, and an entry at those defaults
    /// leaves them off the wire, so an older client reads exactly what it did.
    /// A hold round-trips.
    #[test]
    fn hold_fields_default_on_an_older_reply_and_round_trip_when_set() {
        let old = serde_json::json!({
            "id": "e", "kind": "task", "project": "p", "lane": "normal", "status": "queued",
            "after": [], "branch": "fix/e", "base": "", "claimed": "", "open": false,
        });
        let entry: QueueShowEntry = serde_json::from_value(old.clone()).unwrap();
        assert!(entry.fleet, "an older reply reads as no hold");
        assert_eq!(
            (entry.not_before.as_deref(), entry.doc_fleet.as_deref()),
            (None, None)
        );
        assert_eq!(entry.doc_not_before, None);
        assert_eq!(entry.hold_annotation(), "");
        assert_eq!(entry.doc_hold_warning(), None);
        assert_eq!(
            serde_json::to_value(&entry).unwrap(),
            old,
            "defaults stay off the wire"
        );

        let held = QueueShowEntry {
            fleet: false,
            auto_restack: false,
            not_before: Some("2026-11-08 09:00 +01:00".into()),
            doc_fleet: Some("no".into()),
            doc_not_before: Some("2026-11-08 08:00Z".into()),
            ..entry
        };
        let wire = serde_json::to_value(&held).unwrap();
        assert_eq!(wire["fleet"], false);
        assert_eq!(wire["auto_restack"], false);
        assert_eq!(
            serde_json::from_value::<QueueShowEntry>(wire).unwrap(),
            held
        );
        assert_eq!(
            held.hold_annotation(),
            " (human-only) (not before 2026-11-08 09:00 +01:00) (no auto-restack)"
        );
        assert_eq!(
            held.doc_hold_warning(),
            None,
            "the line and the entry agree, as instants"
        );
    }

    /// `queue show`'s one line per entry: a doc line that disagrees with the
    /// entry names both sides and the command that makes the entry match, and
    /// both lines land in the same one line. A doc with no lines never warns.
    #[test]
    fn a_doc_hold_line_that_disagrees_with_its_entry_warns_in_one_line() {
        let entry =
            |fleet: bool, nb: Option<&str>, doc_fleet: Option<&str>, doc_nb: Option<&str>| {
                QueueShowEntry {
                    id: "m1".into(),
                    kind: "milestone".into(),
                    project: "p".into(),
                    lane: "normal".into(),
                    status: "queued".into(),
                    after: vec![],
                    branch: "feat/m1".into(),
                    base: String::new(),
                    claimed: String::new(),
                    pending_status: None,
                    open: false,
                    open_unknown: false,
                    fleet,
                    auto_restack: true,
                    not_before: nb.map(str::to_string),
                    doc_fleet: doc_fleet.map(str::to_string),
                    doc_not_before: doc_nb.map(str::to_string),
                }
            };
        // A human's `> Fleet: no` by habit: the entry holds nothing.
        let w = entry(true, None, Some("no"), None)
            .doc_hold_warning()
            .expect("warns");
        assert!(w.starts_with("warning: m1: "), "{w}");
        assert!(
            w.contains("`> Fleet: no` but the entry has fleet = true"),
            "{w}"
        );
        assert!(w.contains("`softfig growlight queue fleet m1 no`"), "{w}");
        assert!(!w.contains('\n'), "one line: {w}");
        // Any non-`yes` value holds, as the legacy reader reads it (a typo too).
        assert!(
            entry(true, None, Some("nope"), None)
                .doc_hold_warning()
                .is_some()
        );
        assert!(
            entry(true, None, Some(""), None)
                .doc_hold_warning()
                .is_some()
        );
        // The other way round: the doc frees, the entry holds.
        let w = entry(false, None, Some("YES"), None)
            .doc_hold_warning()
            .expect("warns");
        assert!(w.contains("but the entry has fleet = false"), "{w}");
        // Agreement, and no line at all, are silent.
        assert_eq!(
            entry(false, None, Some("no"), None).doc_hold_warning(),
            None
        );
        assert_eq!(
            entry(true, None, Some("yes"), None).doc_hold_warning(),
            None
        );
        assert_eq!(
            entry(false, Some("2026-11-08 09:00Z"), None, None).doc_hold_warning(),
            None
        );

        // A start time only the doc carries, or a different one.
        let w = entry(true, None, None, Some("2026-11-08 09:00Z"))
            .doc_hold_warning()
            .expect("warns");
        assert!(
            w.contains("`> Not before: 2026-11-08 09:00Z` but the entry has no not_before"),
            "{w}"
        );
        assert!(
            w.contains("`softfig growlight queue not-before m1 \"2026-11-08 09:00Z\"`"),
            "{w}"
        );
        let w = entry(
            true,
            Some("2026-11-09 09:00Z"),
            None,
            Some("2026-11-08 09:00Z"),
        )
        .doc_hold_warning()
        .expect("warns");
        assert!(
            w.contains("the entry has not_before = \"2026-11-09 09:00Z\""),
            "{w}"
        );
        // An unparseable pair compares as written.
        assert_eq!(
            entry(true, Some("soon"), None, Some(" soon")).doc_hold_warning(),
            None
        );
        assert!(
            entry(true, Some("soon"), None, Some("later"))
                .doc_hold_warning()
                .is_some()
        );

        // Both lines disagree: still one line, naming both.
        let w = entry(true, None, Some("no"), Some("2026-11-08 09:00Z"))
            .doc_hold_warning()
            .unwrap();
        assert!(
            w.contains("`> Fleet: no`") && w.contains("`> Not before:"),
            "{w}"
        );
        assert_eq!(w.lines().count(), 1, "{w}");
    }

    /// The closed lists' wire names are serde's names (no drift between the
    /// `as_str` the messages print and the JSON a client decodes), and a
    /// reason parses back exactly — anything else is `unknown_reason`.
    #[test]
    fn member_verb_vocabularies_round_trip_their_wire_names() {
        for r in RollReason::ALL {
            assert_eq!(serde_json::to_value(r).unwrap(), r.as_str());
            assert_eq!(RollReason::parse(r.as_str()), Some(r));
            assert_eq!(r.counts_toward_cap(true), r != RollReason::Preempted);
            assert!(
                r.counts_toward_cap(false),
                "an unrequested {r} always counts"
            );
        }
        for bad in ["", "Context_Full", "context-full", "rate_limited", "crash"] {
            assert_eq!(RollReason::parse(bad), None, "{bad:?}");
        }
        for c in RefusalCode::ALL {
            assert_eq!(serde_json::to_value(c).unwrap(), c.as_str());
            assert_eq!(c.to_string(), c.as_str());
        }
        assert_eq!(op::MEMBER_VERBS.len(), 5);
    }

    /// The identity rides beside the model's arguments, and an unknown key in
    /// either level is refused at parse — a smuggled `member` inside `args`
    /// can't masquerade as the envelope's.
    #[test]
    fn a_member_call_keeps_identity_out_of_the_arguments() {
        let call: MemberCall<CompleteSliceArgs> = serde_json::from_value(serde_json::json!({
            "member": "oc",
            "args": { "summary": "s", "baton": "b" },
        }))
        .unwrap();
        assert_eq!(call.member.as_deref(), Some("oc"));
        assert!(
            serde_json::from_value::<MemberCall<CompleteSliceArgs>>(serde_json::json!({
                "args": { "summary": "s", "baton": "b", "member": "forged" },
            }))
            .is_err()
        );
        assert!(
            serde_json::from_value::<MemberCall<CompleteSliceArgs>>(serde_json::json!({
                "member": "oc", "extra": 1, "args": { "summary": "s", "baton": "b" },
            }))
            .is_err()
        );
        // An absent member is the non-member call growlightd refuses.
        let call: MemberCall<CompleteSliceArgs> = serde_json::from_value(serde_json::json!({
            "args": { "summary": "s", "baton": "b" },
        }))
        .unwrap();
        assert_eq!(call.member, None);
    }

    #[test]
    fn agent_delta_round_trips_tagged() {
        let e = Event::agent_delta("loop-1", AgentDeltaKind::Thinking, "hmm");
        let s = serde_json::to_string(&e).unwrap();
        assert!(
            s.contains("\"type\":\"agent_delta\""),
            "tagged on type: {s}"
        );
        assert!(
            s.contains("\"kind\":\"thinking\""),
            "kind is snake_case: {s}"
        );
        let back: Event = serde_json::from_str(&s).unwrap();
        assert_eq!(back, e);
    }

    #[test]
    fn bus_message_decodes_even_though_phase1_never_emits_it() {
        let e = Event::bus_message_numbered(7, "human", "all", "note", "hi");
        let back: Event = serde_json::from_str(&serde_json::to_string(&e).unwrap()).unwrap();
        assert_eq!(back, e);
    }

    #[test]
    fn bus_message_without_number_still_decodes() {
        // A frame from a growlightd that predates `number` (or one of its own
        // alerts) carries no key at all, and reads back as `None`.
        let line = r#"{"type":"bus_message","from":"a","to":"all","kind":"alert","body":"b"}"#;
        assert_eq!(
            serde_json::from_str::<Event>(line).unwrap(),
            Event::bus_message("a", "all", "alert", "b")
        );
        // And `None` is skipped on the way out, so the wire stays what it was.
        let out = serde_json::to_string(&Event::bus_message("a", "all", "alert", "b")).unwrap();
        assert!(!out.contains("number"), "{out}");
    }

    #[test]
    fn fleet_status_and_baton_events_round_trip() {
        let status: FleetStatusReply = serde_json::from_value(serde_json::json!({
            "state": "running",
            "garden_root": "/g",
            "protocol_version": 1,
            "policy": {
                "max_concurrent_agents": 2,
                "ctx_roll_pct": 50,
                "ctx_handoff_pct": 60,
                "session_5h_halt_pct": 85,
                "session_7d_halt_pct": 95,
            },
            "paused": true,
        }))
        .unwrap();
        let e = Event::FleetStatus {
            status: Box::new(status),
        };
        let json = serde_json::to_string(&e).unwrap();
        assert!(json.starts_with(r#"{"type":"fleet_status""#), "{json}");
        assert_eq!(serde_json::from_str::<Event>(&json).unwrap(), e);

        let b = Event::Baton {
            baton: BatonReply {
                agent: None,
                path: "/r/baton.md".into(),
                text: "# NEXT ACTION\n".into(),
            },
        };
        let json = serde_json::to_string(&b).unwrap();
        assert!(json.starts_with(r#"{"type":"baton""#), "{json}");
        assert_eq!(serde_json::from_str::<Event>(&json).unwrap(), b);
    }

    #[test]
    fn budget_changed_omits_absent_fields() {
        let e = Event::BudgetChanged {
            agent: Some("a1".into()),
            ctx_pct: Some(42),
            session_5h_pct: None,
            session_7d_pct: None,
        };
        let s = serde_json::to_string(&e).unwrap();
        assert!(s.contains("\"ctx_pct\":42"));
        assert!(
            !s.contains("session_5h_pct"),
            "absent optionals are skipped: {s}"
        );
        let back: Event = serde_json::from_str(&s).unwrap();
        assert_eq!(back, e);
    }

    #[test]
    fn lease_changed_round_trips() {
        let e = Event::LeaseChanged {
            lease: "snapshot:packages".into(),
            holder: None,
            state: "released".into(),
        };
        let back: Event = serde_json::from_str(&serde_json::to_string(&e).unwrap()).unwrap();
        assert_eq!(back, e);
    }

    #[test]
    fn stop_level_is_snake_case_on_the_wire() {
        assert_eq!(
            serde_json::to_string(&StopLevel::AfterSlice).unwrap(),
            "\"after_slice\""
        );
        assert_eq!(
            serde_json::to_string(&StopLevel::HardKill).unwrap(),
            "\"hard_kill\""
        );
        let back: StopLevel = serde_json::from_str("\"after_iteration\"").unwrap();
        assert_eq!(back, StopLevel::AfterIteration);
    }

    #[test]
    fn only_hard_kill_is_immediate() {
        assert!(StopLevel::HardKill.is_immediate());
        assert!(!StopLevel::AfterSlice.is_immediate());
        assert!(!StopLevel::AfterIteration.is_immediate());
    }

    #[test]
    fn force_stop_args_round_trip() {
        let a = ForceStopArgs {
            agent: "loop-1".into(),
            level: StopLevel::HardKill,
        };
        let s = serde_json::to_string(&a).unwrap();
        let back: ForceStopArgs = serde_json::from_str(&s).unwrap();
        assert_eq!(back.agent, "loop-1");
        assert_eq!(back.level, StopLevel::HardKill);
    }

    #[test]
    fn set_policy_args_round_trip_with_the_full_policy() {
        let a = SetPolicyArgs {
            policy: PolicySummary {
                max_concurrent_agents: 3,
                ctx_roll_pct: 50,
                ctx_handoff_pct: 60,
                session_5h_halt_pct: 85,
                session_7d_halt_pct: 90,
            },
        };
        let s = serde_json::to_string(&a).unwrap();
        assert!(
            s.contains("\"max_concurrent_agents\":3"),
            "carries the knobs: {s}"
        );
        let back: SetPolicyArgs = serde_json::from_str(&s).unwrap();
        assert_eq!(back.policy, a.policy);
    }

    #[test]
    fn set_resources_args_omit_untouched_knobs_on_the_wire() {
        // A partial update carrying only memory_high: the other two knobs are
        // omitted (skip_serializing_if), so the daemon's merge leaves them alone.
        let a = SetResourcesArgs {
            build_jobs: None,
            memory_high: Some("4G".into()),
            cpu_weight: None,
        };
        let s = serde_json::to_string(&a).unwrap();
        assert!(
            s.contains("\"memory_high\":\"4G\""),
            "carries the set knob: {s}"
        );
        assert!(
            !s.contains("build_jobs"),
            "an untouched knob is omitted: {s}"
        );
        assert!(
            !s.contains("cpu_weight"),
            "an untouched knob is omitted: {s}"
        );
        let back: SetResourcesArgs = serde_json::from_str(&s).unwrap();
        assert_eq!(back.memory_high.as_deref(), Some("4G"));
        assert_eq!(back.build_jobs, None);
        assert_eq!(back.cpu_weight, None);

        // The all-None default is the empty object (a no-op update).
        assert_eq!(
            serde_json::to_string(&SetResourcesArgs::default()).unwrap(),
            "{}"
        );
    }

    #[test]
    fn build_caps_summary_skips_unset_knobs() {
        let s = BuildCapsSummary {
            cargo_build_jobs: Some(2),
            memory_high: None,
            cpu_weight: Some(50),
            cpu_quota: None,
            test_threads: Some(2),
        };
        let json = serde_json::to_string(&s).unwrap();
        assert!(json.contains("\"test_threads\":2"));
        assert!(
            !json.contains("cpu_quota"),
            "an unset quota is omitted: {json}"
        );
        assert!(json.contains("\"cargo_build_jobs\":2"));
        assert!(
            !json.contains("memory_high"),
            "an unset cap is omitted: {json}"
        );
        assert_eq!(serde_json::from_str::<BuildCapsSummary>(&json).unwrap(), s);
    }

    #[test]
    fn set_resources_reply_round_trips_the_now_vs_next_spawn_surface() {
        let reply = SetResourcesReply {
            build_caps: BuildCapsSummary {
                cargo_build_jobs: Some(4),
                memory_high: Some("5G".into()),
                cpu_weight: Some(60),
                cpu_quota: Some("50%".into()),
                test_threads: Some(2),
            },
            applied_live: vec!["MemoryHigh".into(), "CPUWeight".into()],
            next_spawn: vec!["CARGO_BUILD_JOBS".into()],
            scopes_targeted: vec!["growlight-agent-builder-1.scope".into()],
            scopes_applied: 1,
        };
        let back: SetResourcesReply =
            serde_json::from_str(&serde_json::to_string(&reply).unwrap()).unwrap();
        assert_eq!(back, reply);
    }

    #[test]
    fn control_replies_round_trip() {
        let p = PausedReply { paused: true };
        assert_eq!(
            serde_json::from_str::<PausedReply>(&serde_json::to_string(&p).unwrap()).unwrap(),
            p
        );
        let s = StopReply {
            agent: "a1".into(),
            level: StopLevel::AfterSlice,
            immediate: false,
            performed: false,
        };
        assert_eq!(
            serde_json::from_str::<StopReply>(&serde_json::to_string(&s).unwrap()).unwrap(),
            s
        );
        let i = InjectReply {
            agent: "a1".into(),
            queued: 2,
        };
        assert_eq!(
            serde_json::from_str::<InjectReply>(&serde_json::to_string(&i).unwrap()).unwrap(),
            i
        );
    }

    #[test]
    fn resume_item_args_round_trip_with_and_without_a_queue() {
        // No queue: omitted on the wire (skip_serializing_if), decodes as None.
        let a = ResumeItemArgs {
            item: "019".into(),
            queue: None,
        };
        let s = serde_json::to_string(&a).unwrap();
        assert!(!s.contains("queue"), "absent queue is skipped: {s}");
        let back: ResumeItemArgs = serde_json::from_str(&s).unwrap();
        assert_eq!(back.item, "019");
        assert_eq!(back.queue, None);

        // With a queue: it disambiguates a cross-queue id.
        let a = ResumeItemArgs {
            item: "019".into(),
            queue: Some("queue:build".into()),
        };
        let back: ResumeItemArgs =
            serde_json::from_str(&serde_json::to_string(&a).unwrap()).unwrap();
        assert_eq!(back.queue.as_deref(), Some("queue:build"));
    }

    #[test]
    fn resume_item_reply_round_trips_performed_and_noop() {
        let performed = ResumeItemReply {
            item: "019".into(),
            queue: "default".into(),
            status: "queued".into(),
            resumed: true,
        };
        assert_eq!(
            serde_json::from_str::<ResumeItemReply>(&serde_json::to_string(&performed).unwrap())
                .unwrap(),
            performed,
        );
        // The idempotent no-op (already queued) carries resumed: false.
        let noop = ResumeItemReply {
            item: "019".into(),
            queue: "default".into(),
            status: "queued".into(),
            resumed: false,
        };
        let back: ResumeItemReply =
            serde_json::from_str(&serde_json::to_string(&noop).unwrap()).unwrap();
        assert!(!back.resumed);
    }

    #[test]
    fn lease_args_round_trip() {
        let req = RequestLeaseArgs {
            agent: "a".into(),
            key: "dock.rs §Layout".into(),
        };
        let back: RequestLeaseArgs =
            serde_json::from_str(&serde_json::to_string(&req).unwrap()).unwrap();
        assert_eq!(back.agent, "a");
        assert_eq!(back.key, "dock.rs §Layout");

        let rr = RequestRestartArgs {
            requester: "a".into(),
            target: "b".into(),
        };
        let back: RequestRestartArgs =
            serde_json::from_str(&serde_json::to_string(&rr).unwrap()).unwrap();
        assert_eq!(back.requester, "a");
        assert_eq!(back.target, "b");
    }

    #[test]
    fn lease_reply_skips_absent_optionals_and_round_trips() {
        // A granted reply carries a holder but no position/reason.
        let granted = LeaseReply {
            key: "k".into(),
            state: "granted".into(),
            holder: Some("a".into()),
            position: None,
            reason: None,
        };
        let s = serde_json::to_string(&granted).unwrap();
        assert!(s.contains("\"state\":\"granted\""));
        assert!(!s.contains("position"), "absent optionals are skipped: {s}");
        assert!(!s.contains("reason"));
        assert_eq!(serde_json::from_str::<LeaseReply>(&s).unwrap(), granted);

        // A waiting reply carries holder + position.
        let waiting = LeaseReply {
            key: "k".into(),
            state: "waiting".into(),
            holder: Some("a".into()),
            position: Some(2),
            reason: None,
        };
        let back: LeaseReply =
            serde_json::from_str(&serde_json::to_string(&waiting).unwrap()).unwrap();
        assert_eq!(back, waiting);
    }

    #[test]
    fn restart_reply_round_trips_with_and_without_a_reason() {
        let restarted = RestartReply {
            target: "b".into(),
            state: "restarted".into(),
            performed: true,
            reason: None,
        };
        let s = serde_json::to_string(&restarted).unwrap();
        assert!(!s.contains("reason"), "no reason on success: {s}");
        assert_eq!(serde_json::from_str::<RestartReply>(&s).unwrap(), restarted);

        let denied = RestartReply {
            target: "b".into(),
            state: "denied".into(),
            performed: false,
            reason: Some("an agent cannot restart itself".into()),
        };
        let back: RestartReply =
            serde_json::from_str(&serde_json::to_string(&denied).unwrap()).unwrap();
        assert_eq!(back, denied);
    }

    #[test]
    fn fleet_status_paused_defaults_when_a_pre_control_client_omits_it() {
        // A decoder that predates the control family never sends `paused`; the
        // additive `#[serde(default)]` must read it back as `false`. The
        // config-in-garden `fleet_enabled`/`roster` fields are likewise additive,
        // so the SAME pre-field payload must still parse with both defaulted.
        let json = r#"{
            "state": "running",
            "garden_root": "/g",
            "protocol_version": 1,
            "policy": {
                "max_concurrent_agents": 2,
                "ctx_roll_pct": 50,
                "ctx_handoff_pct": 60,
                "session_5h_halt_pct": 85,
                "session_7d_halt_pct": 90
            }
        }"#;
        let reply: FleetStatusReply = serde_json::from_str(json).unwrap();
        assert!(!reply.paused, "missing paused decodes as not-paused");
        assert!(!reply.fleet_enabled, "missing fleet_enabled decodes as off");
        assert!(
            reply.queue.is_empty(),
            "missing queue decodes as unknown, not legacy"
        );
        assert!(reply.roster.is_empty(), "missing roster decodes as empty");
        assert!(reply.agents.is_empty());
        assert!(reply.held.is_empty(), "missing held decodes as empty");
        assert_eq!(
            reply.schedule, None,
            "missing schedule decodes as no schedule"
        );
        assert_eq!(
            reply.build_caps,
            BuildCapsSummary::default(),
            "missing build_caps decodes as all-None",
        );
    }

    #[test]
    fn fleet_status_round_trips_gate_and_roster() {
        let reply = FleetStatusReply {
            state: "running".into(),
            garden_root: "/g".into(),
            protocol_version: 1,
            binary_version: None,
            policy: PolicySummary {
                max_concurrent_agents: 2,
                ctx_roll_pct: 50,
                ctx_handoff_pct: 60,
                session_5h_halt_pct: 85,
                session_7d_halt_pct: 90,
            },
            build_caps: BuildCapsSummary::default(),
            paused: false,
            fleet_enabled: true,
            queue: "legacy".into(),
            roster: vec![
                FleetMemberSummary {
                    agent: "builder".into(),
                    pin: Some("queue:build".into()),
                },
                FleetMemberSummary {
                    agent: "reviewer".into(),
                    pin: None,
                },
            ],
            agents: vec![
                AgentSummary::new("builder", "running", true),
                AgentSummary::new("reviewer", "idle", false).on_opencode(
                    Some("deepseek/deepseek-flash (high)".into()),
                    AgentSpendSummary {
                        micro_usd: 140_000,
                        steps: 3,
                    },
                ),
            ],
            live_scopes: vec!["growlight-agent-builder-1.scope".into()],
            held: vec![HeldPartSummary {
                queue: "default".into(),
                part: "hover-view-sticky".into(),
                reason: "human-only (> Fleet: no)".into(),
            }],
            schedule: None,
        };
        let json = serde_json::to_string(&reply).unwrap();
        assert!(
            !json.contains("schedule"),
            "no schedule is omitted, as an older peer sends: {json}"
        );
        let back: FleetStatusReply = serde_json::from_str(&json).unwrap();
        assert!(back.fleet_enabled);
        assert_eq!(back.roster.len(), 2);
        assert_eq!(back.roster[0].agent, "builder");
        assert_eq!(back.roster[0].pin.as_deref(), Some("queue:build"));
        assert_eq!(back.roster[1].pin, None);
        assert_eq!(
            back.live_scopes,
            vec!["growlight-agent-builder-1.scope".to_string()]
        );
        assert_eq!(back.agents, reply.agents, "the live rows round-trip whole");
        assert_eq!(back.held, reply.held, "the held parts round-trip whole");
    }

    #[test]
    fn fleet_status_round_trips_the_schedule_block() {
        let json = r#"{"state":"running","garden_root":"/g","protocol_version":1,
            "policy":{"max_concurrent_agents":2,"ctx_roll_pct":50,"ctx_handoff_pct":60,
            "session_5h_halt_pct":85,"session_7d_halt_pct":90}}"#;
        let mut reply: FleetStatusReply = serde_json::from_str(json).unwrap();
        reply.schedule = Some(ScheduleSummary {
            open: false,
            current_windows: Vec::new(),
            next_edge: Some(1_793_500_000),
            next_edge_local: Some("2026-10-31 23:00 -04:00".into()),
            zone: "America/New_York".into(),
            held_members: vec![
                ScheduleHeld {
                    agent: "a".into(),
                    reason: "outside window".into(),
                },
                ScheduleHeld {
                    agent: "b".into(),
                    reason: "overrun".into(),
                },
            ],
            held_items: vec!["default/084 at 2026-11-01 02:00 -04:00".into()],
            reserve: vec![ReserveSummary {
                slot: "slot1".into(),
                reserve_pct: 20,
                used_7d_pct: None,
                held: false,
                resets_at: None,
            }],
            projection: vec![PoolProjection {
                slot: "slot1".into(),
                window: "reserve".into(),
                target_pct: 80,
                cap_at_earliest: Some(1_793_600_000),
                cap_at_latest: None,
                resets_at: Some(1_793_700_000),
                resets_first: false,
            }],
        });
        let json = serde_json::to_string(&reply).unwrap();
        assert!(
            !json.contains("used_7d_pct"),
            "an unknown reading is omitted: {json}"
        );
        assert!(!json.contains("cap_at_latest"), "{json}");
        let back: FleetStatusReply = serde_json::from_str(&json).unwrap();
        assert_eq!(back.schedule, reply.schedule);
        // A bare block (a newer peer that sends only what it knows) decodes too.
        let bare: ScheduleSummary = serde_json::from_str(r#"{"open":true}"#).unwrap();
        assert!(bare.open && bare.zone.is_empty() && bare.reserve.is_empty());
        // A pre-008 projection row (no window, target or resets_first) decodes too.
        let old: PoolProjection = serde_json::from_str(r#"{"slot":"home"}"#).unwrap();
        assert!(old.window.is_empty() && old.target_pct == 0 && !old.resets_first);
    }

    #[test]
    fn an_agent_summary_distinguishes_unmetered_from_zero_spend_on_the_wire() {
        // The distinction the status surface is built on, and it has to survive the
        // wire: a subscription member carries NO spend (its cost is the shared
        // 5h/7d reserve), a metered member that has billed nothing carries a spend
        // of zero. A decoder that collapsed those would reintroduce exactly the
        // display the accounting slice removed — a $0.00 metered figure against a
        // claude member burning the pool, or an empty gauge against a working
        // opencode one.
        let unmetered = AgentSummary::new("a", "running", true);
        let json = serde_json::to_value(&unmetered).unwrap();
        assert_eq!(
            json.get("spend"),
            None,
            "an unmetered row omits spend entirely"
        );
        assert_eq!(
            json.get("model"),
            None,
            "and names no model it did not choose"
        );
        assert_eq!(json["backend"], BACKEND_CLAUDE);

        let metered =
            AgentSummary::new("b", "idle", false).on_opencode(None, AgentSpendSummary::default());
        let json = serde_json::to_value(&metered).unwrap();
        assert_eq!(json["backend"], BACKEND_OPENCODE);
        assert_eq!(
            json["spend"]["micro_usd"], 0,
            "a metered zero is still present"
        );
        assert_eq!(
            json.get("model"),
            None,
            "opencode on its own default names none"
        );

        for row in [unmetered, metered] {
            let back: AgentSummary =
                serde_json::from_str(&serde_json::to_string(&row).unwrap()).unwrap();
            assert_eq!(back, row);
        }
    }

    #[test]
    fn a_pre_field_agent_summary_decodes_as_an_unmetered_claude_member() {
        // Wire back-compat: a decoder meeting a row from before the backend became
        // plural reads it as what every member was then — claude, unmetered, and
        // (absent the flag) not asserted to be running.
        let back: AgentSummary = serde_json::from_str(r#"{"id":"a","status":"running"}"#).unwrap();
        assert_eq!(back.backend, BACKEND_CLAUDE);
        assert_eq!(back.model, None);
        assert_eq!(back.spend, None);
        assert!(!back.running);
    }

    #[test]
    fn spend_renders_as_dollars_from_integer_micro_usd() {
        // The accumulation is fixed-point; only the display rounds.
        assert_eq!(
            AgentSpendSummary {
                micro_usd: 140_000,
                steps: 3
            }
            .dollars(),
            "$0.14"
        );
        assert_eq!(AgentSpendSummary::default().dollars(), "$0.00");
        assert_eq!(
            AgentSpendSummary {
                micro_usd: 2_500_000,
                steps: 9
            }
            .dollars(),
            "$2.50"
        );
        // A real `deepseek-v4-flash` step is ~43 µUSD: below the cent, so it renders
        // `$0.00` — honest at this precision, and the step count alongside it is
        // what shows the member is working. `micro_usd` stays the authority.
        assert_eq!(
            AgentSpendSummary {
                micro_usd: 43,
                steps: 1
            }
            .dollars(),
            "$0.00"
        );
    }

    #[test]
    fn baton_args_omit_the_absent_agent_and_round_trip() {
        // The default read (no agent) is the empty object on the wire.
        let default = BatonArgs { agent: None };
        let s = serde_json::to_string(&default).unwrap();
        assert_eq!(s, "{}", "an absent agent is skipped: {s}");
        assert_eq!(serde_json::from_str::<BatonArgs>(&s).unwrap(), default);
        // An empty object also decodes as the default (a bare `baton {}` call).
        assert_eq!(
            serde_json::from_str::<BatonArgs>("{}").unwrap(),
            BatonArgs::default()
        );

        // A per-member read carries the agent.
        let member = BatonArgs {
            agent: Some("a".into()),
        };
        let s = serde_json::to_string(&member).unwrap();
        assert!(s.contains("\"agent\":\"a\""), "carries the agent: {s}");
        assert_eq!(serde_json::from_str::<BatonArgs>(&s).unwrap(), member);
    }

    #[test]
    fn baton_reply_round_trips_the_default_and_per_member_shapes() {
        // Default runtime baton: no agent echoed (skipped), path + text present.
        let default = BatonReply {
            agent: None,
            path: "/home/u/.config/softfig/growlight/baton.md".into(),
            text: "---\nstatus: IN_PROGRESS\n---\n# NEXT ACTION\ngo".into(),
        };
        let s = serde_json::to_string(&default).unwrap();
        assert!(!s.contains("\"agent\""), "the absent agent is skipped: {s}");
        assert_eq!(serde_json::from_str::<BatonReply>(&s).unwrap(), default);

        // Per-member baton echoes the agent.
        let member = BatonReply {
            agent: Some("a".into()),
            path: "/home/u/.config/softfig/growlight/agents/a/baton.md".into(),
            text: String::new(), // the soft-fail (missing file) shape: empty text
        };
        let back: BatonReply =
            serde_json::from_str(&serde_json::to_string(&member).unwrap()).unwrap();
        assert_eq!(back, member);
        assert!(
            back.text.is_empty(),
            "a missing baton is surfaced as empty text"
        );
    }
}
