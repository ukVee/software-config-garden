//! Live fleet assembly (`growlight-live-fleet` slice 001).
//!
//! Phases 1–7 + drive-loop + wire-loose-ends shipped every pure core and seam,
//! but nothing was ever *assembled* in the daemon — `DriveLoop::new` /
//! `spawn_drive_loop` / `ClaudeBackend::new` were never called outside tests. This
//! module is the one place that constructs a *live* [`DriveLoop`] over a real
//! [`ClaudeBackend`] and spawns it — **only** when the off-by-default
//! `fleet_enabled` gate is on.
//!
//! ## The gate lives in the mount-visible in-garden config
//!
//! The fleet config is read from the in-garden `config/growlight.toml`
//! (`<garden_root>/config/growlight.toml`), served *through* the FUSE mount —
//! the same way growlightd already reads `protocol.md` and the backlog. This is
//! the bug-fix at the heart of the `growlight-config-in-garden` milestone: the
//! config previously lived in the `.softfig/keeper.toml` bootstrap pointer, but
//! the FUSE mount keeperd projects over the garden root *shadows* `.softfig/`
//! while unlocked, so growlightd's post-mount read always hit ENOENT and the
//! fleet could never arm on a running garden. The in-garden config is
//! mount-visible, encrypted-at-rest, versioned, M5b-synced, and editable live
//! (softfig-mcp or through the mount) — no lock/unmount dance to arm it.
//!
//! The gate is intentionally **agent-writable** now (it rides garden content):
//! the old "a human must be present to arm" property is deliberately dropped in
//! favour of the budget halts + `pause` as the runaway protection. See
//! `journal/decisions/decision-growlight-config-in-garden.md`.
//!
//! ## Fail-closed
//!
//! An absent pointer, an unreadable one, or an out-of-shape `[growlight]` table
//! all collapse to [`FleetConfig::disabled`] — a config problem can never *enable*
//! the fleet. Gate off ⇒ [`assemble_fleet`] constructs nothing (no backend, no
//! thread) and growlightd is byte-identical to today.
//!
//! ## Scope of this slice
//!
//! Assembly + spawn + gate, plus the live [`QueueSource`] (slice 002): the queue
//! snapshot is pulled from keeperd's per-queue managed regions
//! ([`KeeperdQueueSource`]). Admission now gates on BOTH windows from real data —
//! the live 5h/7d reserve (slice 005, off the backend's `rate_limit_event` fold)
//! and the live TPM/RPM [`RateSource`] ([`LiveRate`] over the backend's
//! rolling-minute meters, slice 006). `PermissiveRate` is gone from the
//! production path; the fleet gate ([`crate::config`]'s `fleet_enabled`) still
//! stays off until `growlight-verify-merge` enables it on-device.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

use serde::Deserialize;
use softfig_ipc as ipc;
use softfig_ipc::claude_profiles::{self, SlotDir};

use crate::admission::AdmissionGovernor;
use crate::agent_harness::GuardCheck;
use crate::backend_router::{BackendHandle, BackendRouter};
use crate::baton_store::{FsBatonStore, FsEntryBatonStore, runtime_entries_dir};
use crate::claim::{
    KeeperdItemParker, KeeperdPartClaimer, KeeperdV2BaseReRecorder, KeeperdV2Claimer,
    KeeperdV2ItemParker, KeeperdV2RestackEnqueuer,
};
use crate::claude_backend::ClaudeBackend;
use crate::config::BuildCaps;
use crate::daemon::Daemon;
use crate::drive_loop::{
    DRIVE_POLL_MS, DriveLoop, FleetMember, LiveRate, ProfileResolver, RateMeter, RouteConnectivity,
    SystemExeProbe, V2Seams, spawn_drive_loop,
};
use crate::handshake::KeeperdTipProbe;
use crate::notify_dispatch::{GuiNotifier, LogNotifier, NotifyDispatcher};
use crate::opencode_backend::ModelSelection;
use crate::opencode_backend::{OpencodeBackend, OpencodeLaunch};
use crate::opencode_ledger::OpencodeDb;
use crate::opencode_preapproval::OpencodePreApproval;
use crate::preapproval::{PreApproval, agent_paths};
use crate::queue_source::{KeeperdQueueSource, KeeperdRepoProbe};
use crate::supervisor::{AgentSpec, Supervisor};
use crate::usage_file::UsageCapture;
use crate::v2_source::V2Source;
use softfig_ipc::model_choice::{
    Backend as IpcBackend, CLAUDE_EFFORTS, ModelSpec, parse_model_spec,
};

/// The `claude` binary the backend shells when the config omits `claude_bin`.
pub const DEFAULT_CLAUDE_BIN: &str = "claude";

/// The `opencode` binary an opencode member shells when the config omits
/// `opencode_bin` (slice 005). Resolved on PATH, like `claude`.
pub const DEFAULT_OPENCODE_BIN: &str = "opencode";

/// The generic per-agent turn kick when the config omits `prompt`. The
/// SessionStart hook in each agent's `--settings` injects the protocol + baton;
/// this is the bare "go" the backend passes as `claude -p <prompt>`.
pub const DEFAULT_PROMPT: &str = "Begin this growlight iteration. The operating protocol and your current baton have been injected above — boot per protocol step 1, execute NEXT ACTION as one coherent chunk, then hand off by rewriting the baton.";

/// The `backend` value naming the claude backend — also the default when the key
/// is omitted, so an unchanged `config/growlight.toml` keeps running as it did.
const BACKEND_CLAUDE: &str = "claude";
/// The `backend` value naming the opencode backend.
const BACKEND_OPENCODE: &str = "opencode";

/// Which agent backend a member runs on, as the operator declared it:
/// `backend = "claude" | "opencode"` on a `[[fleet]]` entry
/// (opencode-fleet-backend slice 005). Without this the backend slice 004 built is
/// unreachable code.
///
/// The opencode variant carries the member's [`ModelSelection`], which reaches
/// opencode as argv `--model`. The opencode-fleet-backend milestone originally
/// pinned it in the generated config instead ("one source beats two"); opencode
/// 2.x `run` ignores the agent block's model, so opencode-v2-repin slice 002 moved
/// it to argv, the only path that fails closed on a bad id.
///
/// This is the first minimal seed of the spec-agents §3 **agent profile**
/// (`backend` + `model` + `variant` on a member). The full
/// `(backend, provider, model, credential-ref, trust_level, caps)` profile with its
/// own registry belongs to phases 1/3 — deliberately NOT invented here, with the
/// field names left compatible with that shape.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MemberBackend {
    /// `claude -p` with the member's roster defaults (claude-model-select slice
    /// 003): `model` is the `--model` value to pass per-spawn (via the shared
    /// `claude:<alias|id>[1m]` grammar in [`parse_model_spec`]), `effort` is the
    /// `--effort` value out of claude's closed set
    /// ([`CLAUDE_EFFORTS`](softfig_ipc::model_choice::CLAUDE_EFFORTS)). Both
    /// default to `None` — the harness's own default — so an unchanged
    /// `config/growlight.toml` keeps spawning claude byte-identically to before.
    Claude {
        /// The `--model` value for this member's spawn, or `None` for the
        /// harness default. Carried verbatim onto argv (incl. any `[1m]` suffix).
        model: Option<String>,
        /// The `--effort` value for this member's spawn, or `None` for the
        /// harness default. One of
        /// [`CLAUDE_EFFORTS`](softfig_ipc::model_choice::CLAUDE_EFFORTS).
        effort: Option<String>,
    },
    /// `opencode run` on the given model/variant. The model is required: an
    /// opencode member with none is refused at parse (see
    /// [`FleetMemberDoc::validate`]), never left to opencode's own default.
    Opencode(ModelSelection),
}

impl MemberBackend {
    /// The [`softfig_ipc::model_choice::Backend`] this member runs on — the
    /// §6.4 backend-match input v2 scheduling (slice 006) needs to build the
    /// per-member [`crate::scheduler_v2::Member`].
    pub fn ipc_backend(&self) -> softfig_ipc::model_choice::Backend {
        match self {
            MemberBackend::Claude { .. } => softfig_ipc::model_choice::Backend::Claude,
            MemberBackend::Opencode(_) => softfig_ipc::model_choice::Backend::Opencode,
        }
    }

    /// The roster's `model` — the opencode member's default for undeclared work
    /// (§6.4); on a claude member the per-member `--model` override, or `None`
    /// for the harness default.
    pub fn roster_model(&self) -> Option<&str> {
        match self {
            MemberBackend::Claude { model, .. } => model.as_deref(),
            MemberBackend::Opencode(sel) => Some(&sel.model),
        }
    }

    /// The roster's `variant` — on opencode the free-form variant name; on
    /// claude the `--effort` out of the closed set.
    pub fn roster_variant(&self) -> Option<&str> {
        match self {
            MemberBackend::Claude { effort, .. } => effort.as_deref(),
            MemberBackend::Opencode(sel) => sel.variant.as_deref(),
        }
    }
}

/// One configured fleet member, **validated** — what [`FleetConfig`] carries and
/// [`assemble_fleet`] builds from. The human declares the agent's id, an optional
/// pinned queue, and (slice 005) which backend it runs on; growlightd OWNS the
/// per-agent pre-approval paths — it GENERATES them into the runtime namespace
/// `$XDG_CONFIG_HOME/softfig/growlight/agents/<id>/` (slice 004, fail-closed)
/// rather than letting the config name arbitrary paths (which could point at the
/// harness-sensitive `~/.claude`). The `AgentSpec` paths are derived from `agent`
/// at assembly via [`agent_paths`], not configured.
///
/// Deliberately NOT `Deserialize`: TOML parses into [`FleetMemberDoc`] and only
/// [`FleetMemberDoc::validate`] produces this type, so a value carrying an
/// unchecked backend cannot exist.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FleetMemberConfig {
    /// The agent's bus address / work-stream id (the `@`-stripped name).
    pub agent: String,
    /// The queue this member is pinned to, or `None` for a fallback-only member.
    pub pin: Option<String>,
    /// The backend this member runs on. [`MemberBackend::Claude`] when the key is
    /// omitted; an unknown value never reaches here — it is refused at parse.
    pub backend: MemberBackend,
    /// The pool of claude-login profile slot names this member rotates across,
    /// or `None` to follow the store's `active` slot at each spawn (`home`, and
    /// so exactly the pre-switcher spawn, until the human migrates). Each name
    /// is a `CLAUDE_CONFIG_DIR` in the slot store, or the reserved `home`;
    /// shape is validated at parse via [`softfig_ipc::validate_slot_name`],
    /// presence separately by [`FleetConfig::missing_profile_pool_slots`] (the
    /// parser stays pure). An empty vec is rejected at parse (never defaults).
    ///
    /// Claude-only: a slot is a Claude Code config dir — an opencode member
    /// reads no `~/.claude` state. Refused at parse on an opencode member rather
    /// than silently ignored.
    ///
    /// **Deploy order:** a binary that predates the key refuses the whole
    /// document (`deny_unknown_fields`) and turns the fleet off, so install the
    /// binary first and add `profile_pool` to the config second.
    pub profile_pool: Option<Vec<String>>,
}

/// The raw `[[fleet]]` table as TOML spells it, BEFORE validation.
///
/// `deny_unknown_fields` because the silent-typo case is precisely what this slice
/// exists to prevent: `backends = "opencode"` (or a misspelled `varient`) would
/// otherwise be dropped on the floor and the member would quietly spawn `claude
/// -p`, burning the Anthropic pool the operator believed they had moved it off. An
/// unknown key is an `Err`, which the loader turns into a disabled fleet — loud and
/// fail-closed, the same treatment a bad agent id gets.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct FleetMemberDoc {
    /// The agent's bus address / work-stream id.
    agent: String,
    /// The queue this member is pinned to.
    #[serde(default)]
    pin: Option<String>,
    /// `claude` (default) | `opencode`. Anything else is refused, never defaulted.
    #[serde(default)]
    backend: Option<String>,
    /// The opencode model id (`provider/model`) — opencode-only.
    #[serde(default)]
    model: Option<String>,
    /// The model's variant — opencode-only.
    #[serde(default)]
    variant: Option<String>,
    /// Claude-login profile slot pool (claude-only, slice 003 of
    /// `claude-login-switcher`). Absent = today's behavior. Shape (slot-name
    /// charset + non-empty vec) is enforced in [`FleetMemberDoc::validate`];
    /// slot presence on disk is a separate check (parser stays pure).
    #[serde(default)]
    profile_pool: Option<Vec<String>>,
}

impl FleetMemberDoc {
    /// Validate this raw entry into a [`FleetMemberConfig`], or explain to the
    /// operator what is wrong with it. Both failure modes are the SAME hazard seen
    /// from two sides — a member running on a backend the operator did not choose —
    /// so neither is silently repaired.
    fn validate(self) -> Result<FleetMemberConfig, String> {
        let agent = self.agent;
        let backend = match self.backend.as_deref() {
            None | Some(BACKEND_CLAUDE) => {
                // claude-model-select slice 003: a claude member may now set
                // `model = "claude:<alias|id>[1m]"` + `variant = "<effort>"` to
                // pin `--model`/`--effort` per spawn (§6.4 grammar). A bare
                // `model = "<id>"` (no `claude:` prefix) stays refused — it
                // reads as a DeepSeek-shaped assignment and could lead the
                // operator to believe they moved the member off the Anthropic
                // pool. The shared parser channels the refusal back to the
                // grammar.
                claude_selection(&agent, self.model, self.variant)?
            }
            Some(BACKEND_OPENCODE) => {
                if self.profile_pool.is_some() {
                    // Claude-login profiles are the Anthropic OAuth bundle under
                    // `~/.claude`; an opencode member reads none of that state, so
                    // the key either does nothing (hazardous) or means the operator
                    // meant backend = "claude". Refuse rather than drop it.
                    return Err(format!(
                        "fleet member {agent:?} sets profile_pool but runs on the \
                         {BACKEND_OPENCODE} backend — profile_pool is {BACKEND_CLAUDE}-only"
                    ));
                }
                MemberBackend::Opencode(opencode_selection(&agent, self.model, self.variant)?)
            }
            Some(other) => {
                return Err(format!(
                    "fleet member {agent:?} declares unknown backend {other:?} — expected \
                     {BACKEND_CLAUDE:?} or {BACKEND_OPENCODE:?}. Refused rather than defaulted: \
                     a member the operator believes is on {BACKEND_OPENCODE} must never quietly \
                     spawn claude and burn the Anthropic pool"
                ));
            }
        };
        let profile_pool = validate_profile_pool_shape(&agent, self.profile_pool)?;
        Ok(FleetMemberConfig {
            agent,
            pin: self.pin,
            backend,
            profile_pool,
        })
    }
}

/// Shape-check a `profile_pool` without touching the filesystem. `Ok(None)`
/// ⇒ absent (today's behavior); `Ok(Some(_))` ⇒ a non-empty vec of
/// shape-valid slot names (presence on disk is a later check); an `Err`
/// explains to the operator what is wrong. The parser stays pure, so slice
/// 003's finish-check "unit tests cover: absent, pinned (one entry),
/// rotation (multi), unknown-slot error, empty-vec error" can run without
/// `$HOME`.
fn validate_profile_pool_shape(
    agent: &str,
    pool: Option<Vec<String>>,
) -> Result<Option<Vec<String>>, String> {
    let Some(pool) = pool else {
        return Ok(None);
    };
    if pool.is_empty() {
        return Err(format!(
            "fleet member {agent:?} declares profile_pool = [] — if you mean to opt out, drop \
             the key"
        ));
    }
    for slot in &pool {
        if let Err(e) = softfig_ipc::validate_slot_name(slot) {
            return Err(format!(
                "fleet member {agent:?} declares profile_pool slot {slot:?}: {e}"
            ));
        }
    }
    Ok(Some(pool))
}

/// Validate a claude member's `model` + `variant` into [`MemberBackend::Claude`],
/// or explain the refusal (claude-model-select slice 003).
///
/// Both keys are optional; omitting both yields the harness default, byte-identical
/// to the pre-slice-003 spawn. When set, `model` parses through the shared
/// [`parse_model_spec`] grammar — only a `claude:<alias|id>[1m]` spec is accepted.
/// A bare `<id>` or an opencode-shape `provider/model` is refused with a pointer
/// at the grammar: the error names the fix (`claude:<id>`) so an operator who
/// mis-wrote `model = "opus"` is channeled back to the one way to spell it.
/// `variant` falls into claude's closed effort set
/// ([`CLAUDE_EFFORTS`](softfig_ipc::model_choice::CLAUDE_EFFORTS)); its presence
/// is honored even when `model` is absent (effort pinned on the harness-default
/// model), mirroring the semi-auto picker.
fn claude_selection(
    agent: &str,
    model: Option<String>,
    variant: Option<String>,
) -> Result<MemberBackend, String> {
    // Resolve `model` through the shared grammar. A bare `<id>` without the
    // `claude:` prefix is channeled back to the grammar (either an opencode
    // `provider/model`, `reasoning`/`flash` alias, or a free `<token>` the
    // claude parser rejects — each refusal names what to write instead).
    let claude_model = match model {
        None => None,
        Some(spec) => match parse_model_spec(&spec) {
            Ok(ModelSpec::Fixed(choice)) if choice.backend == IpcBackend::Claude => {
                if choice.variant.is_some() {
                    // The TOML schema spells effort via `variant = "..."`,
                    // not an inline ` effort=` tail on the model string.
                    // Rejecting it keeps one source of truth per key.
                    return Err(format!(
                        "fleet member {agent:?} declares model {spec:?} with an inline \
                         `effort=` — write the effort as the sibling TOML key \
                         `variant = \"<effort>\"` instead"
                    ));
                }
                choice.model
            }
            Ok(ModelSpec::Fixed(choice)) if choice.backend == IpcBackend::Opencode => {
                return Err(format!(
                    "fleet member {agent:?} declares model {spec:?} but runs on the \
                     {BACKEND_CLAUDE} backend — opencode-shape ids are {BACKEND_OPENCODE}-only. \
                     Set backend = \"{BACKEND_OPENCODE}\" if that is what you meant, or \
                     write a claude model as `claude:<alias|id>` (e.g. \"claude:opus\")"
                ));
            }
            Ok(ModelSpec::Auto) | Ok(ModelSpec::Fixed(_)) => {
                return Err(format!(
                    "fleet member {agent:?} declares model {spec:?} — a claude member's \
                     model must be `claude:<alias|id>[1m]` (e.g. \"claude:opus\")"
                ));
            }
            Err(e) => {
                return Err(format!(
                    "fleet member {agent:?} declares model {spec:?} which does not parse: \
                     {e:#}. A claude member's model is `claude:<alias|id>[1m]` (e.g. \
                     \"claude:opus\" or \"claude:claude-opus-4-7\")"
                ));
            }
        },
    };
    let effort = match variant {
        None => None,
        Some(v) => {
            if !CLAUDE_EFFORTS.contains(&v.as_str()) {
                return Err(format!(
                    "fleet member {agent:?} declares variant {v:?} on the {BACKEND_CLAUDE} \
                     backend — expected one of {efforts:?} (claude's closed effort set)",
                    efforts = CLAUDE_EFFORTS
                ));
            }
            Some(v)
        }
    };
    Ok(MemberBackend::Claude {
        model: claude_model,
        effort,
    })
}

/// Validate an opencode member's `model` + `variant` into the [`ModelSelection`]
/// its argv carries, or explain the refusal.
///
/// A missing model is refused, not defaulted. opencode would otherwise pick its
/// own, and on 2.x that default is a provider the operator never chose
/// (opencode-v2-repin slice 001, L7: an unresolved model ran on
/// `opencode/exo-free` and sent the prompt there). The shape checks cover only
/// what would make the `--model provider/model#variant` value ambiguous. Whether
/// the id is real is opencode's call, and argv `--model` fails closed on a bad one.
fn opencode_selection(
    agent: &str,
    model: Option<String>,
    variant: Option<String>,
) -> Result<ModelSelection, String> {
    let token_ok = |s: &str| !s.is_empty() && !s.contains('#') && !s.contains(char::is_whitespace);
    let Some(model) = model else {
        return Err(format!(
            "fleet member {agent:?} runs on {BACKEND_OPENCODE} but declares no model. Set \
             model = \"provider/model\" (e.g. \"deepseek/deepseek-flash\"): without one, \
             opencode picks its own default provider, which the operator never chose"
        ));
    };
    let well_formed = token_ok(&model)
        && model
            .split_once('/')
            .is_some_and(|(provider, id)| !provider.is_empty() && !id.is_empty());
    if !well_formed {
        return Err(format!(
            "fleet member {agent:?} declares model {model:?}, expected \"provider/model\" with \
             no spaces and no '#' (put the variant in variant = \"…\")"
        ));
    }
    if let Some(v) = variant.as_deref().filter(|v| !token_ok(v)) {
        return Err(format!(
            "fleet member {agent:?} declares variant {v:?}, expected a non-empty name with no \
             spaces and no '#'"
        ));
    }
    Ok(ModelSelection { model, variant })
}

impl FleetMemberConfig {
    /// Build the runtime [`FleetMember`], deriving the `AgentSpec`'s pre-approval
    /// paths under `agents_dir/<id>/` (the same scheme [`PreApproval::generate`]
    /// writes, so the spec the backend shells and the generated files never drift).
    fn to_member(&self, agents_dir: &Path) -> FleetMember {
        let paths = agent_paths(agents_dir, &self.agent);
        let base = AgentSpec::new(&self.agent, paths.loop_settings, paths.mcp_config);
        // Review 048 M-D: lift a claude member's roster `--model`/`--effort`
        // onto the spec so the LEGACY queue mode's fresh-start AND re-roll
        // (`drive_loop.rs:2782`, `supervisor.rs:1365`) carry them to argv.
        // The v2 path replaces this with its resolved §6.4 choice via
        // `.with_model(c)` at `drive_loop.rs:2457`, so the lift is harmless for
        // v2 and corrective for legacy. Only lifted when the roster declares
        // either value — a plain `backend = "claude"` member stays byte-identical
        // to the pre-M-D None (`claude_argv` on `None/None` returns empty too,
        // but keeping `AgentSpec.model = None` preserves the fingerprint the
        // `parses_a_growlight_fleet_table_into_members` test asserts).
        let spec = match &self.backend {
            MemberBackend::Claude { model, effort } if model.is_some() || effort.is_some() => base
                .with_model(ipc::model_choice::ModelChoice::claude_on(
                    model.clone(),
                    effort.clone(),
                )),
            _ => base,
        };
        let member = match &self.pin {
            Some(pin) => FleetMember::pinned(spec, pin.clone()),
            None => FleetMember::unpinned(spec),
        };
        member.with_backend(self.backend.clone())
    }
}

/// Which queue model growlightd schedules from — the §11 switch
/// (`config/growlight.toml` `queue = "legacy" | "v2"`, default `legacy`).
///
/// The key parses as a serde snake_case enum, so an **unknown value is a TOML
/// parse error**: [`FleetConfig::from_growlight_toml`] returns `Err` and the
/// loader fails closed to a disabled fleet — that IS the arm-time refusal §11
/// requires. The `Doc` deliberately has no `deny_unknown_fields` (recorded as a
/// planning finding): an unknown VALUE is caught here, by the enum parse, so a
/// typo'd switch can never silently mean legacy.
///
/// Under `legacy` (the default) growlightd behaves exactly as today. Under
/// `v2` it schedules from the v2 files via the [`V2Source`](crate::v2_source)
/// — wired in slice 006, so this slice only parses and stores the mode; it
/// changes no scheduling. The v2 growlight verbs operate on the v2 files
/// whatever this says (§11). The dedicated migration session flips it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QueueMode {
    /// Today's backlog tables + named queues — unchanged behavior.
    #[default]
    Legacy,
    /// Schedule from the v2 files (`queue.toml` / `queue-archive.toml` /
    /// per-milestone `slices.toml`).
    V2,
}

impl QueueMode {
    /// The switch's value as `config/growlight.toml` spells it.
    pub fn label(self) -> &'static str {
        match self {
            QueueMode::Legacy => "legacy",
            QueueMode::V2 => "v2",
        }
    }
}

/// The parsed `config/growlight.toml` fleet config: the off-by-default `enabled`
/// gate, the shared-backend `bin`/`prompt`, and the configured `members`. The
/// keys are top-level (this is a dedicated file, not a table inside a shared one).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FleetConfig {
    /// `fleet_enabled` — off by default; the live-capability gate.
    pub enabled: bool,
    /// `claude_bin` — the `claude` binary a claude member shells.
    pub bin: String,
    /// `opencode_bin` — the `opencode` binary an opencode member shells (slice
    /// 005). Its own key rather than a reuse of `bin`: a mixed roster runs both,
    /// so one binary path cannot serve both backends.
    pub opencode_bin: String,
    /// `prompt` — the generic per-agent turn kick.
    pub prompt: String,
    /// `[[fleet]]` members, in config order. Raw `{agent, pin}` — the runtime
    /// `AgentSpec` paths are derived at [`assemble_fleet`] (they need the runtime
    /// `agents_dir`, not known at parse).
    pub members: Vec<FleetMemberConfig>,
    /// `[build_caps]` — the GENTLE per-agent build-resource throttle applied to
    /// each agent's transient scope (slice 002). A missing table ⇒
    /// [`BuildCaps::default`] (conservative for the 7.7 GB tablet). Threaded into
    /// the backend so [`crate::claude_backend::ClaudeBackend`] caps every spawn.
    pub build_caps: BuildCaps,
    /// `max_iterations` — the bounded-run debugging knob (task 040 — the growlightd
    /// counterpart of the retired `--auto --max-iterations`): after this many completed
    /// member work-chunks the fleet stops CLEANLY. `None` (the key omitted) = unbounded,
    /// the normal armed-fleet behaviour; `Some(1)` = single-shot. Threaded into the
    /// [`DriveLoop`] at [`assemble_fleet`]; a `0` is rejected at parse (fail-closed to a
    /// disabled fleet) since it would stop before any work runs.
    pub max_iterations: Option<u64>,
    /// `queue` — the §11 switch: which queue model growlightd schedules from.
    /// [`QueueMode::Legacy`] (the default, and every pre-v2 config's meaning)
    /// keeps today's behavior byte-identical; [`QueueMode::V2`] turns the v2
    /// source on (slice 006). Parsed and stored here; an unknown value never
    /// reaches this struct — it is refused at parse, fail-closed.
    pub queue: QueueMode,
    /// `roll_grace_secs` — how long a v2 member may linger after its handshake
    /// before growlightd terminates the session (§6.3 step 4: on exit or after
    /// the grace, whichever comes first). Absent ⇒ [`DEFAULT_ROLL_GRACE_SECS`].
    pub roll_grace_secs: u64,
    /// `[schedule]` — growlightd's clock (milestone `growlight-schedule`),
    /// validated against the members. `None` when the table is absent: no
    /// schedule gate. The drive loop evaluates it every tick.
    pub schedule: Option<crate::schedule::ScheduleConfig>,
    /// `[policy]` — the per-device overrides of the compiled
    /// [`Policy`](crate::config::Policy) (report 159), already range-checked at
    /// parse. `main` layers them onto the defaults at boot, under the
    /// `--max-concurrent-agents` flag.
    pub policy: crate::config::PolicyOverrides,
}

/// §6.3 step 4's default grace between a member's handshake and growlightd
/// terminating its session.
pub const DEFAULT_ROLL_GRACE_SECS: u64 = 20;

impl FleetConfig {
    /// The fail-closed default: gate off, no members, default bin/prompt.
    /// Returned whenever the config is absent or unreadable.
    pub fn disabled() -> Self {
        Self {
            enabled: false,
            bin: DEFAULT_CLAUDE_BIN.to_string(),
            opencode_bin: DEFAULT_OPENCODE_BIN.to_string(),
            prompt: DEFAULT_PROMPT.to_string(),
            members: Vec::new(),
            build_caps: BuildCaps::default(),
            max_iterations: None,
            queue: QueueMode::Legacy,
            roll_grace_secs: DEFAULT_ROLL_GRACE_SECS,
            schedule: None,
            policy: crate::config::PolicyOverrides::default(),
        }
    }

    /// Parse a `config/growlight.toml` document (top-level keys + `[[fleet]]`
    /// members). An empty document yields [`disabled`](Self::disabled) (every
    /// field defaults); an out-of-shape document is an `Err` the loader treats as
    /// fail-closed (a config problem can never *enable* the fleet).
    pub fn from_growlight_toml(s: &str) -> Result<Self, String> {
        #[derive(Deserialize)]
        struct Doc {
            #[serde(default)]
            fleet_enabled: bool,
            claude_bin: Option<String>,
            opencode_bin: Option<String>,
            prompt: Option<String>,
            #[serde(default)]
            fleet: Vec<FleetMemberDoc>,
            #[serde(default)]
            build_caps: BuildCaps,
            /// The bounded-run knob (task 040). Absent ⇒ `None` ⇒ unbounded.
            max_iterations: Option<u64>,
            /// The §11 queue switch. Absent ⇒ [`QueueMode::Legacy`]; an unknown
            /// value is a TOML parse error (fail-closed at the loader).
            #[serde(default)]
            queue: QueueMode,
            /// §6.3 step 4's grace. Absent ⇒ the default.
            roll_grace_secs: Option<u64>,
            /// `[schedule]`. Absent ⇒ `None`; an unknown key inside it is a
            /// TOML parse error (fail-closed at the loader).
            schedule: Option<crate::schedule::ScheduleDoc>,
            /// `[policy]` (report 159). Absent ⇒ every compiled default; an
            /// unknown key inside it is a TOML parse error (fail-closed).
            #[serde(default)]
            policy: crate::config::PolicyOverrides,
        }
        let doc: Doc =
            toml::from_str(s).map_err(|e| format!("parse {}: {e}", ipc::GROWLIGHT_CONFIG_FILE))?;
        // Refuse an out-of-range `[policy]` here, with the `set_policy` rails, so
        // the loader disables the fleet with the reason instead of booting on a
        // policy that admits nothing (a 0 cap) or never halts (a 0 % rail).
        doc.policy
            .apply(crate::config::Policy::default())
            .map_err(|e| format!("[policy] {e}"))?;
        // Reject-not-clamp at the config boundary (hardening slice 005): the agent id
        // becomes the systemd scope unit (`growlight-agent-<id>`) and the key into
        // every per-agent map, but it comes straight from the user-edited
        // `[[fleet]]` table. `scope_base_name` sanitizes non-slug chars MANY-TO-ONE
        // (`build.a`/`build-a`/`build/a` all collapse), and a duplicate `agent` shares
        // a name — silently colliding scopes (cross-talk on set-property/kill, the
        // second member fail-closed-never-spawns). Validate here so a valid config
        // never exercises that lossy path; fail-closed (load treats Err as disabled).
        validate_fleet_member_ids(&doc.fleet)?;
        // Reject-not-clamp at the config boundary (mirrors `validate_fleet_member_ids`):
        // `max_iterations = 0` would stop the fleet before any work runs — almost
        // certainly a typo for "unbounded" (omit the key) or single-shot (`1`). Fail
        // it loudly rather than silently arming a fleet that does nothing; the loader
        // treats the Err as a disabled fleet, so a config problem never *enables* one.
        if doc.max_iterations == Some(0) {
            return Err(
                "max_iterations must be >= 1 (single-shot is 1) — omit the key for an \
                 unbounded run; 0 would stop the fleet before any work runs"
                    .to_string(),
            );
        }
        // A `cpu_quota` systemd would refuse would fail every spawn; refuse it here
        // instead, so the loader disables the fleet with the reason.
        if let Some(quota) = &doc.build_caps.cpu_quota
            && !crate::config::is_valid_cpu_quota(quota)
        {
            return Err(format!(
                "[build_caps] cpu_quota {quota:?} is not a systemd CPUQuota value \
                 (want a positive percentage like \"50%\")"
            ));
        }
        // libtest refuses `RUST_TEST_THREADS=0`, so a 0 would fail every agent's
        // `cargo test`; refuse it at load like the CPUQuota above.
        if doc.build_caps.test_threads == Some(0) {
            return Err("[build_caps] test_threads must be >= 1 (libtest refuses 0)".to_string());
        }
        // Validate each member's backend declaration (slice 005) — an unknown
        // backend, or an opencode-only key on a claude member, is REPORTED AND
        // REFUSED here rather than defaulted, because both mistakes end the same
        // way: a member quietly running on a pool the operator did not choose. The
        // `?` propagates to the loader, which fails closed to a disabled fleet.
        let members = doc
            .fleet
            .into_iter()
            .map(FleetMemberDoc::validate)
            .collect::<Result<Vec<_>, _>>()?;
        // `[schedule]` validates against the members it may name (§3.1): an
        // out-of-range time, unknown day or member is refused, never widened.
        let schedule = doc
            .schedule
            .as_ref()
            .map(|s| crate::schedule::ScheduleConfig::from_doc(s, &members))
            .transpose()?;
        Ok(Self {
            enabled: doc.fleet_enabled,
            bin: doc
                .claude_bin
                .unwrap_or_else(|| DEFAULT_CLAUDE_BIN.to_string()),
            opencode_bin: doc
                .opencode_bin
                .unwrap_or_else(|| DEFAULT_OPENCODE_BIN.to_string()),
            prompt: doc.prompt.unwrap_or_else(|| DEFAULT_PROMPT.to_string()),
            members,
            build_caps: doc.build_caps,
            max_iterations: doc.max_iterations,
            queue: doc.queue,
            roll_grace_secs: doc.roll_grace_secs.unwrap_or(DEFAULT_ROLL_GRACE_SECS),
            schedule,
            policy: doc.policy,
        })
    }

    /// The members whose `profile_pool` names a slot with no directory in the
    /// slot `store`, each with the reason (its first missing slot). `home` is
    /// always present. `store` is `None` when no store can be named (no
    /// `$HOME`), which leaves every pooled member unplaceable.
    ///
    /// Deliberately separate from [`from_growlight_toml`] (which stays pure, no
    /// filesystem reads) so the parser's unit tests run without a store. Only
    /// the slot dirs are checked here; a slot's credential is checked at every
    /// spawn, which fails closed on its own.
    pub fn missing_profile_pool_slots(&self, store: Option<&Path>) -> Vec<(String, String)> {
        let mut missing = Vec::new();
        for m in &self.members {
            let Some(pool) = m.profile_pool.as_deref() else {
                continue;
            };
            let Some(store) = store else {
                missing.push((
                    m.agent.clone(),
                    "it declares profile_pool but no claude-login store can be named \
                     (is $HOME set?)"
                        .to_string(),
                ));
                continue;
            };
            let gone = pool.iter().find_map(|slot| {
                match claude_profiles::slot_dir(store, slot) {
                    Ok(SlotDir::Home) => None,
                    Ok(SlotDir::Store(dir))
                        if std::fs::symlink_metadata(&dir).is_ok_and(|md| md.is_dir()) =>
                    {
                        None
                    }
                    Ok(SlotDir::Store(dir)) => Some(format!(
                        "its profile_pool slot {slot:?} has no directory at {} — run \
                         `softfig claude-login add {slot}` (or migrate) first",
                        dir.display()
                    )),
                    // Shape is checked at parse, so this is unreachable short of
                    // a hand-built config.
                    Err(e) => Some(format!("its profile_pool slot {slot:?}: {e}")),
                }
            });
            if let Some(reason) = gone {
                missing.push((m.agent.clone(), reason));
            }
        }
        missing
    }

    /// The first `[schedule] reserve_weekly_pct` key that names no slot in the
    /// slot `store` (§3.1). `"*"` and `home` always exist; any other key must
    /// be a well-formed slot name with a directory in `store`. A typo is
    /// otherwise inert and never reaches `growlight status`, so the loader
    /// fails closed on it, like an unknown `members` entry. Separate from
    /// [`from_growlight_toml`] for the same reason as
    /// [`missing_profile_pool_slots`](Self::missing_profile_pool_slots): the
    /// parser reads no filesystem.
    pub fn unknown_reserve_slot(&self, store: Option<&Path>) -> Option<String> {
        let schedule = self.schedule.as_ref()?;
        schedule.reserve_weekly_pct.keys().find_map(|key| {
            if key == crate::schedule::RESERVE_DEFAULT_KEY {
                return None;
            }
            let Some(store) = store else {
                return (key != claude_profiles::HOME_SLOT).then(|| {
                    format!("reserve_weekly_pct names slot {key:?} but no claude-login store can be named (is $HOME set?)")
                });
            };
            match claude_profiles::slot_dir(store, key) {
                Ok(SlotDir::Home) => None,
                Ok(SlotDir::Store(dir))
                    if std::fs::symlink_metadata(&dir).is_ok_and(|md| md.is_dir()) =>
                {
                    None
                }
                Ok(SlotDir::Store(dir)) => Some(format!(
                    "reserve_weekly_pct names slot {key:?}, which has no directory at {}",
                    dir.display()
                )),
                Err(e) => Some(format!("reserve_weekly_pct slot {key:?}: {e}")),
            }
        })
    }

    /// Drop the members [`Self::missing_profile_pool_slots`] names, returning one
    /// journal line per dropped member. Every other member, pooled or not,
    /// stays armed (review 047 nit: one missing slot used to turn the whole
    /// fleet off).
    pub fn disable_members_with_missing_slots(&mut self, store: Option<&Path>) -> Vec<String> {
        let missing = self.missing_profile_pool_slots(store);
        self.members
            .retain(|m| !missing.iter().any(|(agent, _)| agent == &m.agent));
        missing
            .into_iter()
            .map(|(agent, reason)| format!("fleet member {agent:?} disabled: {reason}"))
            .collect()
    }
}

/// Reject a `[[fleet]]` roster whose agent ids aren't canonical slugs or aren't
/// unique (hardening slice 005, `scope-name-collision-from-sanitize`). A valid id
/// is non-empty and `[a-z0-9-]` only — the same charset the scope unit name is
/// built from, so it survives `scope_base_name` UNCHANGED (no lossy many-to-one
/// `-` mapping). Duplicates are rejected because two members would share a scope
/// unit AND a per-agent map key. Fail-closed: any violation is an `Err` the loader
/// turns into a disabled fleet.
fn validate_fleet_member_ids(members: &[FleetMemberDoc]) -> Result<(), String> {
    let mut seen = std::collections::BTreeSet::new();
    for m in members {
        let id = &m.agent;
        let is_slug = !id.is_empty()
            && id
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
        if !is_slug {
            return Err(format!(
                "fleet agent id {id:?} is not a valid slug — use lowercase letters, \
                 digits, and '-' only (non-empty)"
            ));
        }
        if !seen.insert(id) {
            return Err(format!(
                "duplicate fleet agent id {id:?} — each [[fleet]] member needs a unique id"
            ));
        }
    }
    Ok(())
}

/// Load the fleet config from the in-garden `config/growlight.toml`, read
/// *through the FUSE mount* (the same client-side plain read growlightd uses for
/// `protocol.md`/the backlog — never the FUSE-shadowed `.softfig/` pointer that
/// caused the mount-shadow bug). Fail-closed: an absent file, an unreadable one,
/// or a malformed document all yield [`FleetConfig::disabled`] (with a stderr
/// warning for the malformed case), so a config problem can never *enable* the
/// fleet.
pub fn load_fleet_config(garden_root: &Path) -> FleetConfig {
    let path = garden_root
        .join(ipc::GARDEN_CONFIG_DIR)
        .join(ipc::GROWLIGHT_CONFIG_FILE);
    let raw = match std::fs::read_to_string(&path) {
        Ok(raw) => raw,
        Err(_) => return FleetConfig::disabled(), // absent/unreadable ⇒ no fleet
    };
    let mut cfg = match FleetConfig::from_growlight_toml(&raw) {
        Ok(cfg) => cfg,
        Err(e) => {
            eprintln!(
                "softfig-growlightd: ignoring malformed fleet config at {} ({e}); fleet stays OFF",
                path.display()
            );
            return FleetConfig::disabled();
        }
    };
    if let Some(refusal) = v2_protocol_refusal(&cfg, garden_root) {
        eprintln!("softfig-growlightd: {refusal} ({})", path.display());
        return FleetConfig::disabled();
    }
    // Slot presence (claude-login-switcher slices 003, 007): a member whose
    // profile_pool names a slot with no directory could never spawn, so it is
    // left out of the roster at load, by name. The rest of the fleet arms.
    // Byte-identical to today when no member declares a pool.
    let store = claude_profiles::store_root_from_env();
    if let Some(why) = cfg.unknown_reserve_slot(store.as_deref()) {
        eprintln!(
            "softfig-growlightd: ignoring fleet config at {} ([schedule] {why}); fleet stays OFF",
            path.display()
        );
        return FleetConfig::disabled();
    }
    for line in cfg.disable_members_with_missing_slots(store.as_deref()) {
        eprintln!("softfig-growlightd: {line} ({})", path.display());
    }
    cfg
}

/// Why an armed `queue = "v2"` fleet must not start: its members boot from
/// `protocol-fleet-v2.md`, and without that file they would run with no operating
/// contract. Names the file. `None` when nothing is armed, under `legacy`, or when
/// the file is there.
fn v2_protocol_refusal(cfg: &FleetConfig, garden_root: &Path) -> Option<String> {
    if !cfg.enabled || cfg.queue != QueueMode::V2 {
        return None;
    }
    let protocol = fleet_protocol(garden_root, cfg.queue);
    (!protocol.is_file()).then(|| {
        format!(
            "queue = \"v2\" needs {}, which is missing; fleet stays OFF",
            protocol.display()
        )
    })
}

/// Assemble the live [`DriveLoop`] — **iff `fleet.enabled`**. Gate off ⇒ `None`
/// having constructed nothing (no backend, no supervisor, no dispatcher). Gate on
/// ⇒ each member's configured backend built by [`build_member_backends`] behind one
/// shared `Arc<BackendRouter>`, which is placed behind the
/// [`AgentHealthSource`](crate::drive_loop::AgentHealthSource),
/// [`AgentStderrSource`](crate::drive_loop::AgentStderrSource),
/// [`BudgetSampleSource`](crate::drive_loop::BudgetSampleSource) and
/// [`RateSource`](crate::drive_loop::RateSource) seams *and* given to the
/// [`Supervisor`] as its backend — all clones of the one Arc, as the
/// [`DriveLoop::new`] contract requires. Production notifiers (the GUI hub +
/// stderr audit log) are registered on the owned dispatcher.
///
/// Split out from [`spawn_fleet`] so the gate + assembly are unit-testable
/// without spawning the 1s-cadence thread. `keeperd_socket` backs the live
/// [`KeeperdQueueSource`] (slice 002): each tick pulls the per-queue managed
/// regions from keeperd, fail-closed (a read error idles, never a scheduling
/// failure), so a gated-on loop with keeperd unreachable simply schedules
/// nothing rather than shelling a real `claude`.
pub fn assemble_fleet(
    daemon: &Daemon,
    fleet: &FleetConfig,
    keeperd_socket: &Path,
) -> Option<DriveLoop> {
    if !fleet.enabled {
        return None;
    }
    let hub = daemon.hub.clone();

    // The §15 fail-closed pre-approval context (slice 004): growlightd generates
    // each agent's loop.json/mcp.json into the runtime namespace
    // `$XDG_CONFIG_HOME/softfig/growlight/agents/<id>/` at spawn (never under
    // ~/.claude), anchored to THIS garden's protocol + deny rules. The same
    // `agents_dir` derives the AgentSpec paths the backend shells, so the spec and
    // the generated files can't drift.
    let garden_root = daemon.garden_root();
    let agents_dir = runtime_agents_dir();
    // The garden's directory name — a cosmetic `loop:` tag in the seed baton,
    // matching the single-agent baton's frontmatter.
    let garden_name = garden_tag(&garden_root);

    // One per-member baton store over the SAME runtime `agents/` namespace the
    // pre-approval generators write each agent's config into (and the boot hook
    // cats `baton.md` from). It is BOTH the seeder (the fresh-start baton write, so
    // a member boots with its baton, not `(no baton yet)`) AND the
    // `BatonStatusSource` slice 001 reads on exit — one store cloned into both
    // boxes, so the file the seeder writes and the file the reader parses can never
    // drift. `FsBatonStore` is a cheap `Clone` (two paths + a name), so no `Arc`.
    let baton_store = FsBatonStore::new(agents_dir.clone(), garden_name.clone());

    // Each member's own backend, behind ONE router (slice 005). The `DriveLoop::new`
    // contract is unchanged — it still receives a single backend-shaped thing cloned
    // into every seam — but that thing now dispatches per agent id, so health,
    // stderr, budget and spawn all reach the SAME backend for a given member. The
    // shared registries stay fleet-wide inside `build_member_backends`, or the
    // daemon's kill / `set_resources` paths would stop reaching some members.
    // Shared rate-limit hold map (claude-login-pool-wiring slice 003 M-C): a
    // single `Arc<Mutex<RateLimitHolds>>` the DriveLoop extends and the claude
    // backend's `pick_pool_slot` pre-filter reads. Both sides share one view, so
    // a stdout-only 429 (no on-disk `rate_limit_event`) immediately deprioritises
    // the held slot in the next pick — not just once `member_fully_held` short-
    // circuits the whole member.
    let rate_limit_holds = Arc::new(Mutex::new(crate::rate_limit_holds::RateLimitHolds::new()));
    // The reserve-held slot set (growlight-schedule slice 004): the DriveLoop
    // rewrites it from each tick's schedule verdict and the same pool-slot
    // picker skips its slots, so the weekly reserve and the pick agree.
    let reserve_held: Arc<Mutex<std::collections::BTreeSet<String>>> = Arc::default();
    let router = Arc::new(build_member_backends(
        daemon,
        fleet,
        &agents_dir,
        &garden_root,
        Arc::clone(&rate_limit_holds),
        Arc::clone(&reserve_held),
    ));
    // Let `status` see the SAME router (slice 006). Registered here rather than in
    // `main` so the observation seam cannot be forgotten or built twice: the view
    // the operator reads is literally the table the loop routes through.
    daemon.set_backend_router(Arc::clone(&router));
    let members: Vec<FleetMember> = fleet
        .members
        .iter()
        .map(|m| m.to_member(&agents_dir))
        .collect();
    // `router.clone()`, not `Arc::clone(&router)`: the latter would infer its own
    // type parameter from the annotation and try to clone an `Arc<dyn RateMeter>`
    // that does not exist yet. Method syntax clones the concrete Arc and unsizes it
    // here, once, instead of in argument position.
    let rate_meter: Arc<dyn RateMeter> = router.clone();
    let governor = AdmissionGovernor::new(daemon.policy());
    let supervisor = Supervisor::new(Box::new(Arc::clone(&router)), governor);

    let mut dispatcher = NotifyDispatcher::new();
    dispatcher.register(Box::new(GuiNotifier::new(hub)));
    dispatcher.register(Box::new(LogNotifier::stderr()));

    // Per-member admission-profile resolver (claude-login-switcher slice 009
    // step 1 — makes slice 008's per-member rate holds observable at runtime).
    // Built from the SAME fleet config + agents_dir + store that
    // `claude_profile_context` reads, so the admission view and the spawn
    // view cannot route an agent to different slots. Without this call the
    // loop runs under `AssumeHomeProfile` — every agent on the `home` key,
    // byte-identical to the pre-slice-008 single global hold — which is why
    // the merged iteration-4 crate landing was functionally dark in prod.
    let profile_resolver = FleetProfileResolver::from_fleet(fleet);

    Some(
        DriveLoop::new(
            daemon.clone(),
            supervisor,
            Box::new(Arc::clone(&router)), // health  — the member's own backend (slice 001; routed by slice 005)
            Box::new(Arc::clone(&router)), // stderr — live in-memory ring (crash-diagnostics slice 001)
            Box::new(Arc::clone(&router)), // stream_errs — latched in-band stdout error (task 070; routed by slice 005)
            Box::new(baton_store.clone()), // baton  — live per-member read-back (fleet-loop-spin slice 002)
            Box::new(baton_store), // seeder — fresh-start baton seed (fleet-loop-spin slice 002)
            Box::new(KeeperdQueueSource::new(keeperd_socket.to_path_buf())), // queues — live (slice 002)
            Box::new(KeeperdPartClaimer::new(keeperd_socket.to_path_buf())), // claimer — live (slice 003)
            Box::new(KeeperdItemParker::new(keeperd_socket.to_path_buf())), // parker — live item-park (fleet-member-model slice 003)
            Box::new(Arc::clone(&router)), // samples — live budget cell, claude-only by construction (drive-loop 003)
            Box::new(LiveRate::new(rate_meter, daemon.rate_limits())), // rate — live TPM/RPM meter summed over every backend (slice 006)
            Box::new(RouteConnectivity), // connectivity — live kernel routing-table probe (network-failsafe slice 001)
            Box::new(SystemExeProbe::capture()), // exe_probe — re-stat growlightd's own launch binary (stale-binary guard, task 039)
            dispatcher,
            members,
        )
        // Bounded-run knob (task 040): honor `config/growlight.toml`'s `max_iterations`
        // (`None` = unbounded, the default). Read once here at arm time — a bounded run's
        // bound must not move mid-run.
        .with_max_iterations(fleet.max_iterations)
        // Repo progress (task 069): the spin guard reads each part's repo through the
        // same keeperd docs the queue source pulls.
        .with_repo_probe(Box::new(KeeperdRepoProbe::new(
            keeperd_socket.to_path_buf(),
        )))
        // Per-member admission profiles (slice 009): see the construction above.
        .with_profile_resolver(Box::new(profile_resolver))
        // On-disk per-slot rate-limit holds (claude-login-pool-wiring slice 002
        // M-B part 1): the drive loop seeds the hold map from
        // `usage.by-profile/<slot>.json` on its first tick and re-scans every N
        // ticks, so a daemon restart with an exhausted account picks the hold up
        // instead of spinning the picker's `PickResult::Stall` on every tick.
        .with_usage_by_profile_dir(Some(runtime_growlight_dir().join(BY_PROFILE_SUBDIR)))
        // Shared rate-limit hold map (claude-login-pool-wiring slice 003 M-C): the
        // DriveLoop extends through the SAME `Arc<Mutex<RateLimitHolds>>` the
        // claude backend's pool-slot picker reads. Without this call the DriveLoop
        // keeps its own owned map (the pre-slice-003 posture) and the backend's
        // pre-filter degrades to credential-only.
        .with_rate_limit_holds(rate_limit_holds)
        .with_reserve_view(reserve_held),
    )
    .map(|drive| {
        // The queue-v2 scheduling seams (queue-v2-scheduling slice 006): installed
        // whatever the mode — the tick consults them ONLY when `queue = "v2"`, so a
        // legacy fleet carries them inert. Built over the SAME runtime `agents/`
        // store (the member writer is the §3.6 copy target the SessionStart hook
        // reads) and the SAME keeperd socket the legacy claimer rides.
        let baton_writer = FsBatonStore::new(agents_dir.clone(), garden_name.clone());
        drive.with_v2(V2Seams {
            // Reuse the last load while keeperd's tip stands still (report 185:
            // re-reading the whole backlog every second pegged keeperd's FUSE
            // thread on an idle garden).
            source: Box::new(
                V2Source::new(garden_root.clone())
                    .with_tip_probe(Box::new(KeeperdTipProbe::new(keeperd_socket.to_path_buf()))),
            ),
            entries: FsEntryBatonStore::new(runtime_entries_dir(), garden_name),
            member_writer: Box::new(baton_writer),
            claimer: Box::new(KeeperdV2Claimer::new(keeperd_socket.to_path_buf())),
            parker: Box::new(KeeperdV2ItemParker::new(keeperd_socket.to_path_buf())),
            restacker: Box::new(KeeperdV2RestackEnqueuer::new(keeperd_socket.to_path_buf())),
            re_recorder: Box::new(KeeperdV2BaseReRecorder::new(keeperd_socket.to_path_buf())),
        })
    })
}

/// The garden's directory name — the cosmetic `loop:` tag seeded batons carry,
/// matching the single-agent baton's frontmatter. Shared by the fleet assembly
/// and the handshake's entry-baton store (`main`), so the two never tag apart.
pub fn garden_tag(garden_root: &Path) -> String {
    garden_root
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| PILLAR.to_string())
}

/// Build each member's configured backend and route the roster to it (slice 005).
///
/// Three properties this function exists to hold:
///
/// 1. **One claude backend, shared.** Every claude member routes to the SAME
///    `Arc<ClaudeBackend>` — its per-agent cells already keep members apart, and
///    sharing keeps the claude path byte-identical to the pre-slice-005 assembly.
///    It is built lazily, so an all-opencode roster constructs none at all.
/// 2. **One opencode backend per member.** The model and variant a member runs on
///    live in that backend's [`OpencodeLaunch`], so two members on different models
///    are genuinely two backends. (Two members on the same model get two backends
///    too — cheap, and it keeps "a member's backend" a 1:1 fact rather than a
///    cache-key question.)
/// 3. **The registries stay fleet-wide.** `build_caps`, `live_scopes` and
///    `kill_handles` are the DAEMON's cells, cloned by `Arc` into every backend. If
///    a backend got its own, `set_resources` would adjust a throttle nobody reads
///    and `force_stop --hard-kill` would fail to find half the fleet.
fn build_member_backends(
    daemon: &Daemon,
    fleet: &FleetConfig,
    agents_dir: &Path,
    garden_root: &Path,
    rate_limit_holds: Arc<Mutex<crate::rate_limit_holds::RateLimitHolds>>,
    reserve_held: Arc<Mutex<std::collections::BTreeSet<String>>>,
) -> BackendRouter {
    let mut router = BackendRouter::new();
    let mut claude: Option<Arc<ClaudeBackend>> = None;
    for member in &fleet.members {
        let handle = match &member.backend {
            MemberBackend::Claude { .. } => {
                BackendHandle::Claude(Arc::clone(claude.get_or_insert_with(|| {
                    Arc::new(build_claude_backend(
                        daemon,
                        fleet,
                        agents_dir,
                        garden_root,
                        Arc::clone(&rate_limit_holds),
                        Arc::clone(&reserve_held),
                    ))
                })))
            }
            MemberBackend::Opencode(model) => BackendHandle::Opencode(Arc::new(
                build_opencode_backend(daemon, fleet, agents_dir, garden_root, model),
            )),
        };
        router.insert(member.agent.clone(), handle);
    }
    router
}

/// The fleet's single `claude -p` backend — the pre-slice-005 construction,
/// unchanged: the §15 fail-closed [`PreApproval`] over the runtime `agents/`
/// namespace (never under `~/.claude`), anchored to THIS garden's FLEET protocol
/// (growlightd only ever spawns fleet members, so never the single-agent
/// self-pull `protocol.md`), plus the three daemon-shared registries.
fn build_claude_backend(
    daemon: &Daemon,
    fleet: &FleetConfig,
    agents_dir: &Path,
    garden_root: &Path,
    rate_limit_holds: Arc<Mutex<crate::rate_limit_holds::RateLimitHolds>>,
    reserve_held: Arc<Mutex<std::collections::BTreeSet<String>>>,
) -> ClaudeBackend {
    ClaudeBackend::new(
        fleet.bin.clone(),
        fleet.prompt.clone(),
        daemon.hub.clone(),
        PreApproval::new(
            agents_dir.to_path_buf(),
            fleet_protocol(garden_root, fleet.queue),
            garden_root.to_path_buf(),
            softfig_mcp_path(),
            claude_dir(),
        ),
        // The GENTLE per-agent build throttle (peer-isolation slice 002): every
        // spawn's scope is capped to slow — never kill — a building agent. Shared by
        // Arc with the daemon so `set_resources` adjusts the next-spawn throttle
        // live; the daemon's cell was seeded from `fleet.build_caps` at
        // `set_fleet_config`, so the backend reads the configured value (and any
        // subsequent live change) off this same cell.
        Arc::clone(&daemon.build_caps),
        // The live agent→running-scope registry (peer-isolation hardening slice
        // 002): each spawn records its generation-suffixed `.scope` unit here so
        // `set_resources` pushes onto the actually-running scopes.
        Arc::clone(&daemon.live_scopes),
        // The live agent→kill-handle registry (audit slice 005): each spawn records
        // its kill handle here so `force_stop --hard-kill` / `request_restart` reach
        // the running agent.
        Arc::clone(&daemon.kill_handles),
    )
    // The headless budget capture (task 048): every claude member's
    // `rate_limit_event` reading is teed to the runtime `usage.json`, the file the
    // loop protocol's §2b boot check and the human read. A headless `claude -p` has
    // no statusline — the file's only other writer — so without this the fleet runs
    // for days on a reading from the human's last interactive session
    // (`incident-20260720-m5f-double-park`). Claude-only by construction: the
    // capture describes the Anthropic pool, and opencode members contribute no
    // reserve (the milestone's locked no-synthetic-budget decision).
    .with_usage_capture(Arc::new({
        // Slice 009 S8: the shared `usage.json` holds the human's `active`
        // slot's readings only, never a mix. The gate rides `read_active` of
        // the slot store at write time (so a `softfig claude-login use` moves
        // which readings fill the file the same way it moves the next spawn).
        // Without a store (no `$HOME`, pre-migration) a plain capture is
        // installed: there is no `active` to compare against, so every reading
        // writes — byte-identical to pre-slice-009.
        let path = runtime_growlight_dir().join(USAGE_FILE);
        match claude_profiles::store_root_from_env() {
            Some(store) => UsageCapture::new_shared_with_active_gate(path, store),
            None => UsageCapture::new(path),
        }
    }))
    // The claude-login slot machinery (claude-login-switcher slices 003, 007):
    // the slot store plus the per-member pools from the roster. An unpooled
    // member follows the store's `active` slot at each spawn, which is `home`
    // — no env, byte-identical to pre-switcher — until the human migrates.
    .with_profiles(claude_profile_context(fleet, agents_dir))
    // Shared rate-limit hold map (claude-login-pool-wiring slice 003 M-C): the
    // pool-slot picker's pre-filter reads the SAME map the drive loop extends
    // (built once in `assemble_fleet` and cloned here), so a stdout-only 429
    // (no on-disk `rate_limit_event`) deprioritises its slot immediately.
    .with_holds_view(rate_limit_holds)
    // The weekly reserve (growlight-schedule slice 004): the same set the
    // DriveLoop rewrites from each tick's schedule verdict.
    .with_reserve_view(reserve_held)
    // Token telemetry (token-telemetry-p1 slice 004): one row per API request
    // into the daemon's recorder; the default sink when `main` installed none.
    .with_telemetry(daemon.telemetry())
    // Launch-time guard verification (review 064 D3): a tampered or absent depth
    // guard refuses to spawn the member, never runs it unguarded.
    .with_guard(guard_check_for(garden_root))
}

/// Collect the claude members' `profile_pool` roster into a
/// [`crate::claude_backend::ProfileContext`] the backend installs for the whole
/// fleet. Only claude members contribute (opencode members have no `~/.claude`
/// state; parse refuses `profile_pool` on them, so the match is exhaustive by
/// construction).
fn claude_profile_context(
    fleet: &FleetConfig,
    agents_dir: &Path,
) -> crate::claude_backend::ProfileContext {
    let mut pools = std::collections::BTreeMap::new();
    for m in &fleet.members {
        if let MemberBackend::Claude { .. } = m.backend
            && let Some(pool) = m.profile_pool.clone()
        {
            pools.insert(m.agent.clone(), pool);
        }
    }
    crate::claude_backend::ProfileContext {
        agents_dir: agents_dir.to_path_buf(),
        store: claude_profiles::store_root_from_env(),
        pools,
        // Per-profile tees land under
        // `$XDG_CONFIG_HOME/softfig/growlight/usage.by-profile/` (slice 004),
        // a sibling of the shared `usage.json` the task-048 tee writes. Both
        // files ride ONE grant root (the runtime pillar), so a member's
        // permission floor already covers them.
        by_profile_dir: Some(runtime_growlight_dir().join(BY_PROFILE_SUBDIR)),
    }
}

/// How the live [`FleetProfileResolver`] derives one agent's admission profile
/// set at tick time. Fixed at assembly from the configured roster + the slot
/// store, so the resolver's view and the spawn path's view (`child_env` in
/// [`crate::claude_backend::ClaudeFlavor`]) cannot disagree on which slots an
/// agent runs on.
#[derive(Debug, Clone)]
enum AgentProfileSource {
    /// No slot machinery: opencode members (they never touch Anthropic's
    /// budget), and claude members that configuration refuses to spawn (a
    /// pool slot with no directory, or `profile_pool` with no store). These
    /// contribute no slot to the hold check, which `RateLimitHolds::member_fully_held`
    /// treats as "never held" — matching their inert budget contribution.
    None,
    /// A pooled claude member: the pool, verbatim, in config order.
    Pool(Vec<String>),
    /// An unpooled claude member: the store's `active` slot, read at every
    /// tick so a `softfig claude-login use` moves the member's admission the
    /// same way it moves its next spawn.
    FollowActive(PathBuf),
    /// An unpooled claude member with no slot store (no `$HOME`, or a backend
    /// built outside a growlight runtime): always `home`.
    AssumeHome,
}

/// The live [`ProfileResolver`] (slice 009 step 1): read the configured
/// roster + `ClaudeFlavor::profiles.pools` + `claude_profiles::launch_active`
/// at assembly and derive each agent's admission profile set per-tick.
///
/// `admission_profiles` is called every tick from `member_fully_held`, so the
/// per-agent branch is cheap: a pooled member clones a short `Vec<String>`,
/// an unpooled member stats + readlinks one in-process path
/// ([`claude_profiles::read_active`]), and an opencode member returns `Vec::new()`.
/// A failed read (missing store, bad symlink) falls back to `["home"]` rather
/// than returning an empty vec, so an unpooled claude member stays rate-limited
/// through the same key the pre-switcher fleet used.
#[derive(Debug)]
pub(crate) struct FleetProfileResolver {
    entries: std::collections::BTreeMap<String, AgentProfileSource>,
}

impl FleetProfileResolver {
    /// Derive one entry per `[[fleet]]` member from the configured roster. The
    /// member list and the slot store are both frozen at `assemble_fleet` time
    /// — a `profile_pool` edit, like every other `config/growlight.toml` edit,
    /// takes effect at the next arm.
    fn from_fleet(fleet: &FleetConfig) -> Self {
        Self::from_fleet_and_store(fleet, claude_profiles::store_root_from_env().as_deref())
    }

    /// Explicit-store variant for tests. The live path reads the env
    /// (`claude_profiles::store_root_from_env`), but a unit test driving the
    /// derivation needs a store it controls, so the environment read happens
    /// in [`Self::from_fleet`] and the derivation itself takes the store as
    /// an argument.
    pub(crate) fn from_fleet_and_store(fleet: &FleetConfig, store: Option<&Path>) -> Self {
        let mut entries = std::collections::BTreeMap::new();
        for m in &fleet.members {
            let source = match (&m.backend, m.profile_pool.as_deref(), store) {
                (MemberBackend::Opencode(_), _, _) => AgentProfileSource::None,
                (MemberBackend::Claude { .. }, Some(pool), _) => {
                    AgentProfileSource::Pool(pool.to_vec())
                }
                (MemberBackend::Claude { .. }, None, Some(store)) => {
                    AgentProfileSource::FollowActive(store.to_path_buf())
                }
                (MemberBackend::Claude { .. }, None, None) => AgentProfileSource::AssumeHome,
            };
            entries.insert(m.agent.clone(), source);
        }
        Self { entries }
    }
}

impl ProfileResolver for FleetProfileResolver {
    fn admission_profiles(&self, agent: &str) -> Vec<String> {
        match self.entries.get(agent) {
            None => Vec::new(),
            Some(AgentProfileSource::None) => Vec::new(),
            Some(AgentProfileSource::Pool(pool)) => pool.clone(),
            Some(AgentProfileSource::FollowActive(store)) => {
                // `read_active` is stat + readlink only (no credential check,
                // no slot-dir existence check): fast enough for a per-tick
                // call. On any error we fall back to the `home` key — a bad
                // pointer should not quietly make the member unheld by
                // returning an empty vec.
                match claude_profiles::read_active(store) {
                    Ok(name) => vec![name],
                    Err(_) => vec![claude_profiles::HOME_SLOT.to_string()],
                }
            }
            Some(AgentProfileSource::AssumeHome) => {
                vec![claude_profiles::HOME_SLOT.to_string()]
            }
        }
    }
}

/// One member's `opencode run` backend on `model` (slice 005).
///
/// Deliberately the same shape as [`build_claude_backend`] — same registries, same
/// runtime `agents/` namespace, same fleet protocol — because everything except
/// argv, pre-approval and the wire parser IS shared machinery. The differences are
/// opencode's: its pre-approval grants the runtime **grant root** (the parent of
/// the pillar dir, so the baton and its sibling runtime state ride one rule), its
/// cwd is the garden so garden docs are ordinary in-project reads, and each run's
/// spend settles against opencode's own session store in the same data dir the
/// pre-approval's floor names.
fn build_opencode_backend(
    daemon: &Daemon,
    fleet: &FleetConfig,
    agents_dir: &Path,
    garden_root: &Path,
    model: &ModelSelection,
) -> OpencodeBackend {
    let opencode_data =
        ipc::opencode::opencode_data_dir(std::env::var_os("XDG_DATA_HOME").as_deref(), &home_dir());
    OpencodeBackend::new(
        OpencodeLaunch {
            bin: fleet.opencode_bin.clone(),
            // The same per-agent turn kick claude gets: the generated config's
            // prompt carries the protocol + baton bootstrap, so this is only the
            // turn's "go" and is backend-neutral.
            prompt: fleet.prompt.clone(),
            model: model.clone(),
            garden_root: garden_root.to_path_buf(),
        },
        daemon.hub.clone(),
        OpencodePreApproval::new(
            agents_dir.to_path_buf(),
            garden_root.to_path_buf(),
            fleet_protocol(garden_root, fleet.queue),
            runtime_grant_root(),
            softfig_mcp_path(),
            claude_dir(),
            opencode_data.clone(),
        )
        // review 064 D10: the member config turns compaction off only where the
        // depth plugin the launch check verifies is current.
        .with_plugin(
            ipc::agents::opencode_config_dir().unwrap_or_default(),
            softfig_bin_path(),
        ),
        Arc::new(OpencodeDb::in_data_dir(&opencode_data)),
        Arc::clone(&daemon.build_caps),
        Arc::clone(&daemon.live_scopes),
        Arc::clone(&daemon.kill_handles),
    )
    // Token telemetry (token-telemetry-p1 slice 004), the claude backend's sink.
    .with_telemetry(daemon.telemetry())
    // Launch-time guard verification (review 064 D3): a tampered or absent depth
    // guard refuses to spawn the member, never runs it unguarded.
    .with_guard(guard_check_for(garden_root))
}

/// The runtime growlight namespace root `$XDG_CONFIG_HOME/softfig/growlight`
/// (fallback `~/.config/...`) — the churny-runtime space `softfig growlight start`
/// owns (the runtime baton, `usage.json`, per-agent `agents/`), NOT the garden.
/// Derived from the environment, never a literal (spec §3/§12). Public so the
/// `baton` read verb ([`crate::server`]) can resolve the runtime baton path the
/// same way, independent of an assembled fleet (the verb answers even when the
/// fleet is disarmed).
pub fn runtime_growlight_dir() -> PathBuf {
    runtime_grant_root().join(PILLAR)
}

/// The growlight runtime **grant root** `$XDG_CONFIG_HOME/softfig` (fallback
/// `~/.config/softfig`) — the PARENT of [`runtime_growlight_dir`], and what an
/// opencode member's permission floor grants (reach and write).
///
/// The parent rather than the pillar dir so sibling runtime state (`usage.json`,
/// the per-agent `agents/` tree, anything the daemon adds later) rides ONE rule
/// instead of needing a new grant each time — the same choice, and the same root,
/// the interactive launcher's `runtime_grant_root` makes. [`runtime_growlight_dir`]
/// is derived from this rather than the other way round so the grant can never
/// drift from the directory it is supposed to cover.
fn runtime_grant_root() -> PathBuf {
    let base = match std::env::var_os("XDG_CONFIG_HOME") {
        Some(v) if !v.is_empty() => PathBuf::from(v),
        _ => home_dir().join(".config"),
    };
    base.join("softfig")
}

/// The runtime per-agent namespace `$XDG_CONFIG_HOME/softfig/growlight/agents`
/// (fallback `~/.config/...`) — the same churny-runtime space `softfig growlight
/// start` owns, NOT the garden. growlightd writes each agent's generated
/// pre-approval under `agents/<id>/` here.
fn runtime_agents_dir() -> PathBuf {
    runtime_growlight_dir().join("agents")
}

/// `~/.claude` — the harness-sensitive root the pre-approval generator refuses to
/// write under (and whose `projects/` subtree it grants for claude-memory).
fn claude_dir() -> PathBuf {
    home_dir().join(".claude")
}

/// `$HOME`, or `/` as a last resort (the generator's fail-closed guard catches a
/// nonsense derivation; a missing `$HOME` should never silently target the wrong
/// tree).
fn home_dir() -> PathBuf {
    std::env::var_os("HOME")
        .map(PathBuf::from)
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| PathBuf::from("/"))
}

/// Resolve the `softfig` CLI binary the scaffold rendered the installed depth
/// plugin with: prefer the sibling of the running exe (a dev build points at its
/// own `softfig`, not a stale PATH copy), falling back to a bare `softfig` (PATH
/// lookup). Mirrors [`softfig_mcp_path`], and the single-agent launcher's resolver.
fn softfig_bin_path() -> PathBuf {
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        let sibling = dir.join("softfig");
        if sibling.is_file() {
            return sibling;
        }
    }
    PathBuf::from("softfig")
}

/// The launch-time guard verification (review 064 D3) every member spawn runs:
/// the installed opencode plugin and the garden `opencode.json`, byte-compared
/// against a fresh render. `expect_plugin` is false on a claude-only device (no
/// plugin to guard), so a claude fleet there still launches.
fn guard_check_for(garden_root: &Path) -> GuardCheck {
    GuardCheck {
        garden_root: garden_root.to_path_buf(),
        softfig_bin: softfig_bin_path(),
        opencode_dir: ipc::agents::opencode_config_dir().unwrap_or_default(),
        expect_plugin: ipc::agents::opencode_plugin_expected(),
    }
}

/// Resolve the `softfig-mcp` bridge binary `mcp.json` attaches: prefer the sibling
/// of the running exe (a dev build points at its own freshly-built bridge, not a
/// stale PATH copy), falling back to a bare `softfig-mcp` (PATH lookup by Claude
/// Code's stdio launcher). Mirrors the single-agent `growlight start` resolver.
fn softfig_mcp_path() -> PathBuf {
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        let sibling = dir.join("softfig-mcp");
        if sibling.is_file() {
            return sibling;
        }
    }
    PathBuf::from("softfig-mcp")
}

/// Garden-relative pillar name (matches the daemon-side `paths::PILLAR` + the
/// single-agent launcher's constant).
const PILLAR: &str = "growlight";

/// The fleet-member protocol filename within the pillar. growlightd injects the
/// fleet variant (no self-pull — the orchestrator owns the queue, slice 002),
/// distinct from the single-agent `protocol.md` that `softfig growlight start`
/// injects. growlightd only ever spawns fleet members, so this is the protocol
/// every pre-approval it generates carries.
const FLEET_PROTOCOL_FILE: &str = "protocol-fleet.md";
/// The queue-v2 fleet-member protocol filename (queue-v2-git slice 005) — the
/// legacy [`FLEET_PROTOCOL_FILE`] plus the §10 v2 changes, injected instead of it
/// only when `queue = "v2"` (§11). The legacy file stays byte-unchanged.
const FLEET_PROTOCOL_V2_FILE: &str = "protocol-fleet-v2.md";

/// The runtime budget file inside the growlight namespace — the ONE name the
/// headless capture writes and every reader (the loop protocol's §2b boot check,
/// the `--auto` governor, the human) reads. Named here rather than inline so the
/// writer and `softfig growlight start`'s statusline tee cannot drift apart.
pub(crate) const USAGE_FILE: &str = "usage.json";

/// Where per-profile budget samples live under the runtime pillar
/// (`<pillar>/usage.by-profile/<slot>.json`) — claude-login-switcher slice 004.
/// The dir sits next to [`USAGE_FILE`] so a member's permission floor covers
/// both without a new grant.
const BY_PROFILE_SUBDIR: &str = "usage.by-profile";

/// The garden path to the fleet-member protocol the SessionStart hook injects.
/// Pure + named so the fleet/single-agent split is a tested choice, not an inline
/// literal: a fleet member injects `protocol-fleet.md` (or, under `queue = "v2"`,
/// `protocol-fleet-v2.md`), NEVER the single-agent `protocol.md`. The §11 switch
/// picks the file; the legacy file is unchanged under either mode.
fn fleet_protocol(garden_root: &Path, queue: QueueMode) -> PathBuf {
    let file = match queue {
        QueueMode::V2 => FLEET_PROTOCOL_V2_FILE,
        QueueMode::Legacy => FLEET_PROTOCOL_FILE,
    };
    garden_root.join(PILLAR).join(file)
}

/// Assemble (via [`assemble_fleet`]) and spawn the live drive-loop thread — iff
/// the gate is on. Gate off ⇒ `Ok(None)`, nothing spawned. A thin wrapper over
/// the already-proven [`spawn_drive_loop`], whose thread ticks until the daemon
/// enters [`State::Stopping`](crate::state::State::Stopping), mirroring
/// `spawn_bus_tailer`.
pub fn spawn_fleet(
    daemon: &Daemon,
    fleet: &FleetConfig,
    keeperd_socket: &Path,
) -> std::io::Result<Option<JoinHandle<()>>> {
    match assemble_fleet(daemon, fleet, keeperd_socket) {
        None => Ok(None),
        Some(drive) => Ok(Some(spawn_drive_loop(
            daemon.clone(),
            drive,
            Duration::from_millis(DRIVE_POLL_MS),
        )?)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::admission::BudgetUsage;
    use crate::config::GrowlightdConfig;
    use crate::drive_loop::BudgetSampleSource;
    use crate::opencode_backend::AgentSpend;
    use crate::usage::{UsageAggregator, UsageSample};

    fn daemon() -> Daemon {
        Daemon::new(GrowlightdConfig::new(
            "/run/g.sock".into(),
            "/garden".into(),
        ))
    }

    /// A fresh shared hold handle for `build_member_backends` tests
    /// (claude-login-pool-wiring slice 003 M-C). These tests exercise the
    /// router shape, not the picker, so an empty handle is fine.
    fn test_holds() -> Arc<Mutex<crate::rate_limit_holds::RateLimitHolds>> {
        Arc::new(Mutex::new(crate::rate_limit_holds::RateLimitHolds::new()))
    }

    fn member_toml() -> &'static str {
        "[[fleet]]\nagent = \"a\"\n"
    }

    /// Write `<dir>/config/growlight.toml` with `body`, returning the garden root.
    fn write_config(dir: &Path, body: &str) {
        let cd = dir.join(ipc::GARDEN_CONFIG_DIR);
        std::fs::create_dir_all(&cd).unwrap();
        std::fs::write(cd.join(ipc::GROWLIGHT_CONFIG_FILE), body).unwrap();
    }

    /// A stand-in keeperd socket for the assembly tests. Gate-off assembly never
    /// touches it (it returns before building the queue source); gate-on assembly
    /// only stores the path (the live pull happens on `tick`, which these tests do
    /// not call — the live source's read/parse paths are proven in `queue_source`).
    fn keeperd_socket() -> &'static Path {
        Path::new("/run/nonexistent-keeperd.sock")
    }

    #[test]
    fn fleet_members_inject_the_no_self_pull_fleet_protocol() {
        // growlightd only spawns fleet members, so the pre-approval protocol is the
        // fleet variant (protocol-fleet.md) — never the single-agent protocol.md
        // that `softfig growlight start` injects. This is the slice-002 split that
        // closes the self-pull double-assignment race.
        let p = fleet_protocol(Path::new("/garden"), QueueMode::Legacy);
        assert_eq!(p, Path::new("/garden/growlight/protocol-fleet.md"));
        assert_ne!(
            p.file_name().unwrap(),
            "protocol.md",
            "a fleet member must NOT inject the single-agent self-pull protocol",
        );
    }

    #[test]
    fn the_queue_switch_selects_the_v2_protocol() {
        // The §11 switch: `queue = "legacy"` injects the legacy fleet file, `v2`
        // injects protocol-fleet-v2.md (queue-v2-git slice 005). The legacy file
        // is byte-unchanged under both modes.
        assert_eq!(
            fleet_protocol(Path::new("/garden"), QueueMode::Legacy),
            Path::new("/garden/growlight/protocol-fleet.md"),
            "legacy mode injects the legacy fleet protocol",
        );
        assert_eq!(
            fleet_protocol(Path::new("/garden"), QueueMode::V2),
            Path::new("/garden/growlight/protocol-fleet-v2.md"),
            "v2 mode injects the v2 fleet protocol",
        );
        assert_ne!(
            fleet_protocol(Path::new("/garden"), QueueMode::V2)
                .file_name()
                .unwrap(),
            "protocol.md",
            "a v2 member must NOT inject the single-agent self-pull protocol",
        );
    }

    #[test]
    fn gate_off_assembles_nothing() {
        let d = daemon();
        assert!(
            assemble_fleet(&d, &FleetConfig::disabled(), keeperd_socket()).is_none(),
            "the disabled default constructs no DriveLoop",
        );
        // An explicit `fleet_enabled = false` with a member present is still off —
        // a configured-but-disarmed fleet spawns nothing.
        let cfg =
            FleetConfig::from_growlight_toml(&format!("fleet_enabled = false\n{}", member_toml()))
                .unwrap();
        assert!(!cfg.enabled);
        assert_eq!(cfg.members.len(), 1, "members still parse while disarmed");
        assert!(
            assemble_fleet(&d, &cfg, keeperd_socket()).is_none(),
            "gate off ⇒ no DriveLoop even with configured members",
        );
    }

    #[test]
    fn gate_on_assembles_a_loop_over_the_live_keeperd_queue_source() {
        let d = daemon();
        let cfg =
            FleetConfig::from_growlight_toml(&format!("fleet_enabled = true\n{}", member_toml()))
                .unwrap();
        // Gate on ⇒ a live DriveLoop is assembled over the keeperd-backed
        // QueueSource (slice 002). We deliberately do NOT `tick` here: a tick pulls
        // the backlog doc over the socket (`call_reconnecting`, ~3s budget against a
        // dead socket). The live source's fail-closed-idle-on-error path and the
        // empty-snapshot-schedules-nothing path are unit-proven in `queue_source`
        // and `drive_loop`, so assembly success is all this test needs to assert.
        assert!(
            assemble_fleet(&d, &cfg, keeperd_socket()).is_some(),
            "gate on ⇒ Some(DriveLoop) over the live queue source",
        );
    }

    #[test]
    fn parses_a_growlight_fleet_table_into_members() {
        // The human declares only `agent` (+ optional `pin`) — growlightd OWNS the
        // pre-approval paths (slice 004), so the config no longer names them. The
        // keys are top-level: this is a dedicated `config/growlight.toml`, not a
        // table inside a shared file.
        let toml = r#"
fleet_enabled = true
claude_bin = "/usr/bin/claude"
prompt = "kick"

[[fleet]]
agent = "builder"
pin = "queue:build"

[[fleet]]
agent = "reviewer"
"#;
        let cfg = FleetConfig::from_growlight_toml(toml).expect("valid config");
        assert!(cfg.enabled);
        assert_eq!(cfg.bin, "/usr/bin/claude");
        assert_eq!(cfg.prompt, "kick");
        assert_eq!(
            cfg.members,
            vec![
                FleetMemberConfig {
                    agent: "builder".into(),
                    pin: Some("queue:build".into()),
                    backend: MemberBackend::Claude {
                        model: None,
                        effort: None
                    },
                    profile_pool: None,
                },
                FleetMemberConfig {
                    agent: "reviewer".into(),
                    pin: None,
                    backend: MemberBackend::Claude {
                        model: None,
                        effort: None
                    },
                    profile_pool: None,
                },
            ],
            "the table parses a pinned + an unpinned member, in order, both on the \
             default claude backend",
        );

        // The runtime AgentSpec paths are DERIVED under the agents namespace (the
        // same scheme PreApproval::generate writes), never read from the config.
        let agents = Path::new("/cfg/agents");
        assert_eq!(
            cfg.members
                .iter()
                .map(|m| m.to_member(agents))
                .collect::<Vec<_>>(),
            vec![
                FleetMember::pinned(
                    AgentSpec::new(
                        "builder",
                        "/cfg/agents/builder/loop.json",
                        "/cfg/agents/builder/mcp.json",
                    ),
                    "queue:build",
                ),
                FleetMember::unpinned(AgentSpec::new(
                    "reviewer",
                    "/cfg/agents/reviewer/loop.json",
                    "/cfg/agents/reviewer/mcp.json",
                )),
            ],
            "derived pre-approval paths land under agents/<id>/",
        );
    }

    #[test]
    fn an_empty_config_is_the_disabled_default() {
        // An empty (or comment-only) config file — every field defaults — is the
        // off-by-default fleet, identical to `disabled()`.
        assert_eq!(
            FleetConfig::from_growlight_toml("").unwrap(),
            FleetConfig::disabled()
        );
        assert_eq!(
            FleetConfig::from_growlight_toml("# just a comment\n").unwrap(),
            FleetConfig::disabled()
        );
    }

    #[test]
    fn bin_and_prompt_default_when_omitted() {
        let cfg = FleetConfig::from_growlight_toml("fleet_enabled = true\n").unwrap();
        assert!(cfg.enabled);
        assert_eq!(cfg.bin, DEFAULT_CLAUDE_BIN);
        assert_eq!(cfg.prompt, DEFAULT_PROMPT);
        assert!(cfg.members.is_empty());
    }

    #[test]
    fn max_iterations_parses_and_defaults_to_unbounded() {
        // Absent ⇒ None ⇒ unbounded (the normal armed fleet), on both a parsed config
        // and the disabled default.
        let cfg = FleetConfig::from_growlight_toml("fleet_enabled = true\n").unwrap();
        assert_eq!(cfg.max_iterations, None, "the key omitted ⇒ unbounded");
        assert_eq!(FleetConfig::disabled().max_iterations, None);

        // Present ⇒ the bounded-run knob: single-shot and an N-iteration bound.
        let one =
            FleetConfig::from_growlight_toml("fleet_enabled = true\nmax_iterations = 1\n").unwrap();
        assert_eq!(one.max_iterations, Some(1), "1 = single-shot");
        let n =
            FleetConfig::from_growlight_toml("fleet_enabled = true\nmax_iterations = 7\n").unwrap();
        assert_eq!(n.max_iterations, Some(7));
    }

    #[test]
    fn max_iterations_zero_is_rejected_fail_closed() {
        // 0 would stop the fleet before any work runs — a typo, not a valid bound. It is
        // rejected at parse; the loader turns that Err into a disabled fleet (a config
        // problem can never silently arm a fleet that does nothing).
        let err = FleetConfig::from_growlight_toml("fleet_enabled = true\nmax_iterations = 0\n")
            .unwrap_err();
        assert!(
            err.contains("max_iterations"),
            "the error names the offending key: {err}"
        );
    }

    #[test]
    fn policy_table_parses_and_defaults_when_absent() {
        // Absent ⇒ no overrides, so the compiled defaults stand (and so do the
        // disabled fleet's).
        let none = crate::config::PolicyOverrides::default();
        let cfg = FleetConfig::from_growlight_toml("fleet_enabled = true\n").unwrap();
        assert_eq!(cfg.policy, none);
        assert_eq!(FleetConfig::disabled().policy, none);

        // Present ⇒ only the keys given are carried.
        let cfg = FleetConfig::from_growlight_toml(
            "fleet_enabled = true\n[policy]\nsession_5h_halt_pct = 98\nsession_7d_halt_pct = 98\n",
        )
        .unwrap();
        assert_eq!(cfg.policy.session_5h_halt_pct, Some(98));
        assert_eq!(cfg.policy.session_7d_halt_pct, Some(98));
        assert_eq!(cfg.policy.max_concurrent_agents, None);
    }

    #[test]
    fn policy_table_typo_or_bad_value_is_refused_fail_closed() {
        // An unknown key would otherwise leave the default in force silently.
        let err = FleetConfig::from_growlight_toml(
            "fleet_enabled = true\n[policy]\nsession_7d_halt = 98\n",
        )
        .unwrap_err();
        assert!(
            err.contains("session_7d_halt"),
            "names the unknown key: {err}"
        );
        // An out-of-range value is refused with the `set_policy` rails.
        let err = FleetConfig::from_growlight_toml(
            "fleet_enabled = true\n[policy]\nmax_concurrent_agents = 0\n",
        )
        .unwrap_err();
        assert!(
            err.contains("[policy]") && err.contains("max_concurrent_agents"),
            "{err}"
        );
    }

    #[test]
    fn queue_switch_defaults_to_legacy_and_parses_v2() {
        // Absent ⇒ legacy: the default, what every pre-v2 config already means, and
        // the mode the live garden runs on today.
        let cfg = FleetConfig::from_growlight_toml("fleet_enabled = true\n").unwrap();
        assert_eq!(cfg.queue, QueueMode::Legacy, "the key omitted ⇒ legacy");
        assert_eq!(
            cfg.roll_grace_secs, DEFAULT_ROLL_GRACE_SECS,
            "the grace omitted ⇒ 20 s"
        );
        assert_eq!(FleetConfig::disabled().queue, QueueMode::Legacy);

        // `queue = "v2"` parses — growlightd schedules from the v2 files (slice 006
        // consumes it; this slice only parses and stores the mode).
        let v2 =
            FleetConfig::from_growlight_toml("fleet_enabled = true\nqueue = \"v2\"\n").unwrap();
        assert_eq!(v2.queue, QueueMode::V2);
        let graced = FleetConfig::from_growlight_toml("roll_grace_secs = 5\n").unwrap();
        assert_eq!(graced.roll_grace_secs, 5, "an explicit grace is kept");

        // `queue = "legacy"` is explicit-but-equivalent.
        let legacy =
            FleetConfig::from_growlight_toml("fleet_enabled = true\nqueue = \"legacy\"\n").unwrap();
        assert_eq!(legacy.queue, QueueMode::Legacy);
    }

    #[test]
    fn an_armed_v2_fleet_with_no_v2_protocol_stays_off_and_names_the_file() {
        let dir = tempfile::tempdir().unwrap();
        write_config(dir.path(), "fleet_enabled = true\nqueue = \"v2\"\n");

        let cfg =
            FleetConfig::from_growlight_toml("fleet_enabled = true\nqueue = \"v2\"\n").unwrap();
        let refusal = v2_protocol_refusal(&cfg, dir.path()).expect("the file is missing");
        assert!(
            refusal.contains("growlight/protocol-fleet-v2.md"),
            "{refusal}"
        );
        assert!(!load_fleet_config(dir.path()).enabled, "fail closed");

        let pillar = dir.path().join(PILLAR);
        std::fs::create_dir_all(&pillar).unwrap();
        std::fs::write(pillar.join(FLEET_PROTOCOL_V2_FILE), "# protocol\n").unwrap();
        assert!(load_fleet_config(dir.path()).enabled, "the file is there");
    }

    #[test]
    fn the_v2_protocol_is_only_required_of_an_armed_v2_fleet() {
        let dir = tempfile::tempdir().unwrap();
        for toml in [
            "fleet_enabled = true\n",
            "fleet_enabled = false\nqueue = \"v2\"\n",
        ] {
            let cfg = FleetConfig::from_growlight_toml(toml).unwrap();
            assert_eq!(v2_protocol_refusal(&cfg, dir.path()), None, "{toml}");
        }
    }

    #[test]
    fn queue_switch_unknown_value_is_refused_fail_closed() {
        // An unknown VALUE is a serde enum parse error → Err → the loader turns it
        // into a disabled fleet. This is the arm-time refusal §11 wants: the `Doc`
        // deliberately has no `deny_unknown_fields` (planning finding 5), so the
        // enum parse is what keeps a typo'd switch from silently meaning legacy.
        let err = FleetConfig::from_growlight_toml("fleet_enabled = true\nqueue = \"bogus\"\n")
            .unwrap_err();
        assert!(
            err.contains("bogus"),
            "the refusal names the offending value: {err}"
        );

        // Through the loader: the parse error is surfaced to the arming human (the
        // `eprintln!` in `load_fleet_config`) and the fleet stays OFF.
        let dir = tempfile::tempdir().unwrap();
        write_config(dir.path(), "fleet_enabled = true\nqueue = \"bogus\"\n");
        assert_eq!(
            load_fleet_config(dir.path()),
            FleetConfig::disabled(),
            "an unknown queue value fails closed to a disabled fleet",
        );
    }

    #[test]
    fn build_caps_default_when_absent_and_parse_when_present() {
        // No `[build_caps]` table ⇒ the conservative 7.7 GB-tablet defaults.
        let cfg = FleetConfig::from_growlight_toml("fleet_enabled = true\n").unwrap();
        assert_eq!(cfg.build_caps, BuildCaps::default());

        // A full `[build_caps]` table parses every field through.
        let cfg = FleetConfig::from_growlight_toml(concat!(
            "fleet_enabled = true\n",
            "[build_caps]\n",
            "cargo_build_jobs = 4\n",
            "memory_high = \"5G\"\n",
            "cpu_weight = 80\n",
        ))
        .unwrap();
        assert_eq!(
            cfg.build_caps,
            BuildCaps {
                cargo_build_jobs: Some(4),
                memory_high: Some("5G".to_string()),
                cpu_weight: Some(80),
                cpu_quota: None,
                test_threads: Some(2),
            }
        );

        // A PARTIAL `[build_caps]` table fills the unset fields from the defaults
        // (container `#[serde(default)]`), so a human can override just one knob.
        let cfg = FleetConfig::from_growlight_toml(concat!(
            "fleet_enabled = true\n",
            "[build_caps]\n",
            "memory_high = \"6G\"\n",
        ))
        .unwrap();
        assert_eq!(
            cfg.build_caps,
            BuildCaps {
                cargo_build_jobs: Some(2),
                memory_high: Some("6G".to_string()),
                cpu_weight: Some(50),
                cpu_quota: None,
                test_threads: Some(2),
            },
            "an unset field falls back to the conservative default",
        );
    }

    #[test]
    fn cpu_quota_parses_and_a_bad_one_disables_the_fleet() {
        let cfg = FleetConfig::from_growlight_toml(
            "fleet_enabled = true\n[build_caps]\ncpu_quota = \"50%\"\n",
        )
        .unwrap();
        assert_eq!(cfg.build_caps.cpu_quota.as_deref(), Some("50%"));
        assert_eq!(
            cfg.build_caps.cargo_build_jobs,
            Some(2),
            "the rest keep their defaults"
        );

        let err = FleetConfig::from_growlight_toml(
            "fleet_enabled = true\n[build_caps]\ncpu_quota = \"50\"\n",
        )
        .unwrap_err();
        assert!(err.contains("cpu_quota"), "names the bad key: {err}");
    }

    #[test]
    fn test_threads_parses_and_a_zero_disables_the_fleet() {
        let cfg = FleetConfig::from_growlight_toml(
            "fleet_enabled = true\n[build_caps]\ntest_threads = 1\n",
        )
        .unwrap();
        assert_eq!(cfg.build_caps.test_threads, Some(1));

        let err = FleetConfig::from_growlight_toml(
            "fleet_enabled = true\n[build_caps]\ntest_threads = 0\n",
        )
        .unwrap_err();
        assert!(err.contains("test_threads"), "names the bad key: {err}");
    }

    #[test]
    fn a_malformed_config_is_an_error() {
        // `fleet_enabled` as a string, not a bool — the loader treats Err as
        // fail-closed, so this never enables the fleet.
        let r = FleetConfig::from_growlight_toml("fleet_enabled = \"yes\"\n");
        assert!(
            r.is_err(),
            "an out-of-shape config is rejected, not silently on"
        );
    }

    #[test]
    fn load_is_disabled_when_the_config_is_absent() {
        let dir = tempfile::tempdir().unwrap();
        // No `config/growlight.toml` under the garden root.
        assert_eq!(load_fleet_config(dir.path()), FleetConfig::disabled());
    }

    #[test]
    fn load_is_disabled_when_the_config_is_malformed() {
        let dir = tempfile::tempdir().unwrap();
        write_config(dir.path(), "fleet_enabled = 3\n");
        // A broken config fails closed, not on.
        assert_eq!(load_fleet_config(dir.path()), FleetConfig::disabled());
    }

    #[test]
    fn load_reads_an_armed_config() {
        let dir = tempfile::tempdir().unwrap();
        write_config(
            dir.path(),
            &format!("fleet_enabled = true\n{}", member_toml()),
        );
        let cfg = load_fleet_config(dir.path());
        assert!(cfg.enabled);
        assert_eq!(cfg.members.len(), 1);
    }

    #[test]
    fn non_slug_fleet_agent_ids_are_rejected_at_config_load() {
        // slice 005 (reject-not-clamp): an id that scope_base_name would sanitize
        // many-to-one is refused at load, not silently collapsed into a colliding
        // scope unit. A `.`, `/`, an empty id, or UPPERCASE each fail closed.
        for bad in [
            "build.a",
            "build/a",
            "",
            "UPPER",
            "has space",
            "under_score",
        ] {
            let toml = format!("fleet_enabled = true\n[[fleet]]\nagent = \"{bad}\"\n");
            assert!(
                FleetConfig::from_growlight_toml(&toml).is_err(),
                "agent id {bad:?} is not a valid slug and must be rejected",
            );
        }
    }

    #[test]
    fn duplicate_fleet_agent_ids_are_rejected_at_config_load() {
        // Two members with the same id would share one scope unit AND one per-agent
        // map key — refused, not silently merged.
        let toml = concat!(
            "fleet_enabled = true\n",
            "[[fleet]]\nagent = \"a\"\n",
            "[[fleet]]\nagent = \"a\"\n",
        );
        assert!(
            FleetConfig::from_growlight_toml(toml).is_err(),
            "a duplicate agent id is rejected",
        );
    }

    #[test]
    fn a_clean_slug_roster_is_accepted() {
        let toml = concat!(
            "fleet_enabled = true\n",
            "[[fleet]]\nagent = \"a\"\n",
            "[[fleet]]\nagent = \"builder-2\"\n",
            "[[fleet]]\nagent = \"reviewer3\"\n",
        );
        let cfg = FleetConfig::from_growlight_toml(toml).expect("a clean slug roster is valid");
        assert_eq!(cfg.members.len(), 3);
    }

    // ---- per-member backend selection (slice 005) ---------------------------

    /// A roster whose ids are `a` (default) + `b`/`c` (opencode, different models)
    /// + `d` (explicitly claude) — the mixed case the routing tests assert over.
    fn mixed_roster() -> FleetConfig {
        FleetConfig::from_growlight_toml(concat!(
            "fleet_enabled = true\n",
            "claude_bin = \"claude\"\n",
            "opencode_bin = \"opencode\"\n",
            "prompt = \"kick\"\n",
            "[[fleet]]\nagent = \"a\"\n",
            "[[fleet]]\nagent = \"b\"\nbackend = \"opencode\"\n",
            "model = \"deepseek/deepseek-flash\"\nvariant = \"high\"\n",
            "[[fleet]]\nagent = \"c\"\nbackend = \"opencode\"\n",
            "model = \"deepseek/deepseek-v4-pro\"\n",
            "[[fleet]]\nagent = \"d\"\nbackend = \"claude\"\n",
        ))
        .expect("a mixed roster is valid")
    }

    #[test]
    fn a_member_without_a_backend_key_is_a_claude_member() {
        // The no-migration guarantee: the shipped `config/growlight.toml` says only
        // `agent = "a"`, and it must keep meaning exactly what it meant before this
        // slice — `claude -p`, on the default binary.
        let cfg =
            FleetConfig::from_growlight_toml(&format!("fleet_enabled = true\n{}", member_toml()))
                .unwrap();
        assert_eq!(
            cfg.members[0].backend,
            MemberBackend::Claude {
                model: None,
                effort: None
            }
        );
        assert_eq!(cfg.bin, DEFAULT_CLAUDE_BIN);
        assert_eq!(
            cfg.opencode_bin, DEFAULT_OPENCODE_BIN,
            "unused, still defaulted"
        );
    }

    #[test]
    fn an_opencode_member_carries_its_model_and_variant() {
        let cfg = mixed_roster();
        assert_eq!(
            cfg.members[1].backend,
            MemberBackend::Opencode(
                ModelSelection::model("deepseek/deepseek-flash").with_variant("high")
            ),
        );
        // `variant` is optional — omitting it leaves opencode the model's own
        // default rather than pinning a name we invented.
        assert_eq!(
            cfg.members[2].backend,
            MemberBackend::Opencode(ModelSelection::model("deepseek/deepseek-v4-pro")),
        );
    }

    #[test]
    fn an_opencode_member_without_a_model_is_refused_never_left_to_opencodes_default() {
        // opencode-v2-repin slice 002. On 2.x an unresolved model ran on
        // opencode/exo-free and SENT the prompt there (slice 001 L7), so "let
        // opencode pick" means a provider the operator never chose. Refused at parse,
        // and the loader turns the refusal into a disabled fleet.
        let toml = concat!(
            "fleet_enabled = true\n",
            "[[fleet]]\nagent = \"a\"\nbackend = \"opencode\"\n",
        );
        let err = FleetConfig::from_growlight_toml(toml).unwrap_err();
        assert!(
            err.contains("\"a\"") && err.contains("no model"),
            "names member + cause: {err}"
        );
        let dir = tempfile::tempdir().unwrap();
        write_config(dir.path(), toml);
        assert_eq!(load_fleet_config(dir.path()), FleetConfig::disabled());

        // A variant alone does not rescue it: there is still no model to run.
        let variant_only = concat!(
            "fleet_enabled = true\n",
            "[[fleet]]\nagent = \"a\"\nbackend = \"opencode\"\nvariant = \"high\"\n",
        );
        assert!(FleetConfig::from_growlight_toml(variant_only).is_err());
    }

    #[test]
    fn an_opencode_model_that_would_make_an_ambiguous_argv_is_refused() {
        // The argv value is `provider/model#variant`, so a model carrying its own
        // `#`, missing its provider, or with whitespace cannot be passed through
        // unambiguously. Each is a loud config error, not a guess.
        for (model, variant) in [
            ("deepseek-flash", None),
            ("/deepseek-flash", None),
            ("deepseek/", None),
            ("deepseek/deepseek-flash#high", None),
            ("deepseek/deepseek flash", None),
            ("", None),
            ("deepseek/deepseek-flash", Some("")),
            ("deepseek/deepseek-flash", Some("hi#gh")),
        ] {
            let mut member =
                format!("[[fleet]]\nagent = \"a\"\nbackend = \"opencode\"\nmodel = {model:?}\n");
            if let Some(v) = variant {
                member.push_str(&format!("variant = {v:?}\n"));
            }
            assert!(
                FleetConfig::from_growlight_toml(&format!("fleet_enabled = true\n{member}"))
                    .is_err(),
                "model {model:?} variant {variant:?} must be refused",
            );
        }
    }

    #[test]
    fn an_unknown_backend_is_refused_at_arm_time_never_defaulted() {
        // THE clause this slice exists for: a member the operator believes is on
        // DeepSeek must never quietly spawn `claude -p` and burn the Anthropic pool.
        // A typo'd backend is a loud config error, not a silent default.
        let toml = concat!(
            "fleet_enabled = true\n",
            "[[fleet]]\nagent = \"a\"\nbackend = \"opencde\"\n",
        );
        let err = FleetConfig::from_growlight_toml(toml).unwrap_err();
        assert!(err.contains("\"a\""), "the message names the member: {err}");
        assert!(
            err.contains("opencde"),
            "the message quotes the bad value: {err}"
        );
        assert!(
            err.contains("claude") && err.contains("opencode"),
            "the message names the valid backends: {err}",
        );

        // And the loader turns that Err into a DISABLED fleet — a config problem can
        // never enable one, let alone one running on the wrong pool.
        let dir = tempfile::tempdir().unwrap();
        write_config(dir.path(), toml);
        assert_eq!(load_fleet_config(dir.path()), FleetConfig::disabled());
    }

    #[test]
    fn opencode_shape_model_on_a_claude_member_is_refused() {
        // The same hazard from the other side, and the likelier slip: an opencode-
        // shape `model` ("provider/model") written without `backend = "opencode"`
        // READS as "this member is on DeepSeek" while spawning claude. Refused,
        // not ignored — both with the backend key absent (the default) and
        // explicitly `claude`. (claude-model-select slice 003: a claude member
        // may set `model = "claude:<id>"`, so the refusal targets opencode-shape
        // ids, not the `model` key itself.)
        for member in [
            "[[fleet]]\nagent = \"a\"\nmodel = \"deepseek/deepseek-flash\"\n",
            "[[fleet]]\nagent = \"a\"\nbackend = \"claude\"\nmodel = \"anthropic/claude-opus\"\n",
        ] {
            let err = FleetConfig::from_growlight_toml(&format!("fleet_enabled = true\n{member}"))
                .unwrap_err();
            assert!(
                err.contains("opencode-only"),
                "the message explains an opencode-shape id is opencode's: {err}",
            );
        }
    }

    #[test]
    fn a_claude_member_takes_a_prefixed_model_and_claude_variant() {
        // claude-model-select slice 003: a claude member sets `model = "claude:<id>"`
        // + `variant = "<effort>"`, parsed through the shared §6.4 grammar. The
        // backend carries them, and `roster_model`/`roster_variant` expose them so
        // the spawn seam can thread them onto `claude -p`'s argv.
        let toml = concat!(
            "fleet_enabled = true\n",
            "[[fleet]]\nagent = \"a\"\nbackend = \"claude\"\n",
            "model = \"claude:claude-opus-4-7\"\nvariant = \"high\"\n",
        );
        let cfg = FleetConfig::from_growlight_toml(toml).expect("valid claude declaration");
        assert_eq!(
            cfg.members[0].backend,
            MemberBackend::Claude {
                model: Some("claude-opus-4-7".into()),
                effort: Some("high".into()),
            },
            "claude member carries its model + effort",
        );
        assert_eq!(
            cfg.members[0].backend.roster_model(),
            Some("claude-opus-4-7")
        );
        assert_eq!(cfg.members[0].backend.roster_variant(), Some("high"));
        // An alias resolves to the alias token (what `claude --model` takes),
        // not the full id — `parse_claude_model` is the canonicaliser.
        let toml = concat!(
            "fleet_enabled = true\n",
            "[[fleet]]\nagent = \"a\"\nbackend = \"claude\"\n",
            "model = \"claude:opus\"\n",
        );
        let cfg = FleetConfig::from_growlight_toml(toml).unwrap();
        assert_eq!(
            cfg.members[0].backend,
            MemberBackend::Claude {
                model: Some("opus".into()),
                effort: None,
            },
        );
        // `[1m]` rides into `--model` verbatim.
        let toml = concat!(
            "fleet_enabled = true\n",
            "[[fleet]]\nagent = \"a\"\nbackend = \"claude\"\n",
            "model = \"claude:claude-opus-4-7[1m]\"\n",
        );
        let cfg = FleetConfig::from_growlight_toml(toml).unwrap();
        assert_eq!(
            cfg.members[0].backend.roster_model(),
            Some("claude-opus-4-7[1m]"),
            "the 1M-context suffix survives verbatim",
        );
    }

    #[test]
    fn to_member_lifts_the_claude_roster_model_and_effort_onto_the_agent_spec() {
        // Review 048 M-D regression. The roster's `model`/`variant` reach the
        // `MemberBackend::Claude` struct, but before this fix `to_member` built
        // the `AgentSpec` with `model: None`, so the LEGACY queue mode's
        // fresh-start (`drive_loop.rs:2782`) and re-roll
        // (`supervisor.rs:1365` reusing the stored spec) both passed `None`
        // into `ClaudeFlavor::command_argv`, dropping `--model`/`--effort`
        // silently. The claim "the smoke runbook pins the model" would fail
        // under legacy mode (the live default and `config/growlight.toml`
        // mode).
        //
        // The lift happens at `to_member`, so both legacy spawn paths carry
        // the roster-pinned ModelChoice into argv via `AgentSpec.model`.
        // (The v2 path overrides this with the §6.4 resolved choice via
        // `.with_model(c)` at `drive_loop.rs:2457`, so the lift is harmless
        // for v2 and corrective for legacy — proven by the second case.)
        let toml = concat!(
            "fleet_enabled = true\n",
            "[[fleet]]\nagent = \"a\"\nbackend = \"claude\"\n",
            "model = \"claude:claude-opus-4-7\"\nvariant = \"high\"\n",
        );
        let cfg = FleetConfig::from_growlight_toml(toml).unwrap();
        let agents = Path::new("/cfg/agents");
        let member = cfg.members[0].to_member(agents);
        assert_eq!(
            member.spec.model,
            Some(softfig_ipc::model_choice::ModelChoice::claude_on(
                Some("claude-opus-4-7".into()),
                Some("high".into()),
            )),
            "the roster model + effort reach AgentSpec.model so both legacy \
             fresh-start AND re-roll build `--model`/`--effort` argv",
        );
        // And argv ships them: the per-spawn tail `ClaudeFlavor::command_argv`
        // builds from `spec.model.as_ref()` is non-empty.
        assert_eq!(
            member.spec.model.as_ref().unwrap().claude_argv(),
            vec![
                "--model".to_string(),
                "claude-opus-4-7".to_string(),
                "--effort".to_string(),
                "high".to_string(),
            ],
            "the claude argv tail carries both switches verbatim",
        );

        // Effort-only (no model) also lifts.
        let toml = concat!(
            "fleet_enabled = true\n",
            "[[fleet]]\nagent = \"a\"\nbackend = \"claude\"\n",
            "variant = \"low\"\n",
        );
        let cfg = FleetConfig::from_growlight_toml(toml).unwrap();
        let member = cfg.members[0].to_member(agents);
        assert_eq!(
            member.spec.model.as_ref().unwrap().claude_argv(),
            vec!["--effort".to_string(), "low".to_string()],
            "an effort-only roster still reaches argv as `--effort <v>` alone",
        );

        // A bare `backend = "claude"` with no model AND no effort stays
        // byte-identical to pre-M-D: `AgentSpec.model = None`, no `--model`/
        // `--effort` tail. This preserves the fingerprint the existing
        // `parses_a_growlight_fleet_table_into_members` test asserts.
        let toml = concat!(
            "fleet_enabled = true\n",
            "[[fleet]]\nagent = \"a\"\nbackend = \"claude\"\n",
        );
        let cfg = FleetConfig::from_growlight_toml(toml).unwrap();
        let member = cfg.members[0].to_member(agents);
        assert_eq!(
            member.spec.model, None,
            "no roster → no lift → `AgentSpec.model = None` (byte-identical \
             to the pre-M-D legacy spawn)",
        );
    }

    #[test]
    fn a_bare_claude_model_names_the_claude_prefix_fix() {
        // The point of the §6.4 grammar: a bare `<id>` on a claude member is the
        // same hazard the opencode-shape refusal catches from the other side —
        // reads as "pin this model" but spells no backend. Refused, with a message
        // that names the fix (`claude:<id>`) so the operator is channeled to the
        // one grammar.
        for bare in ["opus", "claude-opus-4-7", "sonnet"] {
            let toml = format!(
                "fleet_enabled = true\n\
                 [[fleet]]\nagent = \"a\"\nbackend = \"claude\"\nmodel = {bare:?}\n"
            );
            let err = FleetConfig::from_growlight_toml(&toml).unwrap_err();
            assert!(
                err.contains("claude:"),
                "the refusal names the `claude:<id>` grammar for {bare}: {err}",
            );
        }
    }

    #[test]
    fn a_claude_variant_out_of_the_closed_set_is_refused() {
        // Opencode's `variant` is free-form, but claude's `--effort` is a closed
        // set (low | medium | high | xhigh | max). The fleet refuses anything else
        // rather than passing an unknown effort to `claude -p` and reading its
        // error back on stderr.
        let toml = concat!(
            "fleet_enabled = true\n",
            "[[fleet]]\nagent = \"a\"\nbackend = \"claude\"\n",
            "model = \"claude:opus\"\nvariant = \"ultra\"\n",
        );
        let err = FleetConfig::from_growlight_toml(toml).unwrap_err();
        assert!(
            err.contains("closed effort set") || err.contains("effort"),
            "the refusal names the closed effort set: {err}",
        );
    }

    #[test]
    fn an_unknown_member_key_is_refused_rather_than_dropped() {
        // A misspelled key is the silent-wrong-pool failure wearing a different hat:
        // `backends = "opencode"` would otherwise be dropped and the member would run
        // claude. `deny_unknown_fields` makes it a config error.
        let err = FleetConfig::from_growlight_toml(concat!(
            "fleet_enabled = true\n",
            "[[fleet]]\nagent = \"a\"\nbackends = \"opencode\"\n",
        ))
        .unwrap_err();
        assert!(
            err.contains("backends"),
            "the message names the stray key: {err}"
        );
    }

    #[test]
    fn a_mixed_roster_routes_each_member_to_its_own_backend() {
        let d = daemon();
        let cfg = mixed_roster();
        let agents = Path::new("/cfg/agents");
        let router = build_member_backends(
            &d,
            &cfg,
            agents,
            Path::new("/garden"),
            test_holds(),
            Arc::default(),
        );

        // 1. Each member's argv is its OWN backend's — the only honest proof that a
        //    member routes where the operator asked, short of spawning it.
        let argv = |agent: &str| -> Vec<String> {
            router
                .command_argv(agent, &agent_paths(agents, agent))
                .unwrap_or_else(|| panic!("{agent} is in the roster"))
                .iter()
                .map(|a| a.to_string_lossy().into_owned())
                .collect()
        };
        assert_eq!(
            argv("a"),
            vec![
                "claude",
                "-p",
                "kick",
                "--settings",
                "/cfg/agents/a/loop.json",
                "--mcp-config",
                "/cfg/agents/a/mcp.json",
                "--output-format",
                "stream-json",
                "--verbose",
            ],
            "a member with no backend key is exec'd exactly as before slice 005",
        );
        assert_eq!(
            argv("b"),
            vec![
                "opencode",
                "run",
                "--standalone",
                "--format",
                "json",
                "--agent",
                "b",
                "--model",
                "deepseek/deepseek-flash#high",
                "kick",
            ],
            "an opencode member is exec'd as opencode on a private server, naming itself \
             as the agent and its model on argv",
        );

        // 2. One member, one backend, EVERY seam: health/stderr/budget/spawn all
        //    dispatch through `backend_for`, so pointer identity here is the routing
        //    guarantee for all four.
        let claude_a = match router.backend_for("a").unwrap() {
            BackendHandle::Claude(b) => Arc::clone(b),
            other => panic!("member a must route to claude, got {other:?}"),
        };
        let claude_d = match router.backend_for("d").unwrap() {
            BackendHandle::Claude(b) => Arc::clone(b),
            other => panic!("member d must route to claude, got {other:?}"),
        };
        assert!(
            Arc::ptr_eq(&claude_a, &claude_d),
            "every claude member shares ONE backend — its per-agent cells keep them \
             apart, and sharing keeps the claude path identical to before",
        );
        let (b, c) = match (
            router.backend_for("b").unwrap(),
            router.backend_for("c").unwrap(),
        ) {
            (BackendHandle::Opencode(b), BackendHandle::Opencode(c)) => {
                (Arc::clone(b), Arc::clone(c))
            }
            other => panic!("members b and c must route to opencode, got {other:?}"),
        };
        assert!(
            !Arc::ptr_eq(&b, &c),
            "two opencode members on different models are two backends — the model \
             rides the backend's generated config, so sharing one would run c on b's \
             model",
        );

        // 3. The fleet-wide rate window folds over DISTINCT backends: 4 members, 3
        //    backends. Folding per member would count the shared claude backend's
        //    whole window twice and over-report the fleet's burn into admission.
        assert_eq!(router.distinct().len(), 3, "4 members, 3 distinct backends");
    }

    #[test]
    fn every_backend_shares_the_daemons_fleet_wide_registries() {
        // build_caps / live_scopes / kill_handles must be ONE instance cloned into
        // every backend: they are how `set_resources` reaches the next spawn and how
        // `force_stop --hard-kill` / `request_restart` reach a running agent. A
        // backend holding its own cells would drop half the fleet off those paths —
        // silently, since nothing else observes them. Counting the daemon's Arc is
        // the structural proof: a fresh cell would not bump it.
        let d = daemon();
        let router = build_member_backends(
            &d,
            &mixed_roster(),
            Path::new("/cfg/agents"),
            Path::new("/garden"),
            test_holds(),
            Arc::default(),
        );
        let backends = router.distinct().len();
        // The claude flavor reads `live_scopes` too (claude-login-switcher slice
        // 007: a live member's slot is demoted for the next pick), so each claude
        // backend holds a second clone of the SAME cell.
        let claude = router
            .distinct()
            .iter()
            .filter(|b| matches!(b, BackendHandle::Claude(_)))
            .count();
        for (name, count, expected) in [
            ("build_caps", Arc::strong_count(&d.build_caps), 1 + backends),
            (
                "live_scopes",
                Arc::strong_count(&d.live_scopes),
                1 + backends + claude,
            ),
            (
                "kill_handles",
                Arc::strong_count(&d.kill_handles),
                1 + backends,
            ),
        ] {
            assert_eq!(
                count, expected,
                "{name}: the daemon's cell plus the clones the {backends} backends \
                 hold — no backend built its own",
            );
        }
    }

    #[test]
    fn an_all_opencode_roster_builds_no_claude_backend() {
        // The claude backend is built lazily, so a fleet that uses none constructs
        // none — and, more to the point, a roster's backends are exactly what it asked
        // for rather than "the ones we always build plus".
        let d = daemon();
        let cfg = FleetConfig::from_growlight_toml(concat!(
            "fleet_enabled = true\n",
            "[[fleet]]\nagent = \"a\"\nbackend = \"opencode\"\nmodel = \"deepseek/deepseek-flash\"\n",
            "[[fleet]]\nagent = \"b\"\nbackend = \"opencode\"\nmodel = \"deepseek/deepseek-flash\"\n",
        ))
        .unwrap();
        let router = build_member_backends(
            &d,
            &cfg,
            Path::new("/cfg/agents"),
            Path::new("/garden"),
            test_holds(),
            Arc::default(),
        );
        assert_eq!(router.distinct().len(), 2);
        assert!(
            router
                .distinct()
                .iter()
                .all(|b| matches!(b, BackendHandle::Opencode(_))),
            "no claude backend is constructed for an all-opencode roster",
        );
    }

    /// Reach a mixed roster's opencode backend for `agent` — the metered half of
    /// the router, which the spend seam is the only reader of.
    fn opencode_backend_for(router: &BackendRouter, agent: &str) -> Arc<OpencodeBackend> {
        match router
            .backend_for(agent)
            .expect("a roster member is routed")
        {
            BackendHandle::Opencode(b) => Arc::clone(b),
            BackendHandle::Claude(_) => panic!("{agent} is configured as an opencode member"),
        }
    }

    #[test]
    fn a_metered_members_spend_never_becomes_a_claude_members_accounting() {
        // Slice 006's first invariant: making a metered member legible must not give
        // a subscription member a spend figure. The two are different accountings,
        // and the seam says so structurally — `spend` is `None` for every claude
        // route, no matter how much the opencode members alongside it have billed.
        // A `Some(0)` here would render as "$0.00 this session" against a claude
        // member that is in fact burning the shared reserve: a precise inversion of
        // the bug this slice exists to fix.
        let d = daemon();
        let router = build_member_backends(
            &d,
            &mixed_roster(),
            Path::new("/cfg/agents"),
            Path::new("/garden"),
            test_holds(),
            Arc::default(),
        );

        // Both metered members do real work (folded through the same
        // `AgentSpendState` methods a streamed step drives).
        opencode_backend_for(&router, "b").accrue_spend_for_test("b", 0.000_043);
        opencode_backend_for(&router, "c").accrue_spend_for_test("c", 0.12);

        // The metered members read as metered...
        let b = router.spend("b").expect("an opencode member is metered");
        assert_eq!(
            b,
            AgentSpend {
                micro_usd: 43,
                steps: 1
            },
            "b's accrual is its own"
        );
        let c = router.spend("c").expect("an opencode member is metered");
        assert_eq!(
            c,
            AgentSpend {
                micro_usd: 120_000,
                steps: 1
            },
            "c's accrual is its own"
        );

        // ...and the claude members read as NOT metered — `None`, not zero.
        for claude_member in ["a", "d"] {
            assert_eq!(
                router.spend(claude_member),
                None,
                "{claude_member} is a subscription member: it has no metered spend, \
                 which is not the same as having spent nothing",
            );
        }
    }

    #[test]
    fn the_subscription_aggregate_is_unaffected_by_a_metered_members_activity() {
        // Slice 006's hard constraint: the `UsageAggregator` is the ANTHROPIC
        // subscription pool, and a metered member must contribute nothing to it —
        // the admission gate governing the claude members is computed from this
        // aggregate, so one synthetic reading from a DeepSeek run would mis-gate the
        // whole fleet.
        //
        // Driven through the REAL seam (`BudgetSampleSource::budget` over the real
        // router) and the real fold the tick performs, with the metered members
        // actively billing at the time — so what is proven is the mechanism, not a
        // restatement of the posture.
        let d = daemon();
        let router = Arc::new(build_member_backends(
            &d,
            &mixed_roster(),
            Path::new("/cfg/agents"),
            Path::new("/garden"),
            test_holds(),
            Arc::default(),
        ));
        opencode_backend_for(&router, "b").accrue_spend_for_test("b", 0.07);
        opencode_backend_for(&router, "c").accrue_spend_for_test("c", 2.5);
        assert!(
            router.spend("b").is_some_and(|s| s.micro_usd > 0),
            "the metered member really has billed — otherwise this proves nothing",
        );

        let now = 1_700_000_000;
        // The control: one claude member's reading of the shared pool, folded in the
        // way `DriveLoop::tick` step 0 folds it.
        let claude_reading = BudgetUsage::new(42, 17);
        let mut aggregate = UsageAggregator::new();
        aggregate.observe(UsageSample::new("a", claude_reading, now));
        let claude_only = aggregate.aggregate_at(now);

        // Now offer EVERY member to the same fold, exactly as the tick does: the
        // aggregate takes whatever `budget(agent)` yields, and nothing else.
        for member in ["a", "b", "c", "d"] {
            if let Some(budget) = BudgetSampleSource::budget(&router, member) {
                aggregate.observe(UsageSample::new(member.to_string(), budget, now));
            }
        }

        assert_eq!(
            aggregate.agent_count(),
            1,
            "only the claude member that actually read the pool contributes a sample \
             — a metered member never enters the aggregate at all",
        );
        assert_eq!(
            aggregate.aggregate_at(now),
            claude_only,
            "the aggregate is byte-identical to the claude member's reading alone",
        );
        assert_eq!(aggregate.aggregate_at(now), Some(claude_reading));

        // And the seam itself: no metered member offers a reading to offer.
        for metered in ["b", "c"] {
            assert_eq!(BudgetSampleSource::budget(&router, metered), None);
            assert_eq!(
                BudgetSampleSource::rate_limit_reopen(&router, metered),
                None
            );
        }
    }

    #[test]
    fn gate_on_assembles_a_mixed_roster() {
        // The end-to-end shape: a mixed roster assembles a live DriveLoop, with the
        // router filling every seam the contract requires. (No `tick` — see
        // `gate_on_assembles_a_loop_over_the_live_keeperd_queue_source`.)
        let d = daemon();
        assert!(
            assemble_fleet(&d, &mixed_roster(), keeperd_socket()).is_some(),
            "a claude+opencode roster assembles",
        );
    }

    // ---- profile_pool (claude-login-switcher slice 003) ---------------------

    #[test]
    fn profile_pool_absent_keeps_todays_semantics() {
        // No `profile_pool` key ⇒ `None`, which the spawn path treats as
        // "share the top-level `~/.claude/.credentials.json`" (byte-identical
        // to pre-slice-003 behavior).
        let cfg =
            FleetConfig::from_growlight_toml("fleet_enabled = true\n[[fleet]]\nagent = \"a\"\n")
                .unwrap();
        assert_eq!(cfg.members[0].profile_pool, None);
    }

    #[test]
    fn profile_pool_pinned_single_entry_parses() {
        // One entry = pinned (no rotation; the member always runs on that slot).
        let cfg = FleetConfig::from_growlight_toml(concat!(
            "fleet_enabled = true\n",
            "[[fleet]]\nagent = \"a\"\nprofile_pool = [\"slot1\"]\n",
        ))
        .unwrap();
        assert_eq!(
            cfg.members[0].profile_pool.as_deref(),
            Some(&["slot1".to_string()][..]),
        );
    }

    #[test]
    fn profile_pool_rotation_multi_entry_parses_in_order() {
        // Pool order is semantically significant (round-robin ties, picker §4).
        let cfg = FleetConfig::from_growlight_toml(concat!(
            "fleet_enabled = true\n",
            "[[fleet]]\nagent = \"a\"\nprofile_pool = [\"slot1\", \"slot2\", \"slot3\"]\n",
        ))
        .unwrap();
        assert_eq!(
            cfg.members[0].profile_pool.as_deref(),
            Some(&["slot1".to_string(), "slot2".into(), "slot3".into()][..]),
        );
    }

    #[test]
    fn profile_pool_unknown_slot_disables_only_that_member() {
        // Shape is fine (good charset), but the slot has no directory in the
        // store — the presence check drops THAT member, by name, and leaves the
        // unpooled member and the healthy pooled one armed (review 047 nit:
        // one missing slot used to turn the whole fleet off).
        let mut cfg = FleetConfig::from_growlight_toml(concat!(
            "fleet_enabled = true\n",
            "[[fleet]]\nagent = \"a\"\nprofile_pool = [\"slot1\", \"ghost\"]\n",
            "[[fleet]]\nagent = \"b\"\n",
            "[[fleet]]\nagent = \"d\"\nprofile_pool = [\"slot1\", \"home\"]\n",
        ))
        .unwrap();
        let store = tempfile::tempdir().unwrap();
        std::fs::create_dir(store.path().join("slot1")).unwrap();
        let lines = cfg.disable_members_with_missing_slots(Some(store.path()));
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert!(
            lines[0].contains("\"a\"") && lines[0].contains("\"ghost\""),
            "{}",
            lines[0]
        );
        let left: Vec<&str> = cfg.members.iter().map(|m| m.agent.as_str()).collect();
        assert_eq!(left, ["b", "d"]);
        assert!(cfg.enabled, "the gate is untouched");
    }

    #[test]
    fn profile_pool_without_a_store_disables_pooled_members_only() {
        let mut cfg = FleetConfig::from_growlight_toml(concat!(
            "fleet_enabled = true\n",
            "[[fleet]]\nagent = \"a\"\nprofile_pool = [\"home\"]\n",
            "[[fleet]]\nagent = \"b\"\n",
        ))
        .unwrap();
        let lines = cfg.disable_members_with_missing_slots(None);
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert_eq!(cfg.members.len(), 1);
        assert_eq!(cfg.members[0].agent, "b");
    }

    #[test]
    fn profile_pool_empty_vec_is_rejected_at_parse() {
        // `profile_pool = []` is almost certainly a typo for "omit the key";
        // defaulting it would silently fall back to today's shared-credential
        // semantics, which is exactly the hazard this slice fixes. Refuse at
        // parse — the loader turns the refusal into a disabled fleet.
        let toml = concat!(
            "fleet_enabled = true\n",
            "[[fleet]]\nagent = \"a\"\nprofile_pool = []\n",
        );
        let err = FleetConfig::from_growlight_toml(toml).unwrap_err();
        assert!(
            err.contains("profile_pool = []"),
            "cites the empty vec: {err}"
        );
    }

    #[test]
    fn profile_pool_slot_name_shape_is_enforced_at_parse() {
        // The CLI's slot-naming rules apply here too (one validator across
        // crates). A path separator / leading dot / out-of-charset byte fails.
        for bad in ["bad/slot", "..", ".hidden", "has space", ""] {
            let toml = format!(
                "fleet_enabled = true\n[[fleet]]\nagent = \"a\"\nprofile_pool = [\"{bad}\"]\n"
            );
            assert!(
                FleetConfig::from_growlight_toml(&toml).is_err(),
                "slot name {bad:?} must be refused at parse",
            );
        }
    }

    #[test]
    fn profile_pool_presence_check_passes_when_every_slot_is_on_disk() {
        // The passing side of unknown_slot: a well-formed pool whose slots are
        // all store dirs (or `home`) keeps every member. A plain file or a
        // symlink where a slot dir belongs is not a slot.
        let mut cfg = FleetConfig::from_growlight_toml(concat!(
            "fleet_enabled = true\n",
            "[[fleet]]\nagent = \"a\"\nprofile_pool = [\"slot1\", \"slot2\", \"home\"]\n",
        ))
        .unwrap();
        let store = tempfile::tempdir().unwrap();
        for slot in ["slot1", "slot2"] {
            std::fs::create_dir(store.path().join(slot)).unwrap();
        }
        assert!(
            cfg.missing_profile_pool_slots(Some(store.path()))
                .is_empty()
        );
        assert!(
            cfg.disable_members_with_missing_slots(Some(store.path()))
                .is_empty()
        );
        assert_eq!(cfg.members.len(), 1);

        std::fs::remove_dir(store.path().join("slot2")).unwrap();
        std::os::unix::fs::symlink(store.path().join("slot1"), store.path().join("slot2")).unwrap();
        assert_eq!(cfg.missing_profile_pool_slots(Some(store.path())).len(), 1);
    }

    #[test]
    fn a_reserve_key_must_name_a_real_slot() {
        let cfg = |keys: &str| {
            FleetConfig::from_growlight_toml(&format!(
                "[[fleet]]\nagent = \"a\"\n[schedule]\nenabled = true\nreserve_weekly_pct = {keys}\n"
            ))
            .unwrap()
        };
        let store = tempfile::tempdir().unwrap();
        std::fs::create_dir(store.path().join("slot1")).unwrap();
        let ok = cfg("{ slot1 = 20, home = 10, \"*\" = 5 }");
        assert_eq!(ok.unknown_reserve_slot(Some(store.path())), None);
        let typo = cfg("{ slot1 = 20, slott2 = 20 }");
        let why = typo
            .unknown_reserve_slot(Some(store.path()))
            .expect("a typo is named");
        assert!(why.contains("slott2"), "{why}");
        let shape = cfg("{ \"../x\" = 20 }");
        assert!(shape.unknown_reserve_slot(Some(store.path())).is_some());
        // With no store only `home` and `*` can be real.
        assert_eq!(
            cfg("{ home = 10, \"*\" = 5 }").unknown_reserve_slot(None),
            None
        );
        assert!(cfg("{ slot1 = 20 }").unknown_reserve_slot(None).is_some());
        // No [schedule] table: nothing to check.
        assert_eq!(
            FleetConfig::disabled().unknown_reserve_slot(Some(store.path())),
            None
        );
    }

    #[test]
    fn profile_pool_on_an_opencode_member_is_refused() {
        // A slot is a Claude Code config dir, so a pool only makes sense for a
        // claude member — opencode reads none of that state. Refuse rather
        // than silently drop the key (same posture as model-on-claude).
        let toml = concat!(
            "fleet_enabled = true\n",
            "[[fleet]]\nagent = \"a\"\nbackend = \"opencode\"\n",
            "model = \"deepseek/deepseek-flash\"\nprofile_pool = [\"slot1\"]\n",
        );
        let err = FleetConfig::from_growlight_toml(toml).unwrap_err();
        assert!(
            err.contains("profile_pool") && err.contains("claude"),
            "names key + reason: {err}",
        );
    }

    // ---- FleetProfileResolver (claude-login-switcher slice 009 step 1) -----

    #[test]
    fn resolver_pooled_claude_member_returns_the_pool_in_order() {
        let cfg = FleetConfig::from_growlight_toml(concat!(
            "fleet_enabled = true\n",
            "[[fleet]]\nagent = \"a\"\nprofile_pool = [\"slot1\", \"slot2\"]\n",
        ))
        .unwrap();
        let store = tempfile::tempdir().unwrap();
        let r = FleetProfileResolver::from_fleet_and_store(&cfg, Some(store.path()));
        assert_eq!(r.admission_profiles("a"), vec!["slot1", "slot2"]);
    }

    #[test]
    fn resolver_unpooled_claude_with_a_store_follows_active() {
        // No `profile_pool` ⇒ the resolver reads `<store>/active` at every
        // tick, so a `softfig claude-login use` moves the member's admission
        // the same way it moves its next spawn.
        let cfg = FleetConfig::from_growlight_toml(concat!(
            "fleet_enabled = true\n",
            "[[fleet]]\nagent = \"a\"\n",
        ))
        .unwrap();
        let store = tempfile::tempdir().unwrap();
        let r = FleetProfileResolver::from_fleet_and_store(&cfg, Some(store.path()));

        // No `active` symlink ⇒ `read_active` returns `HOME_SLOT`.
        assert_eq!(r.admission_profiles("a"), vec!["home"]);

        // Create a store slot and point `active` at it; the resolver sees the
        // new value on the next call (no caching).
        std::fs::create_dir(store.path().join("slot2")).unwrap();
        std::os::unix::fs::symlink(Path::new("slot2"), store.path().join("active")).unwrap();
        assert_eq!(r.admission_profiles("a"), vec!["slot2"]);
    }

    #[test]
    fn resolver_unpooled_claude_without_a_store_assumes_home() {
        // No store (no `$HOME` or $XDG_DATA_HOME) ⇒ there is no `active` to
        // read, so unpooled claude falls back to the `home` key. Keeps the
        // per-member hold's cardinality the same as the pre-switcher fleet.
        let cfg = FleetConfig::from_growlight_toml(concat!(
            "fleet_enabled = true\n",
            "[[fleet]]\nagent = \"a\"\n",
        ))
        .unwrap();
        let r = FleetProfileResolver::from_fleet_and_store(&cfg, None);
        assert_eq!(r.admission_profiles("a"), vec!["home"]);
    }

    #[test]
    fn resolver_opencode_member_contributes_no_profile() {
        // Opencode makes no Anthropic call — its admission_profiles is empty,
        // which `RateLimitHolds::member_fully_held` reads as "never held", the
        // intended structural property of a non-anthropic backend.
        let cfg = FleetConfig::from_growlight_toml(concat!(
            "fleet_enabled = true\n",
            "[[fleet]]\nagent = \"oc\"\nbackend = \"opencode\"\n",
            "model = \"deepseek/deepseek-flash\"\n",
        ))
        .unwrap();
        let store = tempfile::tempdir().unwrap();
        let r = FleetProfileResolver::from_fleet_and_store(&cfg, Some(store.path()));
        assert!(r.admission_profiles("oc").is_empty());
    }

    #[test]
    fn resolver_unknown_agent_returns_empty() {
        // An agent id not in the roster has no entry — the hold check must
        // treat it as "no profiles", not panic or default to `home`.
        let cfg = FleetConfig::from_growlight_toml(concat!(
            "fleet_enabled = true\n",
            "[[fleet]]\nagent = \"a\"\n",
        ))
        .unwrap();
        let r = FleetProfileResolver::from_fleet_and_store(&cfg, None);
        assert!(r.admission_profiles("ghost").is_empty());
    }

    #[test]
    fn resolver_follow_active_falls_back_to_home_on_a_bad_pointer() {
        // A pointer whose target is not a bare slot name is an error from
        // `read_active`; the resolver falls back to the `home` key rather
        // than quietly returning an empty vec (which would make the member
        // never-held). The pre-switcher behaviour is preserved on malformed
        // state.
        let cfg = FleetConfig::from_growlight_toml(concat!(
            "fleet_enabled = true\n",
            "[[fleet]]\nagent = \"a\"\n",
        ))
        .unwrap();
        let store = tempfile::tempdir().unwrap();
        // A regular file at `active` ⇒ `NotASymlink`.
        std::fs::write(store.path().join("active"), b"slot1").unwrap();
        let r = FleetProfileResolver::from_fleet_and_store(&cfg, Some(store.path()));
        assert_eq!(r.admission_profiles("a"), vec!["home"]);
    }
}
