//! The backend-agnostic agent supervision harness — everything a headless agent
//! child needs that is NOT specific to which CLI is being shelled
//! (opencode-fleet-backend slice 001).
//!
//! This module is the extraction of [`crate::claude_backend`]'s load-bearing
//! middle: the transient-scope wrapper, the health/stderr/rate observation cells,
//! the live scope + kill registries, and the two detached reader threads. All of
//! it is *supervision machinery*, not wire format — a second backend
//! (spec-agents §10 phase 2) implements the small [`BackendFlavor`] seam instead
//! of copy-pasting ~1000 lines of the daemon's kill-safety code.
//!
//! ## The seam
//!
//! A backend supplies exactly three things ([`BackendFlavor`]):
//!
//! - [`command_argv`](BackendFlavor::command_argv) — what goes AFTER
//!   `systemd-run … --`. The wrapper half is the harness's.
//! - [`generate_preapproval`](BackendFlavor::generate_preapproval) — fail-closed,
//!   called BEFORE exec (§15: a headless agent **errors out** on an un-approved
//!   tool, so a member whose pre-approval can't be written must not be spawned).
//! - [`new_observer`](BackendFlavor::new_observer) — this spawn's per-line fold:
//!   publish deltas, and record whatever budget/rate signal its wire format
//!   carries.
//!
//! Everything else — the scope naming/generation, the gentle build caps, the
//! heartbeat, the bounded stderr ring, the rolling-minute token meter, the
//! exit-time registry cleanup guarded by scope token — is shared and lives here.
//!
//! ## Why this is the load-bearing code
//!
//! Two incidents are encoded in it and must not be duplicated per backend: the
//! **kill-outside-the-lock** contract (incident-20260622 — [`AgentChild`] stays a
//! pure kill handle, health is a separate `Arc`-shared observation) and the
//! **transient-scope isolation** (incident growlightd-resource-down-build,
//! 2026-06-28 — a building agent's whole `agent → cargo → rustc` tree lives in its
//! own cgroup, never `softfig-growlightd.service`'s).
//!
//! ## Time
//!
//! The pure policy ([`crate::supervisor::Supervisor`]) stays time-injected. Only
//! this live binding reads the wall clock — at spawn (the initial heartbeat) and
//! on every stream line. The line loop is itself pure over a `BufRead` + an
//! injected clock ([`pump`]), so it is unit-proven with a scripted fixture and a
//! fake clock — no real agent CLI is ever spawned in tests.

use std::collections::{BTreeMap, VecDeque};
use std::ffi::OsString;
use std::io::{BufRead, BufReader};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;

use crate::config::BuildCaps;
use crate::control::{AgentChild, LiveKill};
use crate::preapproval::AgentPaths;
use crate::supervisor::{AgentBackend, AgentHealth, AgentSpec, SpawnError, SpawnKind};

/// Sentinel in [`AgentHealthState::exit_code`] meaning "still running".
const NOT_EXITED: i64 = i64::MIN;
/// Exit code recorded when a child ended but its code was unreadable (killed by a
/// signal, or the status couldn't be collected). Non-zero so it classifies as a
/// crash, never a clean (code-0) roll.
const UNKNOWN_EXIT: i32 = -1;
/// How many trailing stderr lines each agent's crash-diagnostics ring buffer
/// retains (crash-diagnostics slice 001). Bounded so a chatty child can't grow the
/// in-memory buffer without limit; the oldest line drops once the ring is full.
const STDERR_RING_MAX_LINES: usize = 50;
/// Per-line cap (chars) on a retained stderr line, so one pathological line can't
/// bloat the ring. Char-truncated (never mid-codepoint).
const STDERR_LINE_MAX_CHARS: usize = 512;
/// How many trailing stderr lines the `AgentCrashed` alert carries (the tail
/// surfaced to the human) — a subset of what the ring retains.
const STDERR_ALERT_TAIL_LINES: usize = 10;

/// The rolling window admission's TPM/RPM gate meters over: tokens/requests in
/// the trailing minute (spec §7 "tokens/requests per minute"). One minute.
const RATE_WINDOW_SECS: i64 = 60;

/// Cap on a rendered tool-call argument string, so one giant tool `input` can't
/// flood the event stream / GUI. Provider-neutral: every backend's observer
/// renders a tool call into one delta line, so the cap belongs beside the pipeline
/// they all publish on rather than in any one flavor.
pub(crate) const TOOL_RENDER_MAX_CHARS: usize = 200;

/// Truncate `s` to at most `max` **chars**, appending `…` when anything was cut.
/// Char-wise, because `String::truncate` panics mid-codepoint — a tool argument or
/// a stderr line is arbitrary UTF-8 from a child process.
pub(crate) fn truncate_chars(s: &str, max: usize) -> String {
    if s.chars().count() > max {
        let mut t: String = s.chars().take(max).collect();
        t.push('…');
        t
    } else {
        s.to_string()
    }
}

/// Shared, lock-free observation of one live agent: the Unix-seconds heartbeat
/// (bumped on every stream line) and the exit code once the child ends. The
/// reader thread writes it; the drive loop reads it via [`Harness::health`] to
/// build the [`AgentHealth`] it feeds [`crate::supervisor::Supervisor::poll`].
///
/// ## Why a shared health cell, not a method on [`AgentChild`]
///
/// [`AgentChild`] stays the pure *kill* handle (its only job is the
/// incident-20260622 kill-outside-the-lock contract). Health is a *separate*
/// observation the reader thread writes into an `AgentHealthState` shared by
/// `Arc`; the harness keeps a registry of those cells and the drive loop reads
/// them by agent id. This keeps lifecycle (kill) and observability (health)
/// decoupled and leaves the existing `AgentChild` fakes untouched.
#[derive(Debug)]
pub struct AgentHealthState {
    last_active: AtomicI64,
    exit_code: AtomicI64,
}

impl AgentHealthState {
    /// A fresh state for a just-spawned child whose first heartbeat is its spawn
    /// time (so a child that never emits a line still hangs only after the window).
    pub(crate) fn new(spawned_at: i64) -> Self {
        Self {
            last_active: AtomicI64::new(spawned_at),
            exit_code: AtomicI64::new(NOT_EXITED),
        }
    }

    /// Record stream activity at `now` — a heartbeat. Stores the latest stamp.
    pub(crate) fn touch(&self, now: i64) {
        self.last_active.store(now, Ordering::SeqCst);
    }

    /// Record the child's terminal exit code once it has ended.
    pub(crate) fn record_exit(&self, code: i32) {
        self.exit_code.store(code as i64, Ordering::SeqCst);
    }

    pub(crate) fn last_active(&self) -> i64 {
        self.last_active.load(Ordering::SeqCst)
    }

    /// The current [`AgentHealth`]: `Exited` once the child has ended, else
    /// `Alive` stamped with the last heartbeat. The Supervisor compares the stamp
    /// to its own injected clock, so no `now` is needed to build the value.
    pub fn observe(&self) -> AgentHealth {
        match self.exit_code.load(Ordering::SeqCst) {
            NOT_EXITED => AgentHealth::Alive {
                last_active: self.last_active(),
            },
            code => AgentHealth::Exited { code: code as i32 },
        }
    }
}

/// One agent's timestamped token/request samples over the trailing
/// [`RATE_WINDOW_SECS`], the live source of admission's short-window TPM/RPM gate
/// (spec §7 second window). **Provider-neutral** — tokens per minute is tokens
/// per minute, whichever CLI reported them; only the *parse* that produces a
/// sample is wire-specific (the flavor's [`LineObserver`] owns that). The reader
/// thread appends one sample per completed turn, the drive loop reads the
/// **fleet-wide** sum via [`Harness::rate_used`]. Samples older than the window
/// are pruned on every append and read, so the cell is self-bounding and a
/// retired agent's burst ages out without an explicit forget.
#[derive(Debug, Default)]
pub struct AgentRateState {
    /// Append-ordered samples; pruned to the trailing window on touch.
    inner: Mutex<Vec<RateSample>>,
}

/// One observed turn: when it completed (`at`, unix secs) and the tokens it cost.
/// A request tick is implicit (one sample == one completed turn == one request).
#[derive(Debug, Clone, Copy)]
struct RateSample {
    at: i64,
    tokens: u64,
}

impl AgentRateState {
    /// Record one completed turn's token cost at `at` (the reader's clock). Prunes
    /// anything already outside the trailing window so the buffer can't grow
    /// unbounded between reads.
    pub(crate) fn record(&self, at: i64, tokens: u64) {
        let mut v = self.inner.lock().unwrap();
        v.push(RateSample { at, tokens });
        let cutoff = at - RATE_WINDOW_SECS;
        v.retain(|s| s.at > cutoff);
    }

    /// `(tokens, requests)` observed within the trailing `RATE_WINDOW_SECS` of
    /// `now`. Prunes expired samples as it reads (the drive loop reads every tick,
    /// so the buffer stays small). A retired agent's stale burst contributes 0
    /// once it ages past the window.
    pub(crate) fn window(&self, now: i64) -> (u64, u64) {
        let cutoff = now - RATE_WINDOW_SECS;
        let mut v = self.inner.lock().unwrap();
        v.retain(|s| s.at > cutoff);
        let tokens = v.iter().map(|s| s.tokens).sum();
        (tokens, v.len() as u64)
    }
}

/// Shared per-agent ring buffer of the child's most recent stderr lines
/// (crash-diagnostics slice 001). growlightd launches the peer with **piped**
/// stderr and a reader thread ([`drain_stderr`]) tails it into this bounded
/// [`VecDeque`] (oldest dropped past [`STDERR_RING_MAX_LINES`]), so a crash carries
/// a *reason* — not just a non-zero exit code, the gap that made the 2026-07-01
/// wifi crash loop only inferable. Sibling to [`AgentHealthState`]: one more
/// decoupled observation of a live agent, held in the harness's per-agent registry
/// and read via [`Harness::stderr_tail`] when the supervisor classifies a crash.
///
/// **Intentionally in-memory + ephemeral** (SSD-wear, Surface Go 3): the buffer is
/// lost on a growlightd restart; the crash *alert* carries the diagnostic forward,
/// never a persisted `stderr.log`.
#[derive(Debug, Default)]
pub struct AgentStderrState {
    inner: Mutex<VecDeque<String>>,
}

impl AgentStderrState {
    /// Append one drained stderr line, char-truncated to [`STDERR_LINE_MAX_CHARS`],
    /// dropping the oldest once the ring exceeds [`STDERR_RING_MAX_LINES`]. Called
    /// once per non-empty line by the reader thread.
    fn push_line(&self, line: &str) {
        let line = truncate_chars(line, STDERR_LINE_MAX_CHARS);
        let mut buf = self.inner.lock().unwrap();
        buf.push_back(line);
        while buf.len() > STDERR_RING_MAX_LINES {
            buf.pop_front();
        }
    }

    /// The last `n` retained lines (oldest→newest) — the crash-alert tail. At most
    /// [`STDERR_RING_MAX_LINES`] are retained; `n` caps what the alert carries.
    pub(crate) fn tail(&self, n: usize) -> Vec<String> {
        let buf = self.inner.lock().unwrap();
        let start = buf.len().saturating_sub(n);
        buf.iter().skip(start).cloned().collect()
    }
}

/// Drain an agent's piped stderr to EOF, appending each non-empty line into the
/// bounded [`AgentStderrState`] ring (crash-diagnostics slice 001). The SAME
/// deadlock-safe shape [`pump`] uses on stdout: a blocked `lines()` reader holds NO
/// lock, so an actively-drained pipe never fills — the deadlock the old
/// `Stdio::null()` comment warned of applies only to an *unread* pipe, not a
/// drained one. Trailing whitespace is trimmed (leading indentation kept, so a
/// stack trace stays readable); a blank line carries no diagnostic and is skipped.
/// Pure over its `reader` seam: a test drives it with a scripted fixture and
/// asserts the ring bound (oldest-dropped), no real spawn.
pub(crate) fn drain_stderr<R: BufRead>(reader: R, buf: &AgentStderrState) {
    for line in reader.lines() {
        let Ok(line) = line else { break };
        let line = line.trim_end();
        if line.is_empty() {
            continue;
        }
        buf.push_line(line);
    }
}

/// What kind of error a member's stdout stream ended with (task 070) — the
/// provider-neutral shape of the *in-band* failure a headless member prints on
/// STDOUT, which the stderr ring never sees (stderr carries only the
/// `systemd-run` banner). The wire-specific detection is the flavor's
/// ([`crate::claude_backend::stream_error_for_line`]); this is the latched value
/// the drive loop classifies and enriches with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamErrorKind {
    /// An API rate-limit rejection — a 429 / `usage_limit_reached` / `rate_limit`
    /// error. A member dying on one is a rate-limit death, not a crash (task 070).
    RateLimit,
    /// The configured `--model` was refused by the backend (claude-model-select
    /// slice 003 — the probe found a 404 `model_not_found` on the terminal
    /// `result` line, plus `[claude-code:unrecognized_model]` on stderr). A
    /// member dying on this is a configuration refusal, not a crash: the
    /// supervisor parks the member (no backoff, no spin re-roll) and surfaces
    /// a visible alert naming the bad model, since no retry will succeed until
    /// the roster or item declaration is edited.
    ModelRefused,
    /// Any other in-band stream error (a permission failure, a provider error) —
    /// still the crash *reason*, but not a rate-limit signal.
    Other,
}

/// One latched stdout stream error: its kind, the human-readable text, and —
/// for a [`StreamErrorKind::RateLimit`] error — the concrete reopen instant
/// (unix secs) the drive loop's timed hold should wait until: the wire's
/// `resetsAt` when it gave one, else a pinned fail-safe the backend derives
/// at record time (the [`WindowTrip`](crate::claude_backend) policy, task 037
/// fix ①). Always concrete for a rate-limit error, so a member killed by the
/// quota wall is held to a REAL future instant, never re-rolled blind.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamError {
    /// Which class of failure this was.
    pub kind: StreamErrorKind,
    /// The last error's text (char-truncated), for the alert body.
    pub text: String,
    /// When a rate-limit error's window may be re-probed (`None` for an
    /// [`StreamErrorKind::Other`] error — nothing to hold for).
    pub resets_at: Option<i64>,
}

impl StreamError {
    /// Whether this is a rate-limit signal (task 070's classifier).
    pub fn is_rate_limit(&self) -> bool {
        self.kind == StreamErrorKind::RateLimit
    }

    /// Whether this is a model-refused signal (claude-model-select slice 003).
    /// A member dying on this is parked by the supervisor rather than crashed.
    pub fn is_model_refused(&self) -> bool {
        self.kind == StreamErrorKind::ModelRefused
    }
}

/// Shared per-agent latch of the member's most recent **stdout** stream error
/// (task 070) — the in-band API failure a headless member prints on STDOUT, which
/// the stderr ring is structurally blind to. The flavor's line fold records it
/// (the SAME `Arc` is replaced on every re-roll, mirroring the health/stderr
/// cells); the drive loop reads it through [`crate::drive_loop::AgentStreamErrSource`]
/// to classify a crash-exit that coincides with a 429 / `usage_limit_reached`
/// error as a rate-limit death, and to enrich a genuine `AgentCrashed` alert with
/// the *real* reason instead of the bare `systemd-run` banner. Sibling to
/// [`AgentHealthState`] / [`AgentStderrState`]: one more decoupled observation of
/// a live agent.
#[derive(Debug, Default)]
pub struct AgentStreamErrState {
    inner: Mutex<Option<StreamError>>,
}

impl AgentStreamErrState {
    /// Record the latest stream error (last-write-wins — the error that matters
    /// is the one the session *died* on). Char-truncates the text so a giant
    /// provider payload can't balloon the latched cell.
    pub(crate) fn record(&self, err: StreamError) {
        let mut err = err;
        err.text = truncate_chars(&err.text, STDERR_LINE_MAX_CHARS);
        *self.inner.lock().unwrap() = Some(err);
    }

    /// The most recent stream error, or `None` if the stream ended clean.
    pub fn observe(&self) -> Option<StreamError> {
        self.inner.lock().unwrap().clone()
    }
}

/// One backend's per-spawn fold over its child's stdout lines — the ONLY
/// wire-format-aware step in the reader thread. The harness has already stamped
/// the line's arrival (`at`) and bumped the heartbeat; the observer turns the line
/// into whatever its format carries: content deltas published on the hub, a
/// budget/reserve reading, a token sample for the rolling-minute meter.
///
/// `&self` (not `&mut self`): an observer holds `Arc`-shared cells, so the reader
/// thread needs no exclusive borrow and a test can drive the same fold over a
/// borrowed fixture.
pub trait LineObserver: Send {
    /// Fold one non-empty, trimmed stdout line that arrived at `at` (unix secs).
    fn observe(&self, line: &str, at: i64);

    /// The child's stdout reached EOF at `at`: the run is over. Called once, after
    /// the last [`observe`](Self::observe) and BEFORE the reader thread records the
    /// exit, so whatever this settles is in place by the time the drive loop sees
    /// the agent `Exited` and reads its crash reason.
    ///
    /// Required, not defaulted, like every [`BackendFlavor`] method: a format whose
    /// run-end carries no line (opencode 2.x streams no final `step_finish`) must
    /// say what it does here, and one that needs nothing says so.
    fn finish(&self, at: i64);
}

/// One environment change a flavor asks of a spawn: `Some(value)` sets the
/// variable on the child, `None` removes it from what the child would inherit
/// from growlightd (claude-login-switcher slice 007: a pooled member on the
/// `home` slot must run with `CLAUDE_CONFIG_DIR` unset even if growlightd has it).
pub type EnvChange = (OsString, Option<OsString>);

/// What a specific agent CLI supplies to the shared [`Harness`] — the whole
/// backend seam (spec-agents §10 phase 2). Six methods: the fail-closed
/// pre-approval, the command after the scope wrapper's `--`, the child's extra
/// environment and working directory, the post-spawn commit, and the per-line
/// fold.
///
/// Every method is REQUIRED, none defaulted, deliberately: the seam's whole
/// hazard is that a backend which silently omits something a headless agent needs
/// produces a spawned-but-doomed session rather than an error (§15). A flavor that
/// wants nothing says so — see [`ClaudeFlavor`](crate::claude_backend)'s empty
/// env / `None` cwd, which is a statement, not an omission.
///
/// `Debug + Send + Sync` because the harness holds it behind an `Arc` shared with
/// every spawn's reader thread.
pub trait BackendFlavor: std::fmt::Debug + Send + Sync {
    /// Pre-spawn admission preflight — the hook that lets a backend's own
    /// picker refuse a spawn BEFORE any pre-approval files are rewritten
    /// (claude-login-pool-wiring slice 002 M-B part 2). The harness calls this
    /// FIRST, before [`generate_preapproval`](Self::generate_preapproval), so
    /// an `Err([`SpawnKind::Hold`])` keeps `inject.sh`/`loop.json`/`mcp.json`
    /// unchanged on a per-profile exhaustion — the per-tick file churn fix.
    ///
    /// The default is `Ok(())`: a backend without a per-spawn picker (opencode,
    /// a bare claude flavor with no `profile_pool`) runs no preflight and
    /// cannot stall this way. ClaudeFlavor overrides to run its pool-slot
    /// picker here and cache the pick for [`child_env`](Self::child_env).
    fn preflight(&self, _agent: &str) -> Result<(), crate::supervisor::SpawnKind> {
        Ok(())
    }

    /// Generate THIS agent's pre-approval BEFORE exec, fail-closed (§15): a
    /// headless agent errors out on the first un-approved tool, so an agent whose
    /// pre-approval can't be written must NOT be spawned. The `Err` becomes the
    /// [`SpawnError`] the drive loop surfaces as an operator alert — the flavor
    /// owns the message so it can name its own generator. `choice` is the same
    /// per-spawn model [`command_argv`](Self::command_argv) gets, so a config
    /// that depends on the model (opencode's `[depth.model."…"]` switches) is
    /// generated for the model the member actually runs.
    fn generate_preapproval(
        &self,
        agent: &str,
        choice: Option<&softfig_ipc::model_choice::ModelChoice>,
    ) -> Result<AgentPaths, SpawnError>;

    /// The command argv (program first) that goes AFTER `systemd-run … --`, given
    /// the agent being launched and the paths this spawn's pre-approval just
    /// wrote. The scope wrapper half is the harness's ([`scope_wrapper_argv`]) —
    /// this is only the backend's own invocation. `agent` is passed because a
    /// backend may need to name the member on its own command line (opencode's
    /// `--agent`), which the paths alone do not carry. `choice` is the resolved
    /// per-spawn model (queue-v2-scheduling slice 006 + claude-model-select
    /// slice 003): `Some(ModelChoice{backend: Opencode, …})` pins an opencode
    /// member's `--model` argv for THIS spawn; `Some(ModelChoice{backend:
    /// Claude, …})` pins a claude member's `--model`/`--effort` argv for THIS
    /// spawn; `None` runs the backend's roster default. Each flavor matches on
    /// the backend of the choice and ignores a mismatch (defensive — the drive
    /// loop never routes a claude choice to opencode or vice versa).
    fn command_argv(
        &self,
        agent: &str,
        paths: &AgentPaths,
        choice: Option<&softfig_ipc::model_choice::ModelChoice>,
    ) -> Vec<OsString>;

    /// Extra environment variables this spawn's child needs, given the agent
    /// being launched and the paths its pre-approval just wrote. Applied on
    /// top of growlightd's own environment, which the child inherits.
    ///
    /// `systemd-run --scope` runs the command as its **own child** in the new
    /// scope (unlike `--service`, which goes through PID 1), so the environment
    /// and working directory set here reach the real process.
    ///
    /// claude carries its per-agent config on argv (`--settings`/`--mcp-config`),
    /// so its only env is the claude-login slot (`claude-login-switcher` slice
    /// 007): `CLAUDE_CONFIG_DIR` set to the member's store slot, removed for a
    /// pooled member on `home`, and nothing at all for an unpooled member while
    /// the human's active slot is `home`. `HOME` is never touched.
    /// opencode has no such flags: its single generated config is named by
    /// `OPENCODE_CONFIG`, so for it this is as load-bearing as the pre-approval
    /// it points at.
    ///
    /// `Err` fails the spawn closed (e.g. a slot whose directory or credential
    /// is missing). A member meant for one account must not silently fall back
    /// to another — that is the exact hazard the switcher removes.
    ///
    /// Called before the spawn, which may still fail: anything that must only
    /// be recorded for a session that really started belongs in
    /// [`spawned`](Self::spawned).
    fn child_env(
        &self,
        agent: &str,
        paths: &AgentPaths,
    ) -> Result<Vec<EnvChange>, crate::supervisor::SpawnKind>;

    /// The directory the child runs in, or `None` to inherit growlightd's own.
    /// Constant per backend, so it takes no per-spawn input.
    fn working_dir(&self) -> Option<PathBuf>;

    /// `agent`'s child was launched: called once, right after `cmd.spawn()`
    /// succeeds and never after a failed one. claude commits the slot it chose
    /// in [`child_env`](Self::child_env) here (its pin and pick history), so a
    /// spawn that never started leaves no trace in the picker's history.
    fn spawned(&self, agent: &str);

    /// Build this spawn's [`LineObserver`], installing any per-agent cell the
    /// flavor keeps (e.g. claude's account-wide reserve cell). Called once per
    /// spawn BEFORE the reader thread starts. `spec` is the spawn's own (its
    /// agent, resolved model and telemetry tags). `rate` is the harness's meter
    /// for this spawn — the flavor feeds it from whatever its wire format reports
    /// as a completed turn's token cost.
    fn new_observer(&self, spec: &AgentSpec, rate: Arc<AgentRateState>) -> Box<dyn LineObserver>;
}

/// Tail an agent's stdout to EOF, bumping `health`'s heartbeat on every non-empty
/// line and handing each to `observer` for the backend's wire-format fold. Pure
/// over its `reader` / `now` seams: a test drives it with a scripted fixture + fake
/// clock, no real spawn.
///
/// Any line from the child is a sign of life → heartbeat, even if it carries no
/// renderable delta. The arrival is stamped ONCE per line and shared with the
/// observer, so the heartbeat and whatever the observer meters agree on one clock
/// reading (and a test clock advances once per line).
///
/// At EOF (or a read error, which ends the stream the same way) the observer's
/// [`finish`](LineObserver::finish) runs, stamped with one more clock reading. It
/// is not a heartbeat: the child is ending, not alive.
pub(crate) fn pump<R: BufRead>(
    reader: R,
    health: &AgentHealthState,
    observer: &dyn LineObserver,
    now: &dyn Fn() -> i64,
) {
    for line in reader.lines() {
        let Ok(line) = line else { break };
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let at = now();
        health.touch(at);
        observer.observe(line, at);
    }
    observer.finish(now());
}

/// Fold each agent's `(tokens, requests)` trailing-minute window into the
/// fleet-wide `(tpm_used, rpm_used)`, saturating into the `RateState`'s `u32`
/// fields so a hot fleet can never overflow-panic. Pure — the fleet-wide summing
/// the live [`crate::drive_loop::LiveRate`] gate depends on, proven directly.
pub(crate) fn sum_rate_windows(per_agent: impl Iterator<Item = (u64, u64)>) -> (u32, u32) {
    let (mut tokens, mut reqs) = (0u64, 0u64);
    for (t, r) in per_agent {
        tokens = tokens.saturating_add(t);
        reqs = reqs.saturating_add(r);
    }
    let sat = |v: u64| v.min(u32::MAX as u64) as u32;
    (sat(tokens), sat(reqs))
}

/// The transient-scope base unit name for `agent`: `growlight-agent-<id>`,
/// sanitized to the systemd unit-name charset (anything outside `[A-Za-z0-9_-]`
/// becomes `-`). Agent ids are lowercase slugs already, so this is normally a
/// no-op; the sanitize is a defensive belt so an exotic id can never produce an
/// invalid `--unit=` (which would fail the whole spawn).
pub(crate) fn scope_base_name(agent: &str) -> String {
    let safe: String = agent
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '-'
            }
        })
        .collect();
    format!("{}{safe}", softfig_ipc::member::SCOPE_PREFIX)
}

/// The transient-scope base unit name for THIS spawn of `agent`, with a unique
/// per-spawn `generation` suffix: `growlight-agent-<id>-<gen>` (peer-isolation
/// hardening slice 002, `scope-name-reuse-race-on-reroll`).
///
/// The bare per-agent name ([`scope_base_name`]) is a pure function of the id, so
/// a clean within-item handoff (`Supervisor::roll` ⇒ no-backoff re-spawn ≤1s
/// later) reused it while systemd's async GC of the just-exited `--collect` scope
/// might not have finished — `systemd-run --unit=<same>` then fails *"unit already
/// exists"*, recorded as a non-zero exit ⇒ a spurious `AgentCrashed` + a backoff.
/// A monotonic generation makes every spawn's unit name distinct, so the
/// name-reuse window is closed structurally rather than papered over with a retry.
pub(crate) fn scope_base_name_gen(agent: &str, generation: u64) -> String {
    format!("{}-{generation}", scope_base_name(agent))
}

/// Build the `systemd-run` cap flags (the scope options BEFORE the `--`) that
/// GENTLY throttle an agent's build subtree without ever aborting it
/// (peer-isolation slice 002; human direction 2026-06-28): a low
/// `CARGO_BUILD_JOBS` env (fewer parallel `rustc` → lower peak RAM), a low
/// `RUST_TEST_THREADS` env (fewer tests in flight per test binary), a SOFT
/// `--property=MemoryHigh` (the kernel throttles + reclaims past it, never
/// OOM-kills), and a deprioritizing `--property=CPUWeight`. Deliberately NEVER
/// `MemoryMax` (the hard OOM-kill cap) nor a tight `TasksMax` (a `fork` EAGAIN) —
/// either would crash the `cargo build`/`test` the agent is blocked on. Each cap
/// is emitted only when configured (`None` ⇒ omitted), so an all-`None`
/// [`BuildCaps`] yields the un-throttled un-capped argv. Pure: the flag shape is
/// unit-asserted without a real `systemd-run`.
pub(crate) fn build_cap_args(caps: &BuildCaps) -> Vec<OsString> {
    let mut args = Vec::new();
    if let Some(jobs) = caps.cargo_build_jobs {
        args.push(format!("--setenv=CARGO_BUILD_JOBS={jobs}").into());
    }
    if let Some(threads) = caps.test_threads {
        args.push(format!("--setenv=RUST_TEST_THREADS={threads}").into());
    }
    if let Some(high) = &caps.memory_high {
        args.push(format!("--property=MemoryHigh={high}").into());
    }
    if let Some(weight) = caps.cpu_weight {
        args.push(format!("--property=CPUWeight={weight}").into());
    }
    // A hard ceiling on CPU time, still a throttle: the build only runs slower.
    if let Some(quota) = &caps.cpu_quota {
        args.push(format!("--property=CPUQuota={quota}").into());
    }
    args
}

/// Build the **wrapper half** of an agent spawn's argv — everything up to and
/// including the `--` separator, after which the backend's own
/// [`command_argv`](BackendFlavor::command_argv) is appended. This is the piece
/// that puts the child's whole `agent → cargo → rustc` process tree in a cgroup
/// SEPARATE from `softfig-growlightd.service` (incident
/// growlightd-resource-down-build, 2026-06-28: a building agent in the shared
/// service cgroup peaked at 4.6 GB → EAGAIN → growlightd caught a SIGTERM and,
/// being crash-restart-only, stayed down).
///
/// `systemd-run --user --scope --collect --unit=growlight-agent-<id>-<gen> <caps> --`:
/// - `--scope` (not `--service`) runs the command synchronously as our child,
///   inheriting our stdin/stdout/stderr — so the stdout tail still reads the
///   agent's output directly (the wrapper must not eat it).
/// - `--collect` garbage-collects the scope on exit, leaving no residue.
/// - `--unit=` names it per-spawn (a unique generation suffix, slice 002) so a
///   kill / re-roll / on-device cgroup check can address exactly this spawn's
///   scope, and a no-backoff re-roll never collides with the GC of the prior one.
/// - `<caps>` are the slice-002 GENTLE build throttle ([`build_cap_args`]):
///   scope options (so they apply before the command runs) that only SLOW a
///   build, never kill it. They MUST precede the `--`.
///
/// Pure: a unit test asserts the wrapping shape without a real `systemd-run`
/// (the on-device `/proc/<pid>/cgroup` check is a deferred §7b run).
pub(crate) fn scope_wrapper_argv(scope_base: &str, caps: &BuildCaps) -> Vec<OsString> {
    let mut argv: Vec<OsString> = vec![
        "systemd-run".into(),
        "--user".into(),
        "--scope".into(),
        "--collect".into(),
        format!("--unit={scope_base}").into(),
    ];
    argv.extend(build_cap_args(caps));
    argv.push("--".into());
    argv
}

/// The full argv (program first) for one spawn: the [`scope_wrapper_argv`] half,
/// then the backend's own `command` after the `--`. The ONE place the two halves
/// are joined — [`Harness::spawn`] shells exactly this, so a backend's argv can be
/// asserted byte-for-byte by composing the same two production pieces (there is no
/// second, test-only join that could drift from the real one).
pub(crate) fn spawn_argv(
    scope_base: &str,
    caps: &BuildCaps,
    command: Vec<OsString>,
) -> Vec<OsString> {
    let mut argv = scope_wrapper_argv(scope_base, caps);
    argv.extend(command);
    argv
}

/// Build the `systemctl` argv that SIGKILLs an agent's whole transient scope —
/// every pid in the cgroup, so a `cargo`/`rustc` build subtree dies with the
/// agent. We kill the SCOPE, not just the `systemd-run` controller process: the
/// controller alone would leave the build subtree orphaned inside the scope.
/// Pure so the kill shape is unit-proven without a real scope. Shared with the
/// boot reconciler ([`crate::reconcile`]), which SIGKILLs stray scopes left by a
/// prior growlightd generation with the exact same kill shape.
pub(crate) fn scope_kill_argv(unit: &str) -> Vec<String> {
    vec![
        "--user".to_string(),
        "kill".to_string(),
        "--signal=SIGKILL".to_string(),
        unit.to_string(),
    ]
}

/// Build the `systemctl --user set-property --runtime <unit> …` argv that pushes
/// the **LIVE-applicable** GENTLE caps onto a RUNNING agent scope (peer-isolation
/// slice 003). Only the two *scope properties* are emitted — a `MemoryHigh` SOFT
/// throttle and a deprioritizing `CPUWeight`; `CARGO_BUILD_JOBS` is an **env var**,
/// not a scope property, so it is DELIBERATELY never here (it takes effect at the
/// next spawn, not live). `--runtime` keeps the change transient (it dies with the
/// scope, never persisted to a drop-in).
///
/// Returns `None` when neither live property is set — there is nothing to push, so
/// the caller shells nothing (an empty `set-property` would be a pointless call).
/// Pure: the argv shape is unit-asserted without a real `systemctl`. Stays
/// throttle-not-kill by construction — there is no `MemoryMax` arg to emit.
pub(crate) fn set_property_argv(
    unit: &str,
    memory_high: Option<&str>,
    cpu_weight: Option<u32>,
) -> Option<Vec<String>> {
    let mut props = Vec::new();
    if let Some(high) = memory_high {
        props.push(format!("MemoryHigh={high}"));
    }
    if let Some(weight) = cpu_weight {
        props.push(format!("CPUWeight={weight}"));
    }
    if props.is_empty() {
        return None; // nothing live to apply
    }
    let mut argv = vec![
        "--user".to_string(),
        "set-property".to_string(),
        "--runtime".to_string(),
        unit.to_string(),
    ];
    argv.extend(props);
    Some(argv)
}

/// Best-effort: push the live `MemoryHigh`/`CPUWeight` of `caps` onto the running
/// scope `unit` via `systemctl --user set-property --runtime` (slice 003). Returns
/// `true` only if a `set-property` actually ran and succeeded.
///
/// **Invariant 5: a failed live push is LOGGED and swallowed, never failing the
/// verb** (hardening slice 003 — the code previously swallowed *without* logging,
/// then the reply misreported it as "no scopes"). A push the running scope REJECTS
/// (a bad value, a permission error, a transient `systemctl`) is logged with the
/// failing unit + systemd's stderr and returns `false` — the next-spawn caps (the
/// shared cell) already carry the change, so the agent picks up the new throttle
/// when it (re-)spawns. The reply distinguishes this "targeted but failed" outcome
/// from "no scopes targeted" via the M-of-N counts (slice 004). The `None` argv
/// (nothing live to push — only `CARGO_BUILD_JOBS` would change) is NOT a failure
/// and is not logged. Must be called OUTSIDE the daemon lock (it shells a
/// subprocess that may block — the kill-safety lock-ordering discipline).
pub(crate) fn apply_set_property(unit: &str, caps: &BuildCaps) -> bool {
    let Some(argv) = set_property_argv(unit, caps.memory_high.as_deref(), caps.cpu_weight) else {
        return false; // only CARGO_BUILD_JOBS changed → nothing live to push (not a failure)
    };
    match Command::new("systemctl")
        .args(&argv)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .output()
    {
        Ok(out) if out.status.success() => true,
        Ok(out) => {
            // Invariant 5: log + swallow (the persist path at server.rs already logs;
            // this matches it). The next-spawn caps still took the change.
            eprintln!(
                "growlightd set_resources: live set-property on {unit} failed (exit {:?}): {}; \
                 next-spawn caps still updated",
                out.status.code(),
                String::from_utf8_lossy(&out.stderr).trim(),
            );
            false
        }
        Err(e) => {
            eprintln!(
                "growlightd set_resources: could not run systemctl set-property on {unit} ({e}); \
                 next-spawn caps still updated"
            );
            false
        }
    }
}

/// Wall-clock Unix seconds for the live heartbeat / spawn stamps. The pure policy
/// stays time-injected; only this live binding reads the clock.
pub(crate) fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// The killable handle for a live agent child (the [`AgentChild`] contract),
/// whichever backend spawned it. The child runs inside a per-agent transient scope
/// (`scope_unit`), so `kill` SIGKILLs the whole SCOPE cgroup — not just the
/// `systemd-run` controller — best effort and OUTSIDE the daemon lock; that takes
/// down any `cargo`/`rustc` build subtree too. The processes dying closes stdout,
/// so the reader thread reaps and records the exit; the `--collect` scope is then
/// GC'd once empty.
#[derive(Debug)]
pub(crate) struct ScopedChild {
    child: Arc<Mutex<Child>>,
    scope_unit: String,
}

impl AgentChild for ScopedChild {
    fn kill(&self) {
        // Kill the SCOPE first: `systemctl --user kill` reaches every pid in the
        // agent's cgroup, so the build subtree dies with the agent (the controller
        // alone would orphan it). Best-effort — a never-started or already-gone
        // scope just errors, which is fine.
        let _ = Command::new("systemctl")
            .args(scope_kill_argv(&self.scope_unit))
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        // Then reap the `systemd-run` controller handle directly (already-exited
        // ⇒ Err, fine). We do NOT wait() — the reader thread reaps on stdout EOF.
        // Called outside the daemon lock (incident 20260622).
        let _ = self.child.lock().unwrap().kill();
    }
}

/// The launch-time guard verification (review 064 D3) a [`Harness`] runs before
/// every member spawn: the installed opencode plugin and the garden-root
/// `opencode.json`, byte-compared against a fresh render. Any drifted path
/// refuses the spawn (naming `softfig agents scaffold`), because a shell-capable
/// session that wrote the mount directly is answered by the next launch, not the
/// next tool call (spec-depth §8a).
#[derive(Debug, Clone)]
pub struct GuardCheck {
    /// The garden root — where `opencode.json` lives and what the plugin scopes to.
    pub garden_root: PathBuf,
    /// The `softfig` binary the scaffold rendered the plugin with.
    pub softfig_bin: PathBuf,
    /// opencode's global config dir (`$XDG_CONFIG_HOME/opencode`), whose
    /// `plugins/softfig-depth.ts` the scaffold wrote.
    pub opencode_dir: PathBuf,
    /// Whether the plugin is expected here (opencode installed + supported).
    /// `false` on a claude-only device, which has no plugin and must still launch.
    pub expect_plugin: bool,
}

/// The backend-agnostic supervision harness: spawns a [`BackendFlavor`]'s child
/// inside its own transient systemd user scope, tracks the per-agent health /
/// stderr / rate cells the drive loop reads, and owns the live scope + kill
/// registries the daemon addresses.
///
/// A concrete backend (e.g. [`crate::claude_backend::ClaudeBackend`]) is a thin
/// wrapper: it holds a `Harness` plus whatever wire-specific state its flavor
/// needs, and forwards its `AgentBackend`/health/rate/stderr surface here.
#[derive(Debug)]
pub struct Harness {
    /// The backend-specific half of every spawn, shared by `Arc` with each
    /// spawn's reader thread.
    flavor: Arc<dyn BackendFlavor>,
    /// The launch-time guard verification (review 064 D3): what [`spawn`]
    /// byte-checks before it generates a member's pre-approval, so a tampered or
    /// absent depth guard refuses to spawn rather than run the member unguarded.
    /// `None` (the default for every construction that does not opt in) runs no
    /// check; the fleet assembly installs it via [`Harness::with_guard`].
    guard: Option<GuardCheck>,
    /// The GENTLE per-agent build-resource caps (peer-isolation slice 002) spliced
    /// into every spawn's transient scope: a low `CARGO_BUILD_JOBS` + a SOFT
    /// `MemoryHigh` + a deprioritizing `CPUWeight`. They THROTTLE a building agent,
    /// never kill it (no `MemoryMax` / tight `TasksMax`).
    ///
    /// **Live (slice 003):** held behind a shared `Arc<Mutex<…>>` the daemon also
    /// holds, so the `set_resources` verb adjusts the throttle the NEXT spawn uses
    /// without a restart — [`spawn`](Harness::spawn) reads the *current* caps off
    /// this cell each time, never a value baked in at construction.
    build_caps: Arc<Mutex<BuildCaps>>,
    /// Per-agent health cells, keyed by agent id; re-spawn (re-roll) replaces the
    /// agent's cell with a fresh one.
    agents: Mutex<BTreeMap<String, Arc<AgentHealthState>>>,
    /// Per-agent rolling-minute rate meters, keyed by agent id; the live
    /// [`crate::drive_loop::LiveRate`] source sums these fleet-wide via
    /// [`rate_used`](Harness::rate_used) to feed admission's TPM/RPM gate
    /// (spec §7 second window). Re-spawn replaces the cell.
    rates: Mutex<BTreeMap<String, Arc<AgentRateState>>>,
    /// Per-agent stderr ring buffers (crash-diagnostics slice 001), keyed by agent
    /// id; the reader thread drains the child's piped stderr into the agent's cell,
    /// and [`stderr_tail`](Harness::stderr_tail) reads the tail when the drive loop
    /// enriches an `AgentCrashed` alert. Re-spawn (re-roll) replaces the cell, so
    /// the tail is always the CURRENT generation's — the same lifecycle as
    /// `agents`/`rates`. In-memory + ephemeral by design (no `stderr.log`).
    stderrs: Mutex<BTreeMap<String, Arc<AgentStderrState>>>,
    /// Monotonic per-spawn generation (slice 002): each spawn bumps it so the
    /// transient-scope `--unit=` name (`growlight-agent-<id>-<gen>`) is unique,
    /// closing the re-roll-vs-GC name-reuse race structurally.
    scope_gen: AtomicU64,
    /// The live agent→running-scope-unit registry (slice 002), shared by `Arc`
    /// with the daemon so `set_resources` addresses the *actually-running* scope
    /// units (whose names now carry a generation), not a re-derived roster name.
    /// A spawn records `agent → growlight-agent-<id>-<gen>.scope`; the reader
    /// thread removes it on exit (guarded by unit, so a re-roll's newer entry is
    /// never clobbered). An entry is the live, current scope for that agent.
    live_scopes: Arc<Mutex<BTreeMap<String, String>>>,
    /// The live agent→kill-handle registry (audit slice 005), shared by `Arc`
    /// with the daemon so `force_stop --hard-kill` / `request_restart` reach the
    /// agent the supervisor is actually running. Each spawn records a
    /// [`LiveKill`] here (its [`ScopedChild`] handle + the `.scope` token);
    /// [`Daemon::hard_kill_agent`](crate::daemon::Daemon::hard_kill_agent) takes
    /// the handle out under this registry's lock and `kill`s it OUTSIDE the lock.
    /// The reader thread removes the entry on exit, guarded by the scope token so
    /// a re-roll's newer handle is never clobbered — the exact lifecycle of
    /// `live_scopes`, carrying the kill handle alongside the scope name.
    pub(crate) kill_handles: Arc<Mutex<BTreeMap<String, LiveKill>>>,
}

impl Harness {
    /// A harness supervising `flavor`'s children, capping each spawn's scope from
    /// the shared `build_caps` cell and recording it in the daemon-shared
    /// `live_scopes` / `kill_handles` registries.
    pub fn new(
        flavor: Arc<dyn BackendFlavor>,
        build_caps: Arc<Mutex<BuildCaps>>,
        live_scopes: Arc<Mutex<BTreeMap<String, String>>>,
        kill_handles: Arc<Mutex<BTreeMap<String, LiveKill>>>,
    ) -> Self {
        Self {
            flavor,
            build_caps,
            guard: None,
            agents: Mutex::new(BTreeMap::new()),
            rates: Mutex::new(BTreeMap::new()),
            stderrs: Mutex::new(BTreeMap::new()),
            scope_gen: AtomicU64::new(0),
            live_scopes,
            kill_handles,
        }
    }

    /// Install the launch-time guard verification (review 064 D3): `spawn` then
    /// refuses to launch a member whose depth guard is missing or drifted.
    pub fn with_guard(mut self, guard: GuardCheck) -> Self {
        self.guard = Some(guard);
        self
    }

    /// `agent`'s current health (heartbeat-or-exit), or `None` if this harness
    /// never spawned it. The drive loop calls this each cycle to feed
    /// [`crate::supervisor::Supervisor::poll`].
    pub fn health(&self, agent: &str) -> Option<AgentHealth> {
        self.agents.lock().unwrap().get(agent).map(|s| s.observe())
    }

    /// The **fleet-wide** rolling-minute `(tpm_used, rpm_used)` at `now`: the sum
    /// across every agent's rate meter of the tokens/requests observed in the
    /// trailing minute. Feeds the live [`crate::drive_loop::LiveRate`] source's
    /// `used` fields, which the admission governor checks against the per-device
    /// limits (spec §7). Saturating into `u32` so a hot fleet can never overflow
    /// the `RateState` fields. A retired agent's cell lingers in the map but its
    /// samples have aged out of the window, so it contributes 0 — the rolling
    /// window is the forget.
    pub fn rate_used(&self, now: i64) -> (u32, u32) {
        sum_rate_windows(self.rates.lock().unwrap().values().map(|c| c.window(now)))
    }

    /// `agent`'s most recent stderr lines (up to [`STDERR_ALERT_TAIL_LINES`],
    /// oldest→newest), or an empty vec if it was never spawned or has emitted no
    /// stderr (crash-diagnostics slice 001). The drive loop reads this to enrich an
    /// `AgentCrashed` alert with the crash reason. Ephemeral: a growlightd restart
    /// loses the buffer — the alert, not a file, carries the diagnostic forward.
    pub fn stderr_tail(&self, agent: &str) -> Vec<String> {
        self.stderrs
            .lock()
            .unwrap()
            .get(agent)
            .map(|s| s.tail(STDERR_ALERT_TAIL_LINES))
            .unwrap_or_default()
    }

    /// The backend-half argv this harness would exec for `agent`, given the paths
    /// its pre-approval writes — the flavor's own invocation, WITHOUT the
    /// `systemd-run` wrapper (that half is [`scope_wrapper_argv`]'s).
    ///
    /// Exposed so an assembly can be *asserted* rather than eyeballed: once members
    /// choose their own backend (opencode-fleet-backend slice 005), "which member
    /// runs on what" is a routing decision, and the only honest proof that a member
    /// routes where the operator asked is the command line it would be launched
    /// with. Pure: it spawns nothing and writes nothing (the paths are an input,
    /// not a generation). `choice` is the resolved per-spawn model the caller (a
    /// [`crate::supervisor::AgentSpec`]) carries, `None` = the roster default.
    pub fn command_argv(
        &self,
        agent: &str,
        paths: &AgentPaths,
        choice: Option<&softfig_ipc::model_choice::ModelChoice>,
    ) -> Vec<OsString> {
        self.flavor.command_argv(agent, paths, choice)
    }

    /// Spawn `spec`'s agent: generate its pre-approval fail-closed, launch the
    /// flavor's command inside a fresh transient user scope, install this spawn's
    /// observation cells, register its scope + kill handle, and start the two
    /// detached reader threads (stdout → observer, stderr → ring).
    ///
    /// The [`AgentBackend`] contract — see that trait for the supervisor's side.
    pub fn spawn(&self, spec: &AgentSpec) -> Result<Box<dyn AgentChild>, SpawnKind> {
        // Admission preflight (claude-login-pool-wiring slice 002 M-B part 2):
        // run the backend's own picker BEFORE regenerating the pre-approval, so
        // a per-profile exhaustion short-circuits as `SpawnKind::Hold` without
        // rewriting `inject.sh`/`loop.json`/`mcp.json` this tick. Default is
        // `Ok(())`; ClaudeFlavor runs its pool-slot picker here.
        self.flavor.preflight(&spec.agent)?;
        // Launch-time guard verification (review 064 D3), BEFORE the pre-approval:
        // a member whose depth guard is missing or drifted must not be spawned —
        // deleting the installed plugin is how a shell-capable session disarms the
        // guard for every later session, and this is the only mitigation spec-depth
        // §8a offers. The `Err` is a SpawnError the drive loop surfaces as an
        // operator alert naming `softfig agents scaffold`.
        if let Some(guard) = &self.guard {
            let switches = softfig_ipc::depth::DepthConfig::load(&guard.garden_root)
                .unwrap_or_else(|e| {
                    eprintln!(
                        "growlightd: {e}; the guard check for agent {} uses the compiled [depth] \
                         defaults",
                        spec.agent
                    );
                    softfig_ipc::depth::DepthConfig::default()
                })
                .resolve(softfig_ipc::depth::Harness::Opencode, None)
                .switches;
            let drifted = softfig_ipc::agents::guard_check_at(
                &guard.opencode_dir,
                &guard.garden_root,
                &guard.softfig_bin,
                &switches,
                guard.expect_plugin,
            );
            if !drifted.is_empty() {
                let list = drifted
                    .iter()
                    .map(|p| p.display().to_string())
                    .collect::<Vec<_>>()
                    .join(", ");
                return Err(SpawnError(format!(
                    "the depth guard is missing or drifted ({list}); run `softfig agents \
                     scaffold`, then retry — refusing to launch agent {} unguarded",
                    spec.agent
                ))
                .into());
            }
        }
        // §15 fail-closed pre-approval: generate THIS agent's config BEFORE exec.
        // A headless agent errors out on the first un-approved tool, so an agent
        // whose pre-approval can't be generated must NOT be spawned — the Err
        // becomes a SpawnError the drive loop surfaces as an operator alert (never
        // a spawned-but-doomed session). Regenerated every spawn, so a re-roll
        // re-lays the current pre-approval. The generated paths are the spec's
        // (derived identically at assembly); we shell the freshly-written ones.
        let paths = self
            .flavor
            .generate_preapproval(&spec.agent, spec.model.as_ref())?;
        // Launch wrapped in a per-agent transient systemd user scope so the
        // child's whole `agent → cargo → rustc` tree is in its OWN cgroup, not
        // `softfig-growlightd.service`'s (incident growlightd-resource-down-build).
        // `--scope` inherits our stdio, so the stdout pipe below still tails the
        // child's output directly. A missing/failed `systemd-run` fails the spawn
        // closed (no isolation ⇒ no spawn) — the safe direction.
        // Read the CURRENT caps off the shared cell (slice 003): a `set_resources`
        // since the last spawn is picked up here — the next-spawn half of the
        // now-vs-next-spawn surface. Cloned out so the brief lock is released
        // before the (blocking) spawn.
        let caps = self.build_caps.lock().unwrap().clone();
        // Unique per-spawn scope unit (slice 002): a monotonic generation suffix so a
        // no-backoff within-item re-roll never reuses a name systemd may not have
        // GC'd yet. The full `.scope` unit is stored on the child (kill addresses it)
        // and recorded in the shared live-scope registry (set_resources targets it).
        let generation = self.scope_gen.fetch_add(1, Ordering::Relaxed);
        let scope_base = scope_base_name_gen(&spec.agent, generation);
        let scope_unit = format!("{scope_base}{}", softfig_ipc::member::SCOPE_SUFFIX);
        let argv = spawn_argv(
            &scope_base,
            &caps,
            self.flavor
                .command_argv(&spec.agent, &paths, spec.model.as_ref()),
        );
        let mut cmd = Command::new(&argv[0]);
        cmd.args(&argv[1..])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            // stderr is PIPED and drained into a bounded in-memory ring
            // (crash-diagnostics slice 001), so a crash carries its reason — not just
            // a non-zero exit (the gap that left the 2026-07-01 wifi crash loop only
            // inferable). The old deadlock worry (an *unread* pipe fills and blocks
            // the child) does not apply: the reader thread below drains it
            // continuously, the exact deadlock-safe shape the stdout `pump` uses.
            .stderr(Stdio::piped());
        // The flavor's environment + cwd (spec-agents §10 phase 2): claude sets
        // only its claude-login slot (none at all for an unpooled member on
        // `home`, so that spawn stays byte-identical); opencode names its generated
        // config through `OPENCODE_CONFIG` and roots at the garden so garden docs
        // are ordinary in-project reads. Applied to the `systemd-run` process,
        // which `--scope` runs the real command as a direct child of, so both
        // reach it.
        for (key, value) in self.flavor.child_env(&spec.agent, &paths)? {
            match value {
                Some(value) => cmd.env(key, value),
                None => cmd.env_remove(key),
            };
        }
        // Every member, on every backend, is a fleet session: the depth guards
        // (opencode's plugin, Claude Code's gate) read this to keep the handoff
        // verbs past the context stop and to leave the next session to us.
        cmd.env(
            softfig_ipc::agents::SESSION_KIND_ENV,
            softfig_ipc::agents::SESSION_KIND_FLEET,
        );
        if let Some(dir) = self.flavor.working_dir() {
            cmd.current_dir(dir);
        }
        let mut child = cmd.spawn().map_err(|e| {
            SpawnError(format!(
                "failed to launch agent {} in a transient scope (systemd-run): {e}",
                spec.agent
            ))
        })?;
        // Only now is there a session to record (claude-login-switcher slice 007).
        self.flavor.spawned(&spec.agent);

        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| SpawnError("child stdout was not captured".into()))?;
        let stderr = child
            .stderr
            .take()
            .ok_or_else(|| SpawnError("child stderr was not captured".into()))?;

        let state = Arc::new(AgentHealthState::new(unix_now()));
        self.agents
            .lock()
            .unwrap()
            .insert(spec.agent.clone(), Arc::clone(&state));

        let rate = Arc::new(AgentRateState::default());
        self.rates
            .lock()
            .unwrap()
            .insert(spec.agent.clone(), Arc::clone(&rate));

        // Fresh stderr ring for this spawn (crash-diagnostics slice 001),
        // overwriting any prior generation's — so `stderr_tail` always reads the
        // CURRENT child's reason. Drained by the dedicated reader thread below.
        let stderr_ring = Arc::new(AgentStderrState::default());
        self.stderrs
            .lock()
            .unwrap()
            .insert(spec.agent.clone(), Arc::clone(&stderr_ring));

        // This spawn's wire-format fold. Built BEFORE the reader thread starts, so
        // the flavor's own per-agent cell (e.g. claude's reserve) is installed and
        // readable the moment the agent is registered — the same replace-on-re-roll
        // lifecycle as the harness cells above.
        let observer = self.flavor.new_observer(spec, Arc::clone(&rate));

        // Record this spawn's running scope (slice 002), overwriting any prior
        // generation for the agent — `set_resources` pushes its live `set-property`
        // onto exactly the running units, and the reader thread below drops this
        // entry on exit (guarded by unit, so a re-roll's newer entry survives).
        self.live_scopes
            .lock()
            .unwrap()
            .insert(spec.agent.clone(), scope_unit.clone());

        // The child is shared with the reader thread for reaping. While the child
        // lives, the reader is blocked in `lines()` on stdout (it holds NO lock),
        // so `kill` can always take the lock to SIGKILL; the reader only locks the
        // child AFTER stdout EOF (the child is already exiting), so `wait` returns
        // promptly and there is no kill/reap deadlock.
        let child = Arc::new(Mutex::new(child));

        // Register this spawn's kill handle in the daemon-shared registry (audit
        // slice 005), so `force_stop --hard-kill` / `request_restart` reach this
        // running agent — the registry the live fleet actually populates. It
        // shares the SAME controller handle + scope as the handle returned to the
        // supervisor below (killing via either is idempotent/best-effort, since
        // `ScopedChild::kill` is a no-op on an already-gone scope/child). Keyed by
        // agent, so a re-roll OVERWRITES it: a hard-kill always targets the
        // agent's current child. The reader thread removes it on exit, guarded by
        // the scope token (like `live_scopes`).
        self.kill_handles.lock().unwrap().insert(
            spec.agent.clone(),
            LiveKill::new(
                scope_unit.clone(),
                Box::new(ScopedChild {
                    child: Arc::clone(&child),
                    scope_unit: scope_unit.clone(),
                }),
            ),
        );

        // Drain the child's stderr into its bounded in-memory ring (crash
        // diagnostics slice 001) — a second detached reader, the same deadlock-safe
        // shape as the stdout pump: a blocked `lines()` reader holds no lock, so the
        // actively-drained pipe never fills. The ring is dropped when the agent's
        // `stderrs` entry is replaced on its next re-roll; the crash tail is read
        // into the alert before then.
        thread::spawn(move || {
            drain_stderr(BufReader::new(stderr), &stderr_ring);
        });

        let agent = spec.agent.clone();
        let reader_state = Arc::clone(&state);
        let reader_child = Arc::clone(&child);
        let reader_live_scopes = Arc::clone(&self.live_scopes);
        let reader_kill_handles = Arc::clone(&self.kill_handles);
        let reader_scope_unit = scope_unit.clone();
        thread::spawn(move || {
            pump(
                BufReader::new(stdout),
                &reader_state,
                observer.as_ref(),
                &|| unix_now(),
            );
            // stdout closed → the child is ending (`pump` has already run the
            // observer's `finish`); reap it for the exit code.
            let code = reader_child
                .lock()
                .unwrap()
                .wait()
                .ok()
                .and_then(|s| s.code())
                .unwrap_or(UNKNOWN_EXIT);
            reader_state.record_exit(code);
            // Drop this spawn's live-scope entry — but only if it is still THIS
            // generation's unit: a re-roll may already have recorded a newer one for
            // the same agent, which must survive (slice 002).
            let mut scopes = reader_live_scopes.lock().unwrap();
            if scopes.get(&agent).map(String::as_str) == Some(reader_scope_unit.as_str()) {
                scopes.remove(&agent);
            }
            drop(scopes);
            // Drop this spawn's kill handle too (audit slice 005), under the SAME
            // scope-token guard so a re-roll's newer handle survives this older
            // generation's late exit. A hard-kill may already have taken it out
            // (then this is a no-op); either way the entry never outlives the
            // process. Sequential lock, never nested with `live_scopes`.
            let mut handles = reader_kill_handles.lock().unwrap();
            if handles.get(&agent).map(|k| k.scope_token.as_str())
                == Some(reader_scope_unit.as_str())
            {
                handles.remove(&agent);
            }
        });

        Ok(Box::new(ScopedChild { child, scope_unit }))
    }
}

/// The harness IS the [`AgentBackend`] once a flavor is bound — a concrete backend
/// forwards its own `impl` here (see [`crate::claude_backend`]).
impl AgentBackend for Harness {
    fn spawn(&self, spec: &AgentSpec) -> Result<Box<dyn AgentChild>, SpawnKind> {
        Harness::spawn(self, spec)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    /// TASK 070 — the stdout stream-error latch records last-write-wins and
    /// char-truncates: the drive loop classifies/enriches off the error the
    /// session *died* on, and a giant provider payload never balloons the cell.
    #[test]
    fn stream_error_latch_keeps_the_last_error_and_truncates() {
        let cell = AgentStreamErrState::default();
        assert_eq!(cell.observe(), None, "an empty stream latches no error");

        cell.record(StreamError {
            kind: StreamErrorKind::Other,
            text: "first error".to_string(),
            resets_at: None,
        });
        cell.record(StreamError {
            kind: StreamErrorKind::RateLimit,
            text: "é".repeat(STDERR_LINE_MAX_CHARS + 100),
            resets_at: Some(1792183200),
        });
        let last = cell.observe().expect("the last error is latched");
        assert_eq!(last.kind, StreamErrorKind::RateLimit);
        assert!(last.is_rate_limit());
        assert_eq!(last.resets_at, Some(1792183200));
        assert!(
            last.text.chars().count() <= STDERR_LINE_MAX_CHARS + 1,
            "the text is char-truncated, never ballooning",
        );
        assert!(
            last.text.ends_with('…'),
            "truncation is visible: {}",
            last.text
        );
    }

    #[test]
    fn drain_stderr_rings_the_tail_and_drops_the_oldest() {
        // More lines than the ring holds: the oldest must fall off, the newest stay.
        let total = STDERR_RING_MAX_LINES + 5;
        let script: String = (0..total).map(|i| format!("line {i}\n")).collect();
        let ring = AgentStderrState::default();
        drain_stderr(Cursor::new(script), &ring);

        // Bounded: only the last STDERR_RING_MAX_LINES survive (oldest dropped).
        let all = ring.tail(usize::MAX);
        assert_eq!(all.len(), STDERR_RING_MAX_LINES, "ring is bounded");
        assert_eq!(
            all.first().unwrap(),
            &format!("line {}", total - STDERR_RING_MAX_LINES)
        );
        assert_eq!(all.last().unwrap(), &format!("line {}", total - 1));

        // The alert tail is the last N, oldest→newest.
        let tail = ring.tail(3);
        assert_eq!(
            tail,
            vec![
                format!("line {}", total - 3),
                format!("line {}", total - 2),
                format!("line {}", total - 1),
            ],
        );
    }

    #[test]
    fn drain_stderr_skips_blank_lines_and_truncates_a_giant_line() {
        let mut script = String::from("real error: connection reset\n");
        script.push('\n'); // a blank line — no diagnostic, skipped
        script.push_str("   \n"); // whitespace-only — also skipped
        script.push_str(&"x".repeat(STDERR_LINE_MAX_CHARS + 50));
        script.push('\n');
        let ring = AgentStderrState::default();
        drain_stderr(Cursor::new(script), &ring);

        let tail = ring.tail(usize::MAX);
        assert_eq!(tail.len(), 2, "the two blank lines are dropped");
        assert_eq!(tail[0], "real error: connection reset");
        // The over-long line is char-truncated with an ellipsis, never panicking.
        assert_eq!(tail[1].chars().count(), STDERR_LINE_MAX_CHARS + 1);
        assert!(tail[1].ends_with('…'));
    }

    #[test]
    fn observe_reports_a_recorded_exit_over_the_heartbeat() {
        let state = AgentHealthState::new(42);
        assert_eq!(state.observe(), AgentHealth::Alive { last_active: 42 });
        // Once the reader thread reaps a non-zero exit, health flips to Exited
        // (the supervisor classifies that as a crash).
        state.record_exit(1);
        assert_eq!(state.observe(), AgentHealth::Exited { code: 1 });
    }

    #[test]
    fn agent_rate_meter_sums_within_the_minute_and_expires_old_samples() {
        let m = AgentRateState::default();
        // Two turns inside the same minute: tokens sum, two requests.
        m.record(100, 40_000);
        m.record(130, 60_000);
        assert_eq!(
            m.window(150),
            (100_000, 2),
            "both samples within the minute"
        );
        // At now=180 the trailing minute is (120, 180]: the t=100 sample has aged
        // out, only the t=130 one remains.
        assert_eq!(m.window(180), (60_000, 1), "the t=100 sample expired");
        // Long past both → empty.
        assert_eq!(m.window(1000), (0, 0));
    }

    #[test]
    fn sum_rate_windows_folds_agents_fleet_wide_and_saturates() {
        // Two agents' trailing-minute windows sum into the fleet-wide reading.
        assert_eq!(
            sum_rate_windows([(30_000u64, 2u64), (50_000, 3)].into_iter()),
            (80_000, 5)
        );
        // No agents → a fresh fleet reads zero (admits freely).
        assert_eq!(sum_rate_windows(std::iter::empty()), (0, 0));
        // A pathological over-u32 fleet sum saturates instead of overflow-panicking.
        assert_eq!(
            sum_rate_windows([(u32::MAX as u64, 1), (u32::MAX as u64, 1)].into_iter()),
            (u32::MAX, 2)
        );
    }

    #[test]
    fn build_cap_args_emits_only_the_configured_gentle_caps() {
        // The default caps render as the four GENTLE flags, in order: low
        // CARGO_BUILD_JOBS + RUST_TEST_THREADS envs + a SOFT MemoryHigh + a
        // deprioritizing CPUWeight.
        assert_eq!(
            build_cap_args(&BuildCaps::default()),
            vec![
                OsString::from("--setenv=CARGO_BUILD_JOBS=2"),
                OsString::from("--setenv=RUST_TEST_THREADS=2"),
                OsString::from("--property=MemoryHigh=3G"),
                OsString::from("--property=CPUWeight=50"),
            ]
        );
        // None of them is ever a HARD kill cap (the throttle-not-kill contract).
        assert!(
            !build_cap_args(&BuildCaps::default())
                .iter()
                .any(|a| a.to_string_lossy().contains("MemoryMax")
                    || a.to_string_lossy().contains("TasksMax")),
            "caps must THROTTLE, never KILL: no MemoryMax/TasksMax",
        );
        // An all-None BuildCaps emits NO flags → the un-throttled slice-001 argv.
        let none = BuildCaps {
            cargo_build_jobs: None,
            memory_high: None,
            cpu_weight: None,
            cpu_quota: None,
            test_threads: None,
        };
        assert!(build_cap_args(&none).is_empty());
        // A partial cap emits only what's set.
        let partial = BuildCaps {
            cargo_build_jobs: None,
            memory_high: Some("70%".to_string()),
            cpu_weight: None,
            cpu_quota: None,
            test_threads: None,
        };
        assert_eq!(
            build_cap_args(&partial),
            vec![OsString::from("--property=MemoryHigh=70%")]
        );
        // The thermal cap rides the same scope as a CPUQuota property.
        let quota = BuildCaps {
            cpu_quota: Some("50%".to_string()),
            ..BuildCaps::default()
        };
        assert_eq!(
            build_cap_args(&quota).last(),
            Some(&OsString::from("--property=CPUQuota=50%"))
        );
    }

    #[test]
    fn scope_base_name_is_per_agent_and_sanitized() {
        assert_eq!(scope_base_name("a"), "growlight-agent-a");
        // A slug carrying chars outside the systemd unit-name set is sanitized to
        // `-` so the `--unit=` can never be rejected (which would fail the spawn).
        assert_eq!(
            scope_base_name("two agents/x"),
            "growlight-agent-two-agents-x"
        );
    }

    #[test]
    fn scope_base_name_gen_is_unique_per_spawn_generation() {
        // slice 002: the per-spawn generation suffix makes the scope unit name
        // distinct on every spawn, so a no-backoff within-item re-roll never reuses
        // a name systemd may not have GC'd yet (the spurious-crash race).
        assert_eq!(scope_base_name_gen("a", 0), "growlight-agent-a-0");
        assert_eq!(scope_base_name_gen("a", 1), "growlight-agent-a-1");
        assert_ne!(
            scope_base_name_gen("a", 0),
            scope_base_name_gen("a", 1),
            "two generations of the same agent never collide",
        );
        // The agent portion is still sanitized (the defensive belt under the suffix).
        assert_eq!(
            scope_base_name_gen("two agents/x", 3),
            "growlight-agent-two-agents-x-3"
        );
    }

    #[test]
    fn scope_kill_argv_sigkills_the_whole_scope_cgroup() {
        // Killing the SCOPE (not just the controller) reaches every pid in the
        // agent's cgroup, so a build subtree dies with the agent.
        assert_eq!(
            scope_kill_argv("growlight-agent-a1.scope"),
            vec![
                "--user".to_string(),
                "kill".to_string(),
                "--signal=SIGKILL".to_string(),
                "growlight-agent-a1.scope".to_string(),
            ]
        );
    }

    #[test]
    fn set_property_argv_emits_only_the_live_scope_properties() {
        let unit = "growlight-agent-a1.scope";

        // Both live properties → a `--runtime set-property` carrying MemoryHigh +
        // CPUWeight, in a stable order. CARGO_BUILD_JOBS is NEVER here (it is an env
        // var, applied at next spawn — the now-vs-next-spawn split).
        assert_eq!(
            set_property_argv(unit, Some("3G"), Some(50)),
            Some(vec![
                "--user".to_string(),
                "set-property".to_string(),
                "--runtime".to_string(),
                unit.to_string(),
                "MemoryHigh=3G".to_string(),
                "CPUWeight=50".to_string(),
            ]),
        );
        assert!(
            !set_property_argv(unit, Some("3G"), Some(50))
                .unwrap()
                .iter()
                .any(|a| a.contains("CARGO_BUILD_JOBS") || a.contains("MemoryMax")),
            "live set-property never carries the env var nor a hard MemoryMax cap",
        );

        // Only one property set → only that one is pushed.
        assert_eq!(
            set_property_argv(unit, None, Some(80)),
            Some(vec![
                "--user".to_string(),
                "set-property".to_string(),
                "--runtime".to_string(),
                unit.to_string(),
                "CPUWeight=80".to_string(),
            ]),
        );

        // Neither live property → None (nothing to push; the caller shells nothing).
        // This is the build-jobs-only change: a live `set-property` would be empty.
        assert_eq!(set_property_argv(unit, None, None), None);
    }

    #[test]
    fn scope_wrapper_argv_is_a_collected_user_scope_ending_in_the_separator() {
        // The harness's half of every spawn, whichever backend supplies the command:
        // a `--collect`ed transient USER scope named for this spawn's generation,
        // then the gentle caps (scope options, so BEFORE the `--`), then the `--`.
        let argv = scope_wrapper_argv(&scope_base_name_gen("a1", 7), &BuildCaps::default());
        let s: Vec<String> = argv
            .iter()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert_eq!(
            s,
            vec![
                "systemd-run",
                "--user",
                "--scope",
                "--collect",
                "--unit=growlight-agent-a1-7",
                "--setenv=CARGO_BUILD_JOBS=2",
                "--setenv=RUST_TEST_THREADS=2",
                "--property=MemoryHigh=3G",
                "--property=CPUWeight=50",
                "--",
            ],
        );
    }

    #[test]
    fn spawn_argv_joins_the_wrapper_and_the_backends_command_at_the_separator() {
        // `spawn_argv` is the ONE join `Harness::spawn` shells, so a backend's full
        // argv can be asserted byte-for-byte (see the claude golden test). The
        // backend's command lands immediately after the `--`, untouched.
        let argv = spawn_argv(
            &scope_base_name_gen("a1", 7),
            &BuildCaps::default(),
            vec![OsString::from("some-agent"), OsString::from("--flag")],
        );
        let s: Vec<String> = argv
            .iter()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        let sep = s.iter().position(|a| a == "--").expect("a `--` separator");
        assert_eq!(&s[sep + 1..], &["some-agent", "--flag"]);
        assert_eq!(
            &s[..sep],
            &scope_wrapper_argv(&scope_base_name_gen("a1", 7), &BuildCaps::default())
                .iter()
                .map(|a| a.to_string_lossy().into_owned())
                .collect::<Vec<_>>()[..sep],
            "the wrapper half is unchanged by the join",
        );
    }

    /// claude-login-switcher slice 007: `spawned` is the commit point for a
    /// flavor's per-session record (claude's pin + pick history), so the harness
    /// must call it only after `cmd.spawn()` succeeds. A cwd that does not exist
    /// fails the launch before any program runs.
    #[test]
    fn a_failed_launch_never_reports_spawned() {
        use std::sync::atomic::AtomicUsize;

        #[derive(Debug)]
        struct Counting {
            agents: PathBuf,
            cwd: PathBuf,
            spawned: AtomicUsize,
        }
        struct Quiet;
        impl LineObserver for Quiet {
            fn observe(&self, _line: &str, _at: i64) {}
            fn finish(&self, _at: i64) {}
        }
        impl BackendFlavor for Counting {
            fn generate_preapproval(
                &self,
                agent: &str,
                _choice: Option<&softfig_ipc::model_choice::ModelChoice>,
            ) -> Result<AgentPaths, SpawnError> {
                Ok(crate::preapproval::agent_paths(&self.agents, agent))
            }
            fn command_argv(
                &self,
                _agent: &str,
                _paths: &AgentPaths,
                _choice: Option<&softfig_ipc::model_choice::ModelChoice>,
            ) -> Vec<OsString> {
                vec!["true".into()]
            }
            fn child_env(
                &self,
                _agent: &str,
                _paths: &AgentPaths,
            ) -> Result<Vec<EnvChange>, SpawnKind> {
                Ok(vec![("CLAUDE_CONFIG_DIR".into(), None)])
            }
            fn working_dir(&self) -> Option<PathBuf> {
                Some(self.cwd.clone())
            }
            fn spawned(&self, _agent: &str) {
                self.spawned.fetch_add(1, Ordering::Relaxed);
            }
            fn new_observer(
                &self,
                _spec: &AgentSpec,
                _rate: Arc<AgentRateState>,
            ) -> Box<dyn LineObserver> {
                Box::new(Quiet)
            }
        }

        let tmp = tempfile::tempdir().unwrap();
        let flavor = Arc::new(Counting {
            agents: tmp.path().join("agents"),
            cwd: tmp.path().join("no-such-dir"),
            spawned: AtomicUsize::new(0),
        });
        let live = Arc::new(Mutex::new(BTreeMap::new()));
        let harness = Harness::new(
            Arc::clone(&flavor) as Arc<dyn BackendFlavor>,
            Arc::new(Mutex::new(BuildCaps::default())),
            Arc::clone(&live),
            Arc::new(Mutex::new(BTreeMap::new())),
        );
        let spec = AgentSpec::new("a1", tmp.path().join("l.json"), tmp.path().join("m.json"));
        let err = harness
            .spawn(&spec)
            .expect_err("a missing cwd fails the launch")
            .into_failed();
        assert!(err.0.contains("failed to launch agent a1"), "{err}");
        assert_eq!(
            flavor.spawned.load(Ordering::Relaxed),
            0,
            "no session, no commit"
        );
        assert!(
            live.lock().unwrap().is_empty(),
            "no live scope recorded either"
        );
    }

    /// review 064 D3: `spawn` runs the launch-time guard check BEFORE
    /// `generate_preapproval`, so a tampered or absent depth guard refuses the
    /// member and never regenerates its pre-approval.
    #[test]
    fn spawn_refuses_before_preapproval_when_the_guard_is_missing_or_drifted() {
        use std::sync::atomic::{AtomicUsize, Ordering as MemOrder};

        #[derive(Debug)]
        struct Guarded {
            agents: PathBuf,
            preapprovals: AtomicUsize,
        }
        struct Quiet;
        impl LineObserver for Quiet {
            fn observe(&self, _line: &str, _at: i64) {}
            fn finish(&self, _at: i64) {}
        }
        impl BackendFlavor for Guarded {
            fn generate_preapproval(
                &self,
                agent: &str,
                _choice: Option<&softfig_ipc::model_choice::ModelChoice>,
            ) -> Result<AgentPaths, SpawnError> {
                self.preapprovals.fetch_add(1, MemOrder::Relaxed);
                Ok(crate::preapproval::agent_paths(&self.agents, agent))
            }
            fn command_argv(
                &self,
                _agent: &str,
                _paths: &AgentPaths,
                _choice: Option<&softfig_ipc::model_choice::ModelChoice>,
            ) -> Vec<OsString> {
                vec!["true".into()]
            }
            fn child_env(
                &self,
                _agent: &str,
                _paths: &AgentPaths,
            ) -> Result<Vec<EnvChange>, SpawnKind> {
                Ok(Vec::new())
            }
            fn working_dir(&self) -> Option<PathBuf> {
                None
            }
            fn spawned(&self, _agent: &str) {}
            fn new_observer(
                &self,
                _spec: &AgentSpec,
                _rate: Arc<AgentRateState>,
            ) -> Box<dyn LineObserver> {
                Box::new(Quiet)
            }
        }

        let tmp = tempfile::tempdir().unwrap();
        let garden = tmp.path().join("garden");
        std::fs::create_dir_all(&garden).unwrap();
        let opencode_dir = tmp.path().join("config/opencode");
        let bin = tmp.path().join("bin/softfig");

        // A current garden opencode.json (with no plugin, the render that leaves
        // compaction on — review 064 D10), but no plugin (the D3 tamper) — so the
        // guard reports exactly one drifted path and the spawn refuses.
        let sw = softfig_ipc::depth::Switches::defaults_for(softfig_ipc::depth::Harness::Opencode);
        std::fs::write(
            garden.join("opencode.json"),
            softfig_ipc::agents::garden_opencode_json(&sw, false),
        )
        .unwrap();

        let flavor = Arc::new(Guarded {
            agents: tmp.path().join("agents"),
            preapprovals: AtomicUsize::new(0),
        });
        let live = Arc::new(Mutex::new(BTreeMap::new()));
        let harness = Harness::new(
            Arc::clone(&flavor) as Arc<dyn BackendFlavor>,
            Arc::new(Mutex::new(BuildCaps::default())),
            Arc::clone(&live),
            Arc::new(Mutex::new(BTreeMap::new())),
        )
        .with_guard(GuardCheck {
            garden_root: garden.clone(),
            softfig_bin: bin,
            opencode_dir,
            expect_plugin: true,
        });

        let spec = AgentSpec::new("a1", tmp.path().join("l.json"), tmp.path().join("m.json"));
        let err = harness
            .spawn(&spec)
            .expect_err("a missing plugin refuses the spawn")
            .into_failed();
        assert!(err.0.contains("softfig agents scaffold"), "{err}");
        assert_eq!(
            flavor.preapprovals.load(MemOrder::Relaxed),
            0,
            "the guard check runs BEFORE generate_preapproval"
        );
        assert!(
            live.lock().unwrap().is_empty(),
            "no member is registered either"
        );
    }
}
