//! The claude backend — the `claude -p` **flavor** bound to the backend-agnostic
//! [`crate::agent_harness`] (spec-growlight-orchestrator §12 backend decision,
//! §15 operational must-haves).
//!
//! [`ClaudeBackend`] shells `claude -p --output-format stream-json --verbose` per
//! agent, each with its per-agent pre-approval `--settings`/`--mcp-config` (the
//! §15 must-have: a headless agent **errors out** on a missing allow-rule, it does
//! not pause — so each agent must pre-approve its full toolset).
//!
//! ## What lives here vs in the harness
//!
//! Since opencode-fleet-backend slice 001 this module holds ONLY what is specific
//! to claude's CLI and wire format — the three [`BackendFlavor`] methods:
//!
//! - **argv** ([`claude_command_argv`]) — the `claude -p … --output-format
//!   stream-json --verbose` invocation that goes after `systemd-run … --`.
//! - **pre-approval** ([`PreApproval`]) — the fail-closed per-agent
//!   `loop.json`/`mcp.json` generation.
//! - **the per-line fold** ([`observe_claude_line`]) — stream-json parsing:
//!   assistant / thinking / tool_use content blocks published as
//!   [`Event::AgentDelta`]s on the shared [`EventHub`], the account-wide 5h/7d
//!   reserve folded out of `rate_limit_event` lines, and the terminal `result`
//!   line's context gauge + token cost.
//!
//! Everything else — the transient systemd user scope, the heartbeat, the bounded
//! stderr ring, the rolling-minute rate meter, the live scope + kill registries,
//! and the two reader threads — is [`crate::agent_harness::Harness`]'s, shared
//! with every other backend. See that module for the incidents it encodes.
//!
//! ## The account-wide reserve is claude's, not the harness's
//!
//! [`AgentBudgetState`] deliberately stays here: the 5h/7d reserve is the
//! **Anthropic** account pool that gates admission. A non-Anthropic backend must
//! report `budget() → None` rather than synthesize a reading into that aggregate
//! (opencode-fleet-backend locked decision), so the cell belongs to this flavor.
//!
//! ## Time
//!
//! The pure policy ([`crate::supervisor::Supervisor`] / its `classify`) stays
//! time-injected. The harness stamps each line's arrival once and hands it to the
//! fold below, so the parse + publish pipeline is unit-proven with a scripted
//! fixture and a fake clock — no real `claude` is ever spawned in tests (the §7b
//! on-device run is the human's).

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicU64;
use std::sync::{Arc, Mutex, OnceLock};

use serde_json::Value;
use softfig_ipc::claude_profiles::{self, SlotDir};
use softfig_ipc::growlightd::{AgentDeltaKind, Event};
use softfig_ipc::usage::RateWindow;

use crate::admission::BudgetUsage;
use crate::agent_harness::{
    AgentRateState, AgentStreamErrState, BackendFlavor, EnvChange, GuardCheck, Harness,
    LineObserver, StreamError, StreamErrorKind, TOOL_RENDER_MAX_CHARS, truncate_chars,
};
use crate::config::BuildCaps;
use crate::control::{AgentChild, LiveKill};
use crate::hub::EventHub;
use crate::preapproval::{AgentPaths, PreApproval};
use crate::supervisor::{AgentBackend, AgentHealth, AgentSpec, SpawnError, SpawnKind};
use crate::telemetry_capture::{CaptureContext, ClaudeCapture, TelemetrySink};
use crate::usage::WindowResets;
use crate::usage_file::UsageCapture;

// Imports for the test-only claude-shaped `pump` seam below, which wires borrowed
// cells into the harness's line loop so a fixture drives the real pipeline.
#[cfg(test)]
use crate::agent_harness::AgentHealthState;
#[cfg(test)]
use std::io::BufRead;

// The rendered-tool-call cap + its char-safe truncation are provider-neutral and
// live in the harness ([`crate::agent_harness::TOOL_RENDER_MAX_CHARS`] /
// [`truncate_chars`]), shared with every other flavor's renderer.

/// Which rolling reserve window a `rate_limit_event` reported.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BudgetWindow {
    /// The 5h rolling account-wide reserve.
    FiveHour,
    /// The 7d rolling account-wide reserve.
    SevenDay,
}

/// Shared per-agent cell holding the latest reading of the shared **account-wide**
/// budget pool (the 5h/7d reserve), folded from this agent's stream-json
/// `rate_limit_event` lines — the reliable headless source (spec §6/§7): headless
/// `claude -p` reports a coarse per-window `status` on these events, not a
/// percentage (see [`observe_claude_line`] / [`rate_limit_window_for_line`]). A
/// terminal `result` line carrying a `rate_limits` object is honored too, as an
/// opportunistic bonus. The reader thread writes it; the drive loop reads it via
/// [`ClaudeBackend::budget`] to feed the cross-agent
/// [`crate::usage::UsageAggregator`]. Sibling to
/// [`crate::agent_harness::AgentHealthState`] — health (heartbeat/exit) and
/// budget (reserve) are decoupled observations of one agent.
///
/// **Claude-specific by design** (slice 001): this is the Anthropic account pool.
/// A non-Anthropic backend reports no reading rather than synthesizing one into
/// the aggregate that governs the claude members.
#[derive(Debug, Default)]
pub struct AgentBudgetState {
    /// The two windows' latest reserve %, accumulated across the per-window events.
    inner: Mutex<ReserveCell>,
}

/// A bounded fail-safe hold applied when a window is hard-`rejected` but the wire
/// reported no `resetsAt` (task 037 fix ①). The true reopen is unknown, so the
/// backend pins a concrete `now + RATE_LIMIT_FALLBACK_HOLD_SECS` deadline into the
/// cell at parse time — a FIXED future instant (not re-derived each tick, which
/// would never elapse), so the drive loop's hold self-clears at `now >= it` and the
/// member re-probes with a single spawn. Five minutes: a genuine multi-hour
/// exhaustion re-probes only a handful of times an hour (vs the ~1/tick spin that
/// burns the shared pool — the regression the task-031 forget would otherwise enable
/// now that the deleted `--auto` no-reset hard-stop is gone), while a transient or
/// misreported trip resumes promptly. The real-`resetsAt` path holds to the true
/// boundary and ignores this.
const RATE_LIMIT_FALLBACK_HOLD_SECS: i64 = 300;

/// One rate-limit window's current TRIP — present only when the window's latest
/// status is hard-`rejected` (the window is CLOSED). A `warning` saturates the
/// window's pct (so it throttles the live aggregate) but is deliberately NOT a
/// trip: it never latches a timed hold (task 037 fix ②). `reopen` is the concrete
/// instant (unix secs) admission may re-probe the window: the wire's `resetsAt`
/// when it gave one, else a pinned `now + RATE_LIMIT_FALLBACK_HOLD_SECS` fail-safe
/// (fix ①). Always concrete — never re-derived — so the hold reliably elapses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct WindowTrip {
    reopen: i64,
}

/// Each window's latest reserve %, `None` until first reported. A `rate_limit_event`
/// arrives **per window** (a separate line for `five_hour` / `seven_day`), so the
/// cell accumulates them and derives the combined [`BudgetUsage`] on read.
#[derive(Debug, Default, Clone, Copy)]
struct ReserveCell {
    five_h_pct: Option<u8>,
    seven_d_pct: Option<u8>,
    /// Each window's current [`WindowTrip`] — `Some` only while the window's latest
    /// status is hard-`rejected`, cleared by a later `warning`/`allowed` reading.
    /// Its `reopen` is a concrete future instant that self-clears (`now >= reopen`),
    /// so retaining the trip past the reporting agent's exit can never wedge
    /// admission (unlike the pct the task-031 forget drops). Only a `rejected` window
    /// sets this — a `warning` updates the pct but leaves the trip `None` (fix ②).
    five_h_trip: Option<WindowTrip>,
    seven_d_trip: Option<WindowTrip>,
    /// Each window's `resetsAt` **as the latest event for that window reported it**
    /// (task 048) — carried on every status, not just a `rejected` one, and kept
    /// separately from [`WindowTrip`] because it is not a hold: it is the boundary
    /// the reserve was read against, which the drive loop hands to the
    /// [`UsageAggregator`](crate::usage::UsageAggregator) so a reading younger than
    /// its window but past its own boundary drops from the fold. Overwritten by
    /// whatever the newest event carried (including nothing): a reading only ever
    /// vouches for the boundary it was actually read against.
    five_h_resets_at: Option<i64>,
    seven_d_resets_at: Option<i64>,
}

impl AgentBudgetState {
    /// Record one window's latest reserve % + its [`WindowTrip`] (from a
    /// `rate_limit_event`). The trip is `Some` only for a hard-`rejected` window
    /// (carrying its `resetsAt` if the wire gave one); a `warning`/`allowed` reading
    /// passes `None`, clearing any prior trip — the pct still gates via the aggregate
    /// while the reporting agent is live, but no timed hold latches (task 037 fix ②).
    /// `resets_at` is that window's boundary from the SAME event, recorded whatever
    /// the status was (task 048): the trip is a hold, this is the reading's own
    /// falsifiability — see [`ReserveCell::five_h_resets_at`].
    fn record_window(
        &self,
        window: BudgetWindow,
        pct: u8,
        trip: Option<WindowTrip>,
        resets_at: Option<i64>,
    ) {
        let mut cell = self.inner.lock().unwrap();
        match window {
            BudgetWindow::FiveHour => {
                cell.five_h_pct = Some(pct);
                cell.five_h_trip = trip;
                cell.five_h_resets_at = resets_at;
            }
            BudgetWindow::SevenDay => {
                cell.seven_d_pct = Some(pct);
                cell.seven_d_trip = trip;
                cell.seven_d_resets_at = resets_at;
            }
        }
    }

    /// Record a full 5h/7d reserve at once — the opportunistic `result`-line bonus.
    /// `rejected` is each window's hard-`rejected` status from the same result line;
    /// a rejected window with no preceding `rate_limit_event` marks a no-reset trip
    /// so it fail-safe holds rather than spins (task 037 fix ①, the result-line path).
    /// Additive: it never downgrades a known-reset trip an event already set (result
    /// lines carry no `resetsAt`), and a non-rejected window leaves the trip alone —
    /// the event path owns clearing.
    fn record_reserve(&self, reserve: BudgetUsage, rejected: [bool; 2], now: i64) {
        let mut cell = self.inner.lock().unwrap();
        cell.five_h_pct = Some(reserve.session_5h_pct);
        cell.seven_d_pct = Some(reserve.session_7d_pct);
        // A result line carries no `resetsAt`, so a newly-rejected window pins the
        // bounded fail-safe reopen off `now` (fix ①).
        let fallback = WindowTrip {
            reopen: now + RATE_LIMIT_FALLBACK_HOLD_SECS,
        };
        if rejected[0] && cell.five_h_trip.is_none() {
            cell.five_h_trip = Some(fallback);
        }
        if rejected[1] && cell.seven_d_trip.is_none() {
            cell.seven_d_trip = Some(fallback);
        }
    }

    /// The latest combined reserve, or `None` until at least one window has
    /// reported. A not-yet-seen window contributes 0 (it has shown no burn); the
    /// aggregator's per-field max across agents fills it in once any agent reads it.
    fn observe(&self) -> Option<BudgetUsage> {
        let cell = *self.inner.lock().unwrap();
        match (cell.five_h_pct, cell.seven_d_pct) {
            (None, None) => None,
            (five, seven) => Some(BudgetUsage::new(five.unwrap_or(0), seven.unwrap_or(0))),
        }
    }

    /// The window boundaries the latest per-window readings were taken against
    /// (task 048) — handed to the [`UsageAggregator`](crate::usage::UsageAggregator)
    /// with the sample so a reading whose window has demonstrably reset drops from
    /// the fold no matter how young it is. Unknown for a window no
    /// `rate_limit_event` has reported (the aggregator then applies its age bound
    /// alone).
    fn window_resets(&self) -> WindowResets {
        let cell = *self.inner.lock().unwrap();
        WindowResets::new(cell.five_h_resets_at, cell.seven_d_resets_at)
    }

    /// The instant admission may re-probe this member's rejected windows — the LATER
    /// of the 5h/7d [`WindowTrip`] reopens (admission clears only once every rejected
    /// window has reopened), or `None` when no window is rejected. Each reopen is a
    /// concrete instant (the wire's `resetsAt` or a pinned fail-safe). Only a
    /// hard-`rejected` status trips a window, so a `warning` never appears here (task
    /// 037 fix ②); its pct still gates the aggregate while the agent is live.
    fn rate_limit_reopen(&self) -> Option<i64> {
        let cell = *self.inner.lock().unwrap();
        [cell.five_h_trip, cell.seven_d_trip]
            .into_iter()
            .flatten()
            .map(|trip| trip.reopen)
            .max()
    }
}

/// Sum of the `usage` token fields on a stream-json `result` line — the per-turn
/// token cost feeding the rolling TPM meter, and a one-request RPM tick. `None`
/// for a non-`result` line or malformed JSON; `Some(0)` for a `result` with no
/// (or an empty) `usage` object (the turn still counts as one request). Sums the
/// same four fields [`ctx_pct_from_result`] uses for occupancy. Pure — a fixture
/// drives it, no real spawn.
fn result_usage_tokens(line: &str) -> Option<u64> {
    let ev = serde_json::from_str::<Value>(line).ok()?;
    if ev.get("type").and_then(Value::as_str) != Some("result") {
        return None;
    }
    let tokens = ev
        .get("usage")
        .and_then(Value::as_object)
        .map(|usage| {
            [
                "input_tokens",
                "output_tokens",
                "cache_read_input_tokens",
                "cache_creation_input_tokens",
            ]
            .iter()
            .filter_map(|k| usage.get(*k).and_then(Value::as_u64))
            .sum()
        })
        .unwrap_or(0);
    Some(tokens)
}

/// Translate one stream-json line into the content deltas it carries, in block
/// order. Pure. Only `assistant` events carry content; a non-assistant line,
/// malformed JSON, or an unrecognized block yields no deltas (the caller still
/// counts any non-empty line as a heartbeat — the child is plainly alive if it is
/// emitting anything at all).
fn deltas_for_line(line: &str) -> Vec<(AgentDeltaKind, String)> {
    let Ok(ev) = serde_json::from_str::<Value>(line) else {
        return Vec::new();
    };
    if ev.get("type").and_then(Value::as_str) != Some("assistant") {
        return Vec::new();
    }
    let Some(content) = ev
        .get("message")
        .and_then(|m| m.get("content"))
        .and_then(Value::as_array)
    else {
        return Vec::new();
    };

    let mut out = Vec::new();
    for block in content {
        match block.get("type").and_then(Value::as_str) {
            Some("text") => {
                if let Some(t) = block.get("text").and_then(Value::as_str) {
                    out.push((AgentDeltaKind::Assistant, t.to_string()));
                }
            }
            Some("thinking") => {
                if let Some(t) = block.get("thinking").and_then(Value::as_str) {
                    out.push((AgentDeltaKind::Thinking, t.to_string()));
                }
            }
            Some("tool_use") => out.push((AgentDeltaKind::ToolCall, render_tool_use(block))),
            _ => {}
        }
    }
    out
}

/// Render a `tool_use` block into a compact one-line "what tool, what args" string
/// for the live view: `name(input-json)`, char-truncated so a huge argument can't
/// flood the stream.
fn render_tool_use(block: &Value) -> String {
    let name = block.get("name").and_then(Value::as_str).unwrap_or("tool");
    let input = block
        .get("input")
        .map(|i| serde_json::to_string(i).unwrap_or_default())
        .unwrap_or_default();
    let rendered = if input.is_empty() || input == "null" {
        name.to_string()
    } else {
        format!("{name}({input})")
    };
    truncate_chars(&rendered, TOOL_RENDER_MAX_CHARS)
}

/// One agent's parsed `result`-line budget reading: the reliable per-agent
/// context-window occupancy and the best-effort account-wide reserve.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AgentBudgetReading {
    /// Context-window occupancy % (`used / contextWindow`), when the result
    /// carries enough to compute it. Reliable in headless stream-json.
    pub ctx_pct: Option<u8>,
    /// Opportunistic account-wide 5h/7d reserve from a `rate_limits` object on the
    /// `result` line, if the backend embeds one. The reliable headless source is
    /// the per-window `rate_limit_event` (see [`rate_limit_window_for_line`]), so
    /// this is the *bonus* path: `None` unless a `result` carries the object.
    pub reserve: Option<BudgetUsage>,
    /// Each reserve window's hard-`rejected` status `[five_hour, seven_day]` from
    /// the same `rate_limits` object — carried so a rejected result-line window
    /// fail-safe holds (task 037 fix ①) while a `warning` does not (fix ②).
    /// `[false, false]` when no reserve object was present.
    pub reserve_rejected: [bool; 2],
}

/// Parse a stream-json `result` line into the [`AgentBudgetReading`] it carries,
/// or `None` for a non-`result` line, malformed JSON, or a result with nothing
/// budget-relevant. Pure — a fixture drives it, no real spawn.
///
/// The per-agent **context %** is computed from the reliable `usage` token counts
/// over `modelUsage.<model>.contextWindow`. The account-wide **5h/7d reserve** is
/// read best-effort from a `rate_limits` object on the result IF present — the
/// opportunistic bonus; the reliable headless source is the per-window
/// `rate_limit_event` line, folded separately in [`observe_claude_line`].
fn budget_for_result_line(line: &str) -> Option<AgentBudgetReading> {
    let ev = serde_json::from_str::<Value>(line).ok()?;
    if ev.get("type").and_then(Value::as_str) != Some("result") {
        return None;
    }
    let reserve = reserve_from_result(&ev);
    let reading = AgentBudgetReading {
        ctx_pct: ctx_pct_from_result(&ev),
        reserve: reserve.map(|(usage, _)| usage),
        reserve_rejected: reserve.map_or([false, false], |(_, rejected)| rejected),
    };
    // Nothing budget-relevant on this result line → no reading to surface.
    if reading.ctx_pct.is_none() && reading.reserve.is_none() {
        return None;
    }
    Some(reading)
}

/// Context-window occupancy %: the sum of the `usage` token fields over the
/// model's `contextWindow`, clamped to 100. `None` if the window or usage is
/// missing or the window is zero.
fn ctx_pct_from_result(ev: &Value) -> Option<u8> {
    let window = ev
        .get("modelUsage")
        .and_then(Value::as_object)
        .and_then(|m| m.values().next())
        .and_then(|m| m.get("contextWindow"))
        .and_then(Value::as_u64)
        .filter(|w| *w > 0)?;
    let usage = ev.get("usage").and_then(Value::as_object)?;
    let occupancy: u64 = [
        "input_tokens",
        "output_tokens",
        "cache_read_input_tokens",
        "cache_creation_input_tokens",
    ]
    .iter()
    .filter_map(|k| usage.get(*k).and_then(Value::as_u64))
    .sum();
    Some((occupancy.saturating_mul(100) / window).min(100) as u8)
}

/// Map a rate-limit window's reported `status` + optional `used_percentage` to a
/// single reserve %, mirroring the proven single-agent governor's rule (carried
/// over from the now-retired standalone `--auto` `window_tripped` — growlightd is
/// the single autonomous control plane now): the
/// **status** is the reliable headless signal — `"allowed"` ⇒ 0, any other value
/// (`"warning"` / `"rejected"`) ⇒ a saturated 100 so the window trips the §7 halt
/// rail *and* the §9 near-exhaustion alert; a `used_percentage` is honored when a
/// backend reports one. Their per-field **max** never under-counts the shared pool.
/// `None` when the window carries neither signal — a missing reading is never read
/// as a false 0 (drive-loop slice 001).
fn window_pct(status: Option<&str>, used_percentage: Option<u8>) -> Option<u8> {
    let status_pct = status.map(|s| if s == "allowed" { 0 } else { 100 });
    let used = used_percentage.map(|p| p.min(100));
    match (status_pct, used) {
        (None, None) => None,
        (a, b) => Some(a.unwrap_or(0).max(b.unwrap_or(0))),
    }
}

/// Parse a stream-json `rate_limit_event` line into the window + reserve % it
/// reports — the reliable headless source of the account-wide 5h/7d reserve. A
/// headless `claude -p` emits one of these per window carrying a coarse `status`
/// (and a `resetsAt`), but no percentage, so [`window_pct`]
/// keys off the status. `None` for any other line, malformed JSON, an event with
/// no `rate_limit_info`, or an unrecognized `rateLimitType`. Pure — a fixture
/// drives it, no real spawn.
/// Returns `(window, pct, reading)`: `pct` is the folded reserve the admission
/// aggregate gates on, and `reading` is the window **exactly as the wire reported
/// it** — status, `resetsAt`, and a used-percentage only if one was actually given.
/// The raw reading is what the hold ([`observe_claude_line`] builds the
/// [`WindowTrip`] from the `rejected` status, since it owns the clock the
/// no-`resetsAt` fail-safe needs — task 037 fix ①/②), the [`WindowResets`] bound,
/// and the headless `usage.json` capture ([`crate::usage_file`]) all key off;
/// collapsing it to a percentage here would leave every one of them unable to tell
/// a coarse status from a measurement.
fn rate_limit_window_for_line(line: &str) -> Option<(BudgetWindow, u8, RateWindow)> {
    let ev = serde_json::from_str::<Value>(line).ok()?;
    if ev.get("type").and_then(Value::as_str) != Some("rate_limit_event") {
        return None;
    }
    let info = ev.get("rate_limit_info")?;
    let window = match info.get("rateLimitType").and_then(Value::as_str)? {
        "five_hour" => BudgetWindow::FiveHour,
        "seven_day" => BudgetWindow::SevenDay,
        _ => return None,
    };
    let status = info.get("status").and_then(Value::as_str);
    let used = info
        .get("used_percentage")
        .and_then(Value::as_u64)
        .map(|p| p.min(100) as u8);
    // The window's reopen time — the reliable headless signal for the timed-resume
    // (task 037). Present on both `rejected` and `allowed` events; acted on only for
    // a rejected window (an allowed window is open, so its reset is irrelevant).
    let resets_at = info.get("resetsAt").and_then(Value::as_i64);
    window_pct(status, used).map(|pct| {
        let reading = RateWindow {
            used_percentage: used,
            resets_at,
            status: status.map(str::to_string),
        };
        (window, pct, reading)
    })
}

/// Whether a `result`-line error field is a **rate-limit** rejection (task 070):
/// `usage_limit_reached` / `rate_limit` / an `apiErrorStatus` of 429 — the in-band
/// signatures of the quota wall, distinct from any other provider error.
fn is_rate_limit_error(ev: &Value) -> bool {
    let field = |name: &str| {
        ev.get(name)
            .and_then(Value::as_str)
            .map(str::to_ascii_lowercase)
    };
    if let Some(e) = field("error").or_else(|| field("apiError"))
        && (e == "usage_limit_reached" || e == "rate_limit")
    {
        return true;
    }
    ev.get("apiErrorStatus").and_then(Value::as_i64) == Some(429)
}

/// Whether a `result`-line error field is a **model-refused** rejection
/// (claude-model-select slice 003). The probe (2026-10-23 against claude-code
/// 2.1.308) found two deterministic markers:
///
/// 1. Stderr: `[claude-code:unrecognized_model] {"model":"<name>","query_source":"sdk"}`
/// 2. Stdout stream-json terminal `result`: `error: "model_not_found"` plus
///    `api_error_status: 404` and `terminal_reason: "api_error"`.
///
/// We classify on the stream event (it carries the model name in the apiError
/// text and is already parsed by this fold). Both the camelCase (`apiError*`)
/// and snake_case (`api_error*`) spellings are honored because stream-json has
/// used both shapes in prior releases and no breaking schema change is marked.
fn is_model_refused_error(ev: &Value) -> bool {
    let field = |name: &str| {
        ev.get(name)
            .and_then(Value::as_str)
            .map(str::to_ascii_lowercase)
    };
    if let Some(e) = field("error").or_else(|| field("apiError"))
        && e == "model_not_found"
    {
        return true;
    }
    let status = ev
        .get("apiErrorStatus")
        .or_else(|| ev.get("api_error_status"))
        .and_then(Value::as_i64);
    status == Some(404)
}

/// The `resetsAt` a rate-limit `result` line carried, if any — the top-level
/// field, else the LATER of the `rate_limits` windows' (the transcript shape the
/// 2026-10-16 death carried). `None` when the wire gave no boundary.
fn resets_at_from_result(ev: &Value) -> Option<i64> {
    let top = ev.get("resetsAt").and_then(Value::as_i64);
    let in_rates = ev
        .get("rate_limits")
        .and_then(Value::as_object)
        .and_then(|rl| {
            ["five_hour", "seven_day"]
                .iter()
                .filter_map(|w| {
                    rl.get(*w)
                        .and_then(|w| w.get("resetsAt").or_else(|| w.get("resets_at")))
                        .and_then(Value::as_i64)
                })
                .max()
        });
    match (top, in_rates) {
        (None, None) => None,
        (a, b) => Some(a.unwrap_or(0).max(b.unwrap_or(0))),
    }
}

/// TASK 070 — latch the in-band **stdout** stream error a `claude -p` child
/// prints when the API refuses it, or when its session errors out mid-stream.
/// A 429 / `usage_limit_reached` rejection arrives on STDOUT (an errored `result`
/// line, or an assistant text carrying the human "You've hit your session limit"
/// message) — the stderr ring structurally never sees it (stderr carries only the
/// `systemd-run` banner). The drive loop reads the latch to classify a crash-exit
/// that coincides with it as a **rate-limit death** (no `AgentCrashed` page, held
/// to `resets_at`) and to enrich a genuine crash alert with the real reason.
///
/// A rate-limit error always carries a CONCRETE `resets_at`: the wire's when it
/// gave one, else a pinned `at + RATE_LIMIT_FALLBACK_HOLD_SECS` fail-safe — the
/// [`WindowTrip`] policy (task 037 fix ①), so a member killed by the quota wall is
/// held to a real future instant rather than re-rolled blind. Pure — a fixture
/// drives it, no real spawn.
fn stream_error_for_line(line: &str, at: i64) -> Option<StreamError> {
    let ev = serde_json::from_str::<Value>(line).ok()?;
    let type_ = ev.get("type").and_then(Value::as_str);

    // The terminal errored result: `is_error: true` with an error object — the
    // structured form. `isApiErrorMessage` on a message object is the transcript
    // twin; honor both.
    if type_ == Some("result") && ev.get("is_error").and_then(Value::as_bool) == Some(true) {
        let rate = is_rate_limit_error(&ev);
        // claude-model-select slice 003: a model-refused rejection reads as a
        // configuration refusal, not a crash. Rate-limit takes precedence
        // (defensive — the two markers are structurally disjoint on the wire,
        // but a wire that carried both would be a quota-driven refusal).
        let model_refused = !rate && is_model_refused_error(&ev);
        let text = ev
            .get("result")
            .and_then(Value::as_str)
            .or_else(|| ev.get("error").and_then(Value::as_str))
            .unwrap_or(if rate {
                "rate limit"
            } else if model_refused {
                "model refused"
            } else {
                "unknown error"
            });
        let resets_at = if rate {
            Some(resets_at_from_result(&ev).unwrap_or(at + RATE_LIMIT_FALLBACK_HOLD_SECS))
        } else {
            None
        };
        let kind = if rate {
            StreamErrorKind::RateLimit
        } else if model_refused {
            StreamErrorKind::ModelRefused
        } else {
            StreamErrorKind::Other
        };
        return Some(StreamError {
            kind,
            text: text.to_string(),
            resets_at,
        });
    }

    // The in-band human message form: an assistant turn whose text carries the
    // quota wall's own wording (the 2026-10-16 death: "You've hit your session
    // limit · resets 4:40pm (America/New_York)"). Matched on the marker phrases
    // the API itself prints, so an agent merely *discussing* rate limits never
    // trips it. No machine-readable boundary rides this form, so the fail-safe
    // reopen is pinned.
    if type_ == Some("assistant") {
        let text = ev
            .get("message")
            .and_then(|m| m.get("content"))
            .and_then(Value::as_array)?
            .iter()
            .filter_map(|b| match b.get("type").and_then(Value::as_str) {
                Some("text") => b.get("text").and_then(Value::as_str),
                _ => None,
            })
            .collect::<Vec<_>>()
            .join(" ");
        let lowered = text.to_ascii_lowercase();
        let hit = lowered.contains("you've hit your session limit")
            || lowered.contains("you've hit your usage limit")
            || lowered.contains("api error: 429");
        if hit {
            return Some(StreamError {
                kind: StreamErrorKind::RateLimit,
                text,
                resets_at: Some(at + RATE_LIMIT_FALLBACK_HOLD_SECS),
            });
        }
    }
    None
}

/// Opportunistic account-wide 5h/7d reserve from a `rate_limits` object on a
/// `result` line, reading each window's `status` (primary) + `used_percentage`
/// through [`window_pct`]. `None` when the result carries no such object — the
/// expected headless case (the reserve flows via `rate_limit_event` instead, see
/// [`rate_limit_window_for_line`]); this is the documented bonus path.
fn reserve_from_result(ev: &Value) -> Option<(BudgetUsage, [bool; 2])> {
    let rl = ev.get("rate_limits")?;
    let win = |window: &str| -> Option<(u8, bool)> {
        rl.get(window).and_then(|w| {
            let status = w.get("status").and_then(Value::as_str);
            let used = w
                .get("used_percentage")
                .and_then(Value::as_u64)
                .map(|p| p.min(100) as u8);
            // Carry the hard-`rejected` status alongside the pct so the result-line
            // path can fail-safe hold a rejected window (task 037 fix ①) without a
            // `warning` (pct 100, not rejected) latching one (fix ②).
            window_pct(status, used).map(|pct| (pct, status == Some("rejected")))
        })
    };
    match (win("five_hour"), win("seven_day")) {
        (None, None) => None,
        (five, seven) => Some((
            BudgetUsage::new(five.map_or(0, |w| w.0), seven.map_or(0, |w| w.0)),
            [five.is_some_and(|w| w.1), seven.is_some_and(|w| w.1)],
        )),
    }
}

/// Claude's per-line fold — the wire-format half of the reader thread, called by
/// the harness once per non-empty stdout line with the arrival stamp `at` it
/// already used for the heartbeat.
///
/// Publishes each content block as an [`Event::AgentDelta`] on `hub`, folds each
/// `rate_limit_event` line's account-wide reserve status into `budget` (the
/// reliable headless §7 source) and tees the raw reading to BOTH the runtime
/// `usage.json` (task 048) and this spawn's per-profile file at
/// `usage.by-profile/<slot>.json` when the member is pinned
/// (claude-login-switcher slice 004) — the two files always see the same reading
/// because they fold through this one call. Records the terminal `result` line's
/// context gauge (+ its opportunistic `rate_limits` reserve) and token cost into
/// `rate`, and latches the last in-band stream error into `stream_err`
/// (task 070). Pure over its cells: a test drives it through [`pump`] with a
/// scripted fixture + fake clock, no real spawn.
#[allow(clippy::too_many_arguments)]
fn observe_claude_line(
    line: &str,
    at: i64,
    agent: &str,
    hub: &EventHub,
    budget: &AgentBudgetState,
    rate: &AgentRateState,
    usage: &UsageCapture,
    per_profile_usage: &UsageCapture,
    profile: Option<&str>,
    stream_err: &AgentStreamErrState,
) {
    // A `rate_limit_event` reports this agent's reading of the shared
    // account-wide 5h/7d reserve as a coarse per-window status — the reliable
    // headless source (spec §6/§7). Fold it into the budget cell the drive
    // loop's UsageAggregator reads; a non-"allowed" window saturates it so the
    // admission gate refuses (`window_pct`).
    if let Some((window, pct, reading)) = rate_limit_window_for_line(line) {
        // Only a hard `rejected` window latches a hold (task 037 fix ②). Pin a
        // concrete reopen: the wire's `resetsAt`, else a bounded fail-safe deadline
        // off THIS line's clock so a rejected-without-reset window can't spin the
        // fleet (fix ①). A `warning`/`allowed` passes `None`, clearing any prior trip.
        let rejected = reading.status.as_deref() == Some("rejected");
        let trip = rejected.then(|| WindowTrip {
            reopen: reading
                .resets_at
                .unwrap_or(at + RATE_LIMIT_FALLBACK_HOLD_SECS),
        });
        budget.record_window(window, pct, trip, reading.resets_at);
        // Tee the SAME reading to the runtime `usage.json` (task 048) AND to this
        // spawn's per-profile file (slice 004) — a headless member has no
        // statusline, so without the shared tee the file every reader downstream
        // acts on fossilizes at the human's last interactive session, and without
        // the per-profile tee a two-slot pool shares one unparseable file.
        usage.record(window, reading.clone(), at, profile);
        per_profile_usage.record(window, reading, at, profile);
    }
    for (kind, text) in deltas_for_line(line) {
        hub.publish(Event::agent_delta(agent, kind, text));
    }
    // The terminal `result` line carries this agent's context gauge; publish
    // the reliable per-agent context % as a `BudgetChanged{agent}` for the GUI
    // gauges (spec §7/§12), and fold any opportunistic `rate_limits` reserve
    // into the budget cell as a bonus. The fleet-wide 5h/7d gauge (`agent:
    // None`) is published by the drive loop once it has the cross-agent
    // aggregate.
    if let Some(reading) = budget_for_result_line(line) {
        if let Some(reserve) = reading.reserve {
            budget.record_reserve(reserve, reading.reserve_rejected, at);
        }
        if let Some(ctx_pct) = reading.ctx_pct {
            hub.publish(Event::BudgetChanged {
                agent: Some(agent.to_string()),
                ctx_pct: Some(ctx_pct),
                session_5h_pct: None,
                session_7d_pct: None,
            });
        }
    }
    // The terminal `result` also closes one turn (one request) costing its
    // summed `usage` tokens — fold it into this agent's rolling-minute meter so
    // the drive loop's fleet-wide sum gates admission's TPM/RPM window (§7).
    if let Some(tokens) = result_usage_tokens(line) {
        rate.record(at, tokens);
    }
    // TASK 070 — latch the last in-band STDOUT stream error (a 429 /
    // `usage_limit_reached` rejection, or any errored result): the signal the
    // drive loop classifies a coinciding crash-exit as a rate-limit death with,
    // and the reason a genuine crash alert carries (stderr alone is blind to it).
    if let Some(err) = stream_error_for_line(line, at) {
        stream_err.record(err);
    }
}

/// The owned [`LineObserver`] a live spawn's reader thread holds — the cells this
/// generation writes into, `Arc`-shared with the backend's registries.
#[derive(Debug)]
struct ClaudeSpawnObserver {
    agent: String,
    hub: EventHub,
    budget: Arc<AgentBudgetState>,
    rate: Arc<AgentRateState>,
    usage: Arc<UsageCapture>,
    /// This spawn's per-profile tee (claude-login-switcher slice 004).
    /// A [`UsageCapture`] pointed at
    /// `$XDG_CONFIG_HOME/softfig/growlight/usage.by-profile/<slot>.json`
    /// when the member is pinned, otherwise a disabled capture (writes
    /// nothing). Frozen for the spawn's lifetime: the slot is locked at
    /// spawn boundary (slice 003 FC 7), so the file this tee writes never
    /// changes mid-session.
    per_profile_usage: Arc<UsageCapture>,
    /// The slot this spawn is pinned to, when any — stamped onto both captures'
    /// snapshots as `profile`. `None` for a member without a `profile_pool`
    /// (today's semantics).
    profile_name: Option<String>,
    /// This spawn's latched stdout stream-error cell (task 070) — replaced on
    /// every re-roll like `budget`, so the drive loop reads the CURRENT
    /// generation's last in-band error.
    stream_err: Arc<AgentStreamErrState>,
    /// This spawn's Layer-1 token telemetry fold (token-telemetry-p1 slice
    /// 004): one row per API request, stamped with the spawn's identity.
    capture: ClaudeCapture,
}

impl LineObserver for ClaudeSpawnObserver {
    fn observe(&self, line: &str, at: i64) {
        observe_claude_line(
            line,
            at,
            &self.agent,
            &self.hub,
            &self.budget,
            &self.rate,
            &self.usage,
            &self.per_profile_usage,
            self.profile_name.as_deref(),
            &self.stream_err,
        );
        self.capture.observe(line, at);
    }

    /// The meters have nothing to settle: claude's terminal `result` line
    /// already carried the turn's usage, metered in [`observe`](Self::observe).
    /// The telemetry fold closes any request still open, for a stream that
    /// ended without a `result` line.
    fn finish(&self, _at: i64) {
        self.capture.finish();
    }
}

/// The borrowing [`LineObserver`] the unit tests drive — the SAME
/// [`observe_claude_line`] fold over borrowed cells, so a fixture can assert the
/// pipeline without constructing a spawn's `Arc`s. Test-only: production always
/// folds through the owned [`ClaudeSpawnObserver`] the reader thread holds.
#[cfg(test)]
struct ClaudeBorrowedObserver<'a> {
    agent: &'a str,
    hub: &'a EventHub,
    budget: &'a AgentBudgetState,
    rate: &'a AgentRateState,
    usage: &'a UsageCapture,
    per_profile_usage: &'a UsageCapture,
    profile: Option<&'a str>,
    stream_err: &'a AgentStreamErrState,
}

#[cfg(test)]
impl LineObserver for ClaudeBorrowedObserver<'_> {
    fn observe(&self, line: &str, at: i64) {
        observe_claude_line(
            line,
            at,
            self.agent,
            self.hub,
            self.budget,
            self.rate,
            self.usage,
            self.per_profile_usage,
            self.profile,
            self.stream_err,
        );
    }

    fn finish(&self, _at: i64) {}
}

/// Tail an agent's `claude -p --output-format stream-json` output to EOF through
/// the harness's [`pump`](crate::agent_harness::pump), folding each line with
/// [`observe_claude_line`]. The claude-shaped seam the unit tests drive: it wires
/// borrowed cells into the SAME harness loop + SAME fold the live reader thread
/// uses, so the fixture proves the production pipeline rather than a parallel one.
#[cfg(test)]
#[allow(clippy::too_many_arguments)]
fn pump<R: BufRead>(
    reader: R,
    agent: &str,
    hub: &EventHub,
    health: &AgentHealthState,
    budget: &AgentBudgetState,
    rate: &AgentRateState,
    usage: &UsageCapture,
    per_profile_usage: &UsageCapture,
    profile: Option<&str>,
    stream_err: &AgentStreamErrState,
    now: &dyn Fn() -> i64,
) {
    crate::agent_harness::pump(
        reader,
        health,
        &ClaudeBorrowedObserver {
            agent,
            hub,
            budget,
            rate,
            usage,
            per_profile_usage,
            profile,
            stream_err,
        },
        now,
    );
}

/// The `claude -p` invocation that goes AFTER the harness's `systemd-run … --`
/// separator — the argv half that is genuinely claude's (spec §12). The wrapper
/// half (scope, `--collect`, `--unit=`, the gentle build caps) is the harness's.
///
/// `claude_tail` is the per-spawn `--model`/`--effort` fragment the resolved §6.4
/// choice emits (claude-model-select slice 003 —
/// [`softfig_ipc::model_choice::ModelChoice::claude_argv`]). It lands AFTER
/// `--mcp-config` and before `--output-format`, matching the slice-002 semi-auto
/// layout so both paths spawn with the same argv shape; an empty tail is
/// byte-identical to the pre-slice-003 invocation.
fn claude_command_argv(
    bin: &str,
    prompt: &str,
    loop_settings: &Path,
    mcp_config: &Path,
    claude_tail: &[String],
) -> Vec<OsString> {
    let mut argv: Vec<OsString> = vec![
        bin.into(),
        "-p".into(),
        prompt.into(),
        "--settings".into(),
        loop_settings.as_os_str().to_os_string(),
        "--mcp-config".into(),
        mcp_config.as_os_str().to_os_string(),
    ];
    for word in claude_tail {
        argv.push(word.into());
    }
    argv.push("--output-format".into());
    argv.push("stream-json".into());
    argv.push("--verbose".into());
    argv
}

/// The claude-login slot machinery handed to [`ClaudeFlavor`]
/// (claude-login-switcher slices 003 and 007). A slot is a real
/// `CLAUDE_CONFIG_DIR` in the store; `home` is Claude's default config dir with
/// the variable unset. The default (no store) leaves every spawn as it was
/// before the switcher: no env, real `$HOME`.
#[derive(Debug, Clone, Default)]
pub struct ProfileContext {
    /// `$XDG_CONFIG_HOME/softfig/growlight/agents` — each member's pin and pick
    /// history live in `<agents_dir>/<id>/` (see [`crate::profile_pin`]).
    pub agents_dir: PathBuf,
    /// The slot store (`softfig_ipc::claude_profiles::store_root`). `None`
    /// means no store could be named (no `$HOME`), or a backend built outside a
    /// growlight runtime: an unpooled member then gets no env, and a pooled one
    /// is refused, since it cannot land on the account it asked for.
    pub store: Option<PathBuf>,
    /// Per-member profile pool, in config order. Keyed by agent id; a member
    /// not present has no pool and follows the store's `active` slot, read at
    /// each spawn.
    pub pools: BTreeMap<String, Vec<String>>,
    /// Where per-profile budget samples live
    /// (`$XDG_CONFIG_HOME/softfig/growlight/usage.by-profile/`), when a
    /// runtime assembly set one (claude-login-switcher slice 004). `None`
    /// disables the per-profile tee without changing anything else — a
    /// backend built outside a growlight runtime, and every unit test, gets
    /// this.
    pub by_profile_dir: Option<PathBuf>,
}

/// The slot one spawn's [`BackendFlavor::child_env`] chose, held until the
/// harness reports the child really started ([`BackendFlavor::spawned`]).
#[derive(Debug, Clone)]
struct ChosenSlot {
    slot: String,
    /// Picked from a `profile_pool` (so it is pinned and enters the history),
    /// rather than followed from the store's `active` pointer.
    pooled: bool,
}

/// Claude's [`BackendFlavor`]: the things the shared harness cannot know — the
/// argv, the fail-closed pre-approval, the claude-login slot env, and the
/// stream-json per-line fold.
#[derive(Debug)]
struct ClaudeFlavor {
    bin: String,
    prompt: String,
    hub: EventHub,
    /// Per-agent fail-closed pre-approval generator (§15, slice 004): each spawn
    /// generates this agent's `loop.json`/`mcp.json` BEFORE exec, so a headless
    /// session never errors out on a missing allow-rule. Generation failure ⇒ no
    /// spawn (a `SpawnError`).
    preapproval: PreApproval,
    /// The claude-login slot store + per-member pools (slices 003, 007). Set
    /// once by [`ClaudeBackend::with_profiles`] from the fleet assembly; unset,
    /// or set without a store, every unpooled spawn carries no env at all.
    profiles: OnceLock<ProfileContext>,
    /// The harness's live agent → running-scope registry (shared, never
    /// written here). An agent listed in it has a session running now, so the
    /// slot it runs on is demoted for the next pick (review 047 S3).
    live_scopes: Arc<Mutex<BTreeMap<String, String>>>,
    /// The slot each agent's in-flight spawn chose in `child_env`, committed by
    /// `spawned` or overwritten by the next attempt if the launch failed.
    chosen: Mutex<BTreeMap<String, ChosenSlot>>,
    /// The slot each agent's most recent started session runs on. Read for
    /// live demotion (only while the agent is in `live_scopes`), the
    /// per-profile tee, and `status`.
    session_slots: Mutex<BTreeMap<String, String>>,
    /// Monotonic per-spawn counter paired with the process id in the profile
    /// pin's `session_id` (`<pid>-<gen>`) so audit history can tell successive
    /// spawns apart across daemon restarts — a bare counter resets each run
    /// (review 047 nit). The harness has its own `scope_gen`, but it is not
    /// reachable from the flavor seam. The value is best-effort — pin history
    /// reads it only for human-visible ordering, never for admission.
    spawn_gen: AtomicU64,
    /// Per-agent budget cells (latest best-effort shared-pool reserve), keyed by
    /// agent id; the drive loop folds these into its [`crate::usage::UsageAggregator`]
    /// via [`budget`](ClaudeBackend::budget). Re-spawn replaces the cell — the same
    /// lifecycle the harness gives its own health/rate/stderr cells.
    budgets: Mutex<BTreeMap<String, Arc<AgentBudgetState>>>,
    /// Per-agent stdout stream-error cells (task 070), keyed by agent id; the
    /// drive loop reads the latch via [`stream_error`](ClaudeBackend::stream_error)
    /// to classify a rate-limit death and enrich a genuine crash alert. Re-spawn
    /// replaces the cell — the same lifecycle as `budgets` (the error that matters
    /// is the CURRENT generation's).
    stream_errs: Mutex<BTreeMap<String, Arc<AgentStreamErrState>>>,
    /// The headless tee from this backend's `rate_limit_event` readings to the
    /// runtime `usage.json` (task 048). One capture per claude backend — the file
    /// describes the one account-wide pool every member reads, so the freshest
    /// reading any member took is its content. A [`OnceLock`] because the fleet
    /// assembly installs it once after construction (through
    /// [`ClaudeBackend::with_usage_capture`]); a backend built outside a growlight
    /// runtime (a test) leaves it unset and writes nothing.
    usage_capture: OnceLock<Arc<UsageCapture>>,
    /// Per-slot captures for the per-profile tees (claude-login-switcher slice
    /// 009 S7). Keyed by slot name; owned here so one `UsageCapture` is reused
    /// across spawns of the same slot, seeded from disk on first access per
    /// slot. Without this cache every spawn would re-construct an empty
    /// capture and the first write would lose whatever was on disk.
    per_slot_captures: Mutex<BTreeMap<String, Arc<UsageCapture>>>,
    /// A read-handle to the drive loop's rate-limit hold map (slice 003 M-C).
    /// Shared `Arc<Mutex<...>>` with the drive loop so the pool-slot picker's
    /// pre-filter can drop a slot whose stdout-only 429 wrote only a hold entry
    /// (no `rate_limit_event` on disk) BEFORE the headroom + LRU sort — the hold
    /// map is the only live source for that case. `OnceLock` because the fleet
    /// assembly installs it once at construction via
    /// [`ClaudeBackend::with_holds_view`]; a bare test backend leaves it unset
    /// and the pre-filter degrades to credential-only (today's behaviour).
    holds_view: OnceLock<Arc<Mutex<crate::rate_limit_holds::RateLimitHolds>>>,
    /// A read-handle to the drive loop's reserve-held slot set
    /// (growlight-schedule slice 004): slots at or past their weekly reserve,
    /// rewritten every tick. The picker skips them while the pool has a clear
    /// slot. Installed once via [`ClaudeBackend::with_reserve_view`]; unset, no
    /// slot is reserve-held.
    reserve_view: OnceLock<Arc<Mutex<BTreeSet<String>>>>,
    /// Where this backend's token-telemetry rows go (token-telemetry-p1 slice
    /// 004). One-shot like `usage_capture`, installed by
    /// [`ClaudeBackend::with_telemetry`]; unset, every row is dropped.
    telemetry: OnceLock<TelemetrySink>,
}

impl ClaudeFlavor {
    /// `agent`'s latest account-wide reserve reading, or `None` if it has not
    /// reported one yet.
    fn budget(&self, agent: &str) -> Option<BudgetUsage> {
        self.budgets
            .lock()
            .unwrap()
            .get(agent)
            .and_then(|s| s.observe())
    }

    /// The window boundaries behind `agent`'s latest reading (task 048): each
    /// window's `resetsAt` as the event that produced the reading reported it.
    /// Sibling to [`budget`](Self::budget); read by the drive loop through
    /// [`ClaudeBackend::budget_resets`] and handed to the aggregator with the same
    /// sample, so a reading past its own boundary drops from the fleet fold even
    /// while it is younger than the window it describes — the fossil that held
    /// admission in `incident-20260720-m5f-double-park`. Unknown for a window no
    /// `rate_limit_event` has reported.
    fn window_resets(&self, agent: &str) -> WindowResets {
        self.budgets
            .lock()
            .unwrap()
            .get(agent)
            .map(|s| s.window_resets())
            .unwrap_or(WindowResets::UNKNOWN)
    }

    /// The instant admission may re-probe any window `agent` reports `rejected`.
    fn rate_limit_reopen(&self, agent: &str) -> Option<i64> {
        self.budgets
            .lock()
            .unwrap()
            .get(agent)
            .and_then(|s| s.rate_limit_reopen())
    }

    /// `agent`'s latched stdout stream error (task 070), or `None` if its stream
    /// ended without one — the in-band 429 / `usage_limit_reached` / API error the
    /// stderr ring is blind to. Read by the drive loop to classify a rate-limit
    /// death and enrich a crash alert.
    fn stream_error(&self, agent: &str) -> Option<StreamError> {
        self.stream_errs
            .lock()
            .unwrap()
            .get(agent)
            .and_then(|s| s.observe())
    }

    /// This flavor's headless usage capture, or a disabled one when the fleet
    /// assembly installed none (a backend built outside a growlight runtime, or a
    /// test): observers fold readings but write nothing.
    fn usage_capture(&self) -> Arc<UsageCapture> {
        self.usage_capture
            .get()
            .cloned()
            .unwrap_or_else(|| Arc::new(UsageCapture::disabled()))
    }

    /// Resolve this spawn's per-profile tee + the slot name it writes under
    /// (claude-login-switcher slice 004). Returns a disabled capture + `None`
    /// slot when either the profile machinery is not installed, the member
    /// has no pool declared, no session slot is recorded, or no
    /// `by_profile_dir` was configured — every case folds to the shape the
    /// shared tee alone handles (byte-identical to pre-slice-004 writing).
    ///
    /// The harness calls `spawned` (which records the session slot) before
    /// `new_observer` on the same spawn. Reading it here freezes the slot for
    /// the observer's lifetime, which matches slice 003 FC 7's "lock the slot
    /// for the session's lifetime; never retarget mid-session".
    fn per_profile_usage_for(&self, agent: &str) -> (Arc<UsageCapture>, Option<String>) {
        let disabled = || (Arc::new(UsageCapture::disabled()), None);
        let Some(profiles) = self.profiles.get() else {
            return disabled();
        };
        let Some(dir) = profiles.by_profile_dir.as_deref() else {
            return disabled();
        };
        if !profiles.pools.contains_key(agent) {
            return disabled();
        }
        let Some(slot) = self.session_slots.lock().unwrap().get(agent).cloned() else {
            return disabled();
        };
        // Slice 009 S7: one capture per slot, seeded from disk on first use.
        // A re-spawn of the same slot reuses the same `Arc<UsageCapture>`, so
        // its loaded on-disk state survives, and interleaved writes against
        // one file ride through a single serialising Mutex.
        let mut captures = self.per_slot_captures.lock().unwrap();
        let cap = captures
            .entry(slot.clone())
            .or_insert_with(|| {
                let path = crate::profile_budget::profile_budget_path(dir, &slot);
                Arc::new(UsageCapture::seeded(path))
            })
            .clone();
        (cap, Some(slot))
    }

    /// The slots other members' running sessions are on (review 047 S3): a
    /// pick avoids them while any other slot has headroom, so two members on
    /// one two-slot pool land on different accounts. `agent` itself is
    /// excluded: its previous session has exited if it is being spawned again.
    fn live_slots(&self, agent: &str) -> BTreeSet<String> {
        let live: Vec<String> = self
            .live_scopes
            .lock()
            .unwrap()
            .keys()
            .filter(|id| id.as_str() != agent)
            .cloned()
            .collect();
        let slots = self.session_slots.lock().unwrap();
        live.iter()
            .filter_map(|id| slots.get(id).cloned())
            .collect()
    }

    /// Pick the slot a pooled member's next session runs on (slices 003, 004,
    /// 007). Highest 5h headroom wins, except that a slot a live member is on
    /// is used only when every other slot is exhausted; LRU over every pooled
    /// member's pin history breaks a tie, so the fleet rotates as one rather
    /// than each member in lockstep. A `< 10%` winner proceeds with a journal
    /// warning, and an all-exhausted pool returns [`SpawnKind::Hold`] with the
    /// pool slots and earliest `resets_at` so the drive loop extends per-slot
    /// holds without paging a crash (claude-login-pool-wiring slice 002 M-B
    /// part 2).
    fn pick_pool_slot(
        &self,
        profiles: &ProfileContext,
        agent: &str,
        pool: &[String],
    ) -> Result<String, SpawnKind> {
        use crate::profile_pin::{self as pin, PickResult};

        // Pre-filter (claude-login-pool-wiring slice 003 M-C): drop a slot the
        // spawn would refuse (credential missing, so `launch_slot` would error
        // `Credential(Missing)` AFTER the picker chose it) or a slot the drive
        // loop recorded a hold on (post-H1 keys the entry by slot, so the hold
        // map is live even when `usage.by-profile/<slot>.json` still reads
        // `allowed` — the stdout-only 429 case). Without this gate a `None`-LRU
        // credential-missing slot wins every tie (`None` sorts below every
        // `Some`), and a stdout-only-429 slot is picked, the spawn fails or
        // crashes, no pin is written, LRU never moves — a wedge.
        let holds_view = self.holds_view.get().cloned();
        let holds_guard = holds_view.as_ref().map(|arc| arc.lock().unwrap());
        let mut dropped_hold = false;
        let mut dropped_missing = false;
        let store = profiles.store.as_deref();
        let survivors: Vec<String> = pool
            .iter()
            .filter(|slot| {
                if let Some(h) = holds_guard.as_ref()
                    && h.is_held(slot)
                {
                    dropped_hold = true;
                    return false;
                }
                let Some(store) = store else { return true };
                let dir = match claude_profiles::slot_dir(store, slot) {
                    Ok(claude_profiles::SlotDir::Store(p)) => p,
                    // `home` has no credential of its own in the store; it
                    // reads whatever is at the top-level config dir. The
                    // picker trusts it the same way `launch_slot` does.
                    Ok(claude_profiles::SlotDir::Home) => return true,
                    // A bad slot name is a configured-pool error the picker
                    // can't hide: keep it in the survivors so `launch_slot`
                    // surfaces the same `BadName` the pre-filter would mask.
                    Err(_) => return true,
                };
                if matches!(
                    claude_profiles::credential_state(&dir),
                    Ok(claude_profiles::CredentialState::Missing)
                ) {
                    dropped_missing = true;
                    return false;
                }
                true
            })
            .cloned()
            .collect();
        if survivors.is_empty() && (dropped_hold || dropped_missing) {
            // Credential beats hold (slice 003 Shape, baton rule): any slot in
            // the pool with no `.credentials.json` is a human-visible config
            // problem, not a timed hold — refuse so the operator sees it.
            if dropped_missing {
                drop(holds_guard);
                return Err(SpawnError(format!(
                    "agent {agent:?} declares profile_pool {pool:?} but no slot \
                     is logged in — `softfig claude-login add <slot>` the account(s) \
                     this member should run on"
                ))
                .into());
            }
            // Every slot is held: quiet stall shape, same as `pick_with_budget`'s
            // all-exhausted branch. Earliest reset across the pool's holds is
            // the drive loop's wake instant; the loop then extends each slot's
            // own hold at `start_claiming` → `StartOutcome::Hold`.
            let until = holds_guard
                .as_ref()
                .and_then(|h| pool.iter().filter_map(|s| h.held_until(s)).min());
            drop(holds_guard);
            return Err(SpawnKind::Hold {
                slots: pool.to_vec(),
                until,
            });
        }
        drop(holds_guard);
        // If NOTHING was dropped and the pool is empty, fall through on `pool`
        // itself so the existing "no pickable slot" error branch below fires
        // with the same message. Otherwise narrow the headroom + LRU sort to
        // the survivors — a surviving pool is the picker's new domain.
        let candidates: &[String] = if survivors.is_empty() {
            pool
        } else {
            survivors.as_slice()
        };
        // The weekly reserve (growlight-schedule slice 004, §3.6): skip a
        // reserve-held slot while the candidates include a clear one. When
        // every candidate is held the member waits: a sibling slot on a
        // rate-limit hold narrows `candidates` to the reserved slot alone, so
        // this is reached without any race, and picking it would spend the
        // owner's reserve. The Hold names no slot, so the drive loop stamps no
        // rate-limit entry on a slot that is only reserved; the next tick
        // re-runs the pick and it clears when the reserve or the sibling does.
        let reserve_held: BTreeSet<String> = self
            .reserve_view
            .get()
            .map(|view| view.lock().unwrap().clone())
            .unwrap_or_default();
        let unreserved: Vec<String> = candidates
            .iter()
            .filter(|slot| !reserve_held.contains(*slot))
            .cloned()
            .collect();
        if unreserved.is_empty() && !candidates.is_empty() {
            return Err(SpawnKind::Hold {
                slots: Vec::new(),
                until: None,
            });
        }
        let candidates: &[String] = if unreserved.len() == candidates.len() {
            candidates
        } else {
            eprintln!(
                "growlightd: agent {agent:?}: skipping claude-login slot(s) at their weekly \
                 reserve; picking from {unreserved:?}"
            );
            unreserved.as_slice()
        };

        let histories: Vec<Vec<pin::ProfilePin>> = profiles
            .pools
            .keys()
            .map(|id| pin::read_pin_history(&pin::pin_paths(&profiles.agents_dir, id)))
            .collect();
        let last_used = pin::last_used(&histories);
        let live = self.live_slots(agent);
        let headroom_vals: Vec<crate::profile_budget::Headroom> = profiles
            .by_profile_dir
            .as_deref()
            .map(|dir| {
                crate::profile_budget::pool_headroom(dir, candidates, pin::now_unix())
                    .into_iter()
                    .map(|(_, h)| h)
                    .collect()
            })
            .unwrap_or_else(|| {
                // No per-profile dir configured ⇒ every slot reads as full
                // headroom, which collapses the picker back to LRU + live
                // demotion.
                vec![crate::profile_budget::Headroom::full(); candidates.len()]
            });
        match pin::pick_with_budget(candidates, &last_used, &live, &headroom_vals) {
            Some(PickResult::Chose { slot, headroom_pct }) => {
                eprintln!(
                    "growlightd: agent {agent:?}: claude-login slot {slot:?} \
                     ({headroom_pct}% 5h headroom; pool {pool:?}; live elsewhere {live:?})"
                );
                Ok(slot)
            }
            Some(PickResult::Warn { slot, headroom_pct }) => {
                // Still a pick — the slice spec is explicit: `< 10%` emits a
                // warning but proceeds. The journal line surfaces to the
                // operator; the drive loop keeps running.
                eprintln!(
                    "growlightd: agent {agent:?}: picked claude-login slot {slot:?} \
                     with low headroom {headroom_pct}% — the pool is close to exhausted"
                );
                Ok(slot)
            }
            Some(PickResult::Stall { until_at }) => {
                // Quiet stall (slice 002 M-B part 2): surface as `Hold` carrying
                // the slots the picker ran against (`candidates` — the hold
                // pre-filter's `survivors`, or `pool` on the empty-survivors
                // fall-through where they are the same set) + earliest reset so
                // the drive loop extends a `rate_limit_holds` entry for each
                // slot and NEVER pages `AgentCrashed` on a known-exhausted
                // pool. Carrying the whole `pool` here was slice 009 F2: a slot
                // the pre-filter already dropped (held) had its hold
                // monotonically pushed forward to the surviving slot's longer
                // `until_at`, masking the dropped slot's natural reset.
                // No preapproval files are rewritten this tick either — the
                // harness preflight runs this picker BEFORE
                // `generate_preapproval`.
                Err(SpawnKind::Hold {
                    slots: candidates.to_vec(),
                    until: until_at,
                })
            }
            None => Err(SpawnError(format!(
                "agent {agent:?} declares profile_pool but the pool resolved to \
                 no pickable slot — refuse rather than fall back to another account"
            ))
            .into()),
        }
    }
}

impl BackendFlavor for ClaudeFlavor {
    /// Preflight the pool-slot pick BEFORE pre-approval generation
    /// (claude-login-pool-wiring slice 002 M-B part 2). An exhausted pool
    /// short-circuits here as [`SpawnKind::Hold`] so `inject.sh`/`loop.json`/
    /// `mcp.json` are NOT rewritten this tick, and the drive loop extends
    /// `rate_limit_holds` so future ticks skip the picker entirely via
    /// `member_fully_held`. The pick is cached on `self.chosen` so
    /// `child_env` reuses it without a second disk read; an unpooled member
    /// (no `profile_pool`) is a no-op here.
    fn preflight(&self, agent: &str) -> Result<(), SpawnKind> {
        let Some(profiles) = self.profiles.get() else {
            return Ok(());
        };
        let Some(pool) = profiles.pools.get(agent) else {
            return Ok(());
        };
        let slot = self.pick_pool_slot(profiles, agent, pool)?;
        // Cache the picked slot so `child_env` consumes it without re-running
        // the picker (the picker is pure; the cache saves one disk read AND
        // guarantees preflight + child_env agree on the same slot even if an
        // interleaving writer flipped the on-disk headroom between calls). An
        // unpooled or no-store spawn never populates this cell, and
        // `child_env`'s fallback inline pick keeps the pre-slice-002 shape for
        // backends constructed outside the harness (bare tests).
        self.chosen
            .lock()
            .unwrap()
            .insert(agent.to_string(), ChosenSlot { slot, pooled: true });
        Ok(())
    }

    fn generate_preapproval(
        &self,
        agent: &str,
        _choice: Option<&softfig_ipc::model_choice::ModelChoice>,
    ) -> Result<AgentPaths, SpawnError> {
        self.preapproval.generate(agent).map_err(|e| {
            SpawnError(format!(
                "pre-approval generation failed for agent {agent}: {e}"
            ))
        })
    }

    fn command_argv(
        &self,
        _agent: &str,
        paths: &AgentPaths,
        choice: Option<&softfig_ipc::model_choice::ModelChoice>,
    ) -> Vec<OsString> {
        // claude names nothing per-member on its own command line — the member's
        // identity reaches it through the generated `--settings` (whose
        // SessionStart hook cats THIS agent's baton), not through argv.
        // claude-model-select slice 003: a claude-shaped resolved choice pins
        // `--model`/`--effort` for THIS spawn via `ModelChoice::claude_argv`;
        // an opencode-shaped choice (which the drive loop would never route
        // here) is ignored defensively, and `None` keeps the pre-slice-003
        // harness default. A `ModelChoice::claude()` with no model and no
        // effort yields an empty tail → byte-identical to the legacy spawn.
        let claude_tail: Vec<String> = choice
            .filter(|c| c.backend == softfig_ipc::model_choice::Backend::Claude)
            .map(|c| c.claude_argv())
            .unwrap_or_default();
        claude_command_argv(
            &self.bin,
            &self.prompt,
            &paths.loop_settings,
            &paths.mcp_config,
            &claude_tail,
        )
    }

    fn child_env(&self, agent: &str, _paths: &AgentPaths) -> Result<Vec<EnvChange>, SpawnKind> {
        // No slot machinery installed (a backend built outside a growlight
        // runtime) ⇒ byte-identical to the pre-switcher spawn.
        let Some(profiles) = self.profiles.get() else {
            return Ok(Vec::new());
        };
        let pool = profiles.pools.get(agent);
        let Some(store) = profiles.store.as_deref() else {
            return match pool {
                None => Ok(Vec::new()),
                Some(_) => Err(SpawnError(format!(
                    "agent {agent:?} declares profile_pool but no claude-login store \
                     could be named (is $HOME set?) — refusing rather than run on \
                     another account"
                ))
                .into()),
            };
        };
        // A pooled member picks; an unpooled one follows the human's `active`
        // slot, read now, so it moves with `softfig claude-login use|migrate`.
        // Either way the slot is checked here and the spawn fails closed on a
        // missing dir or an unusable credential: no fallback to `home` or to
        // another slot.
        let (slot, dir) = match pool {
            Some(pool) => {
                // Slice 002 M-B part 2: the harness `preflight` populated
                // `chosen` with THIS spawn's slot before pre-approval ran, so
                // reuse it here instead of re-running the picker. A bare test
                // backend that bypasses the harness has no cached entry; fall
                // back to the inline pick so the pre-slice-002 shape is kept
                // for those callers.
                let cached = self
                    .chosen
                    .lock()
                    .unwrap()
                    .get(agent)
                    .filter(|c| c.pooled)
                    .map(|c| c.slot.clone());
                let slot = match cached {
                    Some(slot) => slot,
                    None => self.pick_pool_slot(profiles, agent, pool)?,
                };
                let dir = claude_profiles::launch_slot(store, &slot)
                    .map_err(|e| SpawnError(format!("agent {agent:?}: {e}")))?;
                (slot, dir)
            }
            None => claude_profiles::launch_active(store)
                .map_err(|e| SpawnError(format!("agent {agent:?}: {e}")))?,
        };
        if pool.is_none() && dir != SlotDir::Home {
            eprintln!("growlightd: agent {agent:?}: claude-login active slot {slot:?}");
        }
        let env = match &dir {
            SlotDir::Store(path) => vec![(
                claude_profiles::CONFIG_DIR_ENV.into(),
                Some(path.clone().into_os_string()),
            )],
            // A pooled pick of `home` is a decision, so it is enforced even if
            // growlightd itself inherited the variable.
            SlotDir::Home if pool.is_some() => vec![(claude_profiles::CONFIG_DIR_ENV.into(), None)],
            // Unpooled on `home`: exactly the spawn there was before the store.
            SlotDir::Home => Vec::new(),
        };
        self.chosen.lock().unwrap().insert(
            agent.to_string(),
            ChosenSlot {
                slot,
                pooled: pool.is_some(),
            },
        );
        Ok(env)
    }

    fn working_dir(&self) -> Option<PathBuf> {
        // Inherit growlightd's cwd — claude's own directory handling (its
        // `additionalDirectories` grant + the agent cd-ing to the item's repo) is
        // unchanged by the seam, and pinning one here would be a behavior change.
        None
    }

    fn spawned(&self, agent: &str) {
        let Some(chosen) = self.chosen.lock().unwrap().remove(agent) else {
            return;
        };
        self.session_slots
            .lock()
            .unwrap()
            .insert(agent.to_string(), chosen.slot.clone());
        if !chosen.pooled {
            return;
        }
        let Some(profiles) = self.profiles.get() else {
            return;
        };
        // The pin + history are written only now that the session exists
        // (review 047 nit): a launch that failed leaves the picker's history
        // untouched. The child is already running on the slot, so a write
        // failure is journalled, not fatal.
        let generation = self
            .spawn_gen
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let session_id = format!("{}-{generation}", std::process::id());
        let pin = crate::profile_pin::ProfilePin::now(&chosen.slot, session_id, None);
        let paths = crate::profile_pin::pin_paths(&profiles.agents_dir, agent);
        if let Err(e) = crate::profile_pin::write_pin(&paths, &pin) {
            eprintln!(
                "growlightd: agent {agent:?}: cannot record profile pin {} (slot {:?}): {e}",
                paths.pin.display(),
                chosen.slot
            );
        }
    }

    fn new_observer(&self, spec: &AgentSpec, rate: Arc<AgentRateState>) -> Box<dyn LineObserver> {
        let agent = spec.agent.as_str();
        // Fresh reserve cell for this spawn, overwriting any prior generation's —
        // so `budget` always reads the CURRENT child's reading. The exact
        // replace-on-re-roll lifecycle of the harness's own per-agent cells.
        let budget = Arc::new(AgentBudgetState::default());
        self.budgets
            .lock()
            .unwrap()
            .insert(agent.to_string(), Arc::clone(&budget));
        // Fresh stdout stream-error cell too (task 070): a re-roll's exit must be
        // classified off ITS OWN stream, never a prior generation's latched 429.
        let stream_err = Arc::new(AgentStreamErrState::default());
        self.stream_errs
            .lock()
            .unwrap()
            .insert(agent.to_string(), Arc::clone(&stream_err));
        // Per-profile tee (claude-login-switcher slice 004): read the pin
        // `child_env` just wrote and open a capture at
        // `usage.by-profile/<slot>.json`. The harness calls `new_observer`
        // AFTER `child_env` within the same spawn, so the pin is on disk;
        // a member without a pool, or without a by-profile dir configured,
        // gets a disabled capture (byte-identical to pre-slice-003 at tee
        // time).
        let (per_profile_usage, profile_name) = self.per_profile_usage_for(agent);
        let capture = ClaudeCapture::new(CaptureContext {
            sink: self.telemetry.get().cloned().unwrap_or_default(),
            member: agent.to_string(),
            profile: profile_name.clone(),
            tags: spec.telemetry.clone(),
            effort: spec
                .model
                .as_ref()
                .filter(|c| c.backend == softfig_ipc::model_choice::Backend::Claude)
                .and_then(|c| c.variant.clone()),
        });
        Box::new(ClaudeSpawnObserver {
            agent: agent.to_string(),
            hub: self.hub.clone(),
            budget,
            rate,
            usage: self.usage_capture(),
            per_profile_usage,
            profile_name,
            stream_err,
            capture,
        })
    }
}

/// The production claude [`AgentBackend`]: a [`Harness`] bound to a
/// [`ClaudeFlavor`], shelling `claude -p --output-format stream-json` per agent
/// (§12), tailing each child into [`Event::AgentDelta`]s on the shared
/// [`EventHub`], and tracking the per-agent state the drive loop reads.
///
/// Implemented for `Arc<ClaudeBackend>` (mirroring the supervisor's test fake) so
/// the drive loop can hold a clone to read [`health`](ClaudeBackend::health) while
/// the [`crate::supervisor::Supervisor`] owns the backend behind the trait.
#[derive(Debug)]
pub struct ClaudeBackend {
    /// The shared supervision machinery (scope, health, stderr, rate, registries).
    harness: Harness,
    /// The SAME flavor the harness holds behind its `Arc<dyn BackendFlavor>`, kept
    /// concretely here so the claude-only reserve accessors reach its budget cells.
    flavor: Arc<ClaudeFlavor>,
}

impl ClaudeBackend {
    /// A backend launching `bin` (e.g. `"claude"`) with `prompt` as the per-agent
    /// kick, publishing deltas to `hub`, generating each agent's pre-approval via
    /// `preapproval`. The SessionStart hook in each agent's generated `--settings`
    /// injects its protocol + baton; `prompt` is the generic turn kick.
    pub fn new(
        bin: impl Into<String>,
        prompt: impl Into<String>,
        hub: EventHub,
        preapproval: PreApproval,
        build_caps: Arc<Mutex<BuildCaps>>,
        live_scopes: Arc<Mutex<BTreeMap<String, String>>>,
        kill_handles: Arc<Mutex<BTreeMap<String, LiveKill>>>,
    ) -> Self {
        let flavor = Arc::new(ClaudeFlavor {
            bin: bin.into(),
            prompt: prompt.into(),
            hub,
            preapproval,
            profiles: OnceLock::new(),
            live_scopes: Arc::clone(&live_scopes),
            chosen: Mutex::new(BTreeMap::new()),
            session_slots: Mutex::new(BTreeMap::new()),
            spawn_gen: AtomicU64::new(0),
            budgets: Mutex::new(BTreeMap::new()),
            stream_errs: Mutex::new(BTreeMap::new()),
            usage_capture: OnceLock::new(),
            per_slot_captures: Mutex::new(BTreeMap::new()),
            holds_view: OnceLock::new(),
            reserve_view: OnceLock::new(),
            telemetry: OnceLock::new(),
        });
        Self {
            harness: Harness::new(
                Arc::clone(&flavor) as Arc<dyn BackendFlavor>,
                build_caps,
                live_scopes,
                kill_handles,
            ),
            flavor,
        }
    }

    /// Install the headless budget capture this backend tees every member's
    /// `rate_limit_event` reading to (task 048) — the fleet assembly's, pointed at
    /// the runtime `usage.json`. Without it the backend keeps the disabled capture
    /// and writes nothing. Interior to the [`ClaudeFlavor`] the harness already
    /// shares (each spawn's observer reads it), so it sets through a [`OnceLock`]
    /// rather than the pre-harness `mut self` field move; set once at construction.
    pub fn with_usage_capture(self, capture: Arc<UsageCapture>) -> Self {
        let _ = self.flavor.usage_capture.set(capture);
        self
    }

    /// Install the claude-login slot machinery (claude-login-switcher slices
    /// 003, 007). With a store, every spawn runs on a slot: a pooled member's
    /// pick, an unpooled member's `active` slot read at spawn. Without one
    /// (the default context), unpooled spawns carry no env and pooled ones are
    /// refused. One-shot like [`Self::with_usage_capture`] (set once at
    /// construction).
    pub fn with_profiles(self, profiles: ProfileContext) -> Self {
        let _ = self.flavor.profiles.set(profiles);
        self
    }

    /// Share the drive loop's rate-limit hold map with this backend's pool-slot
    /// picker (claude-login-pool-wiring slice 003 M-C). The picker consults the
    /// shared map in [`ClaudeFlavor::pick_pool_slot`] to drop a slot that the
    /// drive loop has recorded a hold on (post-H1 keys the entry by slot) even
    /// if `usage.by-profile/<slot>.json` still reads `allowed` — the stdout-only
    /// 429 case the seed-from-disk path can't see. One-shot like
    /// [`Self::with_profiles`]: set once at construction from
    /// [`crate::fleet::assemble_fleet`]; a bare test backend leaves it unset
    /// and the pre-filter degrades to credential-only.
    pub fn with_holds_view(
        self,
        holds: Arc<Mutex<crate::rate_limit_holds::RateLimitHolds>>,
    ) -> Self {
        let _ = self.flavor.holds_view.set(holds);
        self
    }

    /// Share the drive loop's reserve-held slot set (growlight-schedule slice
    /// 004) with this backend's pool-slot picker, which skips a slot at its
    /// weekly reserve while the pool has a clear one. One-shot like
    /// [`Self::with_holds_view`]; a bare test backend leaves it unset.
    pub fn with_reserve_view(self, reserve_held: Arc<Mutex<BTreeSet<String>>>) -> Self {
        let _ = self.flavor.reserve_view.set(reserve_held);
        self
    }

    /// Install the sink every spawn's token-telemetry rows go to
    /// (token-telemetry-p1 slice 004) — the daemon's recorder and price table.
    /// One-shot like [`Self::with_usage_capture`]; without it rows are dropped.
    pub fn with_telemetry(self, sink: TelemetrySink) -> Self {
        let _ = self.flavor.telemetry.set(sink);
        self
    }

    /// Install the launch-time guard verification (review 064 D3): every spawn
    /// then refuses a member whose depth guard is missing or drifted.
    pub fn with_guard(mut self, guard: GuardCheck) -> Self {
        self.harness = self.harness.with_guard(guard);
        self
    }

    /// The claude-login slot `agent`'s last session ran on: the one this
    /// process started, else (for a pooled member, across a daemon restart)
    /// its on-disk pin. `None` before a pooled member's first pin, or for an
    /// unpooled member this process has not spawned. The status surface
    /// renders it as the agent row's profile (slice 003 finish-check 5).
    pub fn active_profile(&self, agent: &str) -> Option<String> {
        if let Some(slot) = self.flavor.session_slots.lock().unwrap().get(agent) {
            return Some(slot.clone());
        }
        let profiles = self.flavor.profiles.get()?;
        if !profiles.pools.contains_key(agent) {
            return None;
        }
        let paths = crate::profile_pin::pin_paths(&profiles.agents_dir, agent);
        crate::profile_pin::read_pin(&paths).map(|p| p.profile)
    }

    /// `agent`'s current health (heartbeat-or-exit), or `None` if this backend
    /// never spawned it. The drive loop calls this each cycle to feed
    /// [`crate::supervisor::Supervisor::poll`].
    pub fn health(&self, agent: &str) -> Option<AgentHealth> {
        self.harness.health(agent)
    }

    /// `agent`'s latest reading of the shared account-wide budget pool (5h/7d
    /// reserve), or `None` if it has not reported a `rate_limit_event` (nor a
    /// `result` carrying a `rate_limits` reserve) yet. The drive loop folds these
    /// per-agent readings into the cross-agent [`crate::usage::UsageAggregator`].
    ///
    /// The live source is the per-window stream-json `rate_limit_event` (the
    /// headless §6/§7 signal — see [`rate_limit_window_for_line`]); the on-device
    /// confirmation that a headless `claude -p` emits these events for a fleet
    /// agent is this slice's `## Deferred verification` (no live `claude` in the
    /// sandbox). A `None` here folds nothing, leaving the aggregate fresh.
    pub fn budget(&self, agent: &str) -> Option<BudgetUsage> {
        self.flavor.budget(agent)
    }

    /// The window boundaries behind `agent`'s latest reading (task 048): each
    /// window's `resetsAt` as the event that produced the reading reported it.
    /// Sibling to [`budget`](Self::budget) and handed to the aggregator with the
    /// same sample, so a reading past its own boundary drops from the fleet fold
    /// even while it is younger than the window it describes — the fossil that held
    /// admission in `incident-20260720-m5f-double-park`. Unknown windows (and an
    /// agent that never reported) fall back to the aggregator's age bound.
    pub fn budget_resets(&self, agent: &str) -> WindowResets {
        self.flavor.window_resets(agent)
    }

    /// The instant admission may re-probe any rate-limit window `agent` currently
    /// reports as `rejected` (`None` when none is). Sibling to
    /// [`budget`](Self::budget): the drive loop holds admission until this boundary
    /// then resumes without a human bounce — the capability the deleted `--auto`
    /// governor had (task 037) — the reopen being the wire's `resetsAt` or a pinned
    /// bounded fail-safe (fix ①). Read for a down-but-not-yet-re-rolled agent too —
    /// the budget cell retains the reading until the next spawn replaces it, so a
    /// window tripped in the same ~1s tick the agent exits is not missed.
    pub fn rate_limit_reopen(&self, agent: &str) -> Option<i64> {
        self.flavor.rate_limit_reopen(agent)
    }

    /// The **fleet-wide** rolling-minute `(tpm_used, rpm_used)` at `now`: the sum
    /// across every agent's rate meter of the tokens/requests observed in the
    /// trailing minute. Feeds the live [`crate::drive_loop::LiveRate`] source's
    /// `used` fields, which the admission governor checks against the per-device
    /// limits (spec §7).
    pub fn rate_used(&self, now: i64) -> (u32, u32) {
        self.harness.rate_used(now)
    }

    /// `agent`'s most recent stderr lines (oldest→newest), or an empty vec if it
    /// was never spawned or has emitted no stderr (crash-diagnostics slice 001).
    /// The drive loop reads this to enrich an `AgentCrashed` alert with the crash
    /// reason. Ephemeral: a growlightd restart loses the buffer — the alert, not a
    /// file, carries the diagnostic forward.
    pub fn stderr_tail(&self, agent: &str) -> Vec<String> {
        self.harness.stderr_tail(agent)
    }

    /// `agent`'s most recent **stdout** stream error (task 070), or `None` if its
    /// stream ended clean or it was never spawned. The in-band half of crash
    /// diagnosis: a headless member's fatal API error (a 429 / `usage_limit_reached`
    /// rejection, or any errored `result`) arrives on STDOUT, which the stderr ring
    /// never sees. The drive loop reads it to classify a crash-exit that coincides
    /// with it as a rate-limit death — no `AgentCrashed`, held to `resets_at` — and
    /// to put the *real* reason on a genuine crash alert in place of the bare
    /// `systemd-run` banner. Replaced on every re-roll, like the health/stderr cells.
    pub fn stream_error(&self, agent: &str) -> Option<StreamError> {
        self.flavor.stream_error(agent)
    }

    /// The argv this backend would exec for `agent` after the `systemd-run … --`
    /// separator, given the paths a spawn's pre-approval writes — claude's own
    /// invocation, wrapper excluded. The routing seam (slice 005) asserts a
    /// claude-backed member through it; the wrapper half is pinned separately by
    /// `the_claude_argv_is_byte_identical_to_the_pre_harness_invocation`.
    /// `choice` is the per-spawn override (slice 006 + claude-model-select
    /// slice 003); a claude-shaped choice pins `--model`/`--effort` for this
    /// spawn, `None` keeps the harness default.
    pub fn command_argv(
        &self,
        agent: &str,
        paths: &AgentPaths,
        choice: Option<&softfig_ipc::model_choice::ModelChoice>,
    ) -> Vec<OsString> {
        self.harness.command_argv(agent, paths, choice)
    }
}

impl AgentBackend for Arc<ClaudeBackend> {
    fn spawn(&self, spec: &AgentSpec) -> Result<Box<dyn AgentChild>, SpawnKind> {
        self.harness.spawn(spec)
    }
}

#[cfg(test)]
impl ClaudeBackend {
    /// Test-only: pre-populate `agent`'s session slot. The real path writes it
    /// from `child_env` → `spawned`; this helper lets a cross-module test (the
    /// router-level `profile_for` forward) assert a routed `Some` without
    /// driving a full spawn.
    pub(crate) fn inject_session_slot(&self, agent: &str, slot: &str) {
        self.flavor
            .session_slots
            .lock()
            .unwrap()
            .insert(agent.to_string(), slot.to_string());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agent_harness::{scope_base_name_gen, spawn_argv};
    use softfig_ipc::usage::UsageSnapshot;
    use std::io::Cursor;
    use std::sync::atomic::{AtomicI64, Ordering};

    /// The full claude spawn argv, composed from the two PRODUCTION halves through
    /// the production combinator: the harness's scope wrapper
    /// ([`crate::agent_harness::scope_wrapper_argv`], via [`spawn_argv`]) plus
    /// [`claude_command_argv`]. `Harness::spawn` shells exactly this — there is no
    /// second join that could drift — so asserting on it asserts on what really
    /// execs.
    fn scoped_spawn_argv(
        bin: &str,
        prompt: &str,
        loop_settings: &Path,
        mcp_config: &Path,
        scope_base: &str,
        caps: &BuildCaps,
    ) -> Vec<OsString> {
        spawn_argv(
            scope_base,
            caps,
            claude_command_argv(bin, prompt, loop_settings, mcp_config, &[]),
        )
    }

    /// A realistic stream-json run: system init, an assistant turn carrying a
    /// thinking + text + tool_use block, a tool_result (a `user` event), a second
    /// assistant turn, then the terminal result. Five non-empty lines; four
    /// renderable deltas.
    const STREAM: &str = concat!(
        r#"{"type":"system","subtype":"init","model":"claude-opus-4-8"}"#,
        "\n",
        r#"{"type":"assistant","message":{"role":"assistant","content":[{"type":"thinking","thinking":"let me check the file"},{"type":"text","text":"I'll read it now."},{"type":"tool_use","id":"tu_1","name":"Read","input":{"file_path":"/x"}}]}}"#,
        "\n",
        r#"{"type":"user","message":{"role":"user","content":[{"type":"tool_result","tool_use_id":"tu_1","content":"ok"}]}}"#,
        "\n",
        r#"{"type":"assistant","message":{"role":"assistant","content":[{"type":"text","text":"Done."}]}}"#,
        "\n",
        r#"{"type":"result","subtype":"success","is_error":false,"result":"Done.","usage":{"input_tokens":250000},"modelUsage":{"claude-opus-4-8":{"contextWindow":1000000}}}"#,
        "\n",
    );

    #[test]
    fn deltas_for_line_extracts_each_content_block_in_order() {
        let assistant = r#"{"type":"assistant","message":{"role":"assistant","content":[{"type":"thinking","thinking":"hmm"},{"type":"text","text":"hi"},{"type":"tool_use","id":"t","name":"Bash","input":{"command":"ls"}}]}}"#;
        assert_eq!(
            deltas_for_line(assistant),
            vec![
                (AgentDeltaKind::Thinking, "hmm".to_string()),
                (AgentDeltaKind::Assistant, "hi".to_string()),
                (
                    AgentDeltaKind::ToolCall,
                    r#"Bash({"command":"ls"})"#.to_string()
                ),
            ]
        );

        // Non-assistant lines, malformed JSON, and empty-content carry no deltas.
        assert!(deltas_for_line(r#"{"type":"system","subtype":"init"}"#).is_empty());
        assert!(deltas_for_line(r#"{"type":"result","result":"done"}"#).is_empty());
        assert!(deltas_for_line("not json at all").is_empty());
        assert!(deltas_for_line(r#"{"type":"assistant","message":{"content":[]}}"#).is_empty());
    }

    #[test]
    fn render_tool_use_is_compact_and_char_truncated() {
        let no_input = serde_json::json!({"name": "Ls"});
        assert_eq!(render_tool_use(&no_input), "Ls");

        // A huge argument is truncated on a char boundary with an ellipsis, never
        // panicking mid-codepoint.
        let big = serde_json::json!({"name": "Write", "input": {"content": "é".repeat(500)}});
        let rendered = render_tool_use(&big);
        assert!(rendered.chars().count() <= TOOL_RENDER_MAX_CHARS + 1);
        assert!(rendered.ends_with('…'));
        assert!(rendered.starts_with("Write("));
    }

    #[test]
    fn pump_publishes_each_delta_and_advances_the_heartbeat() {
        let hub = EventHub::new();
        let sub = hub.subscribe();
        let state = AgentHealthState::new(0);
        let budget = AgentBudgetState::default();
        let rate_meter = AgentRateState::default();
        let usage_cap = UsageCapture::disabled();
        let stream_err = AgentStreamErrState::default();

        // A fake clock that ticks 10, 20, 30, … once per line read.
        let clock = AtomicI64::new(0);
        let now = || clock.fetch_add(10, Ordering::SeqCst) + 10;

        pump(
            Cursor::new(STREAM),
            "tab",
            &hub,
            &state,
            &budget,
            &rate_meter,
            &usage_cap,
            &UsageCapture::disabled(),
            None,
            &stream_err,
            &now,
        );

        // The four content deltas reach the hub in block order, tagged by kind.
        let expect = [
            Event::agent_delta("tab", AgentDeltaKind::Thinking, "let me check the file"),
            Event::agent_delta("tab", AgentDeltaKind::Assistant, "I'll read it now."),
            Event::agent_delta(
                "tab",
                AgentDeltaKind::ToolCall,
                r#"Read({"file_path":"/x"})"#,
            ),
            Event::agent_delta("tab", AgentDeltaKind::Assistant, "Done."),
        ];
        for want in expect {
            assert_eq!(sub.try_recv().unwrap(), want);
        }
        // The terminal result line publishes this agent's per-agent context gauge
        // (250000 / 1000000 = 25%); no 5h/7d on the wire here, so it stays None.
        assert_eq!(
            sub.try_recv().unwrap(),
            Event::BudgetChanged {
                agent: Some("tab".to_string()),
                ctx_pct: Some(25),
                session_5h_pct: None,
                session_7d_pct: None,
            }
        );
        assert!(sub.try_recv().is_err(), "no extra events");
        // No `rate_limits` on the wire → no shared-pool reserve recorded.
        assert_eq!(budget.observe(), None);

        // Five non-empty lines → five heartbeats → last_active is the final tick.
        assert_eq!(state.last_active(), 50);
        assert_eq!(state.observe(), AgentHealth::Alive { last_active: 50 });
    }

    #[test]
    fn a_silent_stream_leaves_the_heartbeat_stale_so_the_supervisor_would_hang_it() {
        // A child that emits its init line then goes silent (no further output and
        // no exit) — the canonical hang. The heartbeat stops at the init stamp.
        let silent = "{\"type\":\"system\",\"subtype\":\"init\"}\n";
        let hub = EventHub::new();
        let state = AgentHealthState::new(0);
        let budget = AgentBudgetState::default();
        let rate_meter = AgentRateState::default();
        let usage_cap = UsageCapture::disabled();
        let stream_err = AgentStreamErrState::default();
        let now = || 100; // init line stamped at t=100, then nothing more

        pump(
            Cursor::new(silent),
            "tab",
            &hub,
            &state,
            &budget,
            &rate_meter,
            &usage_cap,
            &UsageCapture::disabled(),
            None,
            &stream_err,
            &now,
        );

        // No exit recorded → still Alive, but pinned at the stale init stamp.
        assert_eq!(state.observe(), AgentHealth::Alive { last_active: 100 });
        // A later poll's gap exceeds the supervisor's default hang window (600s),
        // so `Supervisor::classify` (proven in supervisor.rs) trips it to Crashed.
        let polled_at = 100 + 700;
        assert!(polled_at - 100 >= 600, "a stale heartbeat reads as hung");
    }

    #[test]
    fn budget_for_result_line_computes_ctx_pct_from_usage_over_the_window() {
        // occupancy = 50000 + 30000 + 20000 = 100000 over a 200000 window → 50%.
        let line = r#"{"type":"result","usage":{"input_tokens":50000,"output_tokens":30000,"cache_read_input_tokens":20000},"modelUsage":{"claude-opus-4-8":{"contextWindow":200000}}}"#;
        assert_eq!(
            budget_for_result_line(line),
            Some(AgentBudgetReading {
                ctx_pct: Some(50),
                reserve: None,
                reserve_rejected: [false, false],
            })
        );

        // A full window saturates at 100, never overflows.
        let full = r#"{"type":"result","usage":{"input_tokens":300000},"modelUsage":{"m":{"contextWindow":200000}}}"#;
        assert_eq!(budget_for_result_line(full).unwrap().ctx_pct, Some(100));
    }

    #[test]
    fn budget_for_result_line_ignores_non_result_and_unbudgeted_lines() {
        // Non-result lines carry no budget reading.
        assert!(
            budget_for_result_line(
                r#"{"type":"assistant","message":{"content":[{"type":"text","text":"hi"}]}}"#
            )
            .is_none()
        );
        assert!(budget_for_result_line("not json").is_none());
        // A result with neither a window nor a rate_limits object → nothing to surface.
        assert!(budget_for_result_line(r#"{"type":"result","result":"done"}"#).is_none());
        // A zero window can't yield a percentage.
        assert!(budget_for_result_line(
            r#"{"type":"result","usage":{"input_tokens":1},"modelUsage":{"m":{"contextWindow":0}}}"#
        )
        .is_none());
    }

    #[test]
    fn budget_for_result_line_reads_a_best_effort_rate_limits_reserve_when_present() {
        // The wire-format-unconfirmed path: IF a result embeds a usage.json-shaped
        // `rate_limits` object, the 5h/7d reserve is surfaced for the aggregator.
        let line = r#"{"type":"result","usage":{"input_tokens":100000},"modelUsage":{"m":{"contextWindow":200000}},"rate_limits":{"five_hour":{"used_percentage":91},"seven_day":{"used_percentage":40}}}"#;
        assert_eq!(
            budget_for_result_line(line),
            Some(AgentBudgetReading {
                ctx_pct: Some(50),
                reserve: Some(BudgetUsage::new(91, 40)),
                // A pure `used_percentage` reading is not a hard rejection.
                reserve_rejected: [false, false],
            })
        );

        // A partial object defaults the absent window to 0 but still surfaces.
        let partial = r#"{"type":"result","rate_limits":{"five_hour":{"used_percentage":97}}}"#;
        assert_eq!(
            budget_for_result_line(partial).unwrap().reserve,
            Some(BudgetUsage::new(97, 0))
        );

        // A result whose `rate_limits` carries the headless `status` shape (no
        // percentage) is read too: a non-"allowed" window saturates to 100, and a
        // hard-`rejected` window surfaces its rejected flag (task 037 fix ①) while
        // an `allowed` one does not.
        let status_shaped = r#"{"type":"result","rate_limits":{"five_hour":{"status":"rejected"},"seven_day":{"status":"allowed"}}}"#;
        let reading = budget_for_result_line(status_shaped).unwrap();
        assert_eq!(reading.reserve, Some(BudgetUsage::new(100, 0)));
        assert_eq!(reading.reserve_rejected, [true, false]);

        // A `warning` window saturates the pct but is NOT a hard rejection — it must
        // not carry a rejected flag (task 037 fix ②).
        let warned = r#"{"type":"result","rate_limits":{"five_hour":{"status":"warning"},"seven_day":{"status":"allowed"}}}"#;
        let reading = budget_for_result_line(warned).unwrap();
        assert_eq!(reading.reserve, Some(BudgetUsage::new(100, 0)));
        assert_eq!(reading.reserve_rejected, [false, false]);
    }

    #[test]
    fn window_pct_keys_off_status_then_falls_back_to_used_percentage() {
        // The reliable headless signal is the status: allowed ⇒ 0, anything else
        // ⇒ a saturated 100 (mirrors the proven single-agent `window_tripped`).
        assert_eq!(window_pct(Some("allowed"), None), Some(0));
        assert_eq!(window_pct(Some("warning"), None), Some(100));
        assert_eq!(window_pct(Some("rejected"), None), Some(100));
        // A used_percentage is honored when present; the two take the safe max so
        // a stale-low status can't mask a high percentage.
        assert_eq!(window_pct(None, Some(42)), Some(42));
        assert_eq!(window_pct(Some("allowed"), Some(73)), Some(73));
        assert_eq!(window_pct(None, Some(255)), Some(100), "clamped to 100");
        // Neither signal → nothing to record (never a false 0).
        assert_eq!(window_pct(None, None), None);
    }

    #[test]
    fn rate_limit_window_for_line_parses_the_headless_event_shape() {
        // The real headless wire shape: a per-window `rate_limit_event` carrying a
        // coarse status + reset (no percentage). The reading rides through verbatim —
        // status and boundary — alongside the folded pct.
        let raw = |status: &str, resets_at: Option<i64>| RateWindow {
            used_percentage: None,
            resets_at,
            status: Some(status.to_string()),
        };
        // A hard-`rejected` window: pct saturates, and the raw status is what the
        // hold keys off, carrying its reopen boundary.
        let five_rejected = r#"{"type":"rate_limit_event","rate_limit_info":{"rateLimitType":"five_hour","status":"rejected","resetsAt":1782367800}}"#;
        assert_eq!(
            rate_limit_window_for_line(five_rejected),
            Some((
                BudgetWindow::FiveHour,
                100,
                raw("rejected", Some(1782367800))
            ))
        );
        // An `allowed` window → pct 0, and its `resetsAt` (present on allowed events
        // too) rides along: no hold latches, but it IS the 048 staleness boundary and
        // the reading the headless usage.json capture writes.
        let seven_allowed = r#"{"type":"rate_limit_event","rate_limit_info":{"rateLimitType":"seven_day","status":"allowed","resetsAt":1782900000}}"#;
        assert_eq!(
            rate_limit_window_for_line(seven_allowed),
            Some((BudgetWindow::SevenDay, 0, raw("allowed", Some(1782900000))))
        );
        // A `warning` saturates the pct (throttling the live aggregate) but is NOT a
        // rejection, so it never latches a timed hold (task 037 ②) — the raw status
        // is the only thing that can tell the two apart downstream.
        let five_warning = r#"{"type":"rate_limit_event","rate_limit_info":{"rateLimitType":"five_hour","status":"warning","resetsAt":1782367800}}"#;
        assert_eq!(
            rate_limit_window_for_line(five_warning),
            Some((
                BudgetWindow::FiveHour,
                100,
                raw("warning", Some(1782367800))
            ))
        );
        // A rejected window with no `resetsAt`: the boundary is absent — pump pins
        // the bounded fail-safe reopen rather than letting it spin (task 037 ①).
        let five_no_reset = r#"{"type":"rate_limit_event","rate_limit_info":{"rateLimitType":"five_hour","status":"rejected"}}"#;
        assert_eq!(
            rate_limit_window_for_line(five_no_reset),
            Some((BudgetWindow::FiveHour, 100, raw("rejected", None)))
        );
        // Non-events, malformed JSON, and an unrecognized window carry no reading.
        assert!(rate_limit_window_for_line(r#"{"type":"result","result":"done"}"#).is_none());
        assert!(rate_limit_window_for_line("not json").is_none());
        assert!(rate_limit_window_for_line(
            r#"{"type":"rate_limit_event","rate_limit_info":{"rateLimitType":"yearly","status":"allowed"}}"#
        )
        .is_none());
        // A rate_limit_event with no info is ignored, not a panic.
        assert!(rate_limit_window_for_line(r#"{"type":"rate_limit_event"}"#).is_none());
    }

    #[test]
    fn pump_folds_rate_limit_events_into_a_reserve_that_trips_the_gate() {
        use crate::admission::{
            AdmissionDecision, AdmissionGovernor, Intent, RateState, RefuseReason,
        };
        use crate::config::Policy;
        use crate::usage::usage_alert_reached;

        let hub = EventHub::new();
        let state = AgentHealthState::new(0);
        let budget = AgentBudgetState::default();
        let rate_meter = AgentRateState::default();
        let usage_cap = UsageCapture::disabled();
        let stream_err = AgentStreamErrState::default();
        let now = || 100;

        // A headless run: the 5h window goes to `rejected` (pool exhausted) while
        // the 7d window is still `allowed`, then the terminal result.
        let stream = concat!(
            r#"{"type":"system","subtype":"init","model":"claude-opus-4-8"}"#,
            "\n",
            r#"{"type":"rate_limit_event","rate_limit_info":{"rateLimitType":"five_hour","status":"rejected","resetsAt":1782367800}}"#,
            "\n",
            r#"{"type":"rate_limit_event","rate_limit_info":{"rateLimitType":"seven_day","status":"allowed","resetsAt":1782900000}}"#,
            "\n",
            r#"{"type":"result","subtype":"success","usage":{"input_tokens":1},"modelUsage":{"claude-opus-4-8":{"contextWindow":1000000}}}"#,
            "\n",
        );
        pump(
            Cursor::new(stream),
            "tab",
            &hub,
            &state,
            &budget,
            &rate_meter,
            &usage_cap,
            &UsageCapture::disabled(),
            None,
            &stream_err,
            &now,
        );

        // The non-"allowed" 5h status folded to a saturated 100; the allowed 7d to 0.
        let reserve = budget
            .observe()
            .expect("a reserve was folded from the events");
        assert_eq!(reserve, BudgetUsage::new(100, 0));

        // The tripped 5h window surfaces its `resetsAt` for the timed-resume hold
        // (task 037); the allowed 7d window is not rejected, so the reopen boundary
        // is the 5h one alone.
        assert_eq!(
            budget.rate_limit_reopen(),
            Some(1782367800),
            "the tripped 5h window's reset boundary is exposed for the hold",
        );

        // End-to-end: this reading trips the §9 fleet near-exhaustion rung AND
        // makes the admission governor REFUSE a start on the 5h rail.
        assert!(
            usage_alert_reached(reserve),
            "a rejected 5h window reaches the alert rung"
        );
        let g = AdmissionGovernor::new(Policy::default());
        let rate = RateState {
            tpm_used: 0,
            rpm_used: 0,
            tpm_limit: 1_000_000,
            rpm_limit: 1_000,
            tpm_per_agent: 1,
            rpm_per_agent: 1,
        };
        assert_eq!(
            g.decide(Intent::Start, 0, reserve, rate),
            AdmissionDecision::Refuse {
                reason: RefuseReason::Budget5h
            },
            "a tripped reserve refuses admission",
        );
    }

    #[test]
    fn pump_records_each_windows_boundary_whatever_its_status() {
        // Task 048: `resetsAt` rides EVERY status, and the boundary is what makes a
        // reading falsifiable independently of its age — so the cell records it for
        // an `allowed`/`warning` window too, not just the `rejected` one the timed
        // resume (task 037) latches a hold from.
        let hub = EventHub::new();
        let state = AgentHealthState::new(0);
        let budget = AgentBudgetState::default();
        let rate_meter = AgentRateState::default();
        let usage_cap = UsageCapture::disabled();
        let stream_err = AgentStreamErrState::default();
        let now = || 100;

        let stream = concat!(
            r#"{"type":"rate_limit_event","rate_limit_info":{"rateLimitType":"five_hour","status":"allowed","resetsAt":1782367800}}"#,
            "\n",
            r#"{"type":"rate_limit_event","rate_limit_info":{"rateLimitType":"seven_day","status":"warning","resetsAt":1782900000}}"#,
            "\n",
        );
        pump(
            Cursor::new(stream),
            "tab",
            &hub,
            &state,
            &budget,
            &rate_meter,
            &usage_cap,
            &UsageCapture::disabled(),
            None,
            &stream_err,
            &now,
        );

        assert_eq!(
            budget.window_resets(),
            WindowResets::new(Some(1782367800), Some(1782900000)),
            "both boundaries are recorded though neither window is rejected",
        );
        assert_eq!(
            budget.rate_limit_reopen(),
            None,
            "neither window is rejected, so no hold latches (task 037 fix ②)",
        );

        // A later reading of the 5h window carrying NO boundary vouches for none:
        // the cell records what THIS reading knew, so the aggregator falls back to
        // its age bound rather than voiding the window on a boundary the fresh
        // reading never confirmed.
        let no_boundary = concat!(
            r#"{"type":"rate_limit_event","rate_limit_info":{"rateLimitType":"five_hour","status":"allowed"}}"#,
            "\n",
        );
        pump(
            Cursor::new(no_boundary),
            "tab",
            &hub,
            &state,
            &budget,
            &rate_meter,
            &usage_cap,
            &UsageCapture::disabled(),
            None,
            &stream_err,
            &now,
        );
        assert_eq!(
            budget.window_resets(),
            WindowResets::new(None, Some(1782900000)),
            "the re-read 5h window carries no boundary; the untouched 7d one keeps its",
        );
    }

    #[test]
    fn a_headless_run_refreshes_usage_json_without_a_statusline() {
        // Task 048, the capture half: drive the pump with a real headless stream and
        // a REAL capture, and the runtime `usage.json` every other reader consults —
        // the loop protocol's §2b boot check, the human — is fresh afterwards, with
        // no statusline anywhere in the picture.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("usage.json");
        let hub = EventHub::new();
        let state = AgentHealthState::new(0);
        let budget = AgentBudgetState::default();
        let rate_meter = AgentRateState::default();
        let usage_cap = UsageCapture::new(path.clone());
        let stream_err = AgentStreamErrState::default();
        let now = || 1_782_360_000;

        let stream = concat!(
            r#"{"type":"system","subtype":"init","model":"claude-opus-4-8"}"#,
            "\n",
            r#"{"type":"rate_limit_event","rate_limit_info":{"rateLimitType":"five_hour","status":"warning","resetsAt":1782367800}}"#,
            "\n",
            r#"{"type":"rate_limit_event","rate_limit_info":{"rateLimitType":"seven_day","status":"allowed","resetsAt":1782900000}}"#,
            "\n",
            r#"{"type":"result","subtype":"success","usage":{"input_tokens":1},"modelUsage":{"claude-opus-4-8":{"contextWindow":1000000}}}"#,
            "\n",
        );
        pump(
            Cursor::new(stream),
            "a",
            &hub,
            &state,
            &budget,
            &rate_meter,
            &usage_cap,
            &UsageCapture::disabled(),
            None,
            &stream_err,
            &now,
        );

        let written = UsageSnapshot::load(&path)
            .unwrap()
            .expect("the headless run wrote the budget file");
        assert_eq!(
            written.ts, 1_782_360_000.0,
            "stamped with the run's own clock"
        );
        assert_eq!(
            written.rate_limits.five_hour.status.as_deref(),
            Some("warning")
        );
        assert_eq!(written.rate_limits.five_hour.resets_at, Some(1_782_367_800));
        assert_eq!(
            written.rate_limits.seven_day.status.as_deref(),
            Some("allowed")
        );
        assert_eq!(written.rate_limits.seven_day.resets_at, Some(1_782_900_000));
        // The wire reported no percentage, so the file claims none — a `0` here would
        // read as an empty pool and silently disable every governor downstream.
        assert_eq!(written.rate_limits.five_hour.used_percentage, None);
        assert_eq!(written.rate_limits.seven_day.used_percentage, None);
        // And the same reading is live in the cell the drive loop folds, boundaries
        // included: one parse, two consumers, no second source of truth.
        assert_eq!(budget.observe(), Some(BudgetUsage::new(100, 0)));
        assert_eq!(
            budget.window_resets(),
            WindowResets::new(Some(1_782_367_800), Some(1_782_900_000)),
        );
    }

    #[test]
    fn a_rejected_window_without_a_reset_pins_a_bounded_fail_safe_reopen() {
        // Task 037 fix ①: a hard-`rejected` 5h window whose event carries NO
        // `resetsAt` must still surface a reopen so the drive loop holds instead of
        // re-rolling into the closed window — a concrete `now + fallback` deadline,
        // pinned once off this line's clock (not re-derived), so the hold elapses and
        // the member re-probes rather than spinning the shared pool.
        let hub = EventHub::new();
        let state = AgentHealthState::new(0);
        let budget = AgentBudgetState::default();
        let rate_meter = AgentRateState::default();
        let usage_cap = UsageCapture::disabled();
        let stream_err = AgentStreamErrState::default();
        let now = || 100;
        let stream = concat!(
            r#"{"type":"rate_limit_event","rate_limit_info":{"rateLimitType":"five_hour","status":"rejected"}}"#,
            "\n",
        );
        pump(
            Cursor::new(stream),
            "tab",
            &hub,
            &state,
            &budget,
            &rate_meter,
            &usage_cap,
            &UsageCapture::disabled(),
            None,
            &stream_err,
            &now,
        );
        // The pct still saturates (throttles the aggregate)...
        assert_eq!(budget.observe(), Some(BudgetUsage::new(100, 0)));
        // ...and the reopen is the bounded fail-safe off the line's clock (100), not
        // `None` (which pre-fix let admission re-roll straight back in and spin).
        assert_eq!(
            budget.rate_limit_reopen(),
            Some(100 + RATE_LIMIT_FALLBACK_HOLD_SECS),
            "a rejected window with no resetsAt pins a bounded fail-safe reopen (fix ①)",
        );
    }

    #[test]
    fn a_warning_window_saturates_the_pct_but_never_arms_a_hold() {
        // Task 037 fix ②: a `warning` (still running, not closed) saturates the pct
        // so it throttles the live aggregate, but sets no trip — so it can never
        // freeze the fleet on a member that is merely warned, even when the event
        // carries a `resetsAt` (which pre-fix latched a fleet-wide hold to it).
        let hub = EventHub::new();
        let state = AgentHealthState::new(0);
        let budget = AgentBudgetState::default();
        let rate_meter = AgentRateState::default();
        let usage_cap = UsageCapture::disabled();
        let stream_err = AgentStreamErrState::default();
        let now = || 100;
        let stream = concat!(
            r#"{"type":"rate_limit_event","rate_limit_info":{"rateLimitType":"five_hour","status":"warning","resetsAt":1782367800}}"#,
            "\n",
        );
        pump(
            Cursor::new(stream),
            "tab",
            &hub,
            &state,
            &budget,
            &rate_meter,
            &usage_cap,
            &UsageCapture::disabled(),
            None,
            &stream_err,
            &now,
        );
        assert_eq!(
            budget.observe(),
            Some(BudgetUsage::new(100, 0)),
            "a warning saturates the pct (throttles the live aggregate)",
        );
        assert_eq!(
            budget.rate_limit_reopen(),
            None,
            "but a warning never arms a hold (fix ②) — the fleet is not frozen",
        );
    }

    #[test]
    fn an_all_allowed_reading_stays_below_the_rails_and_admits() {
        use crate::admission::{AdmissionGovernor, Intent, RateState};
        use crate::config::Policy;
        use crate::usage::usage_alert_reached;

        let hub = EventHub::new();
        let state = AgentHealthState::new(0);
        let budget = AgentBudgetState::default();
        let rate_meter = AgentRateState::default();
        let usage_cap = UsageCapture::disabled();
        let stream_err = AgentStreamErrState::default();
        let now = || 0;

        let stream = concat!(
            r#"{"type":"rate_limit_event","rate_limit_info":{"rateLimitType":"five_hour","status":"allowed","resetsAt":1782367800}}"#,
            "\n",
            r#"{"type":"rate_limit_event","rate_limit_info":{"rateLimitType":"seven_day","status":"allowed","resetsAt":1782900000}}"#,
            "\n",
        );
        pump(
            Cursor::new(stream),
            "tab",
            &hub,
            &state,
            &budget,
            &rate_meter,
            &usage_cap,
            &UsageCapture::disabled(),
            None,
            &stream_err,
            &now,
        );

        // Both windows allowed → a fresh (0,0) reserve: no alert, admission admits.
        let reserve = budget
            .observe()
            .expect("an allowed reading still records (0,0)");
        assert_eq!(reserve, BudgetUsage::new(0, 0));
        assert!(!usage_alert_reached(reserve));
        let g = AdmissionGovernor::new(Policy::default());
        let rate = RateState {
            tpm_used: 0,
            rpm_used: 0,
            tpm_limit: 1_000_000,
            rpm_limit: 1_000,
            tpm_per_agent: 1,
            rpm_per_agent: 1,
        };
        assert!(g.decide(Intent::Start, 0, reserve, rate).is_admit());
    }

    #[test]
    fn result_usage_tokens_sums_the_usage_fields_and_ticks_every_result() {
        // The four usage fields sum (same set ctx_pct uses).
        let line = r#"{"type":"result","usage":{"input_tokens":50000,"output_tokens":30000,"cache_read_input_tokens":20000,"cache_creation_input_tokens":5000}}"#;
        assert_eq!(result_usage_tokens(line), Some(105_000));
        // A result with no usage object still counts as one request, 0 tokens.
        assert_eq!(
            result_usage_tokens(r#"{"type":"result","subtype":"success"}"#),
            Some(0)
        );
        // A partial usage object sums only the present fields.
        assert_eq!(
            result_usage_tokens(r#"{"type":"result","usage":{"output_tokens":7}}"#),
            Some(7)
        );
        // Non-result lines + malformed JSON carry no rate sample.
        assert_eq!(
            result_usage_tokens(r#"{"type":"assistant","usage":{"input_tokens":9}}"#),
            None
        );
        assert_eq!(result_usage_tokens("not json"), None);
    }

    #[test]
    fn pump_meters_result_usage_into_a_rate_that_trips_the_tpm_gate() {
        use crate::admission::{
            AdmissionDecision, AdmissionGovernor, Intent, RateState, RefuseReason,
        };
        use crate::config::{Policy, RateLimits};

        let hub = EventHub::new();
        let state = AgentHealthState::new(0);
        let budget = AgentBudgetState::default();
        let rate_meter = AgentRateState::default();
        let usage_cap = UsageCapture::disabled();
        let stream_err = AgentStreamErrState::default();
        let now = || 1000; // every line stamped inside one minute

        // A headless turn whose terminal result reports 90k tokens of usage.
        let stream = concat!(
            r#"{"type":"system","subtype":"init","model":"claude-opus-4-8"}"#,
            "\n",
            r#"{"type":"result","subtype":"success","usage":{"input_tokens":80000,"output_tokens":10000},"modelUsage":{"claude-opus-4-8":{"contextWindow":1000000}}}"#,
            "\n",
        );
        pump(
            Cursor::new(stream),
            "tab",
            &hub,
            &state,
            &budget,
            &rate_meter,
            &usage_cap,
            &UsageCapture::disabled(),
            None,
            &stream_err,
            &now,
        );

        // The meter observed 90k tokens / 1 request in the trailing minute.
        let (tpm_used, rpm_used) = rate_meter.window(1000);
        assert_eq!((tpm_used, rpm_used), (90_000, 1));

        // Build the fleet-wide RateState the live source pairs with the per-device
        // limits. A helper so both halves of the proof use the metered `used`.
        let g = AdmissionGovernor::new(Policy::default());
        let with_limits = |limits: RateLimits| RateState {
            tpm_used: tpm_used as u32,
            rpm_used: rpm_used as u32,
            tpm_limit: limits.tpm_limit,
            rpm_limit: limits.rpm_limit,
            tpm_per_agent: limits.tpm_per_agent,
            rpm_per_agent: limits.rpm_per_agent,
        };

        // 90k used + a 20k per-agent burst > a 100k TPM limit → Refuse. Note the
        // per-agent headroom is what tips it: 90k alone is under the limit, so this
        // also proves the per-agent burst is honored on top of the fleet-wide used.
        let tight = RateLimits {
            tpm_limit: 100_000,
            rpm_limit: 1_000,
            tpm_per_agent: 20_000,
            rpm_per_agent: 10,
        };
        assert_eq!(
            g.decide(
                Intent::Start,
                0,
                BudgetUsage::new(10, 5),
                with_limits(tight)
            ),
            AdmissionDecision::Refuse {
                reason: RefuseReason::Tpm
            },
            "metered fleet TPM + per-agent headroom over the limit refuses",
        );

        // The SAME metered usage under the roomier default ceiling (2M) admits —
        // the gate is driven by real data, not a permissive constant.
        assert!(
            g.decide(
                Intent::Start,
                0,
                BudgetUsage::new(10, 5),
                with_limits(RateLimits::default())
            )
            .is_admit(),
            "the same 90k under a 2M ceiling admits",
        );
    }

    #[test]
    fn the_metered_request_count_trips_the_rpm_gate() {
        use crate::admission::{
            AdmissionDecision, AdmissionGovernor, Intent, RateState, RefuseReason,
        };
        use crate::config::Policy;

        // Three completed turns in the minute → 3 requests (token-cheap).
        let m = AgentRateState::default();
        for t in [10, 20, 30] {
            m.record(t, 1);
        }
        let (tokens, reqs) = m.window(40);
        assert_eq!((tokens, reqs), (3, 3));

        // With an RPM limit of 4 and a per-agent burst of 2, 3 used + 2 > 4 → the
        // request window refuses even though tokens are trivial.
        let g = AdmissionGovernor::new(Policy::default());
        let rate = RateState {
            tpm_used: tokens as u32,
            rpm_used: reqs as u32,
            tpm_limit: 1_000_000,
            rpm_limit: 4,
            tpm_per_agent: 1,
            rpm_per_agent: 2,
        };
        assert_eq!(
            g.decide(Intent::Start, 0, BudgetUsage::new(10, 5), rate),
            AdmissionDecision::Refuse {
                reason: RefuseReason::Rpm
            },
        );
    }

    #[test]
    fn spawn_fails_closed_when_pre_approval_cannot_be_generated() {
        // A FILE where the agents dir should be → the per-agent dir can't be
        // created → generation fails BEFORE `claude` is ever exec'd, so the spawn
        // returns a SpawnError and NO agent is registered (no doomed headless
        // session). This proves the fail-closed gate without a real `claude`.
        let tmp = tempfile::tempdir().unwrap();
        let blocker = tmp.path().join("blocker");
        std::fs::write(&blocker, b"x").unwrap();
        let pre = PreApproval::new(
            &blocker, // agents_dir is a FILE → create_dir_all under it fails
            tmp.path().join("protocol.md"),
            tmp.path().to_path_buf(),
            std::path::PathBuf::from("softfig-mcp"),
            tmp.path().join(".claude"),
        );
        let backend = Arc::new(ClaudeBackend::new(
            "claude",
            "kick",
            EventHub::new(),
            pre,
            Arc::new(Mutex::new(BuildCaps::default())),
            Arc::new(Mutex::new(BTreeMap::new())),
            Arc::new(Mutex::new(BTreeMap::new())),
        ));
        let spec = AgentSpec::new(
            "a1",
            blocker.join("a1/loop.json"),
            blocker.join("a1/mcp.json"),
        );

        let err = backend
            .spawn(&spec)
            .expect_err("generation failure ⇒ no spawn");
        let SpawnKind::Failed(err) = err else {
            panic!("preapproval generation failure must fail hard, never Hold: {err:?}");
        };
        assert!(
            err.0.contains("pre-approval generation failed"),
            "fail-closed spawn error: {err}",
        );
        // Nothing was registered — the agent never entered the fleet (no kill
        // handle, no health cell).
        assert!(backend.health("a1").is_none(), "no doomed agent registered");
        assert!(
            backend.harness.kill_handles.lock().unwrap().is_empty(),
            "a fail-closed spawn registers no kill handle",
        );
    }

    #[test]
    fn scoped_spawn_argv_wraps_the_claude_invocation_in_a_transient_user_scope() {
        let caps = BuildCaps::default();
        let argv = scoped_spawn_argv(
            "claude",
            "kick",
            Path::new("/run/agents/a1/loop.json"),
            Path::new("/run/agents/a1/mcp.json"),
            &scope_base_name_gen("a1", 7),
            &caps,
        );
        // The paths here are valid UTF-8, so render for readable assertions.
        let s: Vec<String> = argv
            .iter()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();

        // The controller is `systemd-run` in the USER manager, a `--scope` (so it
        // inherits our stdio for the stream-json tail, not a detached `--service`),
        // `--collect` (no residue), named per-agent.
        assert_eq!(s[0], "systemd-run");
        assert!(s.contains(&"--user".to_string()));
        assert!(s.contains(&"--scope".to_string()));
        assert!(s.contains(&"--collect".to_string()));
        assert!(s.contains(&"--unit=growlight-agent-a1-7".to_string()));

        let sep = s
            .iter()
            .position(|a| a == "--")
            .expect("a `--` separates the scope wrapper from the command");

        // The GENTLE build caps (slice 002) are `systemd-run` scope options, so
        // they sit BEFORE the `--`: low CARGO_BUILD_JOBS + RUST_TEST_THREADS, a SOFT
        // MemoryHigh and a deprioritizing CPUWeight. Never a hard kill cap
        // (MemoryMax/TasksMax).
        let scope_opts = &s[..sep];
        assert!(scope_opts.contains(&"--setenv=CARGO_BUILD_JOBS=2".to_string()));
        assert!(scope_opts.contains(&"--setenv=RUST_TEST_THREADS=2".to_string()));
        assert!(scope_opts.contains(&"--property=MemoryHigh=3G".to_string()));
        assert!(scope_opts.contains(&"--property=CPUWeight=50".to_string()));
        assert!(
            !scope_opts
                .iter()
                .any(|a| a.contains("MemoryMax") || a.contains("TasksMax")),
            "the caps throttle, never kill: no MemoryMax/TasksMax",
        );

        // Everything after the `--` separator is the ORIGINAL `claude -p`
        // stream-json invocation, unchanged — the wrapper adds the scope + caps and
        // touches nothing about the command itself.
        assert_eq!(
            &s[sep + 1..],
            &[
                "claude",
                "-p",
                "kick",
                "--settings",
                "/run/agents/a1/loop.json",
                "--mcp-config",
                "/run/agents/a1/mcp.json",
                "--output-format",
                "stream-json",
                "--verbose",
            ]
        );
    }

    #[test]
    fn the_claude_argv_is_byte_identical_to_the_pre_harness_invocation() {
        // slice 001 is a PURE REFACTOR: extracting the supervision harness must not
        // move a single byte of what `claude` is actually exec'd with. The historical
        // argv is pinned here in full — element for element, in order, wrapper
        // included — so a future flavor/harness edit that shifts, reorders, or drops
        // any of it fails loudly instead of being eyeballed.
        let argv = scoped_spawn_argv(
            "claude",
            "kick",
            Path::new("/run/agents/a1/loop.json"),
            Path::new("/run/agents/a1/mcp.json"),
            &scope_base_name_gen("a1", 7),
            &BuildCaps::default(),
        );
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
                "claude",
                "-p",
                "kick",
                "--settings",
                "/run/agents/a1/loop.json",
                "--mcp-config",
                "/run/agents/a1/mcp.json",
                "--output-format",
                "stream-json",
                "--verbose",
            ],
            "the claude invocation is byte-identical across the harness extraction",
        );
    }

    #[test]
    fn claude_tail_rides_argv_after_mcp_config_before_output_format() {
        // claude-model-select slice 003: a claude-shaped resolved choice pins
        // `--model`/`--effort` for THIS spawn. The tail lands AFTER `--mcp-config`
        // and BEFORE `--output-format`, matching the slice-002 semi-auto layout
        // so both paths spawn with the same argv shape.
        let tail = softfig_ipc::model_choice::ModelChoice::claude_on(
            Some("claude-opus-4-7".into()),
            Some("high".into()),
        )
        .claude_argv();
        let argv = claude_command_argv(
            "claude",
            "kick",
            Path::new("/run/agents/a1/loop.json"),
            Path::new("/run/agents/a1/mcp.json"),
            &tail,
        );
        let s: Vec<String> = argv
            .iter()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert_eq!(
            s,
            vec![
                "claude",
                "-p",
                "kick",
                "--settings",
                "/run/agents/a1/loop.json",
                "--mcp-config",
                "/run/agents/a1/mcp.json",
                "--model",
                "claude-opus-4-7",
                "--effort",
                "high",
                "--output-format",
                "stream-json",
                "--verbose",
            ],
            "the claude tail lands after --mcp-config, before --output-format",
        );
        // No tail → byte-identical to the pre-slice-003 invocation.
        let bare = claude_command_argv(
            "claude",
            "kick",
            Path::new("/run/agents/a1/loop.json"),
            Path::new("/run/agents/a1/mcp.json"),
            &[],
        );
        assert!(
            !bare.iter().any(|a| a.to_string_lossy() == "--model"),
            "an empty tail carries no `--model`",
        );
    }

    /// TASK 070 — the in-band stream-error detector: a 429 / `usage_limit_reached` /
    /// `rate_limit` errored result reads as a rate-limit signal carrying a CONCRETE
    /// reopen (the wire's `resetsAt`, else the pinned fail-safe); an unrelated
    /// errored result reads as `Other` (still a crash reason); clean/irrelevant
    /// lines latch nothing.
    #[test]
    fn stream_error_for_line_detects_the_rate_limit_signatures() {
        // The 2026-10-16 transcript shape: apiErrorStatus 429 + apiError
        // `usage_limit_reached`, with the wire's resetsAt.
        let rejected = stream_error_for_line(
            r#"{"type":"result","is_error":true,"result":"You've hit your session limit · resets 4:40pm (America/New_York)","error":"rate_limit","isApiErrorMessage":true,"apiErrorStatus":429,"apiError":"usage_limit_reached","rateLimitType":"five_hour","resetsAt":1792183200}"#,
            100,
        )
        .expect("a 429 result latches a stream error");
        assert_eq!(rejected.kind, StreamErrorKind::RateLimit);
        assert!(rejected.is_rate_limit());
        assert_eq!(rejected.resets_at, Some(1792183200));
        assert!(
            rejected.text.contains("session limit"),
            "the text rides along: {}",
            rejected.text
        );

        // `usage_limit_reached` on the `error` field alone, no boundary → the pinned
        // fail-safe reopen (task 037 fix ① policy), never a blind re-roll.
        let no_reset = stream_error_for_line(
            r#"{"type":"result","is_error":true,"result":"usage limit reached","error":"usage_limit_reached"}"#,
            500,
        )
        .expect("an usage_limit_reached result latches");
        assert_eq!(no_reset.kind, StreamErrorKind::RateLimit);
        assert_eq!(
            no_reset.resets_at,
            Some(500 + RATE_LIMIT_FALLBACK_HOLD_SECS)
        );

        // The assistant-text form: the API's own wording, marker-matched so an agent
        // merely discussing limits never trips it.
        let text = stream_error_for_line(
            r#"{"type":"assistant","message":{"role":"assistant","content":[{"type":"text","text":"You've hit your session limit · resets 4:40pm"}]}}"#,
            900,
        )
        .expect("the in-band human message latches");
        assert_eq!(text.kind, StreamErrorKind::RateLimit);
        assert_eq!(text.resets_at, Some(900 + RATE_LIMIT_FALLBACK_HOLD_SECS));
        assert!(
            stream_error_for_line(
                r#"{"type":"assistant","message":{"content":[{"type":"text","text":"I must respect the rate limits while testing"}]}}"#,
                10,
            )
            .is_none(),
            "a member TALKING about rate limits is not a rate-limit signal",
        );

        // An unrelated errored result (a permission failure) is `Other` — a crash
        // reason, not a rate-limit signal.
        let other = stream_error_for_line(
            r#"{"type":"result","is_error":true,"result":"permission denied","error":"EPERM"}"#,
            20,
        )
        .expect("any errored result latches");
        assert_eq!(other.kind, StreamErrorKind::Other);
        assert!(!other.is_rate_limit());
        assert_eq!(
            other.resets_at, None,
            "a non-rate-limit error holds nothing"
        );

        // claude-model-select slice 003 — the model-refused signatures (the
        // 2026-10-23 probe against claude-code 2.1.308): the terminal result's
        // `error: "model_not_found"` and/or `api_error_status: 404`. The latched
        // kind is `ModelRefused`, carrying NO reopen (no retry succeeds until
        // the roster or item declaration is edited); the supervisor parks the
        // member rather than crashing it.
        let model_404 = stream_error_for_line(
            r#"{"type":"result","is_error":true,"result":"There's an issue with the selected model (does-not-exist-7b).","error":"model_not_found","api_error_status":404,"terminal_reason":"api_error"}"#,
            60,
        )
        .expect("a model_not_found result latches");
        assert_eq!(model_404.kind, StreamErrorKind::ModelRefused);
        assert!(model_404.is_model_refused());
        assert_eq!(
            model_404.resets_at, None,
            "no retry window for a configuration refusal",
        );
        // The camelCase shape (prior stream-json releases) latches the same way.
        let model_camel = stream_error_for_line(
            r#"{"type":"result","is_error":true,"error":"model_not_found","apiErrorStatus":404}"#,
            70,
        )
        .expect("the apiErrorStatus spelling latches");
        assert_eq!(model_camel.kind, StreamErrorKind::ModelRefused);
        // A 404 WITHOUT the model_not_found text still reads as model-refused —
        // claude's `--model` validation path is the only 404 the backend emits
        // on the terminal result, so the status alone is a confident classifier
        // when the error text is empty / renamed.
        let bare_404 = stream_error_for_line(
            r#"{"type":"result","is_error":true,"api_error_status":404}"#,
            80,
        )
        .expect("a bare 404 result latches");
        assert_eq!(bare_404.kind, StreamErrorKind::ModelRefused);

        // Clean lines latch nothing.
        assert!(
            stream_error_for_line(
                r#"{"type":"result","subtype":"success","is_error":false,"result":"done"}"#,
                30,
            )
            .is_none()
        );
        assert!(stream_error_for_line("not json", 30).is_none());
    }

    /// TASK 070 — the real fold latches the stream error off the same lines the
    /// reader thread folds, so the drive loop's classification/enrichment reads
    /// what the member actually printed (no parallel detection path to drift).
    #[test]
    fn pump_latches_the_last_stream_error_through_the_real_fold() {
        let hub = EventHub::new();
        let state = AgentHealthState::new(0);
        let budget = AgentBudgetState::default();
        let rate_meter = AgentRateState::default();
        let usage_cap = UsageCapture::disabled();
        let stream_err = AgentStreamErrState::default();
        let now = || 100;

        let stream = concat!(
            r#"{"type":"system","subtype":"init"}"#,
            "\n",
            r#"{"type":"result","is_error":true,"result":"first failure","error":"EPERM"}"#,
            "\n",
            r#"{"type":"rate_limit_event","rate_limit_info":{"rateLimitType":"five_hour","status":"rejected","resetsAt":1782367800}}"#,
            "\n",
            r#"{"type":"result","is_error":true,"result":"You've hit your session limit","error":"rate_limit","apiErrorStatus":429,"resetsAt":1782367800}"#,
            "\n",
        );
        pump(
            Cursor::new(stream),
            "tab",
            &hub,
            &state,
            &budget,
            &rate_meter,
            &usage_cap,
            &UsageCapture::disabled(),
            None,
            &stream_err,
            &now,
        );

        // Last-write-wins: the terminal 429 is what the session died on.
        let latched = stream_err.observe().expect("the stream error is latched");
        assert_eq!(latched.kind, StreamErrorKind::RateLimit);
        assert_eq!(latched.resets_at, Some(1782367800));
    }

    // ---- claude-login slot env (claude-login-switcher slice 007) -----------

    /// A backend with the slot machinery installed over a tempdir store, plus
    /// the live-scope registry the harness would fill as members run.
    struct SlotFixture {
        _tmp: tempfile::TempDir,
        store: std::path::PathBuf,
        agents: std::path::PathBuf,
        by_profile_dir: std::path::PathBuf,
        live: Arc<Mutex<BTreeMap<String, String>>>,
        backend: ClaudeBackend,
    }

    impl SlotFixture {
        fn new(pools: &[(&str, &[&str])]) -> Self {
            Self::with_store(pools, true)
        }

        fn with_store(pools: &[(&str, &[&str])], has_store: bool) -> Self {
            Self::assemble(pools, has_store, None, false)
        }

        /// A fixture plus a handle to the backend's shared rate-limit hold map
        /// (claude-login-pool-wiring slice 003 M-C). Writes to the handle are
        /// visible to the backend's pool-slot picker, so a test can set a hold
        /// on a slot the same way the drive loop would at a stdout-only 429.
        fn with_holds(
            pools: &[(&str, &[&str])],
        ) -> (Self, Arc<Mutex<crate::rate_limit_holds::RateLimitHolds>>) {
            let holds = Arc::new(Mutex::new(crate::rate_limit_holds::RateLimitHolds::new()));
            let fx = Self::assemble(pools, true, Some(Arc::clone(&holds)), false);
            (fx, holds)
        }

        /// Like [`with_holds`](Self::with_holds) plus `by_profile_dir` wired
        /// (slice 009 F2 regression tests). Writing a per-slot
        /// `usage.by-profile/<slot>.json` through [`write_profile_budget`](Self::write_profile_budget)
        /// then drives the picker's headroom read, so a mixed scenario
        /// (one slot held, one slot low-headroom) is reproducible.
        fn with_holds_and_budgets(
            pools: &[(&str, &[&str])],
        ) -> (Self, Arc<Mutex<crate::rate_limit_holds::RateLimitHolds>>) {
            let holds = Arc::new(Mutex::new(crate::rate_limit_holds::RateLimitHolds::new()));
            let fx = Self::assemble(pools, true, Some(Arc::clone(&holds)), true);
            (fx, holds)
        }

        fn assemble(
            pools: &[(&str, &[&str])],
            has_store: bool,
            holds: Option<Arc<Mutex<crate::rate_limit_holds::RateLimitHolds>>>,
            with_by_profile_dir: bool,
        ) -> Self {
            let tmp = tempfile::tempdir().unwrap();
            let store = tmp.path().join("claude-profiles");
            let agents = tmp.path().join("agents");
            let by_profile_dir = tmp.path().join("usage.by-profile");
            std::fs::create_dir_all(&store).unwrap();
            if with_by_profile_dir {
                std::fs::create_dir_all(&by_profile_dir).unwrap();
            }
            let live = Arc::new(Mutex::new(BTreeMap::new()));
            let pre = PreApproval::new(
                &agents,
                tmp.path().join("protocol.md"),
                tmp.path().to_path_buf(),
                std::path::PathBuf::from("softfig-mcp"),
                tmp.path().join(".claude"),
            );
            let mut backend = ClaudeBackend::new(
                "claude",
                "kick",
                EventHub::new(),
                pre,
                Arc::new(Mutex::new(BuildCaps::default())),
                Arc::clone(&live),
                Arc::new(Mutex::new(BTreeMap::new())),
            )
            .with_profiles(ProfileContext {
                agents_dir: agents.clone(),
                store: has_store.then(|| store.clone()),
                pools: pools
                    .iter()
                    .map(|(id, pool)| {
                        (id.to_string(), pool.iter().map(|s| s.to_string()).collect())
                    })
                    .collect(),
                by_profile_dir: with_by_profile_dir.then(|| by_profile_dir.clone()),
            });
            if let Some(h) = holds {
                backend = backend.with_holds_view(h);
            }
            Self {
                _tmp: tmp,
                store,
                agents,
                by_profile_dir,
                live,
                backend,
            }
        }

        /// Write a per-profile budget snapshot for `slot` with `used_pct`
        /// 5h headroom at the given `resets_at`. The sample `ts` is `now`
        /// (fresh — well inside the staleness floor the production picker
        /// uses, since the picker's `now` is `pin::now_unix()`). The 7d
        /// window is left default (reads as full), so the 5h binds.
        fn write_profile_budget(&self, slot: &str, used_pct: u8, resets_at: i64) {
            use softfig_ipc::usage::{RateLimits, RateWindow, UsageSnapshot};
            let snap = UsageSnapshot {
                context_window: None,
                rate_limits: RateLimits {
                    five_hour: RateWindow {
                        used_percentage: Some(used_pct),
                        resets_at: Some(resets_at),
                        status: Some("allowed_warning".to_string()),
                    },
                    seven_day: RateWindow::default(),
                },
                ts: crate::profile_pin::now_unix() as f64,
                profile: None,
            };
            let path = crate::profile_budget::profile_budget_path(&self.by_profile_dir, slot);
            snap.write_atomic(&path).unwrap();
        }

        /// A logged-in store slot: a dir holding a 0600 `.credentials.json`.
        fn slot(&self, name: &str) -> &Self {
            use std::os::unix::fs::PermissionsExt;
            let dir = self.store.join(name);
            std::fs::create_dir_all(&dir).unwrap();
            let creds = dir.join(claude_profiles::CREDENTIALS_FILE);
            std::fs::write(&creds, "{\"fake\":true}").unwrap();
            std::fs::set_permissions(&creds, std::fs::Permissions::from_mode(0o600)).unwrap();
            self
        }

        fn activate(&self, name: &str) {
            std::os::unix::fs::symlink(name, self.store.join(claude_profiles::ACTIVE_LINK))
                .unwrap();
        }

        fn env(&self, agent: &str) -> Result<Vec<EnvChange>, SpawnError> {
            let paths = crate::preapproval::agent_paths(&self.agents, agent);
            // The fixture's env assertion suite predates slice 002's Hold
            // variant: these tests exercise fail-closed shapes (missing dir,
            // unusable credential, pool without store) that must all surface
            // as `Failed`, never `Hold`. Unwrap the kind here so each call
            // site stays `err.0`-shaped.
            self.backend
                .flavor
                .child_env(agent, &paths)
                .map_err(SpawnKind::into_failed)
        }

        /// One full spawn as the harness drives it: env, then the child starts,
        /// then the agent is live in the scope registry.
        fn spawn(&self, agent: &str) -> Vec<EnvChange> {
            let env = self.env(agent).expect("spawn env");
            self.backend.flavor.spawned(agent);
            self.live.lock().unwrap().insert(
                agent.to_string(),
                format!("growlight-agent-{agent}-0.scope"),
            );
            env
        }

        fn exit(&self, agent: &str) {
            self.live.lock().unwrap().remove(agent);
        }

        fn history(&self, agent: &str) -> Vec<crate::profile_pin::ProfilePin> {
            crate::profile_pin::read_pin_history(&crate::profile_pin::pin_paths(
                &self.agents,
                agent,
            ))
        }
    }

    fn set_to(path: &Path) -> Vec<EnvChange> {
        vec![(
            OsString::from("CLAUDE_CONFIG_DIR"),
            Some(path.as_os_str().to_owned()),
        )]
    }

    fn assert_no_home(env: &[EnvChange]) {
        assert!(
            env.iter().all(|(k, _)| k != "HOME"),
            "the slot model never overrides HOME: {env:?}",
        );
    }

    #[test]
    fn a_pooled_member_runs_on_its_picked_slot() {
        let fx = SlotFixture::new(&[("a", &["slot1", "slot2"])]);
        fx.slot("slot1").slot("slot2");
        let env = fx.spawn("a");
        assert_eq!(env, set_to(&fx.store.join("slot1")));
        assert_no_home(&env);
        assert_eq!(fx.backend.active_profile("a").as_deref(), Some("slot1"));
    }

    #[test]
    fn a_pooled_pick_of_home_unsets_the_config_dir() {
        let fx = SlotFixture::new(&[("a", &["home"])]);
        let env = fx.spawn("a");
        assert_eq!(env, vec![(OsString::from("CLAUDE_CONFIG_DIR"), None)]);
        assert_no_home(&env);
        assert_eq!(fx.backend.active_profile("a").as_deref(), Some("home"));
    }

    #[test]
    fn an_unpooled_member_on_home_spawns_exactly_as_before() {
        // The byte-identical regression guard: no pool + no `active` pointer
        // (today's device) and an explicit `active -> home` both add nothing.
        let fx = SlotFixture::new(&[]);
        assert_eq!(fx.env("b").unwrap(), Vec::<EnvChange>::new());
        fx.activate("home");
        assert_eq!(fx.env("b").unwrap(), Vec::<EnvChange>::new());
        // No store at all (no $HOME) is also no env for an unpooled member.
        let bare = SlotFixture::with_store(&[], false);
        assert_eq!(bare.env("b").unwrap(), Vec::<EnvChange>::new());
        // And no slot machinery installed at all.
        let none = SlotFixture::new(&[]);
        let plain = ClaudeBackend::new(
            "claude",
            "kick",
            EventHub::new(),
            PreApproval::new(&none.agents, "p", "g", "m", "c"),
            Arc::new(Mutex::new(BuildCaps::default())),
            Arc::new(Mutex::new(BTreeMap::new())),
            Arc::new(Mutex::new(BTreeMap::new())),
        );
        let paths = crate::preapproval::agent_paths(&none.agents, "b");
        assert_eq!(
            plain.flavor.child_env("b", &paths).unwrap(),
            Vec::<EnvChange>::new()
        );
    }

    #[test]
    fn an_unpooled_member_follows_the_active_slot_at_spawn() {
        let fx = SlotFixture::new(&[]);
        fx.slot("slot2");
        fx.activate("slot2");
        let env = fx.spawn("b");
        assert_eq!(env, set_to(&fx.store.join("slot2")));
        assert_no_home(&env);
        assert_eq!(fx.backend.active_profile("b").as_deref(), Some("slot2"));
        assert!(
            fx.history("b").is_empty(),
            "only pooled picks enter the history"
        );
    }

    #[test]
    fn a_missing_slot_dir_fails_the_spawn_closed() {
        let fx = SlotFixture::new(&[("a", &["slot1"])]);
        let err = fx.env("a").expect_err("no slot1 dir");
        assert!(
            err.0.contains("\"slot1\"") && err.0.contains("\"a\""),
            "{err}"
        );

        // The unpooled path refuses a dangling `active` too — never home.
        fx.activate("ghost");
        let err = fx.env("b").expect_err("active names a missing slot");
        assert!(err.0.contains("\"ghost\""), "{err}");
    }

    #[test]
    fn an_unusable_credential_fails_the_spawn_closed() {
        let fx = SlotFixture::new(&[("a", &["slot1"]), ("d", &["slot2"]), ("e", &["slot3"])]);
        // A symlinked credential (what the old overlay model produced).
        std::fs::create_dir_all(fx.store.join("slot1")).unwrap();
        std::fs::write(fx._tmp.path().join("real.json"), "{}").unwrap();
        std::os::unix::fs::symlink(
            fx._tmp.path().join("real.json"),
            fx.store
                .join("slot1")
                .join(claude_profiles::CREDENTIALS_FILE),
        )
        .unwrap();
        let err = fx.env("a").expect_err("symlinked credential");
        assert!(
            err.0.contains("not a regular file") && err.0.contains("\"slot1\""),
            "{err}"
        );
        // A directory where the credential belongs.
        std::fs::create_dir_all(
            fx.store
                .join("slot2")
                .join(claude_profiles::CREDENTIALS_FILE),
        )
        .unwrap();
        assert!(fx.env("d").is_err());
        // A logged-out slot (dir, no credential). Slice 003 (M-C) tightens
        // this: the pool-slot pre-filter drops a `Missing`-credential slot
        // BEFORE `launch_slot` sees it, so a credential-only wedge (every slot
        // in the pool missing a credential) surfaces as a pool-level
        // `declares profile_pool [...] but no slot is logged in` SpawnError
        // instead of `launch_slot`'s per-slot `has no .credentials.json (not
        // logged in)`. Either message contains "logged in"; the test asserts
        // the common substring so it keeps proving the fail-closed shape.
        std::fs::create_dir_all(fx.store.join("slot3")).unwrap();
        let err = fx.env("e").expect_err("no credential");
        assert!(err.0.contains("logged in"), "{err}");
        // Nothing was chosen, so nothing can be committed.
        fx.backend.flavor.spawned("a");
        assert!(fx.history("a").is_empty());
    }

    #[test]
    fn a_pooled_member_without_a_store_is_refused() {
        let fx = SlotFixture::with_store(&[("a", &["home"])], false);
        let err = fx.env("a").expect_err("no store to place a pool in");
        assert!(err.0.contains("profile_pool"), "{err}");
    }

    #[test]
    fn two_live_members_on_one_pool_land_on_different_slots() {
        // Review 047 S3 / the milestone smoke: `a` and `d` share a two-slot
        // pool. With `a` still running, `d` takes the other account.
        let fx = SlotFixture::new(&[("a", &["slot1", "slot2"]), ("d", &["slot1", "slot2"])]);
        fx.slot("slot1").slot("slot2");
        assert_eq!(fx.spawn("a"), set_to(&fx.store.join("slot1")));
        assert_eq!(fx.spawn("d"), set_to(&fx.store.join("slot2")));

        // `a` re-rolls after exiting while `d` is still live on slot2: the
        // fleet-wide LRU says slot1, and slot2 is demoted anyway.
        fx.exit("a");
        assert_eq!(fx.spawn("a"), set_to(&fx.store.join("slot1")));
        // `d` re-rolls with `a` live on slot1: slot2 again, not lockstep.
        fx.exit("d");
        assert_eq!(fx.spawn("d"), set_to(&fx.store.join("slot2")));
    }

    #[test]
    fn an_unpooled_member_on_a_slot_demotes_it_for_pooled_picks() {
        let fx = SlotFixture::new(&[("a", &["slot1", "slot2"])]);
        fx.slot("slot1").slot("slot2");
        fx.activate("slot1");
        fx.spawn("b"); // unpooled, live on slot1
        assert_eq!(fx.spawn("a"), set_to(&fx.store.join("slot2")));
    }

    #[test]
    fn a_failed_launch_appends_nothing_and_the_retry_appends_once() {
        let fx = SlotFixture::new(&[("a", &["slot1", "slot2"])]);
        fx.slot("slot1").slot("slot2");
        // `child_env` ran but the child never started (no `spawned`).
        assert_eq!(fx.env("a").unwrap(), set_to(&fx.store.join("slot1")));
        assert!(
            fx.history("a").is_empty(),
            "a failed launch records no pick"
        );
        assert_eq!(fx.backend.active_profile("a"), None);
        // The retry picks the same slot (nothing was used) and records it once.
        assert_eq!(fx.spawn("a"), set_to(&fx.store.join("slot1")));
        let hist = fx.history("a");
        assert_eq!(hist.len(), 1);
        assert_eq!(hist[0].profile, "slot1");
    }

    // ---- claude-login-pool-wiring slice 003 (M-C): pre-filter in `pick_pool_slot` ----

    /// M-C finish check 1 — a slot with no `.credentials.json` (a `claude
    /// claude-login add --no-login`, or `claude auth logout` run inside it) is
    /// filtered out BEFORE the LRU sort, so a pooled member never picks it and
    /// `launch_slot` is never asked to refuse it with `Credential(Missing)`.
    /// Before this filter, slot2's `None` LRU won every tie (`None` sorts below
    /// every `Some`), the spawn failed closed, no pin was written, LRU never
    /// moved — a wedge.
    #[test]
    fn credential_missing_slot_never_wins_the_pool_pick() {
        let (fx, _holds) = SlotFixture::with_holds(&[("a", &["slot1", "slot2"])]);
        // slot1 is logged in; slot2 is logged out — a dir with no credential.
        fx.slot("slot1");
        std::fs::create_dir_all(fx.store.join("slot2")).unwrap();
        // Every spawn (even over the LRU rotation window) stays on slot1 —
        // slot2 cannot win on `None`-LRU because it is dropped before the sort.
        for _ in 0..4 {
            assert_eq!(fx.spawn("a"), set_to(&fx.store.join("slot1")));
            fx.exit("a");
        }
        // Each spawn committed a pin, so slot2 never ran: all history is slot1.
        let hist = fx.history("a");
        assert_eq!(hist.len(), 4);
        assert!(
            hist.iter().all(|p| p.profile == "slot1"),
            "slot2 ran at least once: {hist:?}",
        );
    }

    /// M-C finish check 2 — a slot the drive loop recorded a hold on is
    /// filtered out BEFORE the LRU sort, even though its on-disk
    /// `usage.by-profile/<slot>.json` still reads `allowed` (the stdout-only
    /// 429 case). The pick lands on the un-held slot.
    #[test]
    fn held_slot_is_deprioritised_before_the_lru_sort() {
        let (fx, holds) = SlotFixture::with_holds(&[("a", &["slot1", "slot2"])]);
        fx.slot("slot1").slot("slot2");
        holds.lock().unwrap().extend("slot1", 999_999_999);
        // Both slots are allowed on disk (no `by_profile_dir`, so headroom
        // reads full for every slot). The picker still skips slot1.
        assert_eq!(fx.spawn("a"), set_to(&fx.store.join("slot2")));
    }

    /// growlight-schedule slice 004 — a slot at its weekly reserve is skipped
    /// while the pool has a clear one.
    #[test]
    fn a_reserve_held_slot_is_skipped_while_the_pool_has_a_clear_one() {
        let mut fx = SlotFixture::new(&[("a", &["slot1", "slot2"])]);
        fx.slot("slot1").slot("slot2");
        let reserve: Arc<Mutex<BTreeSet<String>>> = Arc::default();
        fx.backend = fx.backend.with_reserve_view(Arc::clone(&reserve));
        reserve.lock().unwrap().insert("slot1".to_string());
        assert_eq!(fx.spawn("a"), set_to(&fx.store.join("slot2")));
    }

    /// Review 056 F8 — a candidate set that is all reserve-held waits (a quiet
    /// `Hold` naming no slot) instead of spending a reserved slot. A
    /// rate-limited sibling reaches this deterministically: slot1 is held, so
    /// the pick narrows to slot2, which is at its reserve.
    #[test]
    fn a_pool_with_only_reserved_slots_left_holds_instead_of_picking_one() {
        let (mut fx, holds) = SlotFixture::with_holds(&[("a", &["slot1", "slot2"])]);
        fx.slot("slot1").slot("slot2");
        let reserve: Arc<Mutex<BTreeSet<String>>> = Arc::default();
        fx.backend = fx.backend.with_reserve_view(Arc::clone(&reserve));
        holds.lock().unwrap().extend("slot1", 10_000);
        reserve.lock().unwrap().insert("slot2".to_string());
        let paths = crate::preapproval::agent_paths(&fx.agents, "a");
        match fx
            .backend
            .flavor
            .child_env("a", &paths)
            .expect_err("only a reserved slot is left")
        {
            SpawnKind::Hold { slots, until } => {
                assert!(
                    slots.is_empty(),
                    "no rate-limit entry is stamped on a reserved slot"
                );
                assert_eq!(until, None);
            }
            other => panic!("expected Hold, got {other:?}"),
        }
        assert!(fx.history("a").is_empty(), "nothing was picked");
        // The reserve clearing releases the member.
        reserve.lock().unwrap().clear();
        assert!(fx.backend.flavor.child_env("a", &paths).is_ok());
    }

    /// M-C finish check 3a — every slot held = quiet Stall-shape, same as
    /// `pick_with_budget`'s all-exhausted branch (slice 002 M-B part 2's cold-
    /// restart test). The returned `until` is the earliest `resets_at` across
    /// the pool's holds; the drive loop then extends each slot's own hold at
    /// `StartOutcome::Hold`.
    #[test]
    fn all_slots_held_returns_a_quiet_hold() {
        let (fx, holds) = SlotFixture::with_holds(&[("a", &["slot1", "slot2"])]);
        fx.slot("slot1").slot("slot2");
        holds.lock().unwrap().extend("slot1", 10_000);
        holds.lock().unwrap().extend("slot2", 20_000);
        let paths = crate::preapproval::agent_paths(&fx.agents, "a");
        match fx
            .backend
            .flavor
            .child_env("a", &paths)
            .expect_err("all held")
        {
            SpawnKind::Hold { slots, until } => {
                assert_eq!(slots, vec!["slot1".to_string(), "slot2".to_string()]);
                assert_eq!(until, Some(10_000), "earliest reset wins");
            }
            other => panic!("expected Hold, got {other:?}"),
        }
        // Nothing was committed — a stall does not record a pick.
        assert!(fx.history("a").is_empty());
        assert_eq!(fx.backend.active_profile("a"), None);
    }

    /// M-C finish check 3b — every slot credential-missing is a human-visible
    /// config problem (one that no timed reset can resolve), so it surfaces as
    /// `Failed`, NOT a `Hold`. The Shape rule is explicit: "if any drop was for
    /// `Missing`, return a credential-only wedge".
    #[test]
    fn all_slots_credential_missing_returns_a_hard_failure() {
        let (fx, _holds) = SlotFixture::with_holds(&[("a", &["slot1", "slot2"])]);
        // Both slot dirs exist but neither has a `.credentials.json`.
        std::fs::create_dir_all(fx.store.join("slot1")).unwrap();
        std::fs::create_dir_all(fx.store.join("slot2")).unwrap();
        let paths = crate::preapproval::agent_paths(&fx.agents, "a");
        let err = fx
            .backend
            .flavor
            .child_env("a", &paths)
            .expect_err("no logged-in slot")
            .into_failed();
        assert!(
            err.0.contains("logged in") && err.0.contains("profile_pool"),
            "{err}",
        );
    }

    /// Slice 009 F2 — a Stall whose surviving slot is one carries ONLY that
    /// slot in the `SpawnKind::Hold` payload. Before the fix, the error site
    /// returned `pool.to_vec()`, so a held slot's hold was pushed forward by
    /// the drive-loop handler to the surviving slot's longer `until_at` —
    /// masking the held slot's natural reset. The pre-filter dropped slot1
    /// (held); the picker ran against `[slot2]` and stalled on it; the Hold
    /// payload must name only `slot2`.
    #[test]
    fn stall_hold_payload_names_only_the_surviving_stalled_slot() {
        let (fx, holds) = SlotFixture::with_holds_and_budgets(&[("a", &["slot1", "slot2"])]);
        fx.slot("slot1").slot("slot2");
        let now = crate::profile_pin::now_unix();
        // slot1 held in rate_limit_holds with the earlier reset; slot2 at 1%
        // headroom with a long future reset — the mixed shape F2 flags. The
        // reset must be in the FUTURE relative to `now` or `window_reset_by`
        // folds the reading to full headroom.
        let slot1_hold_until = now + 10_000;
        let slot2_reset_at = now + 50_000;
        holds.lock().unwrap().extend("slot1", slot1_hold_until);
        fx.write_profile_budget("slot2", 99, slot2_reset_at);
        let paths = crate::preapproval::agent_paths(&fx.agents, "a");
        match fx.backend.flavor.child_env("a", &paths).expect_err("stall") {
            SpawnKind::Hold { slots, until } => {
                assert_eq!(
                    slots,
                    vec!["slot2".to_string()],
                    "only the stalled survivor rides the Hold payload — not the \
                     pre-filtered held slot1 (slice 009 F2)",
                );
                assert_eq!(
                    until,
                    Some(slot2_reset_at),
                    "the stall's `until_at` is slot2's reset, not slot1's hold",
                );
            }
            other => panic!("expected Hold, got {other:?}"),
        }
        // Nothing was committed — a stall does not record a pick.
        assert!(fx.history("a").is_empty());
    }

    /// Slice 009 F2 — the natural-reset companion to the payload test above.
    /// With both slots in the pool held in rate_limit_holds (no surviving
    /// slots at all), the all-held fall-through at claude_backend.rs:1215
    /// still carries the whole pool with the earliest reset — THAT site was
    /// correct before and after F2 (the whole pool IS the "slots that stalled"
    /// in that branch). This test pins the no-change invariant so the F2 fix
    /// cannot accidentally narrow the all-held branch too.
    #[test]
    fn all_held_fallthrough_still_carries_the_whole_pool() {
        let (fx, holds) = SlotFixture::with_holds_and_budgets(&[("a", &["slot1", "slot2"])]);
        fx.slot("slot1").slot("slot2");
        holds.lock().unwrap().extend("slot1", 10_000);
        holds.lock().unwrap().extend("slot2", 20_000);
        let paths = crate::preapproval::agent_paths(&fx.agents, "a");
        match fx
            .backend
            .flavor
            .child_env("a", &paths)
            .expect_err("all held")
        {
            SpawnKind::Hold { slots, until } => {
                assert_eq!(slots, vec!["slot1".to_string(), "slot2".to_string()]);
                assert_eq!(until, Some(10_000), "earliest reset wins");
            }
            other => panic!("expected Hold, got {other:?}"),
        }
    }

    /// M-C finish check 4 — regression guard: with no slot filtered out (both
    /// slots logged in, no holds), the picker runs its today's headroom + LRU
    /// sort unchanged. Picks the first slot once, rotates to the second on the
    /// next spawn — identical to the pre-slice-003 `two_live_members_…` shape.
    #[test]
    fn no_filter_triggers_leaves_the_lru_sort_unchanged() {
        let (fx, _holds) = SlotFixture::with_holds(&[("a", &["slot1", "slot2"])]);
        fx.slot("slot1").slot("slot2");
        // First spawn: full headroom, no history ⇒ pool-order fallback picks
        // slot1 (identical to `two_live_members_on_one_pool_land_on_different_slots`'s
        // first assertion).
        assert_eq!(fx.spawn("a"), set_to(&fx.store.join("slot1")));
        fx.exit("a");
        // Second: slot1 is now most-recently-used, LRU rotates to slot2.
        assert_eq!(fx.spawn("a"), set_to(&fx.store.join("slot2")));
        fx.exit("a");
        // Third: slot2 is now MRU, LRU rotates back to slot1.
        assert_eq!(fx.spawn("a"), set_to(&fx.store.join("slot1")));
    }

    #[derive(Debug, Default)]
    struct Collect(Mutex<Vec<softfig_telemetry::RequestRow>>);
    impl softfig_telemetry::Recorder for Collect {
        fn record(&self, row: softfig_telemetry::RequestRow) {
            self.0.lock().unwrap().push(row);
        }
    }

    /// Slice 004: the production observer folds the stream into rows on the
    /// backend's sink, stamped with the spawn's tags and its claude `--effort`.
    #[test]
    fn the_spawn_observer_records_rows_tagged_with_the_spawn() {
        let tmp = tempfile::tempdir().unwrap();
        let rows = Arc::new(Collect::default());
        let backend = ClaudeBackend::new(
            "claude",
            "kick",
            EventHub::new(),
            PreApproval::new(tmp.path(), "p", "g", "m", "c"),
            Arc::new(Mutex::new(BuildCaps::default())),
            Arc::new(Mutex::new(BTreeMap::new())),
            Arc::new(Mutex::new(BTreeMap::new())),
        )
        .with_telemetry(TelemetrySink {
            recorder: Arc::clone(&rows) as Arc<dyn softfig_telemetry::Recorder>,
            prices: None,
        });
        let tags = crate::telemetry_capture::TelemetryTags {
            item_id: Some("t1".into()),
            slice_id: Some("004".into()),
            queue: Some("default".into()),
        };
        let spec = AgentSpec::new("a", "loop.json", "mcp.json")
            .with_model(softfig_ipc::model_choice::ModelChoice::claude_on(
                None,
                Some("high".into()),
            ))
            .with_telemetry(tags.clone());
        let observer = backend
            .flavor
            .new_observer(&spec, Arc::new(AgentRateState::default()));
        for line in
            include_str!("../../softfig-telemetry/tests/fixtures/claude-assistant-usage-run.jsonl")
                .lines()
        {
            observer.observe(line, 1);
        }
        observer.finish(2);

        let rows = rows.0.lock().unwrap();
        assert_eq!(rows.len(), 2, "{rows:#?}");
        for row in rows.iter() {
            assert_eq!(row.member, "a");
            assert_eq!(row.effort.as_deref(), Some("high"));
            assert_eq!(
                (&row.item_id, &row.slice_id, &row.queue),
                (&tags.item_id, &tags.slice_id, &tags.queue)
            );
        }
    }
}
