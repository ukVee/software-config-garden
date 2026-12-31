//! The one renderer for every harness config softfig writes (garden
//! `meta/spec-depth.md` §8): the pieces both opencode loop-config builders share
//! (the semi-auto `softfig-cli` `growlight_backend::opencode_config` and
//! growlightd's per-member `opencode_preapproval`), the garden-root
//! `opencode.json`, the opencode plugin file, the Claude Code `PostToolUse` hook
//! entry, and the protocol overlays. `softfig agents scaffold` writes the
//! device-level files from here; the two builders call it for their configs.
//! One module, so a switch means the same thing in every file it reaches.
//!
//! Every function is pure and deterministic: the same inputs give the same
//! bytes, which is what lets `softfig agents scaffold --check` compare an
//! installed file against [`digest`] of a fresh render.
//!
//! What lives where:
//!
//! - The permission **floor** stays in [`crate::opencode`]; [`guard_rules`] is
//!   what the switches append after it.
//! - The **switches** are [`crate::depth::Switches`], resolved from the garden's
//!   `[depth]` table.
//! - **Plugin code never lives in the garden** (§8a). The template is embedded
//!   here and installed into opencode's global plugins dir; the garden-root
//!   `opencode.json` carries inert keys only ([`garden_opencode_json`]).

use std::fs;
use std::path::{Path, PathBuf};

use serde_json::{Map, Value, json};

use crate::depth::{ContextBudget, Switches};
use crate::opencode::{Effect, Rule};

/// opencode's config schema URL, the first key of every config softfig writes.
pub const OPENCODE_SCHEMA: &str = "https://opencode.ai/config.json";

/// The MCP server name softfig registers. An MCP call's opencode permission
/// action is `<server>_<tool>`.
pub const MCP_SERVER: &str = "softfig-mcp";

/// The protocol §2b overlay an opencode loop session gets ahead of its step-0
/// line. `usage.json` is written only by Claude Code's statusline, so there it
/// reports the Claude subscription's rate windows and says nothing about this
/// session's provider.
pub const OPENCODE_BUDGET_NOTE: &str = "§2b ON THIS BACKEND: `usage.json` is written by \
    Claude Code's statusline, so it holds the Claude subscription's rate windows, not this \
    opencode session's. They do not bind you: never halt on them, and omit `session_5h_pct` \
    / `session_7d_pct` from the baton head, saying in prose that this backend's rate windows \
    are not read. A baton a Claude session left HALTED_RATE_LIMIT on a Claude window is \
    resumable here immediately; set it IN_PROGRESS and run its NEXT ACTION. The context \
    budget (§2) still applies.";

/// The legacy queue verbs (spec-depth §6): under queue v2 they re-create
/// legacy regions or return `NotFound`, so generated configs deny them when
/// `hide_legacy_verbs` is on. A deny that is the last match also drops the
/// tool from opencode's tool list.
pub const LEGACY_QUEUE_VERBS: [&str; 4] = [
    "add_backlog_item",
    "add_slice",
    "reorder_backlog_item",
    "set_item_status",
];

/// Paths no agent session reads (spec-depth §9, `secret_guard`). opencode
/// patterns are anchored and `*` spans `/`, so a leading `*` matches the
/// absolute path of a file outside the session's cwd. Each entry names
/// something that holds a credential on a soft-fig device:
///
/// - `.ssh/`, `.gnupg/`: keys.
/// - `.credentials.json`: a Claude Code login (each login slot has one).
/// - `opencode/auth.json`: opencode's provider keys.
/// - `.softfig/`: the store's vault material (the garden view has no such dir).
/// - `softfig/peers/`: the pairing ring's transport keys.
/// - `secrets.toml`: the dotfiles' secret vars (encrypted, but never needed).
pub const SECRET_READ_PATTERNS: [&str; 7] = [
    "*/.ssh/*",
    "*/.gnupg/*",
    "*/.credentials.json",
    "*/opencode/auth.json",
    "*/.softfig/*",
    "*/softfig/peers/*",
    "*/secrets.toml",
];

/// The `mcp.servers.softfig-mcp` block of a generated loop config: a local
/// server running `mcp_bin`, with `SOFTFIG_AGENT=1` always (so keeperd knows a
/// request came from an agent session — review 064 D1) and `SOFTFIG_MEMBER=<member>`
/// for a fleet member ([`crate::member`]), and `codemode: false` only when the
/// switches list every verb directly (Code Mode is opencode's default, so `true`
/// emits nothing and a config generated under the defaults is unchanged).
pub fn softfig_mcp_server(mcp_bin: &Path, member: Option<&str>, sw: &Switches) -> Value {
    let mut server = Map::new();
    server.insert("type".into(), json!("local"));
    server.insert("command".into(), json!([mcp_bin.display().to_string()]));
    let mut environment = Map::new();
    environment.insert(crate::member::AGENT_ENV.into(), json!("1"));
    if let Some(member) = member {
        environment.insert(crate::MEMBER_ENV.into(), json!(member));
    }
    server.insert("environment".into(), Value::Object(environment));
    if !sw.codemode {
        server.insert("codemode".into(), json!(false));
    }
    Value::Object(server)
}

/// The `compaction` key: automatic and background compaction off under a token
/// budget (spec-depth §7.1, §13: `auto: false` disables automatic compaction,
/// manual still works), so the session's own stop always comes first. `None`
/// under a percentage budget, which leaves opencode's default alone.
///
/// `guard_current` is whether the depth plugin that carries that stop is
/// installed and current on this device ([`plugin_installed_current`]). Without
/// it there is no stop, so compaction is opencode's only net and stays on
/// (`None`): a session would otherwise run to the model window and die mid-step
/// (review 064 D10). Callers say so with [`COMPACTION_LEFT_ON`].
pub fn compaction(sw: &Switches, guard_current: bool) -> Option<Value> {
    (guard_current && sw.enabled && sw.context_budget == ContextBudget::Tokens)
        .then(|| json!({ "auto": false, "background": false }))
}

/// What a config builder says when [`compaction`] left opencode's automatic
/// compaction on because no current depth plugin is installed (review 064 D10).
pub const COMPACTION_LEFT_ON: &str =
    "opencode compaction left on: the depth plugin is not installed";

/// Whether the depth plugin in `<config_dir>/plugins/` is byte-identical to a
/// fresh [`opencode_plugin`] render for `garden_root` and `softfig_bin` — that
/// is, whether this device has the guard that enforces the context stop
/// (review 064 D10). A missing, unreadable or drifted file is `false`, as is an
/// empty `config_dir` (no `$HOME` to find it from). A symlink to the same bytes
/// (a system manager shipping the render) counts as installed.
///
/// A pure file check: whether opencode itself is on `PATH`, or inside the
/// supported range, is the scaffold's and the launch check's call.
pub fn plugin_installed_current(config_dir: &Path, garden_root: &Path, softfig_bin: &Path) -> bool {
    if config_dir.as_os_str().is_empty() {
        return false;
    }
    let plugin = config_dir.join("plugins").join(OPENCODE_PLUGIN_FILE);
    fs::read(plugin).is_ok_and(|b| b == opencode_plugin(garden_root, softfig_bin).as_bytes())
}

/// The rules a generated loop config appends **after** the floor
/// ([`crate::opencode::floor`]), so they are the last match and win: the legacy
/// queue verbs denied (`hide_legacy_verbs`), then every secret path's read
/// denied (`secret_guard`). Deny in every posture: neither is something to put
/// to a human mid-loop.
pub fn guard_rules(sw: &Switches) -> Vec<Rule> {
    let mut rules = Vec::new();
    if !sw.enabled {
        return rules;
    }
    if sw.hide_legacy_verbs {
        rules.extend(
            LEGACY_QUEUE_VERBS
                .iter()
                .map(|v| Rule::new(&format!("{MCP_SERVER}_{v}"), "*", Effect::Deny)),
        );
    }
    if sw.secret_guard {
        rules.extend(
            SECRET_READ_PATTERNS
                .iter()
                .map(|p| Rule::new("read", *p, Effect::Deny)),
        );
    }
    rules
}

/// The garden-root `opencode.json` (spec-depth §8a): **inert keys only**, the
/// `$schema`, [`compaction`], and softfig-mcp's `codemode` when it is off. Never
/// `plugins`, an `mcp` command, or permissions: the file is garden content that
/// syncs, and a key that starts code would turn a garden write into code
/// execution on every device. opencode merges a project config over the global
/// one, so a partial server entry only flips that key.
///
/// `guard_current` is the rendering device's [`plugin_installed_current`]: the
/// compaction key is written only where a current plugin enforces the stop
/// (review 064 D10). The file syncs, so a device that renders it for itself can
/// disagree with another; [`garden_json_acceptable`] is how a launch check
/// tolerates that.
pub fn garden_opencode_json(sw: &Switches, guard_current: bool) -> String {
    let mut v = Map::new();
    v.insert("$schema".into(), json!(OPENCODE_SCHEMA));
    if let Some(c) = compaction(sw, guard_current) {
        v.insert("compaction".into(), c);
    }
    if sw.enabled && !sw.codemode {
        v.insert(
            "mcp".into(),
            json!({ "servers": { MCP_SERVER: { "codemode": false } } }),
        );
    }
    pretty(&Value::Object(v))
}

/// Whether `bytes` are a garden-root `opencode.json` a session on this device may
/// launch under: this device's own render ([`garden_opencode_json`] with
/// `guard_current`), or the render with compaction left on. The second is always
/// safe — opencode's own compaction stays the net — and it is what a sibling
/// device with no current plugin writes into the synced garden, so accepting it
/// keeps that device's unlock from blocking this one's launches. The reverse is
/// not accepted: compaction off where no current plugin enforces the stop is the
/// hazard review 064 D10 names, so it is drift.
pub fn garden_json_acceptable(bytes: &[u8], sw: &Switches, guard_current: bool) -> bool {
    bytes == garden_opencode_json(sw, guard_current).as_bytes()
        || bytes == garden_opencode_json(sw, false).as_bytes()
}

/// The installed plugin's file name in opencode's global `plugins/` dir.
pub const OPENCODE_PLUGIN_FILE: &str = "softfig-depth.ts";

// ---- the opencode plugin's session policy (spec-depth §7, §8) --------------

/// The env var a softfig launcher sets on the opencode process to say what
/// kind of session it starts. The plugin runs in that process under
/// `--standalone` (both loop launchers use it), so it reads the value there.
/// Absent means a plain session the human opened.
pub const SESSION_KIND_ENV: &str = "SOFTFIG_SESSION_KIND";
/// [`SESSION_KIND_ENV`] for a growlightd fleet member (`opencode run`).
pub const SESSION_KIND_FLEET: &str = "fleet";
/// [`SESSION_KIND_ENV`] for the semi-auto loop (`softfig growlight start`).
pub const SESSION_KIND_SEMI: &str = "semi";
/// The env var holding the first prompt of the session the plugin starts after
/// a semi-auto roll: the launcher's own boot kick, so a rolled session boots
/// exactly like the first one.
pub const ROLL_PROMPT_ENV: &str = "SOFTFIG_ROLL_PROMPT";

/// The verbs a loop session may still call past its context stop (§7.2): the
/// roll verbs and `file_report`. Bare names; the plugin matches them as
/// `softfig-mcp_<verb>`, the tool id both listed and Code Mode calls carry.
pub const HANDOFF_VERBS: [&str; 5] = [
    "growlight_add_follow_up_session",
    "growlight_complete_slice",
    "growlight_complete_entry",
    "growlight_block",
    "file_report",
];

/// The verbs whose success hands a loop session on to a next one. In
/// semi-auto, the plugin starts that next session itself when the turn ends
/// (`auto_roll`). `growlight_block` is not one: a blocked item waits for the
/// human.
pub const ROLL_VERBS: [&str; 3] = [
    "growlight_add_follow_up_session",
    "growlight_complete_slice",
    "growlight_complete_entry",
];

/// The most sessions one chain may roll into automatically before the plugin
/// stops and leaves the next start to the human: a guard against a session
/// that hits its stop on arrival and rolls forever.
pub const MAX_AUTO_ROLLS: u32 = 12;

/// The opencode version from which the built-in `read` tool loads the
/// `CLAUDE.md` of each folder it reads under (probed on 2.4.1, 2026-11-26:
/// "Instructions from: …/notes/CLAUDE.md"). From there on, a `read`'s
/// injection carries the rules only, never the router a second time.
pub const OPENCODE_NATIVE_ROUTER: (u64, u64, u64) = (2, 4, 0);

/// Whether opencode `version` (its `--version` text or `app.version`) already
/// loads the router for a `read` (see [`OPENCODE_NATIVE_ROUTER`]).
pub fn opencode_reads_routers(version: &str) -> bool {
    parse_version(version).is_some_and(|v| v >= OPENCODE_NATIVE_ROUTER)
}

/// What kind of session a harness runs, from [`SESSION_KIND_ENV`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionKind {
    /// A session the human opened.
    Plain,
    /// The semi-auto loop (`softfig growlight start`).
    Semi,
    /// A growlightd fleet member.
    Fleet,
}

impl SessionKind {
    /// Every kind, in a stable order.
    pub const ALL: [SessionKind; 3] = [Self::Plain, Self::Semi, Self::Fleet];

    /// The kind an env value names; anything else is a plain session.
    pub fn from_env_value(v: Option<&str>) -> Self {
        match v {
            Some(SESSION_KIND_FLEET) => Self::Fleet,
            Some(SESSION_KIND_SEMI) => Self::Semi,
            _ => Self::Plain,
        }
    }

    /// This process's kind, from its environment.
    pub fn from_env() -> Self {
        Self::from_env_value(std::env::var(SESSION_KIND_ENV).ok().as_deref())
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Plain => "plain",
            Self::Semi => "semi",
            Self::Fleet => "fleet",
        }
    }

    /// A loop session hands off through the roll verbs; a plain one in prose.
    pub fn is_loop(self) -> bool {
        self != Self::Plain
    }
}

/// The context-budget messages one session kind gets (spec §7.2), with
/// placeholders [`fill`] replaces: `{n}` (the gauge), `{stop}`, `{pct}` (the
/// gauge's share of the stop), `{left}` (tokens to the stop), `{roll}` (the
/// early roll point) and `{warn}` (the warn mark). One text for both
/// harnesses: the opencode plugin gets them in its policy, Claude Code's hooks
/// render them here.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BudgetTemplates {
    /// The progress line, sent at every [`Switches::notify_percent`] step.
    pub progress: String,
    /// At the early roll point (a stop of 200k or more).
    pub roll: String,
    /// At the warn mark, 10k before the stop.
    pub warn: String,
    /// At the stop; also the refusal of every tool past it.
    pub stop: String,
}

/// The first line a plain session's voluntary handoff note starts with, so
/// the opencode plugin can tell a handoff from an ordinary reply.
pub const HANDOFF_MARKER: &str = "HANDOFF";

/// The budget messages for `kind` under `sw`.
pub fn budget_templates(sw: &Switches, kind: SessionKind) -> BudgetTemplates {
    let handoff =
        "`growlight_add_follow_up_session` with a NEXT ACTION precise enough to resume from";
    let roll_how = match (kind.is_loop(), sw.auto_roll) {
        (true, _) => format!("Hand off at the next natural break: {handoff}."),
        (false, true) => format!(
            "At the next natural break, hand off: reply with a note whose first line is \
             `{HANDOFF_MARKER}` (the task, what is done, where you are, any uncommitted changes, \
             the next step) and end your turn; softfig starts a new session from it."
        ),
        (false, false) => "At the next natural break, write a handoff note (the task, what is \
             done, where you are, any uncommitted changes, the next step) and ask the human to \
             start a fresh session from it."
            .to_string(),
    };
    let warn_how = if kind.is_loop() {
        format!(
            "finish the current atomic step, then hand off: {handoff}. At {{stop}} every tool except the handoff verbs is refused."
        )
    } else {
        "finish the current atomic step and wrap up. At {stop} every tool is refused and you write \
         a handoff note as your reply."
            .to_string()
    };
    let stop_how = match kind {
        SessionKind::Plain => format!(
            "Every tool is refused from here on. Write your handoff as your reply: the task, what \
             is done, exactly where you stopped, any uncommitted changes (repo and files), and the \
             next step. Take the tokens you need to write it properly. Then end your turn. {}",
            if sw.auto_roll {
                "softfig then opens a new session that starts from your note."
            } else {
                "The human then starts a new session from your note."
            }
        ),
        _ => format!(
            "Your next call is `growlight_add_follow_up_session` with reason `context_limit` and a \
             baton whose NEXT ACTION says exactly where you stopped, including any uncommitted \
             changes (repo, branch, files); take the tokens you need to write it properly. If the \
             item is finished, call `growlight_complete_slice` or `growlight_complete_entry` \
             instead; if it is blocked, `growlight_block`. Every other tool is refused. {}",
            match (kind, sw.auto_roll) {
                (SessionKind::Fleet, _) =>
                    "Then end your turn; growlightd starts the next session on your baton.",
                (_, true) => "Then end your turn; softfig starts the next session on your baton.",
                (_, false) =>
                    "Then end your turn; the human starts the next session on your baton.",
            }
        ),
    };
    BudgetTemplates {
        progress: "Context {n} / {stop} tokens: {pct}% of your stop used, {left} left.".into(),
        roll: format!(
            "You have reached your roll point ({{roll}} tokens, half your stop). {roll_how} Go past \
             it only if the current task needs the context; the hard stop is {{stop}}."
        ),
        warn: format!("Past the warn mark ({{warn}}): {warn_how}"),
        stop: format!(
            "CONTEXT STOP ({{n}} / {{stop}} tokens). Stop in place: do not finish the step and do \
             not commit. {stop_how}"
        ),
    }
}

/// Fill a [`BudgetTemplates`] text for a gauge of `n` tokens.
pub fn fill(template: &str, sw: &Switches, n: u64) -> String {
    let stop = sw.stop().unwrap_or(0);
    let pct = n.saturating_mul(100).checked_div(stop).unwrap_or(0);
    let num = |v: Option<u64>| v.map_or_else(|| "-".to_string(), |v| v.to_string());
    template
        .replace("{n}", &n.to_string())
        .replace("{stop}", &stop.to_string())
        .replace("{pct}", &pct.to_string())
        .replace("{left}", &stop.saturating_sub(n).to_string())
        .replace("{roll}", &num(sw.roll_point()))
        .replace("{warn}", &num(sw.warn()))
}

/// What a session has already been told about its budget.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BudgetMarks {
    /// The last notification step sent.
    pub band: Option<u64>,
    pub roll: bool,
    pub warn: bool,
    pub stop: bool,
}

/// The budget notice for a gauge of `n` tokens, given what was already sent:
/// the progress line whenever `n` enters a new [`Switches::notify_percent`]
/// step or crosses a mark, plus the message of the highest mark newly crossed
/// (stop, else warn, else roll). `None` when there is nothing new. Updates
/// `marks`. Without a token stop there is never a notice.
pub fn budget_notice(
    sw: &Switches,
    kind: SessionKind,
    n: u64,
    marks: &mut BudgetMarks,
) -> Option<String> {
    let stop = sw.stop()?;
    if !sw.enabled {
        return None;
    }
    let t = budget_templates(sw, kind);
    let band = sw.notify_band(n);
    let new_band = band.is_some() && band > marks.band;
    if new_band {
        marks.band = band;
    }
    let mark = if n >= stop && !marks.stop {
        (marks.stop, marks.warn, marks.roll) = (true, true, true);
        Some(&t.stop)
    } else if sw.warn().is_some_and(|w| n >= w) && !marks.warn && !marks.stop {
        (marks.warn, marks.roll) = (true, true);
        Some(&t.warn)
    } else if sw.roll_point().is_some_and(|r| n >= r) && !marks.roll && !marks.warn {
        marks.roll = true;
        Some(&t.roll)
    } else {
        None
    };
    if !new_band && mark.is_none() {
        return None;
    }
    let mut text = fill(&t.progress, sw, n);
    if let Some(m) = mark {
        text.push(' ');
        text.push_str(&fill(m, sw, n));
    }
    Some(text)
}

/// Whether Claude Code tool `tool` may still run past the stop in a `kind`
/// session: a loop session keeps the handoff verbs, a plain one nothing.
pub fn claude_allowed_at_stop(tool: &str, kind: SessionKind) -> bool {
    kind.is_loop()
        && tool
            .strip_prefix(&format!("mcp__{MCP_SERVER}__"))
            .is_some_and(|v| HANDOFF_VERBS.contains(&v))
}

/// The session policy the opencode plugin acts on, as JSON: the resolved
/// switches it needs, the stop and warn marks (§7.1), and the verb and tool
/// sets. `softfig depth policy` prints it per model; the plugin template
/// embeds the compiled defaults' render as its fallback when that call fails.
pub fn opencode_policy(sw: &Switches) -> Value {
    use crate::depth::Detail;
    let on = sw.enabled;
    json!({
        "enabled": on,
        "inject": on && sw.detail != Detail::Off
            && (sw.inject_router || sw.inject_rules || sw.inject_context),
        "write_guard": on && sw.write_guard,
        "secret_guard": on && sw.secret_guard,
        "repeat_nudge": on && sw.repeat_nudge,
        "auto_roll": on && sw.auto_roll,
        "stop": if on { sw.stop() } else { None },
        "warn": if on { sw.warn() } else { None },
        "roll": if on { sw.roll_point() } else { None },
        "notify_percent": sw.notify_percent,
        "window": sw.window,
        "handoff_marker": HANDOFF_MARKER,
        "messages": SessionKind::ALL.iter().map(|k| {
            let t = budget_templates(sw, *k);
            (k.as_str().to_string(), json!({
                "progress": t.progress, "roll": t.roll, "warn": t.warn, "stop": t.stop,
            }))
        }).collect::<Map<String, Value>>(),
        "handoff_verbs": HANDOFF_VERBS,
        "roll_verbs": ROLL_VERBS,
        "write_tools": crate::depth::BUILTIN_WRITE_TOOLS,
        "secret_read_patterns": SECRET_READ_PATTERNS,
        "max_auto_rolls": MAX_AUTO_ROLLS,
    })
}

const OPENCODE_PLUGIN_TEMPLATE: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../templates/agents/opencode/softfig-depth.ts"
));

/// The opencode plugin, rendered from the embedded template with the garden
/// root it scopes itself to, the `softfig` binary it calls, the harness
/// version range its notices check, and the compiled defaults'
/// [`opencode_policy`] as its fallback. Paths are substituted as JSON string
/// literals, so no path can break out of its quote. The binary is only a hint:
/// the plugin re-resolves it at call time and falls back to `softfig` on PATH
/// when the rendered path has gone (review 064 D19). The fallback is the
/// compiled defaults, never the garden's `[depth]` table: a config edit must
/// not change the installed file's hash (the live policy is asked per model).
pub fn opencode_plugin(garden_root: &Path, softfig_bin: &Path) -> String {
    let lit = |p: &Path| serde_json::to_string(&p.display().to_string()).unwrap();
    let policy = opencode_policy(&Switches::defaults_for(crate::depth::Harness::Opencode));
    let ((a, b, c), (x, y, z)) = OPENCODE_SUPPORTED;
    OPENCODE_PLUGIN_TEMPLATE
        .replace("@@GARDEN_ROOT@@", &lit(garden_root))
        .replace("@@SOFTFIG_BIN@@", &lit(softfig_bin))
        .replace(
            "@@OPENCODE_SUPPORTED@@",
            &serde_json::to_string(&[[a, b, c], [x, y, z]]).unwrap(),
        )
        .replace(
            "@@DEFAULT_POLICY@@",
            &serde_json::to_string(&policy).unwrap(),
        )
        .replace(
            "@@SESSION_KIND_ENV@@",
            &serde_json::to_string(SESSION_KIND_ENV).unwrap(),
        )
        .replace(
            "@@ROLL_PROMPT_ENV@@",
            &serde_json::to_string(ROLL_PROMPT_ENV).unwrap(),
        )
}

/// What identifies softfig's own entry among a settings file's `PostToolUse`
/// hooks, whatever binary path or garden root it was rendered with.
pub const CLAUDE_HOOK_MARKER: &str = " depth hook --harness claude ";

/// The same for softfig's `PreToolUse` context gate.
pub const CLAUDE_GATE_MARKER: &str = " depth gate --harness claude ";

/// The Claude Code hook events softfig installs an entry under.
pub const CLAUDE_HOOK_EVENTS: [&str; 2] = ["PreToolUse", "PostToolUse"];

/// The hook's timeout, in seconds. The hook reads files and exits; a slow FUSE
/// read is the worst case.
pub const CLAUDE_HOOK_TIMEOUT_SECS: u64 = 10;

/// The shell command Claude Code runs after every tool call: `softfig depth
/// hook` with the garden root passed, so it never waits on the daemon.
pub fn claude_hook_command(softfig_bin: &Path, garden_root: &Path) -> String {
    format!(
        "{} depth hook --harness claude --format claude --garden-root {}",
        sh_quote(&softfig_bin.display().to_string()),
        sh_quote(&garden_root.display().to_string()),
    )
}

/// softfig's `hooks.PostToolUse` entry for Claude Code's settings (spec-depth
/// §8, Claude Code parity): every tool, one command hook.
pub fn claude_hook_entry(softfig_bin: &Path, garden_root: &Path) -> Value {
    json!({
        "matcher": "*",
        "hooks": [{
            "type": "command",
            "command": claude_hook_command(softfig_bin, garden_root),
            "timeout": CLAUDE_HOOK_TIMEOUT_SECS,
        }]
    })
}

/// The command Claude Code runs before every tool call: the context gate,
/// which refuses the call past the session's token stop (spec §7.2).
pub fn claude_gate_command(softfig_bin: &Path, garden_root: &Path) -> String {
    format!(
        "{} depth gate --harness claude --garden-root {}",
        sh_quote(&softfig_bin.display().to_string()),
        sh_quote(&garden_root.display().to_string()),
    )
}

/// softfig's `hooks.PreToolUse` entry: every tool, the context gate.
pub fn claude_gate_entry(softfig_bin: &Path, garden_root: &Path) -> Value {
    json!({
        "matcher": "*",
        "hooks": [{
            "type": "command",
            "command": claude_gate_command(softfig_bin, garden_root),
            "timeout": CLAUDE_HOOK_TIMEOUT_SECS,
        }]
    })
}

/// Every hook entry softfig wants in Claude Code's settings under `sw`, as
/// `(event, entry)`: the depth hook when it injects anything or the session
/// has a token budget (it carries the budget notices), and the gate under a
/// token budget.
pub fn claude_hook_entries(
    softfig_bin: &Path,
    garden_root: &Path,
    sw: &Switches,
) -> Vec<(&'static str, Value)> {
    let budget = sw.enabled && sw.context_budget == ContextBudget::Tokens;
    let mut out = Vec::new();
    if budget {
        out.push(("PreToolUse", claude_gate_entry(softfig_bin, garden_root)));
    }
    if claude_hook_wanted(sw) || budget {
        out.push(("PostToolUse", claude_hook_entry(softfig_bin, garden_root)));
    }
    out
}

/// Where softfig's hook stands in a Claude Code settings document.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HookState {
    /// No softfig entry.
    Missing,
    /// Exactly one softfig entry, equal to the fresh render.
    Current,
    /// softfig entries that differ from the fresh render, or more than one.
    Stale,
}

fn is_softfig_entry(entry: &Value) -> bool {
    entry["hooks"].as_array().is_some_and(|hs| {
        hs.iter().any(|h| {
            h["command"]
                .as_str()
                .is_some_and(|c| c.contains(CLAUDE_HOOK_MARKER) || c.contains(CLAUDE_GATE_MARKER))
        })
    })
}

/// Compare `settings` against `wanted` (from [`claude_hook_entries`]):
/// `Missing` when softfig has no entry under any event, `Current` when every
/// event holds exactly its wanted entry, else `Stale`.
pub fn claude_hook_state(settings: &Value, wanted: &[(&str, Value)]) -> HookState {
    let mut any = false;
    let mut current = true;
    for event in CLAUDE_HOOK_EVENTS {
        let ours: Vec<&Value> = settings["hooks"][event]
            .as_array()
            .map(|a| a.iter().filter(|e| is_softfig_entry(e)).collect())
            .unwrap_or_default();
        any |= !ours.is_empty();
        let want: Vec<&Value> = wanted
            .iter()
            .filter(|(e, _)| *e == event)
            .map(|(_, v)| v)
            .collect();
        current &= ours == want;
    }
    match (any, current) {
        (false, _) => HookState::Missing,
        (true, true) => HookState::Current,
        (true, false) => HookState::Stale,
    }
}

/// Put `wanted` into `settings`: drop every older softfig entry under each
/// event, append the wanted ones, and leave every other key and hook alone.
/// `Err` when the document's shape can't hold a hook (`settings`, `hooks` or
/// an event of the wrong type), rather than overwrite what the human wrote;
/// nothing is changed then.
pub fn apply_claude_hook(settings: &mut Value, wanted: &[(&str, Value)]) -> Result<(), String> {
    let mut next = if settings.is_null() {
        json!({})
    } else {
        settings.clone()
    };
    let root = next
        .as_object_mut()
        .ok_or("the settings file is not a JSON object")?;
    let hooks = root
        .entry("hooks")
        .or_insert_with(|| json!({}))
        .as_object_mut()
        .ok_or("`hooks` is not an object")?;
    for event in CLAUDE_HOOK_EVENTS {
        let want: Vec<&Value> = wanted
            .iter()
            .filter(|(e, _)| *e == event)
            .map(|(_, v)| v)
            .collect();
        if want.is_empty() && !hooks.contains_key(event) {
            continue;
        }
        let list = hooks
            .entry(event)
            .or_insert_with(|| json!([]))
            .as_array_mut()
            .ok_or(format!("`hooks.{event}` is not an array"))?;
        list.retain(|e| !is_softfig_entry(e));
        list.extend(want.into_iter().cloned());
    }
    *settings = next;
    Ok(())
}

/// Whether the switches give Claude Code anything to inject, so the scaffold
/// installs the hook (and removes it when they don't).
pub fn claude_hook_wanted(sw: &Switches) -> bool {
    use crate::depth::Detail;
    sw.enabled
        && sw.detail != Detail::Off
        && (sw.inject_router || sw.inject_rules || sw.inject_context)
}

/// Drop every softfig entry from `settings`' hooks under every event softfig
/// uses, leaving everything else alone. Returns whether anything was removed.
/// An emptied event array is kept: it may be the human's.
pub fn remove_claude_hook(settings: &mut Value) -> bool {
    let mut removed = false;
    for event in CLAUDE_HOOK_EVENTS {
        if let Some(list) = settings
            .get_mut("hooks")
            .and_then(|h| h.get_mut(event))
            .and_then(Value::as_array_mut)
        {
            let before = list.len();
            list.retain(|e| !is_softfig_entry(e));
            removed |= list.len() != before;
        }
    }
    removed
}

// ---- garden-side files (written by keeperd's `agents_scaffold` op) ----------

/// The garden-root opencode project config's path.
pub const GARDEN_OPENCODE_JSON: &str = "opencode.json";

/// The claude-memory rules' read half, embedded so every install and upgrade
/// rewrites the garden copy from the binary (spec-depth §8c), not only the
/// first `growlight init`.
pub const MEMORY_READ_MD: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../templates/growlight/memory-read.md"
));

/// The write half, injected only where memory is writable.
pub const MEMORY_WRITE_MD: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../templates/growlight/memory-write.md"
));

/// Every garden file the scaffold owns, garden-relative, with its fresh
/// render. `opencode` is the switches resolved for harness opencode with no
/// model: the garden config is the project config of every model's session.
/// `guard_current` is the rendering device's [`plugin_installed_current`].
pub fn garden_files(opencode: &Switches, guard_current: bool) -> Vec<(&'static str, String)> {
    vec![
        (
            GARDEN_OPENCODE_JSON,
            garden_opencode_json(opencode, guard_current),
        ),
        (
            crate::opencode::MEMORY_READ_RULES,
            MEMORY_READ_MD.to_string(),
        ),
        (
            crate::opencode::MEMORY_WRITE_RULES,
            MEMORY_WRITE_MD.to_string(),
        ),
    ]
}

/// Whether canonical garden-relative `rel` is, or is inside, a file a coding
/// harness reads as configuration that can start code or grant permissions
/// (spec-depth §8a). keeperd refuses every verb's write, rename and removal
/// there, for every caller; only the scaffold's own op writes them.
///
/// Matched at any depth, because both harnesses look for project config in
/// the directory a session starts in, and a session can start in any garden
/// folder:
///
/// - `opencode.json`, `opencode.jsonc`, `.opencode/`: opencode project config
///   and its plugins dir.
/// - `.claude/`, `.mcp.json`: Claude Code project settings (hooks run
///   commands) and project MCP servers.
///
/// A component is compared case-insensitively and with its trailing dots
/// ignored, because the garden syncs to filesystems that fold both: on APFS
/// `OpenCode.json` *is* `opencode.json`, and `opencode.json.` opens it too, so
/// a case-sensitive match would let one device's write bypass the refusal for
/// every other (review 064 D30).
pub fn is_agent_config_rel(rel: &str) -> bool {
    let mut parts = rel.split('/').filter(|p| !p.is_empty()).peekable();
    while let Some(part) = parts.next() {
        // What this filesystem folds away: `x.` is `x` on APFS and Windows.
        let name = part.trim_end_matches('.');
        if name.is_empty() {
            continue;
        }
        if name.eq_ignore_ascii_case(".opencode") || name.eq_ignore_ascii_case(".claude") {
            return true;
        }
        if parts.peek().is_none()
            && (name.eq_ignore_ascii_case("opencode.json")
                || name.eq_ignore_ascii_case("opencode.jsonc")
                || name.eq_ignore_ascii_case(".mcp.json"))
        {
            return true;
        }
    }
    false
}

// ---- harness version pins (spec-depth §8) ----------------------------------

/// The opencode versions the plugin and config shapes were probed on
/// (spec-depth §13: 2.4.1 and 2.5.0 on the tablet, 2.3.0 on the laptop,
/// 2.6.7 on sillyguy76), as `[min, max)`. The 1.x plugin API is gone in 2.x; a
/// version outside the range is refused rather than half-guarded.
pub const OPENCODE_SUPPORTED: ((u64, u64, u64), (u64, u64, u64)) = ((2, 3, 0), (2, 7, 0));

/// `major.minor.patch` out of `opencode --version` output (`opencode v2.4.1`,
/// `2.3.0`, `v2.4.1-beta.2`). `None` when there is no such triple.
pub fn parse_version(text: &str) -> Option<(u64, u64, u64)> {
    text.split(|c: char| c.is_whitespace())
        .map(|w| w.trim_start_matches('v'))
        .find_map(|w| {
            let core = w.split(['-', '+']).next()?;
            let mut it = core.split('.').map(|n| n.parse::<u64>().ok());
            let v = (it.next()??, it.next()??, it.next()??);
            it.next().is_none().then_some(v)
        })
}

/// Whether `v` falls inside [`OPENCODE_SUPPORTED`].
pub fn opencode_supported(v: (u64, u64, u64)) -> bool {
    let (min, max) = OPENCODE_SUPPORTED;
    v >= min && v < max
}

/// A rendered file's digest, as `--check` records and compares it.
pub fn digest(text: &str) -> String {
    blake3::hash(text.as_bytes()).to_hex().to_string()
}

/// POSIX single-quote `s` for a shell command line.
fn sh_quote(s: &str) -> String {
    if !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"/._-+=:,@%".contains(&b))
    {
        return s.to_string();
    }
    format!("'{}'", s.replace('\'', r"'\''"))
}

/// Pretty JSON with a trailing newline, the shape every softfig config takes.
pub fn pretty(v: &Value) -> String {
    format!("{}\n", serde_json::to_string_pretty(v).unwrap())
}

// ---- launch-time guard verification (review 064 D3) -------------------------

/// opencode's global config dir (`$XDG_CONFIG_HOME/opencode`, else
/// `~/.config/opencode`), where the scaffold installs the plugin. `None` without
/// a `$HOME` to derive `~/.config` from.
pub fn opencode_config_dir() -> Option<PathBuf> {
    let home = std::env::var_os("HOME").map(PathBuf::from)?;
    let config = std::env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .unwrap_or_else(|| home.join(".config"));
    Some(config.join("opencode"))
}

/// Whether this device has an opencode the scaffold would have installed the
/// plugin for: `opencode` on `PATH` and its version inside [`OPENCODE_SUPPORTED`].
/// Mirrors `cmd_agents::opencode_lines`, so the launch check and the scaffold
/// agree on when a missing plugin is drift (tampered) rather than "opencode isn't
/// installed here" (nothing to guard).
pub fn opencode_plugin_expected() -> bool {
    let version = std::process::Command::new("opencode")
        .arg("--version")
        .stdin(std::process::Stdio::null())
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string());
    version
        .as_deref()
        .and_then(parse_version)
        .is_some_and(opencode_supported)
}

/// The installed guard's drifted paths (review 064 D3): the opencode plugin in
/// `$XDG_CONFIG_HOME/opencode/plugins/` and the garden-root `opencode.json`,
/// each byte-compared against a fresh render. Empty when both are current, so a
/// launch path can refuse on non-empty (spec-depth §8a: a tampered or absent
/// guard is answered by deleting the plugin, not by the next spawn).
///
/// No daemon, no writes — it reads the two installed files and compares them to
/// [`opencode_plugin`] / [`garden_opencode_json`], which is exactly what
/// `softfig agents scaffold` wrote.
pub fn guard_check(garden_root: &Path, softfig_bin: &Path, switches: &Switches) -> Vec<PathBuf> {
    let dir = opencode_config_dir().unwrap_or_default();
    let expect_plugin = !dir.as_os_str().is_empty() && opencode_plugin_expected();
    guard_check_at(&dir, garden_root, softfig_bin, switches, expect_plugin)
}

/// [`guard_check`] with the opencode config dir and the plugin expectation given
/// explicitly, so a test (and growlightd, which knows its own device) can point
/// the comparison at a tempdir rather than the process env. `expect_plugin = true`
/// means a missing or differing plugin is drift; `false` skips the plugin (a
/// claude-only device has none and must still launch).
///
/// The garden `opencode.json` must be a render (anything else is tamper). Where
/// a plugin is expected, it is judged by [`garden_json_acceptable`] against
/// whether that plugin is current (review 064 D10): compaction off is drift when
/// no current plugin enforces the stop, while compaction left on — what a sibling
/// device without a plugin writes into the synced garden — always passes. Where
/// no plugin is expected (no supported opencode here, so nothing on this device
/// reads the key), either render passes.
pub fn guard_check_at(
    opencode_dir: &Path,
    garden_root: &Path,
    softfig_bin: &Path,
    switches: &Switches,
    expect_plugin: bool,
) -> Vec<PathBuf> {
    let mut drifted = Vec::new();
    let guard_current = plugin_installed_current(opencode_dir, garden_root, softfig_bin);
    if expect_plugin && !guard_current {
        drifted.push(opencode_dir.join("plugins").join(OPENCODE_PLUGIN_FILE));
    }
    let may_stop = guard_current || !expect_plugin;
    let garden_json = garden_root.join(GARDEN_OPENCODE_JSON);
    if !fs::read(&garden_json).is_ok_and(|b| garden_json_acceptable(&b, switches, may_stop)) {
        drifted.push(garden_json);
    }
    drifted
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::depth::{DepthConfig, Harness};

    fn oc() -> Switches {
        Switches::defaults_for(Harness::Opencode)
    }

    #[test]
    fn the_mcp_block_under_the_defaults_is_the_one_both_builders_emitted_before() {
        assert_eq!(
            softfig_mcp_server(Path::new("/b/softfig-mcp"), None, &oc()),
            json!({"type": "local", "command": ["/b/softfig-mcp"], "environment": {"SOFTFIG_AGENT": "1"}})
        );
        assert_eq!(
            softfig_mcp_server(Path::new("/b/softfig-mcp"), Some("a"), &oc()),
            json!({"type": "local", "command": ["/b/softfig-mcp"], "environment": {"SOFTFIG_AGENT": "1", "SOFTFIG_MEMBER": "a"}})
        );
        let mut sw = oc();
        sw.codemode = false;
        assert_eq!(
            softfig_mcp_server(Path::new("/b/m"), None, &sw)["codemode"],
            json!(false)
        );
    }

    #[test]
    fn compaction_is_off_only_under_a_token_budget() {
        assert_eq!(
            compaction(&oc(), true),
            Some(json!({"auto": false, "background": false}))
        );
        let mut pct = Switches::defaults_for(Harness::Claude);
        pct.context_budget = ContextBudget::Percent;
        assert_eq!(compaction(&pct, true), None);
        let mut sw = oc();
        sw.enabled = false;
        assert_eq!(compaction(&sw, true), None, "the master switch");
        assert_eq!(compaction(&oc(), false), None, "no plugin, no stop");
    }

    #[test]
    fn guard_rules_deny_the_legacy_verbs_then_the_secret_reads() {
        let lines: Vec<String> = guard_rules(&oc())
            .iter()
            .map(|r| format!("{} {} {:?}", r.action, r.resource, r.effect))
            .collect();
        assert_eq!(
            lines,
            vec![
                "softfig-mcp_add_backlog_item * Deny",
                "softfig-mcp_add_slice * Deny",
                "softfig-mcp_reorder_backlog_item * Deny",
                "softfig-mcp_set_item_status * Deny",
                "read */.ssh/* Deny",
                "read */.gnupg/* Deny",
                "read */.credentials.json Deny",
                "read */opencode/auth.json Deny",
                "read */.softfig/* Deny",
                "read */softfig/peers/* Deny",
                "read */secrets.toml Deny",
            ]
        );
        let mut sw = oc();
        sw.hide_legacy_verbs = false;
        assert!(guard_rules(&sw).iter().all(|r| r.action == "read"));
        sw.secret_guard = false;
        assert!(guard_rules(&sw).is_empty());
        let mut off = oc();
        off.enabled = false;
        assert!(guard_rules(&off).is_empty());
    }

    #[test]
    fn the_garden_config_carries_inert_keys_only() {
        let v: Value = serde_json::from_str(&garden_opencode_json(&oc(), true)).unwrap();
        assert_eq!(
            v,
            json!({"$schema": OPENCODE_SCHEMA, "compaction": {"auto": false, "background": false}})
        );
        let cfg = DepthConfig::parse("[depth.harness.opencode]\ncodemode = false\n").unwrap();
        let sw = cfg.resolve(Harness::Opencode, None).switches;
        let v: Value = serde_json::from_str(&garden_opencode_json(&sw, true)).unwrap();
        assert_eq!(
            v["mcp"],
            json!({"servers": {"softfig-mcp": {"codemode": false}}})
        );
        // Nothing that starts code or grants anything, whatever the switches.
        for key in [
            "plugins",
            "plugin",
            "permissions",
            "permission",
            "agents",
            "model",
        ] {
            assert!(v.get(key).is_none(), "{key}: {v}");
        }
        assert!(v["mcp"]["servers"]["softfig-mcp"].get("command").is_none());
        let mut off = sw.clone();
        off.enabled = false;
        assert_eq!(
            serde_json::from_str::<Value>(&garden_opencode_json(&off, true)).unwrap(),
            json!({"$schema": OPENCODE_SCHEMA})
        );
    }

    #[test]
    fn the_plugin_renders_both_paths_as_json_literals_and_nothing_else_moves() {
        let a = opencode_plugin(Path::new("/g"), Path::new("/usr/bin/softfig"));
        assert!(a.contains("const GARDEN_ROOT = \"/g\";"), "{a}");
        assert!(
            a.contains("const SOFTFIG_BIN = \"/usr/bin/softfig\";"),
            "{a}"
        );
        assert!(!a.contains("@@"), "{a}");
        // A quote in a path can't escape its literal.
        let b = opencode_plugin(Path::new("/g\"; evil(); \""), Path::new("/b"));
        assert!(
            b.contains(r#"const GARDEN_ROOT = "/g\"; evil(); \"";"#),
            "{b}"
        );
        assert_eq!(
            a,
            opencode_plugin(Path::new("/g"), Path::new("/usr/bin/softfig"))
        );
        assert_eq!(digest(&a).len(), 64);
        // The fallback policy is the compiled defaults, embedded as one JSON value.
        let line = a
            .lines()
            .find(|l| l.starts_with("const DEFAULT_POLICY = "))
            .unwrap();
        let v: Value = serde_json::from_str(
            line.trim_start_matches("const DEFAULT_POLICY = ")
                .trim_end_matches(';'),
        )
        .unwrap();
        assert_eq!(v, opencode_policy(&oc()));
        assert!(a.contains(r#"const SESSION_KIND_ENV = "SOFTFIG_SESSION_KIND";"#));
        assert!(a.contains(r#"const ROLL_PROMPT_ENV = "SOFTFIG_ROLL_PROMPT";"#));
        // The plugin checks `ctx.app.version` against the range the plugin and
        // config shapes were probed on (review 064 D19).
        let ((a0, a1, a2), (b0, b1, b2)) = OPENCODE_SUPPORTED;
        assert!(
            a.contains(&format!(
                "const OPENCODE_SUPPORTED = [[{a0},{a1},{a2}],[{b0},{b1},{b2}]];"
            )),
            "{a}"
        );
    }

    #[test]
    fn the_policy_carries_the_stop_the_switches_and_the_verb_sets() {
        let v = opencode_policy(&oc());
        assert_eq!(v["stop"], 100_000);
        assert_eq!(v["warn"], 90_000);
        assert_eq!(v["window"], Value::Null);
        for k in [
            "inject",
            "write_guard",
            "secret_guard",
            "repeat_nudge",
            "auto_roll",
        ] {
            assert_eq!(v[k], true, "{k}");
        }
        assert_eq!(v["handoff_verbs"].as_array().unwrap().len(), 5);
        assert_eq!(v["roll_verbs"], json!(ROLL_VERBS));
        assert!(
            v["write_tools"]
                .as_array()
                .unwrap()
                .contains(&json!("patch"))
        );
        assert_eq!(
            v["secret_read_patterns"],
            json!(SECRET_READ_PATTERNS),
            "the policy carries the secret read patterns the plugin routes to the guard on (D2)"
        );

        let mut sw = oc();
        sw.window = Some(65_536);
        assert_eq!(opencode_policy(&sw)["stop"], 49_536);
        assert_eq!(opencode_policy(&sw)["warn"], 39_536);

        // The master switch turns every gate off, and the percentage budget has no stop.
        let mut off = oc();
        off.enabled = false;
        let v = opencode_policy(&off);
        for k in [
            "inject",
            "write_guard",
            "secret_guard",
            "repeat_nudge",
            "auto_roll",
        ] {
            assert_eq!(v[k], false, "{k}");
        }
        assert_eq!(v["stop"], Value::Null);
        let v = opencode_policy(&Switches::defaults_for(Harness::Claude));
        assert_eq!(
            (v["stop"].clone(), v["auto_roll"].clone()),
            (json!(100_000), json!(false))
        );
        // Under 200k there is no early roll point; the messages cover every kind.
        let v = opencode_policy(&oc());
        assert_eq!(
            (v["roll"].clone(), v["notify_percent"].clone()),
            (Value::Null, json!(5))
        );
        for k in ["plain", "semi", "fleet"] {
            for m in ["progress", "roll", "warn", "stop"] {
                assert!(
                    v["messages"][k][m].as_str().is_some_and(|t| !t.is_empty()),
                    "{k} {m}"
                );
            }
        }
        let mut big = oc();
        big.stop_tokens = 400_000;
        assert_eq!(opencode_policy(&big)["roll"], 200_000);
        // Every roll verb may be called past the stop.
        for r in ROLL_VERBS {
            assert!(HANDOFF_VERBS.contains(&r), "{r}");
        }
    }

    /// The plugin's pure logic is JavaScript, so its unit tests are too
    /// (`templates/agents/opencode/softfig-depth.test.mjs`, node's built-in
    /// runner). This renders the plugin exactly as the scaffold does and runs
    /// them against it. A second render points the plugin at a `softfig` that
    /// exits 0 and prints nothing, so the suite can prove review 064 D7's
    /// fail-closed write guard through a real child process. Without `node` on
    /// PATH the test says so and passes: the Rust side of the contract is
    /// covered above either way.
    #[test]
    fn the_plugin_logic_passes_its_node_tests() {
        let Ok(node) = which_node() else {
            eprintln!("node not on PATH: skipping the plugin's JS unit tests");
            return;
        };
        let dir = tempfile::tempdir().unwrap();
        let plugin = dir.path().join("softfig-depth.mjs");
        std::fs::write(
            &plugin,
            opencode_plugin(Path::new("/g"), Path::new("/nonexistent/softfig")),
        )
        .unwrap();

        // A guard binary that exits 0 with empty output (review 064 D7): the
        // plugin must refuse the write, not read the silence as permission.
        let silent_bin = dir.path().join("softfig-silent");
        std::fs::write(&silent_bin, "#!/bin/sh\nexit 0\n").unwrap();
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&silent_bin, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let silent_plugin = dir.path().join("softfig-depth-silent.mjs");
        std::fs::write(
            &silent_plugin,
            opencode_plugin(Path::new("/g"), &silent_bin),
        )
        .unwrap();

        let tests = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../templates/agents/opencode/softfig-depth.test.mjs");
        let out = std::process::Command::new(node)
            .arg("--test")
            .arg(&tests)
            .env("SOFTFIG_DEPTH_PLUGIN", &plugin)
            .env("SOFTFIG_DEPTH_PLUGIN_EMPTY_GUARD", &silent_plugin)
            // The plugin's readAuth() looks under XDG_DATA_HOME; point it at
            // nothing so the test never opens the real home.
            .env("XDG_DATA_HOME", dir.path().join("data"))
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "node --test failed:\n{}\n{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        // The spawned-guard case must have run, not taken its "no second
        // render" skip branch.
        assert!(
            !String::from_utf8_lossy(&out.stderr).contains("EMPTY_GUARD unset"),
            "the spawned-guard case was skipped:\n{}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    fn which_node() -> Result<std::path::PathBuf, ()> {
        std::env::var_os("PATH")
            .and_then(|paths| {
                std::env::split_paths(&paths)
                    .map(|d| d.join("node"))
                    .find(|p| p.is_file())
            })
            .ok_or(())
    }

    #[test]
    fn opencode_loads_routers_on_read_from_2_4() {
        assert!(opencode_reads_routers("2.4.1"));
        assert!(opencode_reads_routers("opencode v2.4.0"));
        assert!(!opencode_reads_routers("2.3.0"));
        assert!(!opencode_reads_routers("dev"));
        assert!(opencode_reads_routers("opencode v2.6.7"));
    }

    #[test]
    fn the_hook_command_quotes_only_what_needs_it() {
        assert_eq!(
            claude_hook_command(
                Path::new("/usr/bin/softfig"),
                Path::new("/home/u/soft-fig_garden")
            ),
            "/usr/bin/softfig depth hook --harness claude --format claude --garden-root /home/u/soft-fig_garden"
        );
        assert_eq!(
            claude_hook_command(Path::new("/opt/my bin/softfig"), Path::new("/g/it's")),
            r"'/opt/my bin/softfig' depth hook --harness claude --format claude --garden-root '/g/it'\''s'"
        );
        assert!(claude_hook_command(Path::new("/b"), Path::new("/g")).contains(CLAUDE_HOOK_MARKER));
    }

    #[test]
    fn applying_the_hook_replaces_ours_and_keeps_everything_else() {
        let claude = Switches::defaults_for(Harness::Claude);
        let want = claude_hook_entries(Path::new("/b/softfig"), Path::new("/g"), &claude);
        assert_eq!(
            want.iter().map(|(e, _)| *e).collect::<Vec<_>>(),
            ["PreToolUse", "PostToolUse"],
            "a token budget brings the gate"
        );
        let theirs =
            json!({"matcher": "Bash", "hooks": [{"type": "command", "command": "echo hi"}]});
        let mut s =
            json!({"model": "opus", "hooks": {"PostToolUse": [theirs.clone()], "Stop": []}});
        assert_eq!(claude_hook_state(&s, &want), HookState::Missing);
        apply_claude_hook(&mut s, &want).unwrap();
        assert_eq!(claude_hook_state(&s, &want), HookState::Current);
        let again = s.clone();
        apply_claude_hook(&mut s, &want).unwrap();
        assert_eq!(s, again, "idempotent");
        assert_eq!(s["model"], "opus");
        assert_eq!(s["hooks"]["Stop"], json!([]));
        assert_eq!(s["hooks"]["PostToolUse"][0], theirs);
        assert!(
            s["hooks"]["PreToolUse"][0]["hooks"][0]["command"]
                .as_str()
                .unwrap()
                .contains(CLAUDE_GATE_MARKER)
        );

        // Entries rendered for another binary are stale and replaced.
        let moved = claude_hook_entries(Path::new("/new/softfig"), Path::new("/g"), &claude);
        assert_eq!(claude_hook_state(&s, &moved), HookState::Stale);
        apply_claude_hook(&mut s, &moved).unwrap();
        assert_eq!(s["hooks"]["PostToolUse"].as_array().unwrap().len(), 2);
        assert_eq!(s["hooks"]["PreToolUse"].as_array().unwrap().len(), 1);
        assert_eq!(claude_hook_state(&s, &moved), HookState::Current);

        // Two of ours is stale too, and so is a gate left over after the
        // budget went back to percent.
        let post = claude_hook_entry(Path::new("/b/softfig"), Path::new("/g"));
        let mut dup = json!({"hooks": {"PostToolUse": [post.clone(), post.clone()]}});
        assert_eq!(claude_hook_state(&dup, &want), HookState::Stale);
        apply_claude_hook(&mut dup, &want).unwrap();
        assert_eq!(claude_hook_state(&dup, &want), HookState::Current);
        let mut pct = claude.clone();
        pct.context_budget = ContextBudget::Percent;
        let only_post = claude_hook_entries(Path::new("/b/softfig"), Path::new("/g"), &pct);
        assert_eq!(only_post.len(), 1);
        assert_eq!(claude_hook_state(&dup, &only_post), HookState::Stale);
        apply_claude_hook(&mut dup, &only_post).unwrap();
        assert_eq!(dup["hooks"]["PreToolUse"], json!([]));

        let mut empty = Value::Null;
        apply_claude_hook(&mut empty, &want).unwrap();
        assert_eq!(claude_hook_state(&empty, &want), HookState::Current);
    }

    #[test]
    fn removing_the_hook_takes_only_ours() {
        let entry = claude_hook_entry(Path::new("/b/softfig"), Path::new("/g"));
        let theirs =
            json!({"matcher": "Bash", "hooks": [{"type": "command", "command": "echo hi"}]});
        let gate = claude_gate_entry(Path::new("/b/softfig"), Path::new("/g"));
        let mut s =
            json!({"hooks": {"PostToolUse": [theirs.clone(), entry], "PreToolUse": [gate]}});
        assert!(remove_claude_hook(&mut s));
        assert_eq!(
            s,
            json!({"hooks": {"PostToolUse": [theirs], "PreToolUse": []}})
        );
        assert!(!remove_claude_hook(&mut s), "nothing left of ours");
        for mut bare in [
            json!({}),
            Value::Null,
            json!({"hooks": {"PostToolUse": {}}}),
        ] {
            assert!(!remove_claude_hook(&mut bare));
        }
    }

    #[test]
    fn the_claude_hook_is_wanted_only_when_something_would_be_injected() {
        let claude = Switches::defaults_for(Harness::Claude);
        assert!(claude_hook_wanted(&claude));
        let mut sw = claude.clone();
        sw.enabled = false;
        assert!(!claude_hook_wanted(&sw));
        let mut sw = claude.clone();
        sw.detail = crate::depth::Detail::Off;
        assert!(!claude_hook_wanted(&sw));
        let mut sw = claude;
        (sw.inject_router, sw.inject_rules, sw.inject_context) = (false, false, false);
        assert!(!claude_hook_wanted(&sw));
    }

    #[test]
    fn the_garden_files_are_the_config_and_both_memory_halves() {
        let files = garden_files(&oc(), true);
        let paths: Vec<&str> = files.iter().map(|(p, _)| *p).collect();
        assert_eq!(
            paths,
            [
                "opencode.json",
                "growlight/memory-read.md",
                "growlight/memory-write.md"
            ]
        );
        assert_eq!(files[0].1, garden_opencode_json(&oc(), true));
        assert_eq!(
            garden_files(&oc(), false)[0].1,
            garden_opencode_json(&oc(), false)
        );
        assert!(!files[1].1.is_empty() && !files[2].1.is_empty());
        for (p, _) in &files[1..] {
            assert!(!is_agent_config_rel(p), "{p} is ordinary garden prose");
        }
        assert!(is_agent_config_rel(files[0].0));
    }

    #[test]
    fn agent_config_paths_match_at_any_depth_and_nothing_else() {
        for yes in [
            "opencode.json",
            "opencode.jsonc",
            ".opencode",
            ".opencode/plugins/x.ts",
            "projects/a/opencode.json",
            "projects/a/.opencode/agents/b.md",
            ".claude",
            ".claude/settings.json",
            "inbox/.claude/settings.local.json",
            ".mcp.json",
            "notes/.mcp.json",
            // Case and trailing-dot spellings: APFS and Windows fold both, so
            // `OpenCode.json` *is* `opencode.json` there (review 064 D30).
            "OpenCode.json",
            "OPENCODE.JSON",
            ".Opencode/plugins/x.ts",
            ".CLAUDE/settings.json",
            "projects/a/Opencode.jsonc",
            ".MCP.json",
            "opencode.json.",
            "opencode.jsonc.",
            ".opencode./plugins/x.ts",
            ".claude.",
            ".mcp.json.",
            "projects/a/.claude./settings.json",
        ] {
            assert!(is_agent_config_rel(yes), "{yes}");
        }
        for no in [
            "",
            "AGENTS.md",
            "opencode.json.md",
            "opencode.json/notes.md",
            "projects/opencode/CLAUDE.md",
            "notes/claude.md",
            "growlight/memory-read.md",
            "x.mcp.json",
            // Only the trailing dots a filesystem folds are stripped; a name
            // that still differs is not config.
            "notes.",
            "opencode.jsonc.md",
            ".opencodex/plugins/x.ts",
            "opencode.json.bak",
        ] {
            assert!(!is_agent_config_rel(no), "{no}");
        }
    }

    #[test]
    fn versions_parse_and_the_pin_is_half_open() {
        assert_eq!(parse_version("opencode v2.4.1\n"), Some((2, 4, 1)));
        assert_eq!(parse_version("2.3.0"), Some((2, 3, 0)));
        assert_eq!(parse_version("opencode v2.5.0-beta.2"), Some((2, 5, 0)));
        assert_eq!(parse_version("opencode"), None);
        assert_eq!(parse_version("v2.4"), None);
        assert_eq!(parse_version("1.2.3.4"), None);
        assert!(opencode_supported((2, 3, 0)));
        assert!(opencode_supported((2, 4, 99)));
        assert!(!opencode_supported((2, 2, 9)));
        assert!(opencode_supported((2, 5, 0)));
        assert!(opencode_supported((2, 6, 0)));
        assert!(opencode_supported((2, 6, 7)));
        assert!(!opencode_supported((2, 7, 0)));
        assert!(!opencode_supported((1, 14, 0)));
    }

    #[test]
    fn a_settings_shape_that_cannot_hold_a_hook_is_refused_not_overwritten() {
        let want = claude_hook_entries(
            Path::new("/b"),
            Path::new("/g"),
            &Switches::defaults_for(Harness::Claude),
        );
        for bad in [
            json!([]),
            json!({"hooks": []}),
            json!({"hooks": {"PostToolUse": {}}}),
            json!({"hooks": {"PreToolUse": "x", "PostToolUse": []}}),
        ] {
            let mut s = bad.clone();
            assert!(apply_claude_hook(&mut s, &want).is_err(), "{bad}");
            assert_eq!(s, bad, "untouched");
        }
    }

    #[test]
    fn session_kinds_come_from_the_env_value() {
        assert_eq!(
            SessionKind::from_env_value(Some("fleet")),
            SessionKind::Fleet
        );
        assert_eq!(SessionKind::from_env_value(Some("semi")), SessionKind::Semi);
        assert_eq!(SessionKind::from_env_value(Some("x")), SessionKind::Plain);
        assert_eq!(SessionKind::from_env_value(None), SessionKind::Plain);
        assert!(SessionKind::Semi.is_loop() && !SessionKind::Plain.is_loop());
    }

    #[test]
    fn budget_messages_fill_and_differ_by_kind_and_harness() {
        let sw = oc();
        let semi = budget_templates(&sw, SessionKind::Semi);
        assert_eq!(
            fill(&semi.progress, &sw, 47_300),
            "Context 47300 / 100000 tokens: 47% of your stop used, 52700 left."
        );
        assert!(
            fill(&semi.stop, &sw, 101_000)
                .starts_with("CONTEXT STOP (101000 / 100000 tokens). Stop in place")
        );
        assert!(
            semi.stop
                .contains("`growlight_add_follow_up_session` with reason `context_limit`")
        );
        assert!(semi.stop.contains("softfig starts the next session"));
        assert!(semi.stop.contains("take the tokens you need"));
        assert!(
            budget_templates(&sw, SessionKind::Fleet)
                .stop
                .contains("growlightd starts the next session")
        );
        let plain = budget_templates(&sw, SessionKind::Plain);
        assert!(
            plain.stop.contains("Every tool is refused")
                && !plain.stop.contains("growlight_add_follow_up_session")
        );
        assert!(plain.stop.contains("softfig then opens a new session"));
        assert!(plain.roll.contains("first line is `HANDOFF`"));
        // Claude Code can't start a session: the human does.
        let claude = Switches::defaults_for(Harness::Claude);
        let cp = budget_templates(&claude, SessionKind::Plain);
        assert!(
            cp.stop.contains("The human then starts a new session")
                && !cp.roll.contains("HANDOFF`")
        );
        assert!(
            budget_templates(&claude, SessionKind::Semi)
                .stop
                .contains("the human starts the next session")
        );
        let mut big = oc();
        big.stop_tokens = 400_000;
        let t = budget_templates(&big, SessionKind::Semi);
        assert_eq!(
            fill(&t.roll, &big, 200_000),
            "You have reached your roll point (200000 tokens, half your stop). Hand off at the next natural break: `growlight_add_follow_up_session` with a NEXT ACTION precise enough to resume from. Go past it only if the current task needs the context; the hard stop is 400000."
        );
        assert!(
            fill(&t.warn, &big, 390_000)
                .starts_with("Past the warn mark (390000): finish the current atomic step")
        );
    }

    #[test]
    fn notices_come_every_5_percent_and_once_per_mark() {
        let mut sw = oc();
        sw.stop_tokens = 400_000;
        let mut m = BudgetMarks::default();
        let n = |m: &mut BudgetMarks, x| budget_notice(&sw, SessionKind::Semi, x, m);
        let first = n(&mut m, 10_500).unwrap();
        assert!(
            first.starts_with("Context 10500 / 400000 tokens: 2% of your stop used"),
            "{first}"
        );
        assert_eq!(n(&mut m, 12_000), None, "same 0% step");
        assert!(
            n(&mut m, 20_000)
                .unwrap()
                .contains(": 5% of your stop used")
        );
        assert_eq!(n(&mut m, 21_000), None);
        // One jump across several steps: one notice for the latest step.
        assert!(n(&mut m, 95_000).unwrap().contains(": 23% of"));
        let roll = n(&mut m, 200_100).unwrap();
        assert!(
            roll.contains(": 50% of") && roll.contains("roll point"),
            "{roll}"
        );
        assert_eq!(n(&mut m, 200_200), None, "the roll point is told once");
        let warn = n(&mut m, 390_000).unwrap();
        assert!(
            warn.contains("Past the warn mark") && !warn.contains("roll point"),
            "{warn}"
        );
        let stop = n(&mut m, 400_001).unwrap();
        assert!(
            stop.contains(": 100% of") && stop.contains("CONTEXT STOP"),
            "{stop}"
        );
        assert_eq!(n(&mut m, 401_000), None);

        // Straight past the stop: the stop message only.
        let mut m = BudgetMarks::default();
        let s = budget_notice(&sw, SessionKind::Plain, 450_000, &mut m).unwrap();
        assert!(
            s.contains("CONTEXT STOP") && !s.contains("warn mark") && !s.contains("roll point")
        );
        assert!(m.roll && m.warn && m.stop);

        // A mark between steps still brings the line: 82,304's warn is 72,304 (87 %).
        let mut small = oc();
        small.window = Some(98_304);
        let mut m = BudgetMarks {
            band: Some(85),
            ..Default::default()
        };
        let w = budget_notice(&small, SessionKind::Fleet, 72_400, &mut m).unwrap();
        assert!(
            w.contains(": 87% of") && w.contains("Past the warn mark (72304)"),
            "{w}"
        );

        // No notices when off, or under a percentage budget.
        let mut off = oc();
        off.notify_percent = 0;
        let mut m = BudgetMarks::default();
        assert_eq!(
            budget_notice(&off, SessionKind::Plain, 50_000, &mut m),
            None
        );
        let mut pct = oc();
        pct.context_budget = ContextBudget::Percent;
        assert_eq!(
            budget_notice(
                &pct,
                SessionKind::Plain,
                500_000,
                &mut BudgetMarks::default()
            ),
            None
        );
    }

    #[test]
    fn claude_keeps_only_the_handoff_verbs_past_the_stop_in_a_loop() {
        for v in HANDOFF_VERBS {
            let tool = format!("mcp__softfig-mcp__{v}");
            assert!(claude_allowed_at_stop(&tool, SessionKind::Semi));
            assert!(claude_allowed_at_stop(&tool, SessionKind::Fleet));
            assert!(!claude_allowed_at_stop(&tool, SessionKind::Plain));
        }
        for t in [
            "Read",
            "Bash",
            "mcp__softfig-mcp__add_note",
            "softfig-mcp_growlight_block",
        ] {
            assert!(!claude_allowed_at_stop(t, SessionKind::Semi), "{t}");
        }
    }

    #[test]
    fn the_guard_check_reports_a_missing_or_drifted_plugin_and_garden_file() {
        let tmp = tempfile::tempdir().unwrap();
        let opencode_dir = tmp.path().join("config/opencode");
        let garden = tmp.path().join("garden");
        fs::create_dir_all(&garden).unwrap();
        let bin = Path::new("/usr/bin/softfig");
        let sw = oc();

        // Nothing installed yet: the plugin and the garden file are both drift.
        let drifted = guard_check_at(&opencode_dir, &garden, bin, &sw, true);
        assert_eq!(drifted.len(), 2, "{drifted:?}");
        assert!(drifted.contains(&opencode_dir.join("plugins/softfig-depth.ts")));
        assert!(drifted.contains(&garden.join("opencode.json")));

        // Writing both fresh renders clears the check.
        fs::create_dir_all(opencode_dir.join("plugins")).unwrap();
        fs::write(
            opencode_dir.join("plugins/softfig-depth.ts"),
            opencode_plugin(&garden, bin),
        )
        .unwrap();
        fs::write(
            garden.join("opencode.json"),
            garden_opencode_json(&sw, true),
        )
        .unwrap();
        assert!(guard_check_at(&opencode_dir, &garden, bin, &sw, true).is_empty());

        // Removing the plugin (review 064 D3's tamper) reports it — and the
        // garden file now turns compaction off with no stop behind it (D10).
        fs::remove_file(opencode_dir.join("plugins/softfig-depth.ts")).unwrap();
        let drifted = guard_check_at(&opencode_dir, &garden, bin, &sw, true);
        assert_eq!(
            drifted,
            vec![
                opencode_dir.join("plugins/softfig-depth.ts"),
                garden.join("opencode.json")
            ]
        );

        // A claude-only device (no plugin expected) ignores the missing plugin,
        // and nothing there reads the compaction key, so either render passes.
        let drifted = guard_check_at(&opencode_dir, &garden, bin, &sw, false);
        assert!(drifted.is_empty(), "{drifted:?}");

        // A drifted garden file is reported on its own.
        fs::write(garden.join("opencode.json"), "{}\n").unwrap();
        let drifted = guard_check_at(&opencode_dir, &garden, bin, &sw, false);
        assert_eq!(drifted, vec![garden.join("opencode.json")]);
    }

    #[test]
    fn no_compaction_key_without_a_current_plugin() {
        // review 064 D10: compaction was turned off on the token budget alone, so
        // an unsupported or managed opencode (no plugin, no stop) ran to the
        // model window and died mid-step.
        let tmp = tempfile::tempdir().unwrap();
        let config_dir = tmp.path().join("config/opencode");
        let garden = tmp.path().join("garden");
        let bin = Path::new("/usr/bin/softfig");
        let sw = oc();

        // A bogus config dir, an empty one, and a missing plugin: not current.
        assert!(!plugin_installed_current(
            Path::new("/nonexistent/opencode"),
            &garden,
            bin
        ));
        assert!(!plugin_installed_current(Path::new(""), &garden, bin));
        assert!(!plugin_installed_current(&config_dir, &garden, bin));
        assert_eq!(compaction(&sw, false), None);
        let v: Value = serde_json::from_str(&garden_opencode_json(&sw, false)).unwrap();
        assert!(v.get("compaction").is_none(), "{v}");
        assert_eq!(v, json!({"$schema": OPENCODE_SCHEMA}));

        // A drifted plugin (another garden, another binary, a hand edit) is not.
        let plugin = config_dir.join("plugins").join(OPENCODE_PLUGIN_FILE);
        fs::create_dir_all(plugin.parent().unwrap()).unwrap();
        for stale in [
            opencode_plugin(Path::new("/elsewhere"), bin),
            opencode_plugin(&garden, Path::new("/tmp/softfig")),
            format!("{}// edited\n", opencode_plugin(&garden, bin)),
        ] {
            fs::write(&plugin, stale).unwrap();
            assert!(!plugin_installed_current(&config_dir, &garden, bin));
        }

        // The current render is, and then the key is rendered.
        fs::write(&plugin, opencode_plugin(&garden, bin)).unwrap();
        assert!(plugin_installed_current(&config_dir, &garden, bin));
        assert_eq!(
            compaction(&sw, true),
            Some(json!({"auto": false, "background": false}))
        );
        let v: Value = serde_json::from_str(&garden_opencode_json(&sw, true)).unwrap();
        assert_eq!(v["compaction"], json!({"auto": false, "background": false}));
    }

    #[test]
    fn the_garden_file_may_leave_compaction_on_but_never_off_without_a_stop() {
        // The garden file syncs, so a sibling device without a plugin renders it
        // with compaction on. That is always safe; compaction off is safe only
        // where a current plugin enforces the stop.
        let sw = oc();
        let on = garden_opencode_json(&sw, false);
        let off = garden_opencode_json(&sw, true);
        assert_ne!(on, off);
        assert!(garden_json_acceptable(on.as_bytes(), &sw, true));
        assert!(garden_json_acceptable(off.as_bytes(), &sw, true));
        assert!(garden_json_acceptable(on.as_bytes(), &sw, false));
        assert!(!garden_json_acceptable(off.as_bytes(), &sw, false));
        assert!(!garden_json_acceptable(b"{}\n", &sw, true));

        // And the launch check agrees: a guarded device launches under a
        // sibling's compaction-on render.
        let tmp = tempfile::tempdir().unwrap();
        let config_dir = tmp.path().join("config/opencode");
        let garden = tmp.path().join("garden");
        let bin = Path::new("/usr/bin/softfig");
        fs::create_dir_all(config_dir.join("plugins")).unwrap();
        fs::create_dir_all(&garden).unwrap();
        fs::write(
            config_dir.join("plugins").join(OPENCODE_PLUGIN_FILE),
            opencode_plugin(&garden, bin),
        )
        .unwrap();
        fs::write(garden.join(GARDEN_OPENCODE_JSON), &on).unwrap();
        assert!(guard_check_at(&config_dir, &garden, bin, &sw, true).is_empty());
    }
}
