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

use std::path::Path;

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
/// server running `mcp_bin`, with `SOFTFIG_MEMBER=<member>` for a fleet member
/// ([`crate::member`]), and `codemode: false` only when the switches list every
/// verb directly (Code Mode is opencode's default, so `true` emits nothing and
/// a config generated under the defaults is unchanged).
pub fn softfig_mcp_server(mcp_bin: &Path, member: Option<&str>, sw: &Switches) -> Value {
    let mut server = Map::new();
    server.insert("type".into(), json!("local"));
    server.insert("command".into(), json!([mcp_bin.display().to_string()]));
    if let Some(member) = member {
        server.insert("environment".into(), json!({ crate::MEMBER_ENV: member }));
    }
    if !sw.codemode {
        server.insert("codemode".into(), json!(false));
    }
    Value::Object(server)
}

/// The `compaction` key: automatic and background compaction off under a token
/// budget (spec-depth §7.1, §13: `auto: false` disables automatic compaction,
/// manual still works), so the session's own stop always comes first. `None`
/// under a percentage budget, which leaves opencode's default alone.
pub fn compaction(sw: &Switches) -> Option<Value> {
    (sw.enabled && sw.context_budget == ContextBudget::Tokens)
        .then(|| json!({ "auto": false, "background": false }))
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
pub fn garden_opencode_json(sw: &Switches) -> String {
    let mut v = Map::new();
    v.insert("$schema".into(), json!(OPENCODE_SCHEMA));
    if let Some(c) = compaction(sw) {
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

/// The installed plugin's file name in opencode's global `plugins/` dir.
pub const OPENCODE_PLUGIN_FILE: &str = "softfig-depth.ts";

const OPENCODE_PLUGIN_TEMPLATE: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../templates/agents/opencode/softfig-depth.ts"
));

/// The opencode plugin, rendered from the embedded template with the garden
/// root it scopes itself to and the `softfig` binary it calls. Both are
/// substituted as JSON string literals, so no path can break out of its quote.
pub fn opencode_plugin(garden_root: &Path, softfig_bin: &Path) -> String {
    let lit = |p: &Path| serde_json::to_string(&p.display().to_string()).unwrap();
    OPENCODE_PLUGIN_TEMPLATE
        .replace("@@GARDEN_ROOT@@", &lit(garden_root))
        .replace("@@SOFTFIG_BIN@@", &lit(softfig_bin))
}

/// What identifies softfig's own entry among a settings file's `PostToolUse`
/// hooks, whatever binary path or garden root it was rendered with.
pub const CLAUDE_HOOK_MARKER: &str = " depth hook --harness claude ";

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
                .is_some_and(|c| c.contains(CLAUDE_HOOK_MARKER))
        })
    })
}

/// Compare `settings` against `entry` (a [`claude_hook_entry`]).
pub fn claude_hook_state(settings: &Value, entry: &Value) -> HookState {
    let ours: Vec<&Value> = settings["hooks"]["PostToolUse"]
        .as_array()
        .map(|a| a.iter().filter(|e| is_softfig_entry(e)).collect())
        .unwrap_or_default();
    match ours.as_slice() {
        [] => HookState::Missing,
        [one] if *one == entry => HookState::Current,
        _ => HookState::Stale,
    }
}

/// Put `entry` into `settings`: drop every older softfig entry, append this
/// one, and leave every other key and hook alone. `Err` when the document's
/// shape can't hold a hook (`settings`, `hooks` or `PostToolUse` of the wrong
/// type), rather than overwrite what the human wrote.
pub fn apply_claude_hook(settings: &mut Value, entry: &Value) -> Result<(), String> {
    if settings.is_null() {
        *settings = json!({});
    }
    let root = settings
        .as_object_mut()
        .ok_or("the settings file is not a JSON object")?;
    let hooks = root
        .entry("hooks")
        .or_insert_with(|| json!({}))
        .as_object_mut()
        .ok_or("`hooks` is not an object")?;
    let post = hooks
        .entry("PostToolUse")
        .or_insert_with(|| json!([]))
        .as_array_mut()
        .ok_or("`hooks.PostToolUse` is not an array")?;
    post.retain(|e| !is_softfig_entry(e));
    post.push(entry.clone());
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

/// Drop every softfig entry from `settings`' `PostToolUse` hooks, leaving
/// everything else alone. Returns whether anything was removed. An empty
/// `PostToolUse` array is kept: it may be the human's.
pub fn remove_claude_hook(settings: &mut Value) -> bool {
    let Some(post) = settings
        .get_mut("hooks")
        .and_then(|h| h.get_mut("PostToolUse"))
        .and_then(Value::as_array_mut)
    else {
        return false;
    };
    let before = post.len();
    post.retain(|e| !is_softfig_entry(e));
    post.len() != before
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
pub fn garden_files(opencode: &Switches) -> Vec<(&'static str, String)> {
    vec![
        (GARDEN_OPENCODE_JSON, garden_opencode_json(opencode)),
        (crate::opencode::MEMORY_READ_RULES, MEMORY_READ_MD.to_string()),
        (crate::opencode::MEMORY_WRITE_RULES, MEMORY_WRITE_MD.to_string()),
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
pub fn is_agent_config_rel(rel: &str) -> bool {
    let mut parts = rel.split('/').filter(|p| !p.is_empty()).peekable();
    while let Some(part) = parts.next() {
        if part == ".opencode" || part == ".claude" {
            return true;
        }
        if parts.peek().is_none()
            && matches!(part, "opencode.json" | "opencode.jsonc" | ".mcp.json")
        {
            return true;
        }
    }
    false
}

// ---- harness version pins (spec-depth §8) ----------------------------------

/// The opencode versions the plugin and config shapes were probed on
/// (spec-depth §13: 2.4.1 on the tablet, 2.3.0 on the laptop), as
/// `[min, max)`. The 1.x plugin API is gone in 2.x; a version outside the
/// range is refused rather than half-guarded.
pub const OPENCODE_SUPPORTED: ((u64, u64, u64), (u64, u64, u64)) = ((2, 3, 0), (2, 5, 0));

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
        && s
            .bytes()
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
            json!({"type": "local", "command": ["/b/softfig-mcp"]})
        );
        assert_eq!(
            softfig_mcp_server(Path::new("/b/softfig-mcp"), Some("a"), &oc()),
            json!({"type": "local", "command": ["/b/softfig-mcp"], "environment": {"SOFTFIG_MEMBER": "a"}})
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
            compaction(&oc()),
            Some(json!({"auto": false, "background": false}))
        );
        assert_eq!(compaction(&Switches::defaults_for(Harness::Claude)), None);
        let mut sw = oc();
        sw.enabled = false;
        assert_eq!(compaction(&sw), None, "the master switch");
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
        let v: Value = serde_json::from_str(&garden_opencode_json(&oc())).unwrap();
        assert_eq!(
            v,
            json!({"$schema": OPENCODE_SCHEMA, "compaction": {"auto": false, "background": false}})
        );
        let cfg = DepthConfig::parse("[depth.harness.opencode]\ncodemode = false\n").unwrap();
        let sw = cfg.resolve(Harness::Opencode, None).switches;
        let v: Value = serde_json::from_str(&garden_opencode_json(&sw)).unwrap();
        assert_eq!(v["mcp"], json!({"servers": {"softfig-mcp": {"codemode": false}}}));
        // Nothing that starts code or grants anything, whatever the switches.
        for key in ["plugins", "plugin", "permissions", "permission", "agents", "model"] {
            assert!(v.get(key).is_none(), "{key}: {v}");
        }
        assert!(v["mcp"]["servers"]["softfig-mcp"].get("command").is_none());
        let mut off = sw.clone();
        off.enabled = false;
        assert_eq!(
            serde_json::from_str::<Value>(&garden_opencode_json(&off)).unwrap(),
            json!({"$schema": OPENCODE_SCHEMA})
        );
    }

    #[test]
    fn the_plugin_renders_both_paths_as_json_literals_and_nothing_else_moves() {
        let a = opencode_plugin(Path::new("/g"), Path::new("/usr/bin/softfig"));
        assert!(a.contains("const GARDEN_ROOT = \"/g\";"), "{a}");
        assert!(a.contains("const SOFTFIG_BIN = \"/usr/bin/softfig\";"), "{a}");
        assert!(!a.contains("@@"), "{a}");
        // A quote in a path can't escape its literal.
        let b = opencode_plugin(Path::new("/g\"; evil(); \""), Path::new("/b"));
        assert!(b.contains(r#"const GARDEN_ROOT = "/g\"; evil(); \"";"#), "{b}");
        assert_eq!(a, opencode_plugin(Path::new("/g"), Path::new("/usr/bin/softfig")));
        assert_eq!(digest(&a).len(), 64);
    }

    #[test]
    fn the_hook_command_quotes_only_what_needs_it() {
        assert_eq!(
            claude_hook_command(Path::new("/usr/bin/softfig"), Path::new("/home/u/soft-fig_garden")),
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
        let entry = claude_hook_entry(Path::new("/b/softfig"), Path::new("/g"));
        let theirs = json!({"matcher": "Bash", "hooks": [{"type": "command", "command": "echo hi"}]});
        let mut s = json!({"model": "opus", "hooks": {"PostToolUse": [theirs.clone()], "Stop": []}});
        assert_eq!(claude_hook_state(&s, &entry), HookState::Missing);
        apply_claude_hook(&mut s, &entry).unwrap();
        assert_eq!(claude_hook_state(&s, &entry), HookState::Current);
        let again = s.clone();
        apply_claude_hook(&mut s, &entry).unwrap();
        assert_eq!(s, again, "idempotent");
        assert_eq!(s["model"], "opus");
        assert_eq!(s["hooks"]["Stop"], json!([]));
        assert_eq!(s["hooks"]["PostToolUse"][0], theirs);

        // A softfig entry rendered for another binary is stale and replaced.
        let moved = claude_hook_entry(Path::new("/new/softfig"), Path::new("/g"));
        assert_eq!(claude_hook_state(&s, &moved), HookState::Stale);
        apply_claude_hook(&mut s, &moved).unwrap();
        assert_eq!(s["hooks"]["PostToolUse"].as_array().unwrap().len(), 2);
        assert_eq!(claude_hook_state(&s, &moved), HookState::Current);

        // Two of ours is stale too.
        let mut dup = json!({"hooks": {"PostToolUse": [entry.clone(), entry.clone()]}});
        assert_eq!(claude_hook_state(&dup, &entry), HookState::Stale);
        apply_claude_hook(&mut dup, &entry).unwrap();
        assert_eq!(claude_hook_state(&dup, &entry), HookState::Current);

        let mut empty = Value::Null;
        apply_claude_hook(&mut empty, &entry).unwrap();
        assert_eq!(claude_hook_state(&empty, &entry), HookState::Current);
    }

    #[test]
    fn removing_the_hook_takes_only_ours() {
        let entry = claude_hook_entry(Path::new("/b/softfig"), Path::new("/g"));
        let theirs = json!({"matcher": "Bash", "hooks": [{"type": "command", "command": "echo hi"}]});
        let mut s = json!({"hooks": {"PostToolUse": [theirs.clone(), entry]}});
        assert!(remove_claude_hook(&mut s));
        assert_eq!(s, json!({"hooks": {"PostToolUse": [theirs]}}));
        assert!(!remove_claude_hook(&mut s), "nothing left of ours");
        for mut bare in [json!({}), Value::Null, json!({"hooks": {"PostToolUse": {}}})] {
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
        let files = garden_files(&oc());
        let paths: Vec<&str> = files.iter().map(|(p, _)| *p).collect();
        assert_eq!(
            paths,
            ["opencode.json", "growlight/memory-read.md", "growlight/memory-write.md"]
        );
        assert_eq!(files[0].1, garden_opencode_json(&oc()));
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
        assert!(!opencode_supported((2, 5, 0)));
        assert!(!opencode_supported((1, 14, 0)));
    }

    #[test]
    fn a_settings_shape_that_cannot_hold_a_hook_is_refused_not_overwritten() {
        let entry = claude_hook_entry(Path::new("/b"), Path::new("/g"));
        for bad in [json!([]), json!({"hooks": []}), json!({"hooks": {"PostToolUse": {}}})] {
            let mut s = bad.clone();
            assert!(apply_claude_hook(&mut s, &entry).is_err(), "{bad}");
            assert_eq!(s, bad, "untouched");
        }
    }
}
