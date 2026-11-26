//! Depth: path-scoped rules and context, injected as an agent descends
//! (garden `meta/spec-depth.md`).
//!
//! A **depth root** is the garden root or a git work-tree root. For a touched
//! path, the **stack** is every directory from depth 1 (the root's own
//! `CLAUDE.md` is loaded at session start by every harness) down to the path's
//! directory, each with its router ([`ROUTER`]) and its rule files
//! ([`RULES_DIR`]`/NNN-slug.md`, one rule per file, the small-files convention).
//!
//! This module is pure: it reads files and renders text. The harness glue
//! (Claude Code's `PostToolUse` hook JSON, opencode's plugin) lives with its
//! caller, and the once-per-session [`Ledger`] is persisted by the caller to a
//! directory it chooses.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// The per-directory router every harness reads.
pub const ROUTER: &str = "CLAUDE.md";
/// The reserved accretive folder holding one rule per `NNN-slug.md` file.
pub const RULES_DIR: &str = "rules";
/// Default cap on one injection, in bytes (spec §2).
pub const DEFAULT_CAP_BYTES: usize = 12 * 1024;

/// How much explanation an injection carries (spec §8b `detail`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum Detail {
    /// Inject nothing.
    Off,
    /// Rule titles, one line each.
    #[default]
    Lean,
    /// Titles plus rule bodies and the verbs each rule names.
    Full,
}

impl std::str::FromStr for Detail {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "off" => Ok(Self::Off),
            "lean" => Ok(Self::Lean),
            "full" => Ok(Self::Full),
            other => Err(format!("unknown detail {other:?} (off, lean, full)")),
        }
    }
}

/// The harness a session runs in. Their defaults differ on purpose (spec §8b).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Harness {
    /// Claude Code: loads `CLAUDE.md` on descent by itself.
    Claude,
    /// opencode: loads no sub-`CLAUDE.md`, so the router is injected too.
    Opencode,
}

impl std::str::FromStr for Harness {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "claude" => Ok(Self::Claude),
            "opencode" => Ok(Self::Opencode),
            other => Err(format!("unknown harness {other:?} (claude, opencode)")),
        }
    }
}

/// The injection switches for one session (spec §8b). Slice 1 carries the
/// compiled defaults; the `[depth]` config layers land with the renderer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Switches {
    pub inject_router: bool,
    pub inject_rules: bool,
    pub detail: Detail,
    pub cap_bytes: usize,
}

impl Switches {
    /// The compiled defaults for `harness`.
    pub fn defaults_for(harness: Harness) -> Self {
        match harness {
            Harness::Claude => Self {
                inject_router: false,
                inject_rules: true,
                detail: Detail::Lean,
                cap_bytes: DEFAULT_CAP_BYTES,
            },
            Harness::Opencode => Self {
                inject_router: true,
                inject_rules: true,
                detail: Detail::Full,
                cap_bytes: DEFAULT_CAP_BYTES,
            },
        }
    }
}

/// One rule file, `rules/NNN-slug.md`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rule {
    pub number: u32,
    pub slug: String,
    /// The `# ` header: the rule as one imperative line.
    pub title: String,
    /// From an optional `> Verbs: a, b` header line.
    pub verbs: Vec<String>,
    /// Everything below the header lines, managed regions removed.
    pub body: String,
}

/// One directory of a stack.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Level {
    /// 1 for a top-level directory under the root.
    pub depth: usize,
    /// Root-relative directory, `/`-separated, no trailing slash.
    pub rel: String,
    /// The router's contents, when the directory has one.
    pub router: Option<String>,
    /// The directory's rules, in number order.
    pub rules: Vec<Rule>,
}

impl Level {
    fn is_empty(&self) -> bool {
        self.router.is_none() && self.rules.is_empty()
    }
}

/// The depth root for `path`: `garden_root` when `path` is under it, else the
/// nearest ancestor holding `.git` (a work tree or a linked worktree), else
/// `None`. `path` must be absolute.
pub fn resolve_root(path: &Path, garden_root: Option<&Path>) -> Option<PathBuf> {
    let path = normalize(path);
    if let Some(g) = garden_root {
        let g = normalize(g);
        if path.starts_with(&g) {
            return Some(g);
        }
    }
    let start = if path.is_dir() {
        path.as_path()
    } else {
        path.parent()?
    };
    start
        .ancestors()
        .find(|a| a.join(".git").exists())
        .map(Path::to_path_buf)
}

/// Lexically clean `.` and `..` (no symlink resolution: the garden is a FUSE
/// mount and must not be stat-walked more than needed).
fn normalize(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for c in path.components() {
        match c {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

/// The stack for `path` under `root`, depth 1 first. A path naming a file (or
/// a file not yet created) contributes its parent directory. Descent stops at
/// the first dot-directory (`.git`, `.softfig`, …), which carries no rules.
/// Directories with neither a router nor rules are left out.
pub fn stack(root: &Path, path: &Path) -> Vec<Level> {
    let root = normalize(root);
    let path = normalize(path);
    let dir = if path.is_dir() {
        path.clone()
    } else {
        path.parent().map(Path::to_path_buf).unwrap_or_default()
    };
    let Ok(rel) = dir.strip_prefix(&root) else {
        return Vec::new();
    };
    let mut levels = Vec::new();
    let mut cur = root.clone();
    let mut parts: Vec<String> = Vec::new();
    for comp in rel.components() {
        let Component::Normal(name) = comp else { break };
        let name = name.to_string_lossy().into_owned();
        if name.starts_with('.') {
            break;
        }
        cur.push(&name);
        parts.push(name);
        let level = read_level(&cur, parts.len(), parts.join("/"));
        if !level.is_empty() {
            levels.push(level);
        }
    }
    levels
}

fn read_level(dir: &Path, depth: usize, rel: String) -> Level {
    let router = fs::read_to_string(dir.join(ROUTER)).ok();
    let mut rules: Vec<Rule> = fs::read_dir(dir.join(RULES_DIR))
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| {
            let name = e.file_name().to_string_lossy().into_owned();
            let content = fs::read_to_string(e.path()).ok()?;
            parse_rule(&name, &content)
        })
        .collect();
    rules.sort_by_key(|r| r.number);
    Level {
        depth,
        rel,
        router,
        rules,
    }
}

/// Parse `NNN-slug.md`. `None` for any other name (`.seq`, a stray file).
pub fn parse_rule(file_name: &str, content: &str) -> Option<Rule> {
    let stem = file_name.strip_suffix(".md")?;
    let (num, slug) = stem.split_once('-')?;
    if num.len() != 3 || !num.bytes().all(|b| b.is_ascii_digit()) || slug.is_empty() {
        return None;
    }
    let number = num.parse().ok()?;
    let mut title = None;
    let mut verbs = Vec::new();
    let mut body = Vec::new();
    let mut in_managed = false;
    for line in content.lines() {
        let t = line.trim_start();
        if t.starts_with("<!-- /softfig:") {
            in_managed = false;
            continue;
        }
        if t.starts_with("<!-- softfig:") {
            in_managed = true;
            continue;
        }
        if in_managed {
            continue;
        }
        if title.is_none()
            && let Some(h) = t.strip_prefix("# ")
        {
            title = Some(h.trim().to_string());
            continue;
        }
        if let Some(v) = t.strip_prefix("> Verbs:") {
            verbs.extend(
                v.split(',')
                    .map(|s| s.trim().trim_matches('`').to_string())
                    .filter(|s| !s.is_empty()),
            );
            continue;
        }
        if t.starts_with("> Last reviewed:") {
            continue;
        }
        body.push(line);
    }
    Some(Rule {
        number,
        slug: slug.to_string(),
        title: title.unwrap_or_else(|| slug.replace('-', " ")),
        verbs,
        body: body.join("\n").trim().to_string(),
    })
}

/// Which directories a session has already been given (spec §2: once per
/// session per directory). Keyed by root and root-relative dir, so two roots
/// with a same-named folder stay apart.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Ledger {
    seen: BTreeSet<String>,
}

impl Ledger {
    /// Parse the persisted form: one key per line.
    pub fn parse(text: &str) -> Self {
        Self {
            seen: text
                .lines()
                .map(str::trim)
                .filter(|l| !l.is_empty())
                .map(String::from)
                .collect(),
        }
    }

    /// The persisted form.
    pub fn serialize(&self) -> String {
        let mut s = String::new();
        for k in &self.seen {
            s.push_str(k);
            s.push('\n');
        }
        s
    }

    /// Keep only the levels this session hasn't seen under `root`, and mark
    /// them seen.
    pub fn take_fresh(&mut self, root: &Path, levels: Vec<Level>) -> Vec<Level> {
        let root = root.to_string_lossy();
        levels
            .into_iter()
            .filter(|l| self.seen.insert(format!("{root}::{}", l.rel)))
            .collect()
    }
}

/// Where session ledgers live: `$XDG_RUNTIME_DIR/softfig/depth` (tmpfs,
/// private). No fallback: without a runtime dir the caller skips injection
/// rather than leave a ledger somewhere shared (report 174's rule).
pub fn ledger_dir() -> Result<PathBuf, softfig_client::NoRuntimeDir> {
    Ok(softfig_client::runtime_dir("the depth ledger")?
        .join("softfig")
        .join("depth"))
}

/// The file a session's ledger lives in, under `dir`. The session id is
/// reduced to `[A-Za-z0-9_-]` so it can't escape `dir`; `None` when nothing
/// usable is left.
pub fn ledger_file(dir: &Path, session_id: &str) -> Option<PathBuf> {
    let clean: String = session_id
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
        .take(128)
        .collect();
    (!clean.is_empty()).then(|| dir.join(format!("{clean}.seen")))
}

/// The paths a tool call touches (spec §2), absolute. Works on both harnesses'
/// argument shapes: Claude Code (`file_path`, `notebook_path`, `path`) and
/// opencode (`path`, `workdir`). softfig-mcp verbs take garden-relative
/// `path` / `dir` / `folder`, so for a tool whose name contains `softfig-mcp`
/// a relative value is joined to `garden_root`; any other relative value is
/// joined to `cwd`. A shell tool with no path of its own touches `cwd`.
pub fn touched_paths(
    tool: &str,
    input: &Value,
    cwd: &Path,
    garden_root: Option<&Path>,
) -> Vec<PathBuf> {
    const KEYS: [&str; 6] = [
        "file_path",
        "notebook_path",
        "path",
        "dir",
        "folder",
        "workdir",
    ];
    let softfig = tool.contains("softfig-mcp");
    let base = match (softfig, garden_root) {
        (true, Some(g)) => g,
        _ => cwd,
    };
    let mut out: Vec<PathBuf> = KEYS
        .iter()
        .filter_map(|k| input.get(*k).and_then(Value::as_str))
        .filter(|s| !s.is_empty())
        .map(|s| {
            let p = Path::new(s);
            if p.is_absolute() {
                p.to_path_buf()
            } else {
                base.join(p)
            }
        })
        .collect();
    let lower = tool.to_ascii_lowercase();
    if out.is_empty() && (lower == "bash" || lower == "shell") {
        out.push(cwd.to_path_buf());
    }
    out.sort();
    out.dedup();
    out
}

/// Render `levels` (already filtered by the ledger) as one injection.
/// `root_label` names the root in the header. Empty when nothing qualifies.
/// Levels render shallow first; once the cap is reached, the rest become
/// one-line pointers (spec §2).
pub fn render(root_label: &str, levels: &[Level], sw: &Switches) -> String {
    if sw.detail == Detail::Off || (!sw.inject_router && !sw.inject_rules) {
        return String::new();
    }
    let blocks: Vec<(String, &Level)> = levels
        .iter()
        .map(|l| (render_level(l, sw), l))
        .filter(|(b, _)| !b.is_empty())
        .collect();
    if blocks.is_empty() {
        return String::new();
    }
    let mut out = format!(
        "<depth-context root=\"{root_label}\">\nRules and routing for the folders this call \
         entered, shallow to deep. A deeper rule narrows a shallower one and never loosens it; \
         the house rules always win.\n"
    );
    let mut over = false;
    for (block, level) in blocks {
        if !over && out.len() + block.len() > sw.cap_bytes {
            over = true;
        }
        if over {
            out.push_str(&format!(
                "\n- {}/ (depth {}): over the injection cap; read its {ROUTER} and {RULES_DIR}/ \
                 before working there.\n",
                level.rel, level.depth
            ));
        } else {
            out.push_str(&block);
        }
    }
    out.push_str("</depth-context>\n");
    out
}

fn render_level(l: &Level, sw: &Switches) -> String {
    let mut s = String::new();
    if sw.inject_rules && !l.rules.is_empty() {
        s.push_str(&format!("\n## Rules: {}/ (depth {})\n\n", l.rel, l.depth));
        for r in &l.rules {
            s.push_str(&format!("{}. {}", r.number, r.title));
            if !r.verbs.is_empty() {
                s.push_str(&format!(" — use `{}`", r.verbs.join("`, `")));
            }
            s.push('\n');
            if sw.detail == Detail::Full && !r.body.is_empty() {
                for line in r.body.lines() {
                    s.push_str("   ");
                    s.push_str(line);
                    s.push('\n');
                }
            }
        }
    }
    if sw.inject_router
        && let Some(router) = &l.router
    {
        s.push_str(&format!("\n## Router: {}/{ROUTER}\n\n", l.rel));
        s.push_str(router.trim_end());
        s.push('\n');
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn garden() -> tempfile::TempDir {
        let t = tempfile::tempdir().unwrap();
        let g = t.path();
        fs::create_dir_all(g.join("growlight/backlog/rules")).unwrap();
        fs::create_dir_all(g.join("growlight/rules")).unwrap();
        fs::create_dir_all(g.join("growlight/notes")).unwrap();
        fs::create_dir_all(g.join("audio")).unwrap();
        fs::write(g.join("CLAUDE.md"), "# root\n").unwrap();
        fs::write(g.join("growlight/CLAUDE.md"), "# growlight/\nrouter text\n").unwrap();
        fs::write(
            g.join("growlight/rules/001-never-hand-edit-the-queue.md"),
            "# Never hand-edit queue.toml\n\n> Last reviewed: 2026-11-26\n> Verbs: `queue_update_entry`, queue_add_entry\n\nWhy: notes/007.\n",
        )
        .unwrap();
        fs::write(g.join("growlight/rules/.seq"), "1\n").unwrap();
        fs::write(
            g.join("growlight/backlog/rules/002-seed-both.md"),
            "# Seed the queue and the baton together\n\nBody line.\n\n<!-- softfig:backlinks -->\nx\n<!-- /softfig:backlinks -->\n",
        )
        .unwrap();
        fs::write(
            g.join("growlight/backlog/rules/001-first.md"),
            "# First rule\n",
        )
        .unwrap();
        t
    }

    #[test]
    fn parse_rule_reads_title_verbs_and_body_and_skips_managed_regions() {
        let r = parse_rule(
            "002-seed-both.md",
            "# Seed both\n> Last reviewed: 2026-11-26\n> Verbs: a, `b`\n\nkeep\n<!-- softfig:backlinks -->\ndrop\n<!-- /softfig:backlinks -->\n",
        )
        .unwrap();
        assert_eq!(r.number, 2);
        assert_eq!(r.slug, "seed-both");
        assert_eq!(r.title, "Seed both");
        assert_eq!(r.verbs, vec!["a", "b"]);
        assert_eq!(r.body, "keep");
    }

    #[test]
    fn parse_rule_rejects_non_rule_names() {
        assert!(parse_rule(".seq", "1").is_none());
        assert!(parse_rule("01-x.md", "# x").is_none());
        assert!(parse_rule("001-.md", "# x").is_none());
        assert!(parse_rule("abc-x.md", "# x").is_none());
        assert!(parse_rule("001-x.txt", "# x").is_none());
    }

    #[test]
    fn stack_walks_depth_one_to_the_files_directory_in_order() {
        let t = garden();
        let g = t.path();
        let s = stack(g, &g.join("growlight/backlog/queue.toml"));
        let rels: Vec<_> = s.iter().map(|l| (l.depth, l.rel.as_str())).collect();
        // `growlight/backlog` has rules but no router; it is still a level.
        assert_eq!(rels, vec![(1, "growlight"), (2, "growlight/backlog")]);
        assert_eq!(
            s[1].rules.iter().map(|r| r.number).collect::<Vec<_>>(),
            vec![1, 2]
        );
        assert!(s[0].router.as_deref().unwrap().contains("router text"));
    }

    #[test]
    fn stack_skips_empty_dirs_and_stops_at_dot_dirs() {
        let t = garden();
        let g = t.path();
        assert!(stack(g, &g.join("audio/x.md")).is_empty());
        fs::create_dir_all(g.join("growlight/.hidden/rules")).unwrap();
        fs::write(g.join("growlight/.hidden/rules/001-x.md"), "# x\n").unwrap();
        let s = stack(g, &g.join("growlight/.hidden/y.md"));
        assert_eq!(s.len(), 1);
        assert_eq!(s[0].rel, "growlight");
    }

    #[test]
    fn stack_of_a_path_outside_the_root_is_empty() {
        let t = garden();
        let other = tempfile::tempdir().unwrap();
        assert!(stack(t.path(), &other.path().join("x")).is_empty());
    }

    #[test]
    fn resolve_root_prefers_the_garden_then_the_nearest_git_root() {
        let t = garden();
        let g = t.path();
        assert_eq!(
            resolve_root(&g.join("growlight/x.md"), Some(g)),
            Some(g.to_path_buf())
        );
        let repo = tempfile::tempdir().unwrap();
        fs::create_dir_all(repo.path().join("crates/a/src")).unwrap();
        fs::write(repo.path().join(".git"), "gitdir: elsewhere\n").unwrap();
        assert_eq!(
            resolve_root(&repo.path().join("crates/a/src/lib.rs"), Some(g)),
            Some(repo.path().to_path_buf())
        );
        let bare = tempfile::tempdir().unwrap();
        assert_eq!(resolve_root(&bare.path().join("x"), Some(g)), None);
    }

    #[test]
    fn resolve_root_normalizes_dot_dot_so_escapes_are_not_under_the_garden() {
        let t = garden();
        let g = t.path();
        let escaped = g.join("growlight/../../outside.md");
        assert_eq!(resolve_root(&escaped, Some(g)), None);
    }

    #[test]
    fn ledger_injects_each_directory_once_per_root() {
        let t = garden();
        let g = t.path();
        let mut ledger = Ledger::default();
        let first = ledger.take_fresh(g, stack(g, &g.join("growlight/backlog/q.toml")));
        assert_eq!(first.len(), 2);
        let again = ledger.take_fresh(g, stack(g, &g.join("growlight/backlog/q.toml")));
        assert!(again.is_empty());
        let round = Ledger::parse(&ledger.serialize());
        assert_eq!(round, ledger);
    }

    #[test]
    fn ledger_file_sanitizes_the_session_id() {
        let d = Path::new("/run/x");
        assert_eq!(ledger_file(d, "ses_ab-1"), Some(d.join("ses_ab-1.seen")));
        assert_eq!(
            ledger_file(d, "../../etc/passwd"),
            Some(d.join("etcpasswd.seen"))
        );
        assert_eq!(ledger_file(d, "///"), None);
    }

    #[test]
    fn touched_paths_reads_both_harness_shapes() {
        let cwd = Path::new("/w");
        let g = Path::new("/g");
        assert_eq!(
            touched_paths("Read", &json!({"file_path": "a/b.md"}), cwd, Some(g)),
            vec![PathBuf::from("/w/a/b.md")]
        );
        assert_eq!(
            touched_paths("read", &json!({"path": "/abs/x"}), cwd, Some(g)),
            vec![PathBuf::from("/abs/x")]
        );
        assert_eq!(
            touched_paths(
                "mcp__softfig-mcp__add_note",
                &json!({"dir": "growlight/notes"}),
                cwd,
                Some(g)
            ),
            vec![PathBuf::from("/g/growlight/notes")]
        );
        assert_eq!(
            touched_paths(
                "softfig-mcp_patch_file",
                &json!({"path": "meta/x.md"}),
                cwd,
                Some(g)
            ),
            vec![PathBuf::from("/g/meta/x.md")]
        );
        assert_eq!(
            touched_paths("Bash", &json!({"command": "ls"}), cwd, Some(g)),
            vec![PathBuf::from("/w")]
        );
        assert_eq!(
            touched_paths(
                "shell",
                &json!({"command": "ls", "workdir": "/g/audio"}),
                cwd,
                Some(g)
            ),
            vec![PathBuf::from("/g/audio")]
        );
        assert!(touched_paths("WebFetch", &json!({"url": "https://x"}), cwd, Some(g)).is_empty());
    }

    #[test]
    fn render_lean_lists_titles_and_verbs_without_bodies_or_routers() {
        let t = garden();
        let g = t.path();
        let s = stack(g, &g.join("growlight/x.md"));
        let out = render("garden", &s, &Switches::defaults_for(Harness::Claude));
        assert!(out.contains("## Rules: growlight/ (depth 1)"));
        assert!(out.contains(
            "1. Never hand-edit queue.toml — use `queue_update_entry`, `queue_add_entry`"
        ));
        assert!(!out.contains("Why: notes/007."));
        assert!(!out.contains("router text"));
    }

    #[test]
    fn render_full_adds_bodies_and_routers() {
        let t = garden();
        let g = t.path();
        let s = stack(g, &g.join("growlight/x.md"));
        let out = render("garden", &s, &Switches::defaults_for(Harness::Opencode));
        assert!(out.contains("   Why: notes/007."));
        assert!(out.contains("## Router: growlight/CLAUDE.md"));
        assert!(out.contains("router text"));
    }

    #[test]
    fn render_is_empty_when_off_or_nothing_qualifies() {
        let t = garden();
        let g = t.path();
        let s = stack(g, &g.join("growlight/x.md"));
        let mut sw = Switches::defaults_for(Harness::Opencode);
        sw.detail = Detail::Off;
        assert!(render("garden", &s, &sw).is_empty());
        assert!(render("garden", &[], &Switches::defaults_for(Harness::Opencode)).is_empty());
        // Claude, rules only: a router-only level contributes nothing.
        let router_only = vec![Level {
            depth: 1,
            rel: "a".into(),
            router: Some("r".into()),
            rules: vec![],
        }];
        assert!(
            render(
                "garden",
                &router_only,
                &Switches::defaults_for(Harness::Claude)
            )
            .is_empty()
        );
    }

    #[test]
    fn render_turns_levels_past_the_cap_into_pointers() {
        let t = garden();
        let g = t.path();
        let s = stack(g, &g.join("growlight/backlog/x.md"));
        let mut sw = Switches::defaults_for(Harness::Opencode);
        sw.cap_bytes = 400;
        let out = render("garden", &s, &sw);
        assert!(out.contains("## Rules: growlight/ (depth 1)"));
        assert!(out.contains("- growlight/backlog/ (depth 2): over the injection cap"));
        assert!(!out.contains("First rule"));
    }
}
