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

pub mod switches;

pub use switches::{
    ContextBudget, DepthConfig, DepthConfigError, Layer, Provider, Resolved, Switches,
};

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

    /// Mark an arbitrary `key` seen (callers keep their own once-per-session
    /// marks here, e.g. the budget notices). Returns whether it was new. Depth
    /// keys start with an absolute root path, so a key without a leading `/`
    /// never collides with them.
    pub fn mark(&mut self, key: &str) -> bool {
        self.seen.insert(key.to_string())
    }

    /// Whether `key` is marked.
    pub fn has(&self, key: &str) -> bool {
        self.seen.contains(key)
    }

    /// Every marked key starting with `prefix`, with the prefix removed.
    pub fn with_prefix<'a>(&'a self, prefix: &'a str) -> impl Iterator<Item = &'a str> + 'a {
        self.seen.iter().filter_map(move |k| k.strip_prefix(prefix))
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
/// opencode (`path` on 2.4, `filePath` on older builds, `workdir`), plus every
/// file a patch names ([`patch_paths`]). softfig-mcp verbs take garden-relative
/// `path` / `dir` / `folder`, so for a tool whose name contains `softfig-mcp`
/// a relative value is joined to `garden_root`; any other relative value is
/// joined to `cwd`. A shell tool with no path of its own touches `cwd`.
pub fn touched_paths(
    tool: &str,
    input: &Value,
    cwd: &Path,
    garden_root: Option<&Path>,
) -> Vec<PathBuf> {
    const KEYS: [&str; 7] = [
        "file_path",
        "filePath",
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
        .chain(
            input
                .as_object()
                .into_iter()
                .flat_map(|o| o.values().filter_map(Value::as_str).flat_map(patch_paths)),
        )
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

/// The files a patch in the `*** Begin Patch` format names: every `*** Add
/// File:`, `*** Update File:`, `*** Delete File:` and `*** Move to:` line.
/// opencode's patch tool takes its whole edit as one such string, so its
/// targets live only inside it. Text that isn't a patch names nothing.
pub fn patch_paths(text: &str) -> Vec<&str> {
    const HEADS: [&str; 4] = [
        "*** Add File:",
        "*** Update File:",
        "*** Delete File:",
        "*** Move to:",
    ];
    if !text.contains("*** ") {
        return Vec::new();
    }
    text.lines()
        .filter_map(|l| {
            let l = l.trim_start();
            HEADS
                .iter()
                .find_map(|h| l.strip_prefix(h))
                .map(str::trim)
                .filter(|p| !p.is_empty())
        })
        .collect()
}

/// Built-in tools that write files directly, across harnesses (compared
/// case-insensitively): opencode's `edit`, `write`, `patch` (`apply_patch` and
/// `multiedit` on older builds), and Claude Code's `Edit`, `Write`,
/// `MultiEdit`, `NotebookEdit`. In the garden every one of them bypasses the
/// daemon (house rule 5), so the write guard refuses them there (spec §6).
pub const BUILTIN_WRITE_TOOLS: [&str; 6] = [
    "edit",
    "write",
    "patch",
    "apply_patch",
    "multiedit",
    "notebookedit",
];

/// The accretive folders whose files only the numbered-note verbs write
/// (keeperd's `NOTE_FOLDERS` plus `code-reviews/`).
const NOTE_FOLDERS: [&str; 4] = ["notes", "troubleshooting", "rules", "code-reviews"];

/// The write guard (spec §6): the refusal for a built-in write tool `tool`
/// whose target is under `garden_root`, or `None` when the call is not one.
/// The message names the verbs to use instead: the `> Verbs:` lines of the
/// target's stack, deepest first, then what the folder kind implies (the note
/// verbs in an accretive folder, the section verbs elsewhere).
pub fn write_refusal(tool: &str, input: &Value, cwd: &Path, garden_root: &Path) -> Option<String> {
    let lower = tool.to_ascii_lowercase();
    if !BUILTIN_WRITE_TOOLS.contains(&lower.as_str()) {
        return None;
    }
    let garden = normalize(garden_root);
    let targets: Vec<PathBuf> = touched_paths(tool, input, cwd, Some(garden_root))
        .into_iter()
        .map(|p| normalize(&p))
        .filter(|p| p.starts_with(&garden))
        .collect();
    let first = targets.first()?;

    let mut verbs: Vec<String> = Vec::new();
    for p in &targets {
        for level in stack(&garden, p).iter().rev() {
            for rule in &level.rules {
                for v in &rule.verbs {
                    if !verbs.contains(v) {
                        verbs.push(v.clone());
                    }
                }
            }
        }
    }
    let in_note_folder = targets.iter().any(|p| {
        p.parent()
            .and_then(Path::file_name)
            .and_then(|n| n.to_str())
            .is_some_and(|n| NOTE_FOLDERS.contains(&n))
    });
    let defaults: &[&str] = if in_note_folder {
        &["add_note", "revise_note"]
    } else {
        &[
            "patch_file",
            "edit_section",
            "append_to_section",
            "add_section",
        ]
    };
    for v in defaults {
        if !verbs.iter().any(|x| x == v) {
            verbs.push((*v).to_string());
        }
    }
    let rel = first.strip_prefix(&garden).unwrap_or(first);
    Some(format!(
        "REFUSED: `{tool}` cannot write garden files ({}). Garden files change only through \
         softfig-mcp verbs, so the daemon stamps, indexes and commits the change (house rule 5). \
         Use `{}` instead. Do not retry this call, and do not work around it with the shell.",
        rel.display(),
        verbs.join("`, `"),
    ))
}

/// The read-shaped tools whose path arguments the secret guard checks
/// (spec-depth §9, review 064 D2): `read` (`path`), `grep` (`path`/`paths`),
/// `glob` (`pattern`) and `list` (`directory`). The shell tools are checked
/// separately by [`secret_refusal`], which reads their command string.
pub const SECRET_READ_TOOLS: [&str; 4] = ["read", "grep", "glob", "list"];

/// The bash/shell tool names, both opencode spellings: 2.4.1 names the tool
/// `shell`, older builds `bash`, and the guard must cover either (review 064
/// D2/D22). A shell command is checked for a secret path it names and for a
/// write into the garden.
pub const SHELL_TOOLS: [&str; 2] = ["bash", "shell"];

/// The one secret-path test, shared by the read and shell halves of the secret
/// guard. A path is secret when one of its components (or an adjacent pair) is
/// something that holds a credential on a soft-fig device, mirroring
/// [`crate::agents::SECRET_READ_PATTERNS`]:
///
/// - `.ssh/`, `.gnupg/`: keys.
/// - `.credentials.json`, `secrets.toml`: credential files.
/// - `opencode/auth.json`: opencode's provider keys.
/// - `.softfig/`: the store's vault material (the garden view has no such dir).
/// - `softfig/peers/`: the pairing ring's transport keys.
pub fn is_secret_path(path: &Path) -> bool {
    let comps: Vec<&str> = path
        .components()
        .filter_map(|c| match c {
            Component::Normal(s) => s.to_str(),
            _ => None,
        })
        .collect();
    for c in &comps {
        if matches!(
            *c,
            ".ssh" | ".gnupg" | ".softfig" | ".credentials.json" | "secrets.toml"
        ) {
            return true;
        }
    }
    for w in comps.windows(2) {
        if (w[0] == "opencode" && w[1] == "auth.json") || (w[0] == "softfig" && w[1] == "peers") {
            return true;
        }
    }
    false
}

/// Expand a `~` prefix and a `$HOME`/`${HOME}` spelling at the front of a path
/// string, so a path a session spells `~/.ssh/id_rsa` or `$HOME/.gnupg/…`
/// resolves to the same secret path the guard checks (review 064 D2). `~user`
/// expands only for the current user (`$USER`); another user's `~user` is left
/// as-is. `home` is `$HOME`; `None` leaves the tilde unexpanded.
fn expand_env(s: &str, home: Option<&Path>) -> String {
    let mut out = s.to_string();
    let Some(home) = home else {
        return out;
    };
    let home = home.to_string_lossy().into_owned();
    out = out.replace("${HOME}", &home).replace("$HOME", &home);
    if let Some(rest) = out.strip_prefix('~') {
        if rest.is_empty() || rest.starts_with('/') {
            out = format!("{home}{rest}");
        } else {
            let (name, tail) = rest.split_once('/').unwrap_or((rest, ""));
            let me = std::env::var_os("USER").is_some_and(|u| u == name);
            if me {
                out = if tail.is_empty() {
                    home
                } else {
                    format!("{home}/{tail}")
                };
            }
        }
    }
    out
}

/// Resolve a path spelled in a tool call to an absolute path: expand `~` /
/// `$HOME`, then join a relative path to `cwd`. Never touches the filesystem.
fn resolve_path(s: &str, cwd: &Path, home: Option<&Path>) -> PathBuf {
    let expanded = expand_env(s, home);
    let p = Path::new(&expanded);
    if p.is_absolute() {
        normalize(p)
    } else {
        normalize(&cwd.join(p))
    }
}

/// Whether `path` is lexically under `garden_root` (the same containment the
/// write guard uses). A static string check on purpose: the shell gate is a
/// speed bump, not a boundary.
fn under_garden(path: &Path, garden_root: &Path) -> bool {
    normalize(path).starts_with(normalize(garden_root))
}

/// The candidate path strings a read-shaped tool names, from its known key
/// shapes: `path` / `file_path` / `filePath`, `directory` / `dir`, `pattern`,
/// and an array under any of those (grep's `paths`).
fn input_path_strings(input: &Value) -> Vec<&str> {
    const KEYS: [&str; 7] = [
        "path",
        "paths",
        "file_path",
        "filePath",
        "directory",
        "dir",
        "pattern",
    ];
    let mut out = Vec::new();
    for k in KEYS {
        match input.get(k) {
            Some(Value::String(s)) if !s.is_empty() => out.push(s.as_str()),
            Some(Value::Array(arr)) => {
                for v in arr {
                    if let Value::String(s) = v
                        && !s.is_empty()
                    {
                        out.push(s.as_str());
                    }
                }
            }
            _ => {}
        }
    }
    out
}

/// The words of a shell command, split on whitespace, quotes and the shell's
/// metacharacters, so a path inside `python -c "open('/g/x','w')"` or
/// `cat ~/.ssh/id_rsa` is a token of its own.
fn shell_tokens(command: &str) -> Vec<&str> {
    command
        .split(|c: char| {
            c.is_whitespace() || matches!(c, '\'' | '"' | ';' | '|' | '&' | '(' | ')' | '<' | '>')
        })
        .map(str::trim)
        .filter(|t| !t.is_empty())
        .collect()
}

/// The secret guard (spec-depth §9, review 064 D2): the refusal for a
/// read-shaped tool (`read`/`grep`/`glob`/`list`) or a shell command that
/// names a secret path, or `None` when the call names none. A relative path is
/// resolved against `cwd`; `home` expands `~` and `$HOME`.
pub fn secret_refusal(
    tool: &str,
    input: &Value,
    cwd: &Path,
    home: Option<&Path>,
) -> Option<String> {
    let lower = tool.to_ascii_lowercase();
    let is_shell = SHELL_TOOLS.contains(&lower.as_str());
    if !is_shell && !SECRET_READ_TOOLS.contains(&lower.as_str()) {
        return None;
    }
    let candidates: Vec<String> = if is_shell {
        let command = input
            .get("command")
            .or_else(|| input.get("cmd"))
            .and_then(Value::as_str)
            .unwrap_or_default();
        shell_tokens(command)
            .into_iter()
            .filter(|t| !t.starts_with('-'))
            .map(str::to_string)
            .collect()
    } else {
        input_path_strings(input)
            .into_iter()
            .map(str::to_string)
            .collect()
    };
    for s in candidates {
        if is_secret_path(&resolve_path(&s, cwd, home)) {
            return Some(format!(
                "REFUSED: `{tool}` would read a secret path (`{s}`). Secret files are never read \
                 by an agent session; the daemon handles their plaintext through its own verbs. \
                 Redact or route around the secret instead, and do not retry this call."
            ));
        }
    }
    None
}

/// The git subcommands that mutate a repository, refused from the shell in a
/// garden cwd (review 064 D22). Read commands (`status`, `log`, `diff`, `show`,
/// …) are not listed, so they pass.
const GIT_WRITE_SUBCOMMANDS: [&str; 25] = [
    "add",
    "am",
    "apply",
    "branch",
    "checkout",
    "cherry-pick",
    "clean",
    "clone",
    "commit",
    "config",
    "init",
    "merge",
    "mv",
    "notes",
    "pull",
    "push",
    "rebase",
    "reset",
    "restore",
    "revert",
    "rm",
    "stash",
    "submodule",
    "switch",
    "tag",
];

/// Whether any `;`/`|`/`&&`/newline-separated segment of `command` is a git
/// write command (`git <write-subcommand> …`).
fn is_git_write_command(command: &str) -> bool {
    segments(command).into_iter().any(|seg| {
        let mut words = seg.split_whitespace();
        words.next() == Some("git")
            && words
                .next()
                .is_some_and(|w| GIT_WRITE_SUBCOMMANDS.contains(&w))
    })
}

/// The write operators and mutators the shell gate looks for (review 064 D22):
/// the `>` redirection family (checked on the exact word after each `>`), the
/// paired mutators (checked anywhere in the command), and the single-word
/// mutator commands (checked as the first word of any segment, so
/// `find … | xargs rm` is caught on its `xargs` segment).
fn has_write_mutator(command: &str) -> bool {
    if command.contains('>') {
        return true;
    }
    const PAIRS: [&str; 5] = ["sed -i", "perl -pi", "python -c", "python3 -c", "node -e"];
    if PAIRS.iter().any(|p| command.contains(p)) {
        return true;
    }
    const COMMANDS: [&str; 9] = [
        "tee", "cp", "mv", "rm", "dd", "truncate", "ln", "chmod", "xargs",
    ];
    segments(command).into_iter().any(|seg| {
        let mut words = seg.split_whitespace();
        match words.next() {
            // `find` is read-only unless it executes (`-exec`) or deletes.
            Some("find") => seg.contains("-exec") || seg.contains("-delete"),
            Some(f) => COMMANDS.contains(&f),
            None => false,
        }
    })
}

/// Split a command into its `;`, `|`, `&&`, `||` and newline segments, each
/// trimmed and non-empty.
fn segments(command: &str) -> Vec<&str> {
    command
        .split([';', '|', '\n'])
        .flat_map(|s| s.split("&&"))
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect()
}

/// The file a `>`/`>>` redirection writes: the word right after each `>`,
/// skipping `>>`, an fd digit and `&` (so `2>&1` and `&>` name no file).
fn redirect_targets(command: &str) -> Vec<&str> {
    let b = command.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        if b[i] != b'>' {
            i += 1;
            continue;
        }
        let mut j = i + 1;
        while j < b.len() && (b[j] == b'>' || b[j].is_ascii_digit() || b[j] == b'&') {
            j += 1;
        }
        while j < b.len() && (b[j] == b' ' || b[j] == b'\t') {
            j += 1;
        }
        let k = command[j..]
            .find(char::is_whitespace)
            .map_or(b.len(), |n| j + n);
        let target = command[j..k].trim();
        if !target.is_empty() {
            out.push(target);
        }
        i = k.max(j + 1);
    }
    out
}

/// The operand(s) a mutator command writes to, from its segment's words. The
/// destination is the last operand for the dest-oriented commands (`cp`, `mv`,
/// `ln`); every operand for the target-oriented ones (`rm`, `tee`, `truncate`);
/// the operands after the script/mode for `sed`/`perl`/`chmod`; the `of=` value
/// for `dd`; and every quote-split token for the executors (`python -c`,
/// `node -e`, `find -exec`, `xargs`), whose argument is code that may name a
/// garden path.
fn mutator_operands(first: &str, toks: &[&str]) -> Vec<String> {
    let operands: Vec<&str> = toks
        .iter()
        .skip(1)
        .filter(|t| !t.starts_with('-') && !t.contains('='))
        .copied()
        .collect();
    match first {
        "cp" | "mv" | "ln" => operands
            .last()
            .map(|s| vec![s.to_string()])
            .unwrap_or_default(),
        "rm" | "tee" | "truncate" => operands.iter().map(|s| s.to_string()).collect(),
        "sed" | "perl" | "chmod" => operands.iter().skip(1).map(|s| s.to_string()).collect(),
        "dd" => toks
            .iter()
            .filter_map(|t| t.strip_prefix("of="))
            .map(str::to_string)
            .collect(),
        "python" | "python3" | "node" | "find" | "xargs" => {
            toks.iter().skip(1).map(|s| s.to_string()).collect()
        }
        _ => Vec::new(),
    }
}

/// Whether a path spelled `token` resolves under the garden (lexical, the same
/// containment [`write_refusal`] uses; a static string check on purpose).
fn path_in_garden(token: &str, cwd: &Path, garden_root: &Path, home: Option<&Path>) -> bool {
    !token.is_empty() && under_garden(&resolve_path(token, cwd, home), garden_root)
}

/// The shell gate (review 064 D22): the refusal for a `bash`/`shell` command
/// that (a) names a secret path, (b) is a git write command in a garden cwd, or
/// (c) names a garden path with a write operator/mutator. A static string check
/// on purpose — the plugin header calls it a speed bump, not a boundary.
pub fn shell_refusal(
    input: &Value,
    cwd: &Path,
    garden_root: &Path,
    home: Option<&Path>,
) -> Option<String> {
    let command = input
        .get("command")
        .or_else(|| input.get("cmd"))
        .and_then(Value::as_str)?
        .trim();
    if command.is_empty() {
        return None;
    }
    let lower = command.to_ascii_lowercase();

    // A git write command in a garden cwd mutates the repo the daemon owns.
    if under_garden(cwd, garden_root) && is_git_write_command(&lower) {
        return Some(format!(
            "REFUSED: `{command}` is a git write command in the garden. The garden's git state is \
             the daemon's to change: it commits on the verbs' behalf. Do not commit, push, reset \
             or otherwise mutate git state from the shell."
        ));
    }

    // A write operator or mutator that names a garden path.
    if has_write_mutator(&lower) {
        for seg in segments(command) {
            let toks = shell_tokens(seg);
            let Some(first) = toks.first() else { continue };
            for op in mutator_operands(first, &toks) {
                if path_in_garden(&op, cwd, garden_root, home) {
                    return Some(format!(
                        "REFUSED: this shell command writes into the garden (`{op}`). Garden files \
                         change only through softfig-mcp verbs, so the daemon stamps, indexes and \
                         commits the change (house rule 5). Do not work around the write guard \
                         with the shell."
                    ));
                }
            }
            for target in redirect_targets(seg) {
                if target != "&1"
                    && target != "&2"
                    && path_in_garden(target, cwd, garden_root, home)
                {
                    return Some(format!(
                        "REFUSED: this shell command redirects into the garden (`{target}`). Garden \
                         files change only through softfig-mcp verbs (house rule 5); do not work \
                         around the write guard with the shell."
                    ));
                }
            }
        }
    }
    None
}

/// Render `levels` (already filtered by the ledger) as one injection.
/// `root_label` names the root in the header. Empty when nothing qualifies.
/// Levels render shallow first; once the cap is reached, the rest become
/// one-line pointers (spec §2).
pub fn render(root_label: &str, levels: &[Level], sw: &Switches) -> String {
    if !sw.enabled || sw.detail == Detail::Off || (!sw.inject_router && !sw.inject_rules) {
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
        // opencode before 2.4 spelled it `filePath`.
        assert_eq!(
            touched_paths(
                "edit",
                &json!({"filePath": "a.md", "oldString": "x"}),
                cwd,
                Some(g)
            ),
            vec![PathBuf::from("/w/a.md")]
        );
        // A patch's targets live inside its text, whatever the key is called.
        let patch = "*** Begin Patch\n*** Update File: notes/a.md\n@@\n-x\n+y\n*** Add File: /g/b.md\n+z\n*** Delete File: c.md\n*** Update File: d.md\n*** Move to: e.md\n*** End Patch\n";
        assert_eq!(
            touched_paths("patch", &json!({"patchText": patch}), cwd, Some(g)),
            ["/g/b.md", "/w/c.md", "/w/d.md", "/w/e.md", "/w/notes/a.md"]
                .map(PathBuf::from)
                .to_vec()
        );
    }

    #[test]
    fn patch_paths_reads_only_patch_headers() {
        assert_eq!(
            patch_paths("plain text with no headers"),
            Vec::<&str>::new()
        );
        assert_eq!(patch_paths("*** Update File:   \n"), Vec::<&str>::new());
        assert_eq!(
            patch_paths("  *** Update File: x/y.md\n+*** Add File: not-a-header? no, it is\n"),
            vec!["x/y.md"]
        );
    }

    #[test]
    fn the_write_guard_refuses_garden_writes_and_names_the_stack_verbs() {
        let t = garden();
        let g = t.path();
        // A rule's `> Verbs:` line comes first.
        let msg = write_refusal(
            "edit",
            &json!({"path": "growlight/queue.toml", "oldString": "a", "newString": "b"}),
            g,
            g,
        )
        .unwrap();
        assert!(msg.contains("(growlight/queue.toml)"), "{msg}");
        assert!(
            msg.contains("Use `queue_update_entry`, `queue_add_entry`, `patch_file`"),
            "{msg}"
        );
        // An accretive folder implies the note verbs.
        let msg = write_refusal(
            "write",
            &json!({"path": g.join("audio/notes/001-x.md")}),
            Path::new("/elsewhere"),
            g,
        )
        .unwrap();
        assert!(
            msg.contains("Use `add_note`, `revise_note` instead"),
            "{msg}"
        );
        // Claude Code's spelling, and a patch that touches the garden among other files.
        assert!(write_refusal("Write", &json!({"file_path": g.join("meta/x.md")}), g, g).is_some());
        let patch = format!(
            "*** Begin Patch\n*** Update File: /tmp/x.rs\n*** Update File: {}\n*** End Patch\n",
            g.join("audio/CLAUDE.md").display()
        );
        let msg =
            write_refusal("patch", &json!({"patchText": patch}), Path::new("/tmp"), g).unwrap();
        assert!(msg.contains("(audio/CLAUDE.md)"), "{msg}");

        // Not a write tool, or not the garden: no refusal.
        assert!(write_refusal("read", &json!({"path": "growlight/x.md"}), g, g).is_none());
        assert!(
            write_refusal("softfig-mcp_add_note", &json!({"dir": "audio/notes"}), g, g).is_none()
        );
        assert!(write_refusal("edit", &json!({"path": "/tmp/x.rs"}), g, g).is_none());
        // A sibling whose name merely starts with the garden's is not the garden.
        let sibling = format!("{}-other/x.md", g.display());
        assert!(write_refusal("edit", &json!({"path": sibling}), g, g).is_none());
        // `..` can't climb out of the check.
        let escaped = format!("{}/../x.md", g.display());
        assert!(write_refusal("edit", &json!({"path": escaped}), g, g).is_none());
        let back_in = format!(
            "/tmp/../{}/meta/x.md",
            g.display().to_string().trim_start_matches('/')
        );
        assert!(write_refusal("edit", &json!({"path": back_in}), g, g).is_some());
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
        let mut sw = Switches::defaults_for(Harness::Opencode);
        sw.enabled = false;
        assert!(render("garden", &s, &sw).is_empty(), "the master switch");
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

    #[test]
    fn is_secret_path_matches_each_secret_shape_and_nothing_else() {
        let h = Path::new("/home/u");
        for p in [
            h.join(".ssh/id_rsa"),
            h.join(".gnupg/secret.asc"),
            h.join(".credentials.json"),
            h.join(".config/opencode/auth.json"),
            h.join(".softfig/vault/params.toml"),
            h.join("x/softfig/peers/keys"),
            h.join("dotfiles/secrets.toml"),
        ] {
            assert!(is_secret_path(&p), "{p:?}");
        }
        for p in [
            h.join("projects/garden/growlight/queue.toml"),
            h.join("notes/001-x.md"),
            PathBuf::from("/g/growlight/queue.toml"),
            h.join("secrets.toml.bak"),
        ] {
            assert!(!is_secret_path(&p), "{p:?}");
        }
    }

    #[test]
    fn expand_env_resolves_tilde_and_home_spellings() {
        let home = Path::new("/home/me");
        assert_eq!(
            expand_env("~/.ssh/id_rsa", Some(home)),
            "/home/me/.ssh/id_rsa"
        );
        assert_eq!(expand_env("~/", Some(home)), "/home/me/");
        assert_eq!(
            expand_env("$HOME/.gnupg/x", Some(home)),
            "/home/me/.gnupg/x"
        );
        assert_eq!(expand_env("${HOME}/x", Some(home)), "/home/me/x");
        assert_eq!(expand_env("/etc/hosts", Some(home)), "/etc/hosts");
        assert_eq!(expand_env("~/.ssh/id_rsa", None), "~/.ssh/id_rsa");
    }

    #[test]
    fn the_secret_guard_refuses_secret_reads_and_shell_commands_only() {
        let t = garden();
        let g = t.path();
        let home = tempfile::tempdir().unwrap();
        let home = home.path().to_path_buf();

        // read, grep, glob and list name a secret path in every spelling.
        for (tool, input) in [
            ("read", json!({"path": "~/.ssh/id_rsa"})),
            ("read", json!({"path": "$HOME/.gnupg/secret.asc"})),
            (
                "read",
                json!({"path": home.join(".softfig/vault/params.toml")}),
            ),
            ("grep", json!({"paths": ["~/.ssh/id_rsa"]})),
            ("glob", json!({"pattern": "~/.ssh/*"})),
            ("list", json!({"directory": "~/.gnupg"})),
        ] {
            let msg = secret_refusal(tool, &input, g, Some(&home)).unwrap();
            assert!(msg.contains("secret path"), "{tool} {input}: {msg}");
        }
        // A shell command naming a secret is refused under both tool names.
        assert!(
            secret_refusal(
                "bash",
                &json!({"command": "cat ~/.ssh/id_rsa"}),
                g,
                Some(&home)
            )
            .is_some()
        );
        assert!(
            secret_refusal(
                "shell",
                &json!({"command": "cat $HOME/.ssh/id_rsa"}),
                g,
                Some(&home)
            )
            .is_some()
        );

        // Ordinary reads and non-read tools pass.
        assert!(
            secret_refusal(
                "read",
                &json!({"path": "growlight/queue.toml"}),
                g,
                Some(&home)
            )
            .is_none()
        );
        assert!(secret_refusal("read", &json!({"path": "/etc/hosts"}), g, Some(&home)).is_none());
        assert!(
            secret_refusal("edit", &json!({"path": "~/.ssh/id_rsa"}), g, Some(&home)).is_none()
        );
        assert!(
            secret_refusal(
                "softfig-mcp_add_note",
                &json!({"dir": "notes"}),
                g,
                Some(&home)
            )
            .is_none()
        );
    }

    #[test]
    fn the_shell_gate_refuses_writes_into_the_garden_and_git_writes_but_not_reads() {
        let t = garden();
        let g = t.path();
        let home = tempfile::tempdir().unwrap();
        let home = home.path().to_path_buf();

        // Redirection into a garden file is refused; into /tmp is not.
        assert!(
            shell_refusal(
                &json!({"command": "echo x >> growlight/queue.toml"}),
                g,
                g,
                Some(&home)
            )
            .is_some()
        );
        assert!(shell_refusal(&json!({"command": "echo x > /tmp/y"}), g, g, Some(&home)).is_none());

        // git writes in a garden cwd are refused; git reads pass; outside the
        // garden a git write passes.
        assert!(shell_refusal(&json!({"command": "git status"}), g, g, Some(&home)).is_none());
        assert!(
            shell_refusal(&json!({"command": "git commit -am 'x'"}), g, g, Some(&home)).is_some()
        );
        let elsewhere = tempfile::tempdir().unwrap();
        assert!(
            shell_refusal(
                &json!({"command": "git commit -am 'x'"}),
                elsewhere.path(),
                g,
                Some(&home)
            )
            .is_none()
        );

        // A mutator naming a garden path is refused; a read-only command is not.
        for cmd in [
            "sed -i 's/a/b/' growlight/queue.toml",
            "rm growlight/queue.toml",
            "cp /tmp/x growlight/y",
            "mv growlight/a growlight/b",
            "printf x >> growlight/queue.toml",
        ] {
            assert!(
                shell_refusal(&json!({"command": cmd}), g, g, Some(&home)).is_some(),
                "{cmd}"
            );
        }
        assert!(
            shell_refusal(
                &json!({"command": "cat growlight/queue.toml"}),
                g,
                g,
                Some(&home)
            )
            .is_none()
        );

        // No command field, no refusal.
        assert!(shell_refusal(&json!({}), g, g, Some(&home)).is_none());
    }
}
