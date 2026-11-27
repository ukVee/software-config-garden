//! `softfig agents`: set up every coding harness on this device the same way
//! (garden `meta/spec-depth.md` §8, §8a, §8c).
//!
//! `scaffold` applies the shared renderer ([`softfig_ipc::agents`]) to the
//! device, and `scaffold --check` compares instead, exiting non-zero on any
//! difference. Install and upgrade run it. Its pieces:
//!
//! - **opencode**: the version pin, then the depth plugin in opencode's global
//!   `plugins/` dir (never in the garden, §8a). opencode 2.4.1 loads a file
//!   there for every instance, and the plugin acts only under the garden root.
//! - **Claude Code**: softfig's `PostToolUse` depth hook in the shared
//!   `~/.claude/settings.json`, merged so every other key and hook stays, or
//!   removed when the `[depth.harness.claude]` switches inject nothing.
//! - **login slots**: each slot's `projects` and `settings.json` are links to
//!   `~/.claude/`, so every slot shares one memory and one hook (§8c). A
//!   missing link is created; a slot whose copy forked is reported only.
//! - **garden**: keeperd's `agents_scaffold` op renders and writes the
//!   garden-root `opencode.json` and the claude-memory rule files.
//!
//! A target a system manager owns (a symlink into `/nix/store`, a read-only
//! dir) is never written: the scaffold says so, and `softfig agents render`
//! prints the file for that manager to ship. `--check` still compares it.
//!
//! Every file is a pure render of the binary's templates, the garden root,
//! the `softfig` path and the garden's `[depth]` switches, so two runs write
//! the same bytes and `--check` compares against a fresh render.

use std::fs;
use std::io::Write as _;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{Context, Result, anyhow, bail};
use clap::{Args, Subcommand, ValueEnum};
use serde_json::Value;
use softfig_ipc::ClientError;
use softfig_ipc::agents::{self, HookState};
use softfig_ipc::depth::{DepthConfig, Harness};
use softfig_ipc::verbs::{AgentsScaffoldArgs, AgentsScaffoldReply, ScaffoldFileState, StatusReply};
use softfig_ipc::{op, runtime_socket_path};

use crate::cmd_claude_login::store_slots;
use crate::cmd_daemon::try_daemon_call;
use crate::cmd_growlight::resolve_garden_root;

#[derive(Subcommand, Debug)]
pub enum AgentsCmd {
    /// Install softfig's guard and depth pieces for every harness on this
    /// device: the opencode plugin, the Claude Code depth hook, the login
    /// slots' shared links, and the garden's opencode config and memory
    /// rules. `--check` compares instead and exits non-zero on any drift.
    Scaffold(ScaffoldArgs),
    /// Print one rendered piece to stdout, for a device whose harness config
    /// a system manager (home-manager, …) owns.
    Render(RenderArgs),
    /// Take softfig's pieces off this device: the opencode plugin and the
    /// Claude Code depth hook. The garden's files and the login slots' links
    /// stay. `softfig uninstall` runs it.
    Remove,
}

#[derive(Args, Debug)]
pub struct ScaffoldArgs {
    /// Compare every piece against a fresh render; write nothing. Exits
    /// non-zero when anything is missing, drifted or unsupported.
    #[arg(long)]
    pub check: bool,
    /// The garden root (default: asked of the running daemon).
    #[arg(long)]
    pub garden_root: Option<PathBuf>,
    /// The `softfig` the plugin and hook call (default: this binary).
    #[arg(long)]
    pub softfig_bin: Option<PathBuf>,
    /// Allow `--softfig-bin` to name a binary other than this one, and
    /// `--garden-root` to name a garden other than the daemon's.
    #[arg(long)]
    pub force: bool,
}

#[derive(Args, Debug)]
pub struct RenderArgs {
    pub piece: Piece,
    /// The garden root (default: asked of the running daemon).
    #[arg(long)]
    pub garden_root: Option<PathBuf>,
    /// The `softfig` the plugin and hook call (default: this binary).
    #[arg(long)]
    pub softfig_bin: Option<PathBuf>,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
pub enum Piece {
    /// The opencode plugin, for `<opencode config>/plugins/softfig-depth.ts`.
    OpencodePlugin,
    /// The garden-root `opencode.json`.
    GardenOpencodeJson,
    /// softfig's Claude Code hook entries, as `{"PreToolUse": [...],
    /// "PostToolUse": [...]}`: the context gate and the depth hook.
    ClaudeHook,
    /// `growlight/memory-read.md`.
    MemoryRead,
    /// `growlight/memory-write.md`.
    MemoryWrite,
}

pub fn run(cmd: AgentsCmd) -> Result<()> {
    match cmd {
        AgentsCmd::Scaffold(args) => {
            // review 064 D4: the command that installs, redirects and removes the
            // guard is human-only — a fleet member (whose shell the floor allows)
            // must not be able to point it at another binary or take it out.
            refuse_loop_session("scaffold")?;
            scaffold(args)
        }
        AgentsCmd::Render(args) => render(args),
        AgentsCmd::Remove => {
            refuse_loop_session("remove")?;
            remove_device()
        }
    }
}

/// Refuse a non-plain session running `softfig agents <action>` (review 064 D4):
/// the guard-installing/removing command must never be reachable from the loop it
/// guards. The keeperd half already refuses members; this is the device half.
fn refuse_loop_session(action: &str) -> Result<()> {
    refuse_loop_session_kind(agents::SessionKind::from_env(), action)
}

/// [`refuse_loop_session`] with the session kind given, so a test can drive a
/// fleet/semi kind without touching the process env.
fn refuse_loop_session_kind(kind: agents::SessionKind, action: &str) -> Result<()> {
    if kind != agents::SessionKind::Plain {
        bail!(
            "member_not_allowed: a {kind} session may not `softfig agents {action}` — it installs \
             or removes the harness guard that runs the session. Run it from a plain session \
             instead.",
            kind = kind.as_str()
        );
    }
    Ok(())
}

// ---- report lines -----------------------------------------------------------

/// What one piece's check or write came to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Status {
    /// Equal to the fresh render.
    Current,
    /// This run wrote it.
    Written,
    /// This run removed it.
    Removed,
    /// Absent (check only; a write run writes it).
    Missing,
    /// Different from the render (check only).
    Drifted,
    /// Owned by a system manager; left alone.
    Managed,
    /// Nothing to do here: the harness isn't installed, the daemon isn't up.
    Skipped,
    /// A harness version outside the tested range: nothing installed for it.
    Unsupported,
    /// Something only a human can resolve: a forked slot, a settings file of
    /// the wrong shape, planted config.
    Problem,
}

impl Status {
    fn label(self) -> &'static str {
        match self {
            Status::Current => "current",
            Status::Written => "written",
            Status::Removed => "removed",
            Status::Missing => "missing",
            Status::Drifted => "drifted",
            Status::Managed => "managed",
            Status::Skipped => "skipped",
            Status::Unsupported => "UNSUPPORTED",
            Status::Problem => "PROBLEM",
        }
    }

    /// Whether this status makes the command exit non-zero.
    fn fails(self, check: bool) -> bool {
        match self {
            Status::Missing | Status::Drifted => check,
            Status::Unsupported | Status::Problem => true,
            _ => false,
        }
    }
}

#[derive(Debug, Clone)]
struct Line {
    status: Status,
    piece: String,
    detail: String,
}

impl Line {
    fn new(status: Status, piece: impl Into<String>, detail: impl Into<String>) -> Self {
        Self {
            status,
            piece: piece.into(),
            detail: detail.into(),
        }
    }
}

// ---- the device -------------------------------------------------------------

/// Where this device keeps each harness's files, and what opencode reports.
struct Device {
    /// opencode's global config dir (`$XDG_CONFIG_HOME/opencode`).
    opencode_dir: PathBuf,
    /// `opencode --version`, or `None` when opencode isn't on `PATH`.
    opencode_version: Option<String>,
    /// The shared Claude Code config dir, `~/.claude`.
    claude_home: PathBuf,
    /// The claude-login profile store.
    store: Option<PathBuf>,
}

impl Device {
    fn from_process() -> Result<Self> {
        let home = std::env::var_os("HOME")
            .map(PathBuf::from)
            .ok_or_else(|| anyhow!("HOME is not set"))?;
        let config = std::env::var_os("XDG_CONFIG_HOME")
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
            .unwrap_or_else(|| home.join(".config"));
        let opencode_version = Command::new("opencode")
            .arg("--version")
            .stdin(std::process::Stdio::null())
            .output()
            .ok()
            .filter(|o| o.status.success())
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string());
        Ok(Self {
            opencode_dir: config.join("opencode"),
            opencode_version,
            claude_home: home.join(".claude"),
            store: softfig_ipc::claude_profiles::store_root_from_env(),
        })
    }
}

/// What the device-side renders need.
struct Inputs<'a> {
    garden_root: &'a Path,
    softfig_bin: &'a Path,
    cfg: &'a DepthConfig,
    check: bool,
}

/// Every device-side piece, in report order.
fn device_lines(dev: &Device, inp: &Inputs) -> Vec<Line> {
    let mut lines = Vec::new();
    lines.extend(opencode_lines(dev, inp));
    lines.extend(claude_lines(dev, inp));
    lines.extend(slot_lines(dev, inp.check));
    lines
}

fn opencode_lines(dev: &Device, inp: &Inputs) -> Vec<Line> {
    let Some(version_text) = dev.opencode_version.as_deref() else {
        return vec![Line::new(
            Status::Skipped,
            "opencode",
            "not on PATH; nothing to guard",
        )];
    };
    let ((a, b, c), (x, y, z)) = agents::OPENCODE_SUPPORTED;
    let range = format!("{a}.{b}.{c} to below {x}.{y}.{z}");
    let Some(v) = agents::parse_version(version_text) else {
        return vec![Line::new(
            Status::Unsupported,
            "opencode",
            format!(
                "can't read a version from {version_text:?}; tested {range}. The plugin is not installed"
            ),
        )];
    };
    let shown = format!("{}.{}.{}", v.0, v.1, v.2);
    if !agents::opencode_supported(v) {
        return vec![Line::new(
            Status::Unsupported,
            "opencode",
            format!(
                "{shown} is outside the tested {range}; the plugin is not installed, rather than half-work"
            ),
        )];
    }
    let mut lines = vec![Line::new(
        Status::Current,
        "opencode",
        format!("{shown} (tested {range})"),
    )];
    let path = dev
        .opencode_dir
        .join("plugins")
        .join(agents::OPENCODE_PLUGIN_FILE);
    let text = agents::opencode_plugin(inp.garden_root, inp.softfig_bin);
    let mut line = file_line(
        "opencode plugin",
        &path,
        &text,
        inp.check,
        "opencode-plugin",
    );
    if line.status == Status::Written {
        line.detail.push_str(
            "; opencode's background service loads plugins when it starts an instance, so \
             restart it (`opencode service restart`) once no session is running",
        );
    }
    lines.push(line);
    lines
}

/// Compare `path` against `text`, and write it unless `check` or managed.
fn file_line(piece: &str, path: &Path, text: &str, check: bool, render_name: &str) -> Line {
    let shown = path.display().to_string();
    let current = match fs::read(path) {
        Ok(b) => Some(b == text.as_bytes()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => return Line::new(Status::Problem, piece, format!("{shown}: {e}")),
    };
    if current == Some(true) {
        return Line::new(Status::Current, piece, shown);
    }
    if let Some(owner) = managed_by(path) {
        let what = if current.is_some() {
            "differs from"
        } else {
            "is missing"
        };
        let status = if check {
            Status::Drifted
        } else {
            Status::Managed
        };
        return Line::new(
            status,
            piece,
            format!(
                "{shown} {what} the render and is owned by {owner}: ship \
                 `softfig agents render {render_name}` through it"
            ),
        );
    }
    if check {
        let status = if current.is_some() {
            Status::Drifted
        } else {
            Status::Missing
        };
        return Line::new(status, piece, shown);
    }
    match write_atomic(path, text.as_bytes(), 0o644) {
        Ok(()) => Line::new(Status::Written, piece, shown),
        Err(e) => Line::new(Status::Problem, piece, format!("{shown}: {e:#}")),
    }
}

/// Who owns `path` when softfig must not write it: a symlink on the way into
/// the Nix store (home-manager renders read-only store links), or a parent
/// dir this user can't write.
fn managed_by(path: &Path) -> Option<String> {
    let mut p = Some(path);
    while let Some(cur) = p {
        if fs::symlink_metadata(cur).is_ok_and(|m| m.file_type().is_symlink())
            && fs::canonicalize(cur).is_ok_and(|t| t.starts_with("/nix/store"))
        {
            return Some(format!("the Nix store (via {})", cur.display()));
        }
        p = cur.parent();
    }
    let dir = path.parent()?;
    let meta = fs::metadata(dir).ok()?;
    (meta.is_dir() && meta.permissions().mode() & 0o200 == 0)
        .then(|| format!("a read-only dir ({})", dir.display()))
}

/// Write `bytes` to `path` through a sibling temp file and a rename, creating
/// the parent dirs, with `mode`.
fn write_atomic(path: &Path, bytes: &[u8], mode: u32) -> Result<()> {
    let dir = path
        .parent()
        .ok_or_else(|| anyhow!("{} has no parent", path.display()))?;
    fs::create_dir_all(dir).with_context(|| format!("create {}", dir.display()))?;
    let name = path
        .file_name()
        .ok_or_else(|| anyhow!("{} has no file name", path.display()))?;
    let tmp = dir.join(format!(".{}.softfig-tmp", name.to_string_lossy()));
    {
        let mut f = fs::File::create(&tmp).with_context(|| format!("create {}", tmp.display()))?;
        f.write_all(bytes)?;
        f.set_permissions(fs::Permissions::from_mode(mode))?;
        f.sync_all()?;
    }
    fs::rename(&tmp, path).with_context(|| format!("rename onto {}", path.display()))
}

fn claude_lines(dev: &Device, inp: &Inputs) -> Vec<Line> {
    const PIECE: &str = "claude hook";
    if !dev.claude_home.is_dir() {
        return vec![Line::new(
            Status::Skipped,
            PIECE,
            format!(
                "{} doesn't exist; Claude Code isn't set up here",
                dev.claude_home.display()
            ),
        )];
    }
    let sw = inp.cfg.resolve(Harness::Claude, None).switches;
    let entries = agents::claude_hook_entries(inp.softfig_bin, inp.garden_root, &sw);
    let wanted = !entries.is_empty();
    let path = dev.claude_home.join("settings.json");
    let shown = path.display().to_string();
    let mut settings: Value = match fs::read_to_string(&path) {
        Ok(t) if t.trim().is_empty() => Value::Null,
        Ok(t) => match serde_json::from_str(&t) {
            Ok(v) => v,
            Err(e) => {
                return vec![Line::new(
                    Status::Problem,
                    PIECE,
                    format!("{shown} is not valid JSON ({e}); fix it by hand, then rerun"),
                )];
            }
        },
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Value::Null,
        Err(e) => return vec![Line::new(Status::Problem, PIECE, format!("{shown}: {e}"))],
    };
    let state = agents::claude_hook_state(&settings, &entries);
    let ok = if wanted {
        state == HookState::Current
    } else {
        state == HookState::Missing
    };
    let why = if wanted {
        ""
    } else {
        " (the claude switches inject nothing and set no token budget, so no hook)"
    };
    if ok {
        return vec![Line::new(Status::Current, PIECE, format!("{shown}{why}"))];
    }
    if let Some(owner) = managed_by(&path) {
        let status = if inp.check {
            Status::Drifted
        } else {
            Status::Managed
        };
        return vec![Line::new(
            status,
            PIECE,
            format!(
                "{shown} is owned by {owner}: add `softfig agents render claude-hook` to its \
                 hooks (PreToolUse and PostToolUse) through it"
            ),
        )];
    }
    if inp.check {
        let status = match (wanted, state) {
            (true, HookState::Missing) => Status::Missing,
            _ => Status::Drifted,
        };
        let detail = if wanted {
            shown
        } else {
            format!("{shown} still has softfig's hook{why}")
        };
        return vec![Line::new(status, PIECE, detail)];
    }
    if wanted {
        if let Err(e) = agents::apply_claude_hook(&mut settings, &entries) {
            return vec![Line::new(
                Status::Problem,
                PIECE,
                format!("{shown}: {e}; fix it by hand"),
            )];
        }
    } else {
        agents::remove_claude_hook(&mut settings);
    }
    // Keep the file's mode; Claude Code writes 0644 by default.
    let mode = fs::metadata(&path).map_or(0o644, |m| m.permissions().mode() & 0o7777);
    match write_atomic(&path, agents::pretty(&settings).as_bytes(), mode) {
        Ok(()) => vec![Line::new(Status::Written, PIECE, format!("{shown}{why}"))],
        Err(e) => vec![Line::new(Status::Problem, PIECE, format!("{shown}: {e:#}"))],
    }
}

/// The slot entries every slot must share with `~/.claude` for one memory
/// and one depth hook (spec-depth §8c).
const SLOT_SHARED: [&str; 2] = ["projects", "settings.json"];

fn slot_lines(dev: &Device, check: bool) -> Vec<Line> {
    let Some(store) = dev.store.as_deref() else {
        return Vec::new();
    };
    let slots = match store_slots(store) {
        Ok(s) => s,
        Err(e) => return vec![Line::new(Status::Problem, "login slots", format!("{e:#}"))],
    };
    let mut lines = Vec::new();
    for slot in slots {
        for name in SLOT_SHARED {
            let piece = format!("slot {slot}");
            let src = dev.claude_home.join(name);
            let dst = store.join(&slot).join(name);
            let shown = dst.display().to_string();
            match fs::symlink_metadata(&dst) {
                Err(_) if !src.exists() => {}
                Err(_) if check => lines.push(Line::new(
                    Status::Missing,
                    piece,
                    format!("{shown} → {}", src.display()),
                )),
                Err(_) => match symlink(&src, &dst) {
                    Ok(()) => lines.push(Line::new(
                        Status::Written,
                        piece,
                        format!("{shown} → {}", src.display()),
                    )),
                    Err(e) => {
                        lines.push(Line::new(Status::Problem, piece, format!("{shown}: {e}")))
                    }
                },
                Ok(m) if m.file_type().is_symlink() => match fs::read_link(&dst) {
                    Ok(t) if t == src && dst.exists() => {
                        lines.push(Line::new(Status::Current, piece, shown));
                    }
                    Ok(t) => lines.push(Line::new(
                        Status::Problem,
                        piece,
                        format!(
                            "{shown} links to {}, not {}: this slot's {name} has forked; see \
                             `softfig claude-login doctor`",
                            t.display(),
                            src.display()
                        ),
                    )),
                    Err(e) => {
                        lines.push(Line::new(Status::Problem, piece, format!("{shown}: {e}")))
                    }
                },
                Ok(_) => lines.push(Line::new(
                    Status::Problem,
                    piece,
                    format!(
                        "{shown} is a real {}, not the link to {}: this slot's {name} has \
                         forked. Merge it by hand, then relink (`softfig claude-login doctor`)",
                        if name == "projects" { "dir" } else { "file" },
                        src.display()
                    ),
                )),
            }
        }
    }
    lines
}

// ---- removal ----------------------------------------------------------------

/// softfig's device pieces taken out: the plugin file and the hook entry. A
/// managed target is reported, never touched.
fn remove_lines(dev: &Device) -> Vec<Line> {
    let mut lines = Vec::new();
    let plugin = dev
        .opencode_dir
        .join("plugins")
        .join(agents::OPENCODE_PLUGIN_FILE);
    let shown = plugin.display().to_string();
    lines.push(match fs::symlink_metadata(&plugin) {
        Err(_) => Line::new(
            Status::Current,
            "opencode plugin",
            format!("{shown} absent"),
        ),
        Ok(_) => match managed_by(&plugin) {
            Some(owner) => Line::new(
                Status::Managed,
                "opencode plugin",
                format!("{shown} is owned by {owner}: remove it there"),
            ),
            None => match fs::remove_file(&plugin) {
                Ok(()) => Line::new(Status::Removed, "opencode plugin", shown),
                Err(e) => Line::new(Status::Problem, "opencode plugin", format!("{shown}: {e}")),
            },
        },
    });

    let path = dev.claude_home.join("settings.json");
    let shown = path.display().to_string();
    let mut settings: Value = match fs::read_to_string(&path) {
        Err(_) => {
            lines.push(Line::new(
                Status::Current,
                "claude hook",
                format!("{shown} absent"),
            ));
            return lines;
        }
        Ok(t) => match serde_json::from_str(&t) {
            Ok(v) => v,
            Err(e) => {
                lines.push(Line::new(
                    Status::Problem,
                    "claude hook",
                    format!("{shown} is not valid JSON ({e}); remove softfig's hook by hand"),
                ));
                return lines;
            }
        },
    };
    let mut probe = settings.clone();
    if !agents::remove_claude_hook(&mut probe) {
        lines.push(Line::new(
            Status::Current,
            "claude hook",
            format!("{shown} has none"),
        ));
        return lines;
    }
    if let Some(owner) = managed_by(&path) {
        lines.push(Line::new(
            Status::Managed,
            "claude hook",
            format!("{shown} is owned by {owner}: remove softfig's hook there"),
        ));
        return lines;
    }
    agents::remove_claude_hook(&mut settings);
    let mode = fs::metadata(&path).map_or(0o644, |m| m.permissions().mode() & 0o7777);
    lines.push(
        match write_atomic(&path, agents::pretty(&settings).as_bytes(), mode) {
            Ok(()) => Line::new(Status::Removed, "claude hook", shown),
            Err(e) => Line::new(Status::Problem, "claude hook", format!("{shown}: {e:#}")),
        },
    );
    lines
}

/// `softfig agents remove`, and the step `softfig uninstall` runs.
pub(crate) fn remove_device() -> Result<()> {
    let lines = remove_lines(&Device::from_process()?);
    print_lines(&lines);
    let failing = lines.iter().filter(|l| l.status == Status::Problem).count();
    if failing > 0 {
        bail!("{failing} piece(s) need a human");
    }
    Ok(())
}

fn print_lines(lines: &[Line]) {
    for l in lines {
        println!("  {:<11} {:<16} {}", l.status.label(), l.piece, l.detail);
    }
}

// ---- the garden -------------------------------------------------------------

fn garden_lines(socket: &Path, check: bool) -> Vec<Line> {
    let args = serde_json::to_value(AgentsScaffoldArgs { check }).unwrap();
    let value = match try_daemon_call(socket, op::AGENTS_SCAFFOLD, args) {
        Ok(Some(v)) => v,
        Ok(None) => {
            return vec![Line::new(
                Status::Skipped,
                "garden",
                "no daemon running: garden files not checked (start and unlock it, then rerun)",
            )];
        }
        Err(ClientError::Daemon { kind, message }) => {
            return vec![Line::new(
                Status::Skipped,
                "garden",
                format!("the daemon refused ({kind:?}): {message}"),
            )];
        }
        Err(e) => return vec![Line::new(Status::Skipped, "garden", e.to_string())],
    };
    let reply: AgentsScaffoldReply = match serde_json::from_value(value) {
        Ok(r) => r,
        Err(e) => return vec![Line::new(Status::Problem, "garden", format!("reply: {e}"))],
    };
    let mut lines = Vec::new();
    if let Some(w) = reply.config_warning {
        lines.push(Line::new(Status::Problem, "garden [depth]", w));
    }
    for f in reply.files {
        let status = match (f.written, f.state) {
            (true, _) => Status::Written,
            (false, ScaffoldFileState::Current) => Status::Current,
            (false, ScaffoldFileState::Missing) => Status::Missing,
            (false, ScaffoldFileState::Drifted) => Status::Drifted,
        };
        lines.push(Line::new(status, "garden", f.path));
    }
    for u in reply.unexpected {
        lines.push(Line::new(
            Status::Problem,
            "garden",
            format!(
                "{u} at the garden root can start code in every session opened there; the \
                 scaffold never writes it. Inspect it and remove it by hand"
            ),
        ));
    }
    if reply.committed {
        lines.push(Line::new(
            Status::Written,
            "garden",
            format!("commit {}", short(&reply.hash)),
        ));
    }
    lines
}

fn short(hash: &str) -> &str {
    &hash[..hash.len().min(12)]
}

// ---- commands ---------------------------------------------------------------

/// The garden root and the switches, as both subcommands need them.
fn garden_and_config(override_: Option<PathBuf>) -> Result<(PathBuf, DepthConfig, Option<String>)> {
    let socket = runtime_socket_path().map_err(|e| anyhow!("{e}"))?;
    let root = resolve_garden_root(&socket, override_)
        .context("the plugin and the hook name the garden root")?;
    let (cfg, warning) = match DepthConfig::load(&root) {
        Ok(cfg) => (cfg, None),
        Err(e) => (
            DepthConfig::default(),
            Some(format!("{e}; rendered the compiled defaults")),
        ),
    };
    Ok((root, cfg, warning))
}

fn softfig_bin(override_: Option<PathBuf>) -> PathBuf {
    override_
        .unwrap_or_else(|| std::env::current_exe().unwrap_or_else(|_| PathBuf::from("softfig")))
}

/// The running `softfig` executable, canonicalised (review 064 D4's baseline).
fn running_softfig_bin() -> Option<PathBuf> {
    std::env::current_exe()
        .ok()
        .and_then(|p| fs::canonicalize(p).ok())
}

/// Refuse a `--softfig-bin` that is not this binary (review 064 D4): a member who
/// could name the binary the plugin and hook call would redirect every later
/// Claude tool call to `/tmp/evil`. `--force` overrides. Both paths are
/// canonicalised first, so an alternate spelling (a symlink) of the same binary
/// passes.
fn check_softfig_bin(softfig_bin: Option<&Path>, force: bool) -> Result<()> {
    let Some(wanted) = softfig_bin else {
        return Ok(());
    };
    if force {
        return Ok(());
    }
    let Some(running) = running_softfig_bin() else {
        bail!(
            "cannot resolve the running softfig binary to check --softfig-bin; pass --force to \
             override"
        );
    };
    let wanted = fs::canonicalize(wanted)
        .with_context(|| format!("canonicalise --softfig-bin {}", wanted.display()))?;
    if wanted != running {
        bail!(
            "--softfig-bin {} is not this binary ({}); the plugin and hook would call a binary \
             softfig did not install them with. Pass --force to override",
            wanted.display(),
            running.display()
        );
    }
    Ok(())
}

/// The daemon's reported garden root, if a daemon is reachable (review 064 D4's
/// other half: `--garden-root` must not silently scope the guard to a different
/// tree than the one the daemon serves).
fn daemon_garden_root(socket: &Path) -> Option<PathBuf> {
    let value = try_daemon_call(socket, op::STATUS, serde_json::Value::Null).ok()??;
    let reply: StatusReply = serde_json::from_value(value).ok()?;
    let root = PathBuf::from(reply.garden_root);
    root.is_absolute().then_some(root)
}

/// Refuse a `--garden-root` that disagrees with the daemon's garden (review 064
/// D4), unless `--force`. With no daemon root there is nothing to disagree with,
/// so the override stands (it was already canonicalised by `resolve_garden_root`).
fn check_garden_root(given: Option<&Path>, daemon_root: Option<&Path>, force: bool) -> Result<()> {
    let Some(given) = given else {
        return Ok(());
    };
    if force {
        return Ok(());
    }
    let Some(daemon_root) = daemon_root else {
        return Ok(());
    };
    let given = fs::canonicalize(given)
        .with_context(|| format!("canonicalise --garden-root {}", given.display()))?;
    let daemon_root = fs::canonicalize(daemon_root).unwrap_or_else(|_| daemon_root.to_path_buf());
    if given != daemon_root {
        bail!(
            "--garden-root {} disagrees with the daemon's garden {}; the plugin and hook would \
             guard a different tree than the garden the daemon serves. Pass --force to override",
            given.display(),
            daemon_root.display()
        );
    }
    Ok(())
}

fn scaffold(args: ScaffoldArgs) -> Result<()> {
    // review 064 D4: the command that installs, redirects and removes the guard
    // takes no privilege from its own half — a loop session's override of the
    // binary or the garden root is refused unless the human says --force.
    check_softfig_bin(args.softfig_bin.as_deref(), args.force)?;
    let socket = runtime_socket_path().map_err(|e| anyhow!("{e}"))?;
    let daemon_root = daemon_garden_root(&socket);
    check_garden_root(
        args.garden_root.as_deref(),
        daemon_root.as_deref(),
        args.force,
    )?;

    let (garden_root, cfg, warning) = garden_and_config(args.garden_root)?;
    if let Some(w) = &warning {
        eprintln!("softfig agents: {w}");
    }
    let bin = softfig_bin(args.softfig_bin);
    let dev = Device::from_process()?;
    let inp = Inputs {
        garden_root: &garden_root,
        softfig_bin: &bin,
        cfg: &cfg,
        check: args.check,
    };
    let mut lines = device_lines(&dev, &inp);
    lines.extend(garden_lines(&socket, args.check));

    println!(
        "softfig agents scaffold{}  garden {}  softfig {}",
        if args.check { " --check" } else { "" },
        garden_root.display(),
        bin.display()
    );
    print_lines(&lines);
    let failing = lines.iter().filter(|l| l.status.fails(args.check)).count();
    if failing > 0 {
        bail!(
            "{failing} piece(s) {}",
            if args.check {
                "differ from this build's render"
            } else {
                "need a human"
            }
        );
    }
    Ok(())
}

fn render(args: RenderArgs) -> Result<()> {
    let text = match args.piece {
        Piece::MemoryRead => agents::MEMORY_READ_MD.to_string(),
        Piece::MemoryWrite => agents::MEMORY_WRITE_MD.to_string(),
        piece => {
            let (root, cfg, warning) = garden_and_config(args.garden_root)?;
            if let Some(w) = warning {
                eprintln!("softfig agents: {w}");
            }
            let bin = softfig_bin(args.softfig_bin);
            match piece {
                Piece::OpencodePlugin => agents::opencode_plugin(&root, &bin),
                Piece::GardenOpencodeJson => {
                    agents::garden_opencode_json(&cfg.resolve(Harness::Opencode, None).switches)
                }
                Piece::ClaudeHook => {
                    let sw = cfg.resolve(Harness::Claude, None).switches;
                    let mut by_event = serde_json::Map::new();
                    for (event, entry) in agents::claude_hook_entries(&bin, &root, &sw) {
                        by_event.insert(event.to_string(), serde_json::json!([entry]));
                    }
                    agents::pretty(&Value::Object(by_event))
                }
                Piece::MemoryRead | Piece::MemoryWrite => unreachable!(),
            }
        }
    };
    print!("{text}");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Fx {
        _tmp: tempfile::TempDir,
        dev: Device,
        garden: PathBuf,
        bin: PathBuf,
        cfg: DepthConfig,
    }

    fn fx(opencode: Option<&str>) -> Fx {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().join("home");
        let claude_home = home.join(".claude");
        fs::create_dir_all(claude_home.join("projects")).unwrap();
        let store = home.join(".local/share/softfig/claude-profiles");
        fs::create_dir_all(store.join("slot1")).unwrap();
        Fx {
            dev: Device {
                opencode_dir: home.join(".config/opencode"),
                opencode_version: opencode.map(str::to_string),
                claude_home,
                store: Some(store),
            },
            garden: tmp.path().join("garden"),
            bin: PathBuf::from("/usr/bin/softfig"),
            cfg: DepthConfig::default(),
            _tmp: tmp,
        }
    }

    fn run(fx: &Fx, check: bool) -> Vec<Line> {
        let inp = Inputs {
            garden_root: &fx.garden,
            softfig_bin: &fx.bin,
            cfg: &fx.cfg,
            check,
        };
        device_lines(&fx.dev, &inp)
    }

    fn statuses(lines: &[Line]) -> Vec<(String, Status)> {
        lines.iter().map(|l| (l.piece.clone(), l.status)).collect()
    }

    /// Every file under `dir`, path → bytes (symlinks as their target).
    fn snapshot(dir: &Path) -> Vec<(PathBuf, Vec<u8>)> {
        let mut out = Vec::new();
        let mut stack = vec![dir.to_path_buf()];
        while let Some(d) = stack.pop() {
            for e in fs::read_dir(&d).unwrap() {
                let p = e.unwrap().path();
                let m = fs::symlink_metadata(&p).unwrap();
                if m.file_type().is_symlink() {
                    out.push((
                        p.clone(),
                        fs::read_link(&p)
                            .unwrap()
                            .into_os_string()
                            .into_encoded_bytes(),
                    ));
                } else if m.is_dir() {
                    stack.push(p);
                } else {
                    out.push((p.clone(), fs::read(&p).unwrap()));
                }
            }
        }
        out.sort();
        out
    }

    #[test]
    fn a_clean_home_is_all_missing_then_written_then_current_and_two_runs_match() {
        let fx = fx(Some("opencode v2.4.1"));
        let check = run(&fx, true);
        assert!(check.iter().any(|l| l.status.fails(true)), "{check:?}");
        assert!(
            !fx.dev.opencode_dir.join("plugins").exists(),
            "check wrote nothing"
        );

        let first = run(&fx, false);
        assert!(!first.iter().any(|l| l.status.fails(false)), "{first:?}");
        assert_eq!(
            statuses(&first),
            [
                ("opencode".to_string(), Status::Current),
                ("opencode plugin".to_string(), Status::Written),
                ("claude hook".to_string(), Status::Written),
                ("slot slot1".to_string(), Status::Written),
                ("slot slot1".to_string(), Status::Written),
            ],
            "the hook created ~/.claude/settings.json, so the slot links it too"
        );
        let home = fx.dev.claude_home.parent().unwrap().to_path_buf();
        let after_first = snapshot(&home);

        let second = run(&fx, false);
        assert!(
            second.iter().all(|l| l.status == Status::Current),
            "{second:?}"
        );
        assert_eq!(snapshot(&home), after_first, "a second run changes no byte");
        let check = run(&fx, true);
        assert!(!check.iter().any(|l| l.status.fails(true)), "{check:?}");

        // The installed files are the renders.
        let plugin =
            fs::read_to_string(fx.dev.opencode_dir.join("plugins/softfig-depth.ts")).unwrap();
        assert_eq!(plugin, agents::opencode_plugin(&fx.garden, &fx.bin));
        let settings: Value = serde_json::from_str(
            &fs::read_to_string(fx.dev.claude_home.join("settings.json")).unwrap(),
        )
        .unwrap();
        let claude = fx.cfg.resolve(Harness::Claude, None).switches;
        assert_eq!(
            agents::claude_hook_state(
                &settings,
                &agents::claude_hook_entries(&fx.bin, &fx.garden, &claude)
            ),
            HookState::Current
        );
        assert_eq!(
            settings["hooks"]["PreToolUse"].as_array().unwrap().len(),
            1,
            "the gate"
        );
    }

    #[test]
    fn a_hand_edit_fails_the_check_and_the_scaffold_restores_it() {
        let fx = fx(Some("2.3.0"));
        run(&fx, false);
        let plugin = fx.dev.opencode_dir.join("plugins/softfig-depth.ts");
        fs::write(&plugin, "export default {}\n").unwrap();
        let check = run(&fx, true);
        assert!(
            statuses(&check).contains(&("opencode plugin".into(), Status::Drifted)),
            "{check:?}"
        );
        assert!(check.iter().any(|l| l.status.fails(true)));
        run(&fx, false);
        assert_eq!(
            fs::read_to_string(&plugin).unwrap(),
            agents::opencode_plugin(&fx.garden, &fx.bin)
        );
    }

    #[test]
    fn the_hook_merge_keeps_the_humans_settings() {
        let fx = fx(None);
        let path = fx.dev.claude_home.join("settings.json");
        let theirs = serde_json::json!({
            "model": "opus",
            "hooks": {"PostToolUse": [{"matcher": "Bash", "hooks": [{"type": "command", "command": "x"}]}]}
        });
        fs::write(&path, theirs.to_string()).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        run(&fx, false);
        let after: Value = serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(after["model"], "opus");
        assert_eq!(
            after["hooks"]["PostToolUse"][0],
            theirs["hooks"]["PostToolUse"][0]
        );
        assert_eq!(after["hooks"]["PostToolUse"].as_array().unwrap().len(), 2);
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600,
            "mode kept"
        );
    }

    #[test]
    fn switches_that_inject_nothing_remove_the_hook() {
        let mut fx = fx(None);
        run(&fx, false);
        fx.cfg = DepthConfig::parse(
            "[depth.harness.claude]\ndetail = \"off\"\ncontext_budget = \"percent\"\n",
        )
        .unwrap();
        let check = run(&fx, true);
        assert!(
            statuses(&check).contains(&("claude hook".into(), Status::Drifted)),
            "{check:?}"
        );
        run(&fx, false);
        let after: Value = serde_json::from_str(
            &fs::read_to_string(fx.dev.claude_home.join("settings.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(after["hooks"]["PostToolUse"], serde_json::json!([]));
        assert_eq!(after["hooks"]["PreToolUse"], serde_json::json!([]));
        assert!(run(&fx, true).iter().all(|l| !l.status.fails(true)));
    }

    #[test]
    fn remove_takes_out_the_plugin_and_only_our_hook() {
        let fx = fx(Some("2.4.1"));
        let path = fx.dev.claude_home.join("settings.json");
        let theirs =
            serde_json::json!({"matcher": "Bash", "hooks": [{"type": "command", "command": "x"}]});
        fs::write(
            &path,
            serde_json::json!({"hooks": {"PostToolUse": [theirs]}}).to_string(),
        )
        .unwrap();
        run(&fx, false);
        let lines = remove_lines(&fx.dev);
        assert_eq!(
            statuses(&lines),
            [
                ("opencode plugin".into(), Status::Removed),
                ("claude hook".into(), Status::Removed)
            ]
        );
        assert!(
            !fx.dev
                .opencode_dir
                .join("plugins/softfig-depth.ts")
                .exists()
        );
        let after: Value = serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(after["hooks"]["PostToolUse"], serde_json::json!([theirs]));
        // A second removal finds nothing to do.
        assert!(
            remove_lines(&fx.dev)
                .iter()
                .all(|l| l.status == Status::Current)
        );
    }

    #[test]
    fn a_settings_file_that_is_not_json_is_left_alone() {
        let fx = fx(None);
        let path = fx.dev.claude_home.join("settings.json");
        fs::write(&path, "{ not json").unwrap();
        let lines = run(&fx, false);
        assert!(statuses(&lines).contains(&("claude hook".into(), Status::Problem)));
        assert_eq!(fs::read_to_string(&path).unwrap(), "{ not json");
    }

    #[test]
    fn an_unsupported_or_absent_opencode_installs_no_plugin() {
        for (v, want) in [
            (Some("opencode v1.14.2"), Status::Unsupported),
            (Some("opencode v2.5.0"), Status::Unsupported),
            (Some("garbage"), Status::Unsupported),
            (None, Status::Skipped),
        ] {
            let fx = fx(v);
            let lines = run(&fx, false);
            assert_eq!(lines[0].status, want, "{v:?}: {lines:?}");
            assert!(!lines.iter().any(|l| l.piece == "opencode plugin"));
            assert!(!fx.dev.opencode_dir.join("plugins").exists());
            assert_eq!(want.fails(false), want == Status::Unsupported);
        }
    }

    #[test]
    fn a_forked_slot_is_reported_and_never_touched() {
        let fx = fx(None);
        let slot = fx.dev.store.as_ref().unwrap().join("slot1");
        fs::create_dir_all(slot.join("projects/-x/memory")).unwrap();
        fs::write(slot.join("projects/-x/memory/MEMORY.md"), "mine").unwrap();
        let lines = run(&fx, false);
        let forked: Vec<_> = lines
            .iter()
            .filter(|l| l.status == Status::Problem)
            .collect();
        assert_eq!(forked.len(), 1, "{lines:?}");
        assert!(
            forked[0].detail.contains("projects has forked"),
            "{}",
            forked[0].detail
        );
        assert_eq!(
            fs::read_to_string(slot.join("projects/-x/memory/MEMORY.md")).unwrap(),
            "mine"
        );
    }

    #[test]
    fn a_nix_store_link_is_managed_not_written() {
        let fx = fx(Some("2.4.1"));
        // A link into /nix/store can't be faked without a store, so use the
        // read-only-dir form of the same rule.
        let plugins = fx.dev.opencode_dir.join("plugins");
        fs::create_dir_all(&plugins).unwrap();
        fs::set_permissions(&plugins, fs::Permissions::from_mode(0o555)).unwrap();
        let lines = run(&fx, false);
        let plugin = lines.iter().find(|l| l.piece == "opencode plugin").unwrap();
        assert_eq!(plugin.status, Status::Managed, "{plugin:?}");
        assert!(
            plugin
                .detail
                .contains("softfig agents render opencode-plugin")
        );
        assert!(!plugins.join("softfig-depth.ts").exists());
        let check = run(&fx, true);
        assert!(
            check
                .iter()
                .any(|l| l.piece == "opencode plugin" && l.status == Status::Drifted)
        );
        fs::set_permissions(&plugins, fs::Permissions::from_mode(0o755)).unwrap();
    }

    #[test]
    fn a_loop_session_cannot_scaffold_or_remove() {
        // review 064 D4: a fleet/semi session's shell is allowed by the floor, so
        // the guard-installing/removing command must refuse it in its own half.
        for kind in [agents::SessionKind::Fleet, agents::SessionKind::Semi] {
            for action in ["scaffold", "remove"] {
                let err = refuse_loop_session_kind(kind, action).unwrap_err();
                assert!(
                    err.to_string().starts_with("member_not_allowed:"),
                    "{kind:?} {action}: {err}"
                );
            }
        }
        for action in ["scaffold", "remove"] {
            assert!(refuse_loop_session_kind(agents::SessionKind::Plain, action).is_ok());
        }
    }

    #[test]
    fn a_mismatched_bin_is_refused_unless_forced() {
        let tmp = tempfile::tempdir().unwrap();
        let evil = tmp.path().join("evil");
        fs::write(&evil, "").unwrap();

        let err = check_softfig_bin(Some(&evil), false).unwrap_err();
        assert!(err.to_string().contains("is not this binary"), "{err}");
        // --force overrides, and no override means "this binary" (nothing to check).
        assert!(check_softfig_bin(Some(&evil), true).is_ok());
        assert!(check_softfig_bin(None, false).is_ok());
        // The running binary itself passes even when named explicitly (canonicalised).
        let me = std::env::current_exe().unwrap();
        assert!(check_softfig_bin(Some(&me), false).is_ok());
    }

    #[test]
    fn a_garden_root_that_disagrees_with_the_daemon_is_refused_unless_forced() {
        let tmp = tempfile::tempdir().unwrap();
        let daemon_garden = tmp.path().join("daemon-garden");
        let other = tmp.path().join("other");
        fs::create_dir_all(&daemon_garden).unwrap();
        fs::create_dir_all(&other).unwrap();

        let err = check_garden_root(Some(&other), Some(&daemon_garden), false).unwrap_err();
        assert!(err.to_string().contains("disagrees"), "{err}");
        assert!(check_garden_root(Some(&other), Some(&daemon_garden), true).is_ok());
        assert!(check_garden_root(Some(&daemon_garden), Some(&daemon_garden), false).is_ok());
        // No override, and no daemon root: nothing to refuse.
        assert!(check_garden_root(None, None, false).is_ok());
        assert!(check_garden_root(Some(&other), None, false).is_ok());
    }
}
