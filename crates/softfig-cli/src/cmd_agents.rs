//! `softfig agents`: set up every coding harness on this device the same way
//! (garden `meta/spec-depth.md` §8, §8a, §8c).
//!
//! `scaffold` applies the shared renderer ([`softfig_ipc::agents`]) to the
//! device, and `scaffold --check` compares instead, exiting non-zero on any
//! difference *and* on any piece it could not verify at all (`UNVERIFIED`: no
//! daemon, a locked one, an absent harness). Install and upgrade run it. Its
//! pieces:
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
//! A target softfig did not create (any symlink at the path — a home-manager
//! `xdg.configFile` link, a dotfiles link — a link into `/nix/store` on the way,
//! or a read-only dir) is never written: the scaffold says so and prints the
//! `xdg.configFile` / `home.file` snippet that ships the render instead.
//! `--check` still compares it. The bytes of any write land through a unique
//! temp file renamed into place, and a symlinked target is resolved first, so a
//! link is never replaced by a plain file (review 064 D29).
//!
//! Every file is a pure render of the binary's templates, the garden root,
//! the `softfig` path and the garden's `[depth]` switches, so two runs write
//! the same bytes and `--check` compares against a fresh render.
//!
//! A `[depth]` table that doesn't parse is refused before anything is written
//! or committed (review 064 D12): rendering the compiled defaults instead would
//! install the wrong guard under a warning and then commit it.

use std::fs;
use std::io::Write as _;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt, symlink};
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
    /// Nothing to do here: the harness isn't installed, and this run writes.
    Skipped,
    /// Nothing could be compared: no daemon, a locked one, an absent harness.
    /// A `--check` that verified nothing must not exit 0 (review 064 D8).
    Unverified,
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
            Status::Unverified => "UNVERIFIED",
            Status::Unsupported => "UNSUPPORTED",
            Status::Problem => "PROBLEM",
        }
    }

    /// Whether this status makes the command exit non-zero.
    fn fails(self, check: bool) -> bool {
        match self {
            Status::Missing | Status::Drifted | Status::Unverified => check,
            Status::Unsupported | Status::Problem => true,
            _ => false,
        }
    }

    /// The status of a piece a check could not see. A write run has nothing to
    /// compare and says `skipped`; a `--check` that verified nothing must not
    /// read as success (review 064 D8).
    fn unseen(check: bool) -> Self {
        if check {
            Status::Unverified
        } else {
            Status::Skipped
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
            Status::unseen(inp.check),
            "opencode",
            if inp.check {
                "not on PATH, so the plugin could not be verified"
            } else {
                "not on PATH; nothing to guard"
            },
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
                "{shown} {what} the render and is owned by {owner}: ship it from your config, \
                 e.g. {}",
                ship_snippet(path, render_name)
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

/// Who owns `path` when softfig must not write it: a symlink softfig did not
/// make (the scaffold writes plain files, so a link is a person's or a system
/// manager's — a home-manager `xdg.configFile` link into the Nix store, a
/// dotfiles link), a link on the way into the Nix store, or a parent dir this
/// user can't write. Renaming onto a link replaces the link itself, and writing
/// through it lands bytes in a tree softfig doesn't own, so either way the piece
/// is reported and `softfig agents render` is offered instead (review 064 D29).
fn managed_by(path: &Path) -> Option<String> {
    let mut p = Some(path);
    while let Some(cur) = p {
        if fs::symlink_metadata(cur).is_ok_and(|m| m.file_type().is_symlink()) {
            // The target itself is always somebody else's link. An ancestor
            // directory is only manager-owned when it leads into the read-only
            // Nix store: a `~/.config` that this user linked to a dotfiles repo
            // is still theirs, and a new file beside it is fine.
            if cur == path {
                let target = fs::read_link(cur)
                    .map(|t| t.display().to_string())
                    .unwrap_or_default();
                return Some(format!("a symlink ({} -> {target})", cur.display()));
            }
            if fs::canonicalize(cur).is_ok_and(|t| t.starts_with("/nix/store")) {
                return Some(format!("the Nix store (via {})", cur.display()));
            }
        }
        p = cur.parent();
    }
    let dir = path.parent()?;
    let meta = fs::metadata(dir).ok()?;
    (meta.is_dir() && meta.permissions().mode() & 0o200 == 0)
        .then(|| format!("a read-only dir ({})", dir.display()))
}

/// How many unique temp names one write tries before it gives up.
const TEMP_ATTEMPTS: u32 = 32;

/// The file a write to `path` lands in: `path` itself, or — when `path` is a
/// symlink — what it points at, so the rename replaces the bytes the link names
/// rather than the link. [`managed_by`] refuses a link before a write is
/// attempted; this closes the window between that check and the rename, and
/// keeps any other caller from clobbering a link (review 064 D29).
fn resolve_write_target(path: &Path) -> Result<PathBuf> {
    match fs::symlink_metadata(path) {
        Ok(m) if m.file_type().is_symlink() => fs::canonicalize(path)
            .with_context(|| format!("resolve the symlink at {}", path.display())),
        _ => Ok(path.to_path_buf()),
    }
}

/// Write `bytes` to `path` through a sibling temp file and a rename, creating
/// the parent dirs, with `mode`.
///
/// The temp name is unique and created with `O_EXCL`: two scaffolds racing (an
/// install and a manual run) must not write each other's bytes into the file
/// that gets renamed into place, and a leftover from a crashed run must not be
/// reused. The bytes are flushed before the rename, so a reader sees either the
/// old file or the new one, never a half-written one.
fn write_atomic(path: &Path, bytes: &[u8], mode: u32) -> Result<()> {
    let resolved = resolve_write_target(path)?;
    let path = resolved.as_path();
    let dir = path
        .parent()
        .ok_or_else(|| anyhow!("{} has no parent", path.display()))?;
    fs::create_dir_all(dir).with_context(|| format!("create {}", dir.display()))?;
    let name = path
        .file_name()
        .ok_or_else(|| anyhow!("{} has no file name", path.display()))?;
    let mut last: Option<std::io::Error> = None;
    for attempt in 0..TEMP_ATTEMPTS {
        let tmp = dir.join(format!(
            ".{}.{}.{attempt}.softfig-tmp",
            name.to_string_lossy(),
            std::process::id()
        ));
        let opened = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(mode)
            .open(&tmp);
        let mut f = match opened {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                last = Some(e);
                continue;
            }
            Err(e) => return Err(e).with_context(|| format!("create {}", tmp.display())),
        };
        let written = (|| -> Result<()> {
            f.write_all(bytes)?;
            f.set_permissions(fs::Permissions::from_mode(mode))?;
            f.sync_all()?;
            Ok(())
        })();
        drop(f);
        if let Err(e) = written {
            let _ = fs::remove_file(&tmp);
            return Err(e).with_context(|| format!("write {}", tmp.display()));
        }
        return match fs::rename(&tmp, path) {
            Ok(()) => Ok(()),
            Err(e) => {
                let _ = fs::remove_file(&tmp);
                Err(e).with_context(|| format!("rename onto {}", path.display()))
            }
        };
    }
    Err(anyhow!(
        "no free temp name beside {} after {TEMP_ATTEMPTS} tries: {}",
        path.display(),
        last.map_or_else(|| "no error recorded".to_string(), |e| e.to_string())
    ))
}

/// The home-manager snippet that ships one rendered piece to `path`, for a
/// device whose harness config a manager owns: `pkgs.runCommand` renders the
/// piece into the store, and `xdg.configFile` (a path under opencode's config
/// dir) or `home.file` links it into place. A command name is no help to
/// someone writing their NixOS config, so the scaffold prints the actual lines
/// (review 064 D29).
fn ship_snippet(path: &Path, render_name: &str) -> String {
    let build = format!(
        "pkgs.runCommand \"softfig-{render_name}\" {{}} \"softfig agents render {render_name} > $out\""
    );
    if let Some(config) = agents::opencode_config_dir()
        && let Ok(rel) = path.strip_prefix(&config)
        && !rel.as_os_str().is_empty()
    {
        return format!("xdg.configFile.\"{}\".source = {build};", rel.display());
    }
    format!("home.file.\"{}\".source = {build};", path.display())
}

fn claude_lines(dev: &Device, inp: &Inputs) -> Vec<Line> {
    const PIECE: &str = "claude hook";
    if !dev.claude_home.is_dir() {
        return vec![Line::new(
            Status::unseen(inp.check),
            PIECE,
            format!(
                "{} doesn't exist, so Claude Code isn't set up here{}",
                dev.claude_home.display(),
                if inp.check {
                    " and the hook could not be verified"
                } else {
                    ""
                }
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
                "{shown} is owned by {owner}: merge softfig's hook into the file it points at \
                 (the entries `softfig agents render claude-hook` prints), so the link stays"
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
        // review 064 D8: the garden half was neither written nor compared, and a
        // `--check` that verified nothing must not exit 0. `Unverified` fails a
        // check run only, so a write run still reports it without failing on a
        // daemon that is simply down.
        Ok(None) => {
            return vec![Line::new(
                Status::Unverified,
                "garden",
                format!(
                    "{}no daemon running, so the garden files were neither written nor checked \
                     (start and unlock it, then run `softfig agents scaffold`)",
                    pending_unlock(check)
                ),
            )];
        }
        Err(ClientError::Daemon { kind, message }) => {
            let pending = if kind == softfig_ipc::ErrorKind::VaultLocked {
                pending_unlock(check)
            } else {
                ""
            };
            return vec![Line::new(
                Status::Unverified,
                "garden",
                format!("{pending}the daemon refused ({kind:?}): {message}"),
            )];
        }
        Err(e) => return vec![Line::new(Status::Unverified, "garden", e.to_string())],
    };
    let reply: AgentsScaffoldReply = match serde_json::from_value(value) {
        Ok(r) => r,
        Err(e) => return vec![Line::new(Status::Problem, "garden", format!("reply: {e}"))],
    };
    let mut lines = Vec::new();
    if let Some(w) = reply.config_warning {
        lines.push(Line::new(Status::Problem, "garden [depth]", w));
    }
    // review 064 D10: the daemon found no current depth plugin on this device,
    // so the garden config left opencode's compaction on. Said, never failed:
    // a device without opencode has nothing to guard.
    if let Some(note) = reply.compaction_note {
        lines.push(Line::new(Status::Skipped, "garden", note));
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

/// What a write run says when the garden half could not run because the
/// daemon is down or locked (review 064 D9): the deployed daemon writes the
/// garden's agent config itself at its next unlock, so the half is pending, not
/// lost. A `--check` verified nothing either way and says only that.
fn pending_unlock(check: bool) -> &'static str {
    if check {
        ""
    } else {
        "garden agent config pending unlock (the daemon writes it when the garden is next \
         unlocked): "
    }
}

fn short(hash: &str) -> &str {
    &hash[..hash.len().min(12)]
}

// ---- commands ---------------------------------------------------------------

/// The garden root and the switches, as both subcommands need them.
///
/// A `[depth]` table that doesn't parse is an error, never a silent fallback to
/// the compiled defaults (review 064 D12): every device half (the plugin, the
/// Claude hook) is rendered from these switches, so a typo such as
/// `write_gaurd = false` would install — and the daemon would commit — a guard
/// nobody set. Refusing here is before anything is written.
fn garden_and_config(override_: Option<PathBuf>) -> Result<(PathBuf, DepthConfig)> {
    let socket = runtime_socket_path().map_err(|e| anyhow!("{e}"))?;
    let root = resolve_garden_root(&socket, override_)
        .context("the plugin and the hook name the garden root")?;
    let cfg = DepthConfig::load(&root).map_err(|e| {
        anyhow!(
            "{e}\nfix {}/{} and rerun: nothing is rendered or written from a [depth] table that \
             does not parse",
            softfig_ipc::GARDEN_CONFIG_DIR,
            softfig_ipc::GROWLIGHT_CONFIG_FILE
        )
    })?;
    Ok((root, cfg))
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

    let (garden_root, cfg) = garden_and_config(args.garden_root)?;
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
    // One next-step line for anything this run could not see (review 064 D8):
    // `UNVERIFIED` without a way out is just a mystery.
    let unverified = lines
        .iter()
        .filter(|l| l.status == Status::Unverified)
        .count();
    if unverified > 0 {
        println!(
            "\n  {unverified} piece(s) could not be verified: run `softfig agents scaffold` where \
             it can see them — a plain session, with the daemon running and unlocked for the \
             garden half"
        );
    }
    let failing = lines.iter().filter(|l| l.status.fails(args.check)).count();
    if failing > 0 {
        let mut why = String::from(if args.check {
            "differ from this build's render"
        } else {
            "need a human"
        });
        if unverified > 0 {
            why.push_str(&format!("; {unverified} could not be verified"));
        }
        bail!("{failing} piece(s) {why}");
    }
    Ok(())
}

fn render(args: RenderArgs) -> Result<()> {
    let text = match args.piece {
        Piece::MemoryRead => agents::MEMORY_READ_MD.to_string(),
        Piece::MemoryWrite => agents::MEMORY_WRITE_MD.to_string(),
        piece => {
            let (root, cfg) = garden_and_config(args.garden_root)?;
            let bin = softfig_bin(args.softfig_bin);
            match piece {
                Piece::OpencodePlugin => agents::opencode_plugin(&root, &bin),
                Piece::GardenOpencodeJson => {
                    // review 064 D10: compaction off only where this device's
                    // plugin enforces the stop — the same render keeperd writes.
                    let sw = cfg.resolve(Harness::Opencode, None).switches;
                    let guard_current = agents::opencode_config_dir()
                        .is_some_and(|dir| agents::plugin_installed_current(&dir, &root, &bin));
                    if !guard_current && agents::compaction(&sw, true).is_some() {
                        eprintln!("{}", agents::COMPACTION_LEFT_ON);
                    }
                    agents::garden_opencode_json(&sw, guard_current)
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
        // review 064 D8: a check with no harness to look at now reports
        // UNVERIFIED, so this fixture keeps opencode present and asks only
        // about the hook.
        let mut fx = fx(Some("2.4.1"));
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
    fn a_harness_the_check_could_not_see_is_unverified_and_fails_the_check() {
        // review 064 D8: with no opencode and no ~/.claude there was nothing to
        // compare, and `--check` still exited 0.
        let bare = fx(None);
        fs::remove_dir_all(&bare.dev.claude_home).unwrap();
        let check = run(&bare, true);
        assert_eq!(
            statuses(&check),
            [
                ("opencode".to_string(), Status::Unverified),
                ("claude hook".to_string(), Status::Unverified),
            ],
            "{check:?}"
        );
        assert!(check.iter().all(|l| l.status.fails(true)), "{check:?}");
        assert!(
            check
                .iter()
                .any(|l| l.detail.contains("could not be verified"))
        );

        // A write run has nothing to verify, so it skips them (and writes nothing).
        let write = run(&bare, false);
        assert!(
            write.iter().all(|l| l.status == Status::Skipped),
            "{write:?}"
        );
        assert!(!write.iter().any(|l| l.status.fails(false)), "{write:?}");
        assert!(!bare.dev.opencode_dir.join("plugins").exists());

        // With the harnesses present, the same check verifies again.
        let clean = fx(Some("2.4.1"));
        let check = run(&clean, true);
        assert!(
            !check.iter().any(|l| l.status == Status::Unverified),
            "{check:?}"
        );
    }

    #[test]
    fn a_check_that_could_not_reach_the_daemon_is_unverified() {
        // review 064 D8: `garden_lines` reported `skipped` for "no daemon", a
        // locked daemon and every daemon error, so `--check` exited 0 having
        // verified nothing.
        let tmp = tempfile::tempdir().unwrap();
        let socket = tmp.path().join("softfig-keeperd.sock");
        for check in [true, false] {
            let lines = garden_lines(&socket, check);
            assert_eq!(lines.len(), 1, "{lines:?}");
            assert_eq!(lines[0].status, Status::Unverified, "{lines:?}");
            assert_eq!(lines[0].status.fails(check), check, "{lines:?}");
            assert!(lines[0].detail.contains("no daemon running"), "{lines:?}");
            assert!(
                lines[0].detail.contains("softfig agents scaffold"),
                "the next step is named: {lines:?}"
            );
            // review 064 D9: a write run's garden half is pending the next
            // unlock, which writes it; a check only says what it could not see.
            assert_eq!(
                lines[0]
                    .detail
                    .starts_with("garden agent config pending unlock"),
                !check,
                "{lines:?}"
            );
        }
    }

    #[test]
    fn a_locked_or_failing_daemon_is_unverified_too() {
        // review 064 D8 names the locked daemon and "any daemon error" as well:
        // a check a locked garden answered was still an exit 0.
        use std::io::{BufRead, BufReader, Write as _};
        use std::os::unix::net::UnixListener;

        let tmp = tempfile::tempdir().unwrap();
        let socket = tmp.path().join("softfig-keeperd.sock");
        let listener = UnixListener::bind(&socket).unwrap();
        let answer = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut line = String::new();
            BufReader::new(stream.try_clone().unwrap())
                .read_line(&mut line)
                .unwrap();
            assert!(line.contains(op::AGENTS_SCAFFOLD), "{line}");
            let resp =
                softfig_ipc::Response::err(softfig_ipc::ErrorKind::VaultLocked, "vault is locked");
            writeln!(stream, "{}", serde_json::to_string(&resp).unwrap()).unwrap();
        });
        let lines = garden_lines(&socket, true);
        answer.join().unwrap();
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert_eq!(lines[0].status, Status::Unverified, "{lines:?}");
        assert!(lines[0].status.fails(true), "{lines:?}");
        assert!(!lines[0].status.fails(false), "a write run is not a check");
        assert!(lines[0].detail.contains("vault is locked"), "{lines:?}");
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
        // review 064 D29: the message carries the home-manager snippet, not a
        // command name a manager's config cannot run.
        assert!(
            plugin.detail.contains("home.file.\"")
                && plugin.detail.contains("pkgs.runCommand")
                && plugin
                    .detail
                    .contains("agents render opencode-plugin > $out"),
            "{}",
            plugin.detail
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
    fn the_managed_snippet_is_a_home_manager_file_entry() {
        // Under opencode's config dir home-manager tracks the piece as XDG
        // config; anywhere else the snippet names the whole path.
        if let Some(dir) = agents::opencode_config_dir() {
            assert_eq!(
                ship_snippet(&dir.join("plugins/softfig-depth.ts"), "opencode-plugin"),
                "xdg.configFile.\"plugins/softfig-depth.ts\".source = pkgs.runCommand \
                 \"softfig-opencode-plugin\" {} \"softfig agents render opencode-plugin > \
                 $out\";"
            );
        }
        let s = ship_snippet(Path::new("/home/x/.claude/settings.json"), "claude-hook");
        assert!(
            s.starts_with("home.file.\"/home/x/.claude/settings.json\".source = pkgs.runCommand "),
            "{s}"
        );
        assert!(
            s.contains("softfig agents render claude-hook > $out"),
            "{s}"
        );
    }

    #[test]
    fn a_link_softfig_did_not_make_is_managed_and_never_replaced() {
        // review 064 D29: the scaffold writes plain files, so a link at the
        // target is somebody else's. Renaming onto it would replace the link.
        let fx = fx(Some("2.4.1"));
        let dotfiles = tempfile::tempdir().unwrap();
        let real = dotfiles.path().join("settings.json");
        let theirs = serde_json::json!({"model": "opus"});
        fs::write(&real, theirs.to_string()).unwrap();
        let link = fx.dev.claude_home.join("settings.json");
        fs::remove_file(&link).ok();
        symlink(&real, &link).unwrap();

        let lines = run(&fx, false);
        let hook = lines.iter().find(|l| l.piece == "claude hook").unwrap();
        assert_eq!(hook.status, Status::Managed, "{hook:?}");
        assert!(hook.detail.contains("a symlink"), "{}", hook.detail);
        assert!(hook.detail.contains("settings.json"), "{}", hook.detail);
        assert!(
            hook.detail.contains("softfig agents render claude-hook"),
            "{}",
            hook.detail
        );
        // The link is still a link, and its target is byte-identical.
        assert!(
            fs::symlink_metadata(&link)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert_eq!(fs::read_link(&link).unwrap(), real);
        assert_eq!(
            fs::read_to_string(&real).unwrap(),
            theirs.to_string(),
            "no hook was merged into the dotfiles copy"
        );
        // A check reports the same drift, and writes nothing either.
        let check = run(&fx, true);
        assert!(
            check
                .iter()
                .any(|l| l.piece == "claude hook" && l.status == Status::Drifted),
            "{check:?}"
        );
        assert_eq!(fs::read_to_string(&real).unwrap(), theirs.to_string());
    }

    #[test]
    fn write_atomic_is_unique_and_never_replaces_a_link() {
        let t = tempfile::tempdir().unwrap();
        let dir = t.path();
        let path = dir.join("settings.json");
        // A leftover temp from the old fixed name is neither reused nor
        // truncated.
        let stale = dir.join(".settings.json.softfig-tmp");
        fs::write(&stale, "stale").unwrap();
        write_atomic(&path, b"one", 0o600).unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"one");
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(fs::read_to_string(&stale).unwrap(), "stale");
        // Its own temp is cleaned up by the rename, not left beside the file.
        let leftovers: Vec<String> = fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|n| n.ends_with(".softfig-tmp") && n != ".settings.json.softfig-tmp")
            .collect();
        assert!(leftovers.is_empty(), "{leftovers:?}");
        // A second write replaces the bytes and the mode.
        write_atomic(&path, b"two", 0o644).unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"two");
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o644
        );

        // A symlinked target: the bytes land where the link points and the link
        // survives its own write.
        let real = dir.join("dotfiles-settings.json");
        fs::write(&real, "{}").unwrap();
        let link = dir.join("linked.json");
        symlink(&real, &link).unwrap();
        write_atomic(&link, b"{\"a\":1}", 0o644).unwrap();
        assert!(
            fs::symlink_metadata(&link)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert_eq!(fs::read_to_string(&real).unwrap(), "{\"a\":1}");
    }

    #[test]
    fn any_symlink_at_the_target_is_managed() {
        let t = tempfile::tempdir().unwrap();
        let real = t.path().join("real.json");
        fs::write(&real, "{}").unwrap();
        let link = t.path().join("link.json");
        symlink(&real, &link).unwrap();
        let owner = managed_by(&link).unwrap();
        assert!(owner.starts_with("a symlink"), "{owner}");
        assert!(owner.contains("real.json"), "{owner}");
        assert!(managed_by(&real).is_none(), "a plain file is not owned");
        assert!(
            managed_by(&t.path().join("new.json")).is_none(),
            "a file that does not exist yet is not owned"
        );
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
