//! `softfig depth`: path-scoped rules and context (garden `meta/spec-depth.md`).
//!
//! `show` prints a path's stack for a human. `hook` is the harness glue: it
//! reads one tool call as JSON on stdin and prints what that call's first touch
//! of each directory should inject, as Claude Code `PostToolUse` JSON
//! (`--format claude`) or as plain text for the opencode plugin
//! (`--format text`). Both harnesses' shapes are accepted: `session_id` /
//! `sessionID`, `tool_name` / `tool`, `tool_input` / `input`, and `cwd`.
//!
//! `policy` and `guard` serve the opencode plugin (spec §7, §6): `policy`
//! prints a model's session policy as JSON (the resolved switches, the stop and
//! warn marks, the verb sets), and `guard` reads one tool call and prints the
//! write guard's refusal, if any.
//!
//! A hook never fails a session: it always exits 0 and reports problems on
//! stderr. The once-per-session ledger lives in the private runtime dir
//! (`$XDG_RUNTIME_DIR/softfig/depth/<session>.seen`, tmpfs). Two parallel tool
//! calls can both inject a directory; a duplicate is harmless, a lock is not
//! worth a stalled hook.

use std::fs;
use std::io::Read;
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, anyhow};
use clap::{Args, Subcommand, ValueEnum};
use serde_json::{Value, json};
use softfig_ipc::depth::{self, DepthConfig, Detail, Harness, Ledger, Level, Resolved};
use softfig_ipc::runtime_socket_path;

use crate::cmd_growlight::resolve_garden_root;

#[derive(Subcommand, Debug)]
pub enum DepthCmd {
    /// Print the depth stack for a path: each directory from depth 1 down,
    /// with its router and rules, and the injection a harness would get.
    Show(ShowArgs),
    /// Harness hook: read one tool call as JSON on stdin and print what its
    /// first touch of each directory injects. Always exits 0.
    Hook(HookArgs),
    /// Print a session's policy for the opencode plugin, as JSON: the resolved
    /// switches, the context stop and warn marks, and the verb sets.
    Policy(PolicyArgs),
    /// The write guard: read one tool call as JSON on stdin and print
    /// `{"refuse": "<message>"}` when it is a built-in write into the garden,
    /// else `{}`. Always exits 0.
    Guard(GuardArgs),
}

#[derive(Args, Debug)]
pub struct PolicyArgs {
    /// The harness whose switches to resolve.
    #[arg(long, value_enum, default_value_t = HarnessArg::Opencode)]
    pub harness: HarnessArg,
    /// The session's model (`provider/model`), for `[depth.model."…"]`.
    #[arg(long)]
    pub model: Option<String>,
    /// The garden root (default: asked of the running daemon).
    #[arg(long)]
    pub garden_root: Option<PathBuf>,
}

#[derive(Args, Debug)]
pub struct GuardArgs {
    /// The garden root. Generated plugins always pass it.
    #[arg(long)]
    pub garden_root: Option<PathBuf>,
}

#[derive(Args, Debug)]
pub struct ShowArgs {
    /// A file or directory (relative to the current directory).
    pub path: PathBuf,
    /// Render as this harness gets it.
    #[arg(long, value_enum, default_value_t = HarnessArg::Opencode)]
    pub harness: HarnessArg,
    /// The session's model (`provider/model`), for `[depth.model."…"]`.
    #[arg(long)]
    pub model: Option<String>,
    /// Override the resolved detail level.
    #[arg(long, value_enum)]
    pub detail: Option<DetailArg>,
    /// The garden root (default: asked of the running daemon; without one,
    /// only git work-tree roots resolve).
    #[arg(long)]
    pub garden_root: Option<PathBuf>,
}

#[derive(Args, Debug)]
pub struct HookArgs {
    /// The harness calling the hook; it picks the default switches.
    #[arg(long, value_enum)]
    pub harness: HarnessArg,
    /// `claude`: `PostToolUse` JSON with `additionalContext`. `text`: the
    /// injection itself, for a plugin to append to the tool result.
    #[arg(long, value_enum, default_value_t = HookFormat::Claude)]
    pub format: HookFormat,
    /// The session's model (`provider/model`), for `[depth.model."…"]`.
    #[arg(long)]
    pub model: Option<String>,
    /// Override the resolved detail level.
    #[arg(long, value_enum)]
    pub detail: Option<DetailArg>,
    /// The garden root. Generated hook configs always pass it, so a hook
    /// never waits on the daemon.
    #[arg(long)]
    pub garden_root: Option<PathBuf>,
    /// The harness's own version. opencode 2.4+ loads a folder's `CLAUDE.md`
    /// itself when its `read` tool reads there, so a `read`'s injection then
    /// leaves the router out.
    #[arg(long)]
    pub harness_version: Option<String>,
}

#[derive(Clone, Copy, Debug, ValueEnum, PartialEq, Eq)]
pub enum HarnessArg {
    Claude,
    Opencode,
}

impl From<HarnessArg> for Harness {
    fn from(h: HarnessArg) -> Self {
        match h {
            HarnessArg::Claude => Harness::Claude,
            HarnessArg::Opencode => Harness::Opencode,
        }
    }
}

#[derive(Clone, Copy, Debug, ValueEnum)]
pub enum DetailArg {
    Off,
    Lean,
    Full,
}

impl From<DetailArg> for Detail {
    fn from(d: DetailArg) -> Self {
        match d {
            DetailArg::Off => Detail::Off,
            DetailArg::Lean => Detail::Lean,
            DetailArg::Full => Detail::Full,
        }
    }
}

#[derive(Clone, Copy, Debug, ValueEnum)]
pub enum HookFormat {
    Claude,
    Text,
}

pub fn run(cmd: DepthCmd) -> Result<()> {
    match cmd {
        DepthCmd::Show(args) => show(args),
        DepthCmd::Hook(args) => {
            let mut stdin = String::new();
            let out = std::io::stdin()
                .read_to_string(&mut stdin)
                .map_err(anyhow::Error::from)
                .and_then(|_| hook(&args, &stdin));
            match out {
                Ok(Some(text)) => print!("{text}"),
                Ok(None) => {}
                Err(e) => eprintln!("softfig depth hook: {e:#}"),
            }
            Ok(())
        }
        DepthCmd::Policy(args) => {
            let garden = garden_root(args.garden_root);
            let sw = switches(garden.as_deref(), args.harness, args.model.as_deref(), None).switches;
            println!("{}", softfig_ipc::agents::opencode_policy(&sw));
            Ok(())
        }
        DepthCmd::Guard(args) => {
            let mut stdin = String::new();
            let out = std::io::stdin()
                .read_to_string(&mut stdin)
                .map_err(anyhow::Error::from)
                .and_then(|_| guard(garden_root(args.garden_root).as_deref(), &stdin));
            match out {
                Ok(v) => println!("{v}"),
                Err(e) => {
                    eprintln!("softfig depth guard: {e:#}");
                    println!("{{}}");
                }
            }
            Ok(())
        }
    }
}

/// One guard call: `{"refuse": msg}` for a built-in write into the garden,
/// `{}` for anything else (or when no garden root is known).
fn guard(garden: Option<&Path>, stdin: &str) -> Result<Value> {
    let call: Value = serde_json::from_str(stdin).context("parsing the guard's stdin JSON")?;
    let Some(garden) = garden else {
        return Ok(json!({}));
    };
    let tool = str_field(&call, &["tool_name", "tool"]).unwrap_or_default();
    let input = call.get("tool_input").or_else(|| call.get("input")).unwrap_or(&Value::Null);
    let cwd = match str_field(&call, &["cwd"]) {
        Some(c) => PathBuf::from(c),
        None => std::env::current_dir().context("reading the current directory")?,
    };
    Ok(match depth::write_refusal(tool, input, &cwd, garden) {
        Some(msg) => json!({ "refuse": msg }),
        None => json!({}),
    })
}

/// The session's switches: the garden's `[depth]` table layered over the
/// compiled defaults, then `--detail`. A config that doesn't parse falls back
/// to the compiled defaults and says so on stderr, so a typo in the garden
/// never stops a hook.
fn switches(
    garden: Option<&Path>,
    harness: HarnessArg,
    model: Option<&str>,
    detail: Option<DetailArg>,
) -> Resolved {
    let cfg = match garden.map(DepthConfig::load) {
        Some(Ok(cfg)) => cfg,
        Some(Err(e)) => {
            eprintln!("softfig depth: {e}; using the compiled defaults");
            DepthConfig::default()
        }
        None => DepthConfig::default(),
    };
    let mut r = cfg.resolve(harness.into(), model);
    if let Some(d) = detail {
        r.switches.detail = d.into();
        r.origin.insert("detail", depth::Layer::Flag);
    }
    r
}

/// The garden root from `--garden-root`, else the daemon, else none.
fn garden_root(override_: Option<PathBuf>) -> Option<PathBuf> {
    if override_.is_some() {
        return override_;
    }
    let socket = runtime_socket_path().ok()?;
    resolve_garden_root(&socket, None).ok()
}

fn root_label(root: &Path, garden: Option<&Path>) -> String {
    if garden == Some(root) {
        "garden".to_string()
    } else {
        root.display().to_string()
    }
}

fn show(args: ShowArgs) -> Result<()> {
    let cwd = std::env::current_dir().context("reading the current directory")?;
    let path = if args.path.is_absolute() {
        args.path.clone()
    } else {
        cwd.join(&args.path)
    };
    let garden = garden_root(args.garden_root);
    let Some(root) = depth::resolve_root(&path, garden.as_deref()) else {
        println!(
            "{} is under neither the garden nor a git work tree: nothing to inject",
            path.display()
        );
        return Ok(());
    };
    let resolved = switches(
        garden.as_deref(),
        args.harness,
        args.model.as_deref(),
        args.detail,
    );
    let sw = &resolved.switches;
    let levels = depth::stack(&root, &path);
    println!("root     {}", root.display());
    println!(
        "harness  {}  model {}",
        Harness::from(args.harness).as_str(),
        args.model.as_deref().unwrap_or("-")
    );
    println!("\nswitches");
    for (name, value, layer) in resolved.rows() {
        println!("  {name:<18} {value:<10} {layer}");
    }
    println!();
    for l in &levels {
        println!("{}", summary_line(l));
        for r in &l.rules {
            let verbs = if r.verbs.is_empty() {
                String::new()
            } else {
                format!("  [{}]", r.verbs.join(", "))
            };
            println!("           {:03} {}{verbs}", r.number, r.title);
        }
    }
    let text = depth::render(&root_label(&root, garden.as_deref()), &levels, sw);
    if text.is_empty() {
        println!("\n(nothing to inject)");
    } else {
        println!("\n{text}");
    }
    Ok(())
}

fn summary_line(l: &Level) -> String {
    let router = l
        .router
        .as_ref()
        .map_or_else(|| "-".to_string(), |r| format!("{} B", r.len()));
    format!(
        "depth {}  {}/  router {router}  rules {}",
        l.depth,
        l.rel,
        l.rules.len()
    )
}

fn str_field<'a>(v: &'a Value, keys: &[&str]) -> Option<&'a str> {
    keys.iter().find_map(|k| v.get(*k).and_then(Value::as_str))
}

/// Whether the harness already loaded the routers this call touches: opencode
/// 2.4+'s `read` tool does (see `agents::OPENCODE_NATIVE_ROUTER`).
fn native_router(args: &HookArgs, tool: &str) -> bool {
    args.harness == HarnessArg::Opencode
        && tool == "read"
        && args
            .harness_version
            .as_deref()
            .is_some_and(softfig_ipc::agents::opencode_reads_routers)
}

/// One hook call: the text to print, or `None` when nothing is new.
fn hook(args: &HookArgs, stdin: &str) -> Result<Option<String>> {
    let call: Value = serde_json::from_str(stdin).context("parsing the hook's stdin JSON")?;
    let session = str_field(&call, &["session_id", "sessionID"])
        .ok_or_else(|| anyhow!("no session id on stdin, so nothing can be deduplicated"))?;
    let tool = str_field(&call, &["tool_name", "tool"]).unwrap_or_default();
    let input = call
        .get("tool_input")
        .or_else(|| call.get("input"))
        .cloned()
        .unwrap_or(Value::Null);
    let cwd = match str_field(&call, &["cwd"]) {
        Some(c) => PathBuf::from(c),
        None => std::env::current_dir().context("reading the current directory")?,
    };
    let garden = garden_root(args.garden_root.clone());
    let touched = depth::touched_paths(tool, &input, &cwd, garden.as_deref());
    if touched.is_empty() {
        return Ok(None);
    }

    let dir = depth::ledger_dir().map_err(std::io::Error::from)?;
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&dir)
        .with_context(|| format!("creating {}", dir.display()))?;
    let file = depth::ledger_file(&dir, session)
        .ok_or_else(|| anyhow!("session id {session:?} has no usable characters"))?;
    let mut ledger = Ledger::parse(&fs::read_to_string(&file).unwrap_or_default());
    let mut sw = switches(
        garden.as_deref(),
        args.harness,
        args.model.as_deref(),
        args.detail,
    )
    .switches;
    if native_router(args, tool) {
        sw.inject_router = false;
    }

    let mut text = String::new();
    for path in touched {
        let Some(root) = depth::resolve_root(&path, garden.as_deref()) else {
            continue;
        };
        let fresh = ledger.take_fresh(&root, depth::stack(&root, &path));
        text.push_str(&depth::render(
            &root_label(&root, garden.as_deref()),
            &fresh,
            &sw,
        ));
    }
    fs::write(&file, ledger.serialize()).with_context(|| format!("writing {}", file.display()))?;
    if text.is_empty() {
        return Ok(None);
    }
    Ok(Some(match args.format {
        HookFormat::Text => text,
        HookFormat::Claude => json!({
            "hookSpecificOutput": {
                "hookEventName": "PostToolUse",
                "additionalContext": text,
            }
        })
        .to_string(),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guard_refuses_a_garden_edit_and_passes_everything_else() {
        let t = garden();
        let g = t.path();
        let call = json!({"tool": "edit", "cwd": g, "input": {"path": "growlight/queue.toml"}}).to_string();
        let v = guard(Some(g), &call).unwrap();
        let msg = v["refuse"].as_str().unwrap();
        assert!(msg.contains("Use `queue_update_entry`"), "{msg}");
        let read = json!({"tool": "read", "cwd": g, "input": {"path": "growlight/queue.toml"}}).to_string();
        assert_eq!(guard(Some(g), &read).unwrap(), json!({}));
        assert_eq!(guard(None, &call).unwrap(), json!({}), "no garden, nothing to guard");
        assert!(guard(Some(g), "not json").is_err());
    }

    fn garden() -> tempfile::TempDir {
        let t = tempfile::tempdir().unwrap();
        let g = t.path();
        fs::create_dir_all(g.join("growlight/rules")).unwrap();
        fs::write(g.join("growlight/CLAUDE.md"), "# growlight/\n").unwrap();
        fs::write(
            g.join("growlight/rules/001-never-hand-edit-the-queue.md"),
            "# Never hand-edit queue.toml\n> Verbs: queue_update_entry\n",
        )
        .unwrap();
        t
    }

    fn args(g: &Path, harness: HarnessArg, format: HookFormat) -> HookArgs {
        HookArgs {
            harness,
            format,
            model: None,
            detail: None,
            garden_root: Some(g.to_path_buf()),
            harness_version: None,
        }
    }

    // One test, so the process-wide XDG_RUNTIME_DIR override can't race a
    // sibling test.
    #[test]
    fn hook_injects_once_per_session_in_both_formats() {
        let rt = tempfile::tempdir().unwrap();
        // SAFETY: the only test in this binary that touches the environment.
        unsafe { std::env::set_var("XDG_RUNTIME_DIR", rt.path()) };
        let t = garden();
        let g = t.path();

        let claude_call = json!({
            "session_id": "s1", "tool_name": "Read", "cwd": g,
            "tool_input": {"file_path": g.join("growlight/x.md")}
        })
        .to_string();
        let out = hook(
            &args(g, HarnessArg::Claude, HookFormat::Claude),
            &claude_call,
        )
        .unwrap()
        .unwrap();
        let v: Value = serde_json::from_str(&out).unwrap();
        let ctx = v["hookSpecificOutput"]["additionalContext"]
            .as_str()
            .unwrap();
        assert_eq!(v["hookSpecificOutput"]["hookEventName"], "PostToolUse");
        assert!(ctx.contains("1. Never hand-edit queue.toml — use `queue_update_entry`"));
        // Claude Code loads CLAUDE.md itself: no router in its injection.
        assert!(!ctx.contains("## Router"));
        // Same session, same folder: nothing new.
        assert!(
            hook(
                &args(g, HarnessArg::Claude, HookFormat::Claude),
                &claude_call
            )
            .unwrap()
            .is_none()
        );

        // opencode's shape, a softfig verb with a garden-relative dir.
        let oc_call = json!({
            "sessionID": "s2", "tool": "softfig-mcp_add_note", "cwd": "/nowhere",
            "input": {"dir": "growlight/notes"}
        })
        .to_string();
        let text = hook(&args(g, HarnessArg::Opencode, HookFormat::Text), &oc_call)
            .unwrap()
            .unwrap();
        assert!(text.starts_with("<depth-context root=\"garden\">"));
        assert!(text.contains("## Router: growlight/CLAUDE.md"));

        // opencode 2.4's own `read` already loaded the router: rules only.
        let read_call = json!({
            "sessionID": "s3", "tool": "read", "cwd": g,
            "input": {"path": "growlight/x.md"}
        })
        .to_string();
        let mut a = args(g, HarnessArg::Opencode, HookFormat::Text);
        a.harness_version = Some("2.4.1".into());
        let text = hook(&a, &read_call).unwrap().unwrap();
        assert!(text.contains("1. Never hand-edit queue.toml"), "{text}");
        assert!(!text.contains("## Router"), "{text}");
        // On 2.3 the same read gets the router too.
        a.harness_version = Some("2.3.0".into());
        let text = hook(&a, &read_call.replace("s3", "s4")).unwrap().unwrap();
        assert!(text.contains("## Router: growlight/CLAUDE.md"), "{text}");

        // No session id: refused, so the CLI prints to stderr and exits 0.
        let no_session = json!({"tool_name": "Read", "tool_input": {}}).to_string();
        assert!(
            hook(
                &args(g, HarnessArg::Claude, HookFormat::Claude),
                &no_session
            )
            .is_err()
        );
    }
}
