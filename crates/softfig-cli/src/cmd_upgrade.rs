//! `softfig upgrade` — the missing command (release-pipeline slice 007,
//! `meta/spec-install.md` workstream C). One command encapsulates the
//! hand-done dance:
//!
//! 1. resolve a real source — an explicit `--source` checkout, an explicit
//!    `--repo`/`--ref` clone, the source recorded at install, or the baked
//!    repo's newest release tag newer than this binary (never the current
//!    dir, never the installed version's own tag; nothing newer → "already at
//!    the newest release", no build);
//! 2. fetch it (`git pull --ff-only` for a checkout; a tagged clone is already
//!    at the tag);
//! 3. pre-check the support window against the source's *declared* version,
//!    and refuse a store-schema change, both before the build (refuse from
//!    older than the previous minor — `meta/spec-release.md` → "Support
//!    window"; no store migration exists yet — report 079);
//! 4. `cargo build --release --locked`;
//! 5. stage + atomic install of the reconciled set (slice 003's swap);
//! 6. finish an unfinished M2a migration (`migrate` status → `migrate
//!    finalize` if prepared), before the cycle;
//! 7. safely cycle the daemon (the `daemon cycle` relock-token path), or stop
//!    it where no cycle is possible;
//! 8. confirm the running daemon now reports the new version (slice 002's
//!    handshake, checked against the *built* version — this process is the
//!    pre-upgrade binary, so `binary_version()` is the old one);
//! 9. run the new build's `softfig agents scaffold` (garden
//!    `meta/spec-depth.md` §8): the opencode plugin, the Claude Code depth
//!    hook and the garden's agent config come from the new templates. A failed
//!    scaffold fails the upgrade (review 064 D3). The garden half needs the
//!    daemon unlocked; when step 7 stopped it, the last line says the garden's
//!    agent config is pending unlock, and the deployed daemon writes it then
//!    (review 064 D9).
//!
//! Plus the live-loop caveat (`spec-growlight` §12): a running growlight
//! orchestrator can't restart its own launcher, so `upgrade` detects one and
//! warns instead of stranding it silently running the old binary.

use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{Context, Result, bail};
use clap::Args;
use semver::Version;
use softfig_install::detect::{Distro, Supervisor, package_owned, package_owned_message};
use softfig_install::source;
use softfig_install::stage::{PREVIOUS_SET_DIR, StageOutcome, rollback, stage_and_swap};
use softfig_ipc::compat::SetReport;
use softfig_ipc::{
    growlightd_runtime_socket_path, runtime_socket_path,
    verbs::{StatusReply, op},
};

use crate::cmd_daemon::{
    CYCLE_RESTART_TIMEOUT_SECS, CycleArgs, cycle, stop_daemon, try_daemon_call,
};

#[derive(Args, Debug)]
pub struct UpgradeArgs {
    /// Build an existing source checkout at this path.
    #[arg(long)]
    pub source: Option<PathBuf>,
    /// Clone this repo URL instead of building an existing checkout.
    #[arg(long)]
    pub repo: Option<String>,
    /// The tag/ref to check out when cloning with `--repo`.
    #[arg(long)]
    pub r#ref: Option<String>,
    /// Install the binaries here (default: the directory this `softfig` runs from).
    #[arg(long)]
    pub prefix: Option<PathBuf>,
    /// Override the keeperd socket path. Defaults to the runtime socket.
    #[arg(long)]
    pub socket: Option<PathBuf>,
    /// Seconds to wait for the daemon to come back after the cycle.
    #[arg(long, default_value_t = CYCLE_RESTART_TIMEOUT_SECS)]
    pub timeout: u64,
    /// Skip the `git pull` (build the checkout exactly as it is).
    #[arg(long)]
    pub no_pull: bool,
    /// Skip the migration step (build + swap + cycle only).
    #[arg(long)]
    pub no_migrate: bool,
    /// Skip rerunning `softfig agents scaffold` with the new build.
    #[arg(long)]
    pub no_agents_scaffold: bool,
    /// Print what the upgrade would do — source, checks, prefix, daemon
    /// handling — and stop before any clone, pull or build.
    #[arg(long)]
    pub dry_run: bool,
    /// Re-install even when the installed set already matches the built set
    /// (same version *and* same build id).
    #[arg(long)]
    pub force: bool,
    /// Restore the one previous install set (kept at `<prefix>/.previous`)
    /// over the current set, atomically. Skips pull/build/swap/cycle entirely.
    #[arg(long)]
    pub rollback: bool,
}

pub fn run(args: UpgradeArgs) -> Result<()> {
    let prefix = args.prefix.clone().unwrap_or_else(default_prefix);

    // --rollback is a terminal restore: put the kept previous set back over
    // the current set and stop, without pulling, building, or touching the
    // daemon.
    if args.rollback {
        let outcome = rollback(&prefix)?;
        println!(
            "rolled back: {} (build {}) in {}",
            outcome.version,
            outcome.build_id,
            prefix.display()
        );
        // The swap replaced the files, not the running daemon (report 081
        // item 11).
        println!(
            "the running daemon still runs the build you rolled back from — \
             cycle it onto the restored set: softfig daemon cycle"
        );
        return Ok(());
    }

    // M8: resolve a *real* source — the explicit `--source` checkout, an
    // explicit `--repo`/`--ref` clone, the source recorded at install, or the
    // baked repo's newest release newer than this binary (report 076). Never
    // silently build the current dir, and never re-clone the installed tag.
    let recorded = source::recorded_source(&prefix);
    let socket = args.socket.clone().map_or_else(runtime_socket_path, Ok)?;

    // --dry-run prints the plan and stops before any clone, pull or build
    // (report 081 item 6).
    if args.dry_run {
        print_plan(&args, &prefix, recorded.as_deref(), &socket);
        return Ok(());
    }

    let running = softfig_ipc::compat::binary_version();
    let running = Version::parse(running)
        .with_context(|| format!("this binary's version {running} is not semver"))?;
    let source = match source::resolve_upgrade(
        args.source.as_deref(),
        args.repo.as_deref(),
        args.r#ref.as_deref(),
        recorded.as_deref(),
        &running,
    )? {
        source::UpgradeSource::Build(source) => source,
        source::UpgradeSource::UpToDate { newest } => {
            println!(
                "already at the newest release ({newest}) — nothing to upgrade.\n  \
                 To rebuild a specific release: softfig upgrade --repo <url> --ref vX.Y.Z"
            );
            return Ok(());
        }
    };

    // Refuse a package-owned prefix before pulling/building/swapping: the
    // helper must never write over `/usr/bin` (an AUR install).
    let distro = Distro::detect(Path::new("/"));
    if package_owned(&distro, &prefix) {
        bail!("{}", package_owned_message(&prefix));
    }

    // 0. Preflight the daemon before the build: its store schema gates the
    //    upgrade (step 2b). Whether it can be relock-cycled is decided from a
    //    fresh read just before the swap — after the swap the only safe
    //    non-cycle move is a shutdown (the running daemon is the old binary
    //    against a new set).
    let supervisor = Supervisor::detect();
    let daemon = daemon_state(&socket);

    // 1. Fetch the source: a checkout gets `git pull --ff-only`; a fresh
    //    clone of a pinned tag is already at the tag, so there is nothing to
    //    pull.
    if source.is_checkout() {
        pull(source.path(), args.no_pull)?;
    }

    // 2. Pre-check the support window against the source's *declared* version,
    //    BEFORE the build (M8) — an out-of-window upgrade is refused without
    //    paying for a full `cargo build`.
    let declared = declared_version(source.path())?;
    check_support_window(&prefix, &declared)?;

    // 2b. Refuse a release that changes the store schema, also before the
    //     build. soft-fig has no store migration yet — `Db::open` refuses any
    //     `user_version` but its own — so a schema-bumping release would cycle
    //     the daemon into a binary that cannot open the store (report 079).
    let current_schema = daemon
        .store_schema
        .unwrap_or(softfig_store::db::SCHEMA_VERSION);
    check_store_schema(current_schema, declared_store_schema(source.path())?)?;

    // 3. Build the program from source (the same build the release workflow
    //    runs — `--locked` against the committed Cargo.lock).
    build_program(source.path())?;

    // The freshly-built version is the upgrade target. Read it out of the
    // built set (this process is still the old binary, so `binary_version()`
    // is the origin, not the destination).
    let target_dir = source.path().join("target/release");
    let target = SetReport::scan(&target_dir)
        .consistent_version()
        .map(str::to_string)
        .context(
            "the freshly built binary set is not one consistent version — did \
             `cargo build --release` produce the installed set?",
        )?;

    // Re-read the daemon now: the preflight is minutes old after the build,
    // and a lock or relock change since then would make the post-swap cycle
    // bail with the new binaries against the old daemon (report 081 item 9).
    let daemon = daemon_state(&socket);
    let cycle_ok = can_cycle(supervisor, &daemon);

    // 4. Stage + atomically install the reconciled set (idempotent by
    //    identity; --force re-swaps even an identical identity).
    match stage_and_swap(source.path(), &prefix, args.force)? {
        StageOutcome::Noop { version, .. } => {
            println!(
                "already at {version} in {} — nothing to swap",
                prefix.display()
            );
        }
        StageOutcome::Swapped {
            version,
            build_id,
            from,
        } => {
            match from {
                Some((prev_version, prev_build_id)) if prev_version == version => {
                    println!(
                        "installed: same version {version}, new build {build_id} (was {prev_build_id}) in {}",
                        prefix.display()
                    );
                }
                Some((prev_version, _)) => {
                    println!(
                        "installed: upgraded {prev_version} → {version} (build {build_id}) in {}",
                        prefix.display()
                    );
                }
                None => {
                    println!(
                        "installed: {version} (build {build_id}) in {}",
                        prefix.display()
                    );
                }
            }
            println!(
                "  previous set kept at {} — roll back with `softfig upgrade --rollback`",
                prefix.join(PREVIOUS_SET_DIR).display()
            );
        }
    }

    // 5. Run pending migrations with the newly-installed binary, BEFORE the
    //    daemon cycle. A schema-bumping release must apply its migration while
    //    the old daemon is still up, not after the new daemon boots and refuses
    //    the old store (report 055). The garden is resolved from the daemon
    //    explicitly — this process's cwd is the source checkout, never the
    //    garden.
    if !args.no_migrate {
        run_migrations(&prefix, daemon.garden_root.as_deref(), &socket)?;
    }

    // 6. Warn about a live growlight loop (spec-growlight §12), then cycle the
    //    daemon onto the new build — or, when a cycle is impossible, stop it so
    //    it is not left running the old binary against the new set.
    warn_if_growlight_live();

    if cycle_ok {
        // Running, unlocked, relock-enabled, and a systemd user bus will
        // respawn it — the clean relock cycle.
        cycle(CycleArgs {
            socket: Some(socket.clone()),
            timeout: args.timeout,
        })?;
        // 7. Confirm the running daemon now reports the new version.
        confirm_upgraded(&socket, &target)?;
    } else if daemon.running {
        // A running daemon we cannot cycle (no supervisor, locked, or relock
        // disabled): stop it, tell the human how to bring it back, and skip the
        // confirm — the daemon is down, so confirming would only report it
        // absent.
        let unit_managed = supervisor == Supervisor::SystemdUser && keeperd_unit_active();
        stop_daemon(&socket)?;
        println!(
            "{}",
            non_cycle_message(no_cycle_reason(supervisor, &daemon), unit_managed)
        );
    } else {
        println!("daemon not running — start it with `softfig daemon start`.");
    }

    // 8. Re-scaffold the harnesses from the new build's templates.
    if !args.no_agents_scaffold {
        agents_scaffold(&prefix, daemon.garden_root.as_deref())?;
    }

    // review 064 D9: the scaffold's garden half needs the daemon unlocked. On the
    // default configuration (no `allow_relock`) the daemon was stopped above, so
    // the half was skipped — the deployed daemon writes it at its next unlock,
    // and the banner must say so rather than "complete".
    let pending = garden_pending(args.no_agents_scaffold, &daemon_state(&socket));
    println!("{}", completion_line(&target, pending));
    Ok(())
}

/// Whether the scaffold's garden half was skipped for want of an unlocked
/// daemon, read after the scaffold ran (review 064 D9). `--no-agents-scaffold`
/// asked for no scaffold, so nothing is pending on its account.
fn garden_pending(no_agents_scaffold: bool, after: &DaemonState) -> bool {
    !no_agents_scaffold && (!after.running || after.locked)
}

/// The upgrade's last line: "complete", or — when the scaffold's garden half
/// could not run because the daemon was down or locked — that the garden's
/// agent config is pending the next unlock (review 064 D9).
fn completion_line(target: &str, garden_pending: bool) -> String {
    if garden_pending {
        format!(
            "garden agent config pending unlock: soft-fig is now {target}, and the daemon \
             writes the garden's agent config (opencode.json, memory rules) when the garden is \
             next unlocked (`softfig daemon unlock`; a daemon run without its systemd unit \
             needs `softfig agents scaffold` after that)."
        )
    } else {
        format!("upgrade complete: soft-fig is now {target}.")
    }
}

/// Run the newly-installed `softfig agents scaffold` (garden
/// `meta/spec-depth.md` §8). It prints its own report; a non-zero exit (an
/// unsupported opencode, a forked login slot) or a failed spawn now FAILS the
/// upgrade (review 064 D3) rather than leaving the guard uninstalled under an
/// "upgrade complete" banner. Without a known garden root there is nothing to
/// render the plugin and hook against, so it is skipped with the command.
fn agents_scaffold(prefix: &Path, garden_root: Option<&str>) -> Result<()> {
    let softfig = prefix.join("softfig");
    let Some(garden) = garden_root else {
        println!(
            "agents scaffold skipped: no daemon reported a garden. Once it is unlocked, run \
             `{} agents scaffold`.",
            softfig.display()
        );
        return Ok(());
    };
    println!("setting up the coding harnesses (`softfig agents scaffold`)…");
    match Command::new(&softfig)
        .args(["agents", "scaffold", "--garden-root", garden])
        .status()
    {
        Ok(s) if s.success() => Ok(()),
        Ok(s) => bail!(
            "agents scaffold exited {s}: the guard is not installed. Resolve the lines above, \
             then run `{} agents scaffold`.",
            softfig.display()
        ),
        Err(e) => bail!(
            "agents scaffold could not run ({e}): the guard is not installed. Run `{} agents \
             scaffold` by hand.",
            softfig.display()
        ),
    }
}

/// The default install directory: the directory this `softfig` was started
/// from (the install puts the whole set in one dir), falling back to
/// `~/.local/bin`.
fn default_prefix() -> PathBuf {
    std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(Path::to_path_buf))
        .unwrap_or_else(|| {
            std::env::var_os("HOME")
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from("."))
                .join(".local/bin")
        })
}

/// `git pull` in a source checkout. A non-git source dir (a tarball unpack,
/// say) is fine — the pull is skipped with a note. A real checkout whose pull
/// fails is a hard stop: the upgrade must not build a half-updated tree.
fn pull(source: &Path, no_pull: bool) -> Result<()> {
    if !source.join(".git").is_dir() {
        println!(
            "not a git checkout — building {source} as-is.",
            source = source.display()
        );
        return Ok(());
    }
    if no_pull {
        println!("skipping git pull (--no-pull) — building the checkout as-is.");
        return Ok(());
    }
    println!("pulling latest source…");
    let status = Command::new("git")
        .args(["pull", "--ff-only"])
        .current_dir(source)
        .status()
        .context("running git pull")?;
    if !status.success() {
        bail!("git pull failed (exit {status}) — fix the checkout, or re-run with --no-pull");
    }
    Ok(())
}

/// `cargo build --release --locked` in the source root — the same build the
/// release workflow runs.
fn build_program(source: &Path) -> Result<()> {
    println!("building the program from source (cargo build --release --locked)…");
    let status = Command::new("cargo")
        .args(["build", "--release", "--locked"])
        .current_dir(source)
        .status()
        .context("running cargo build")?;
    if !status.success() {
        bail!("cargo build failed (exit {status})");
    }
    Ok(())
}

/// The support window (`meta/spec-release.md` → "Support window"): pre-1.0,
/// the previous minor is the only supported upgrade origin. A same-minor step
/// (patch / pre-release) and a one-minor step are allowed; anything older — a
/// skipped minor or a cross-major jump — is refused with instructions, never a
/// half-migrated attempt.
pub fn support_window_allows(current: &Version, target: &Version) -> bool {
    // A downgrade is never an upgrade.
    if target < current {
        return false;
    }
    if current.major != target.major {
        return false;
    }
    // Same minor: patch / pre-release within the minor. One minor forward:
    // the previous-minor origin. Anything more is outside the window.
    target.minor <= current.minor + 1
}

/// Refuse an upgrade whose origin is older than the supported window, naming
/// both versions and the remedy. A prefix with no consistent version (a fresh
/// box, or a partial install the swap is about to repair) has no "origin" to
/// be older than the window, so it passes.
fn check_support_window(prefix: &Path, target: &str) -> Result<()> {
    let report = SetReport::scan(prefix);
    let Some(current_str) = report.consistent_version() else {
        return Ok(());
    };
    let Ok(current) = Version::parse(current_str) else {
        // A stamp that doesn't parse can't be window-checked (find_stamp
        // already requires semver, so this is unreachable in practice).
        return Ok(());
    };
    let target = Version::parse(target).context("built version does not parse as semver")?;
    if support_window_allows(&current, &target) {
        Ok(())
    } else {
        bail!(
            "upgrading from {current} to {target} is outside the supported window.\n\
             soft-fig supports upgrading from the previous minor only; from anything \
             older, migrate through the intervening releases or reinstall with \
             `softfig-install`. Nothing was swapped — your data and binaries are \
             untouched."
        )
    }
}

/// The source checkout's declared workspace version, read from its `Cargo.toml`
/// *before* the build (M8). The support-window check needs the target version
/// to refuse an out-of-window upgrade, and it must do so before paying for a
/// full `cargo build`. The build itself stays authoritative — the freshly
/// built set is re-scanned after the build for the swap identity.
fn declared_version(source: &Path) -> Result<String> {
    let manifest = source.join("Cargo.toml");
    let text = std::fs::read_to_string(&manifest)
        .with_context(|| format!("reading {}", manifest.display()))?;
    let doc: toml::Value =
        toml::from_str(&text).with_context(|| format!("parsing {}", manifest.display()))?;
    // Every crate here inherits `version.workspace = true`, so the workspace
    // `version` is what the build will produce.
    if let Some(v) = doc
        .get("workspace")
        .and_then(|w| w.get("package"))
        .and_then(|p| p.get("version"))
        .and_then(|v| v.as_str())
    {
        return Ok(v.to_string());
    }
    if let Some(v) = doc
        .get("package")
        .and_then(|p| p.get("version"))
        .and_then(|v| v.as_str())
    {
        return Ok(v.to_string());
    }
    bail!(
        "no version declared in {} — cannot pre-check the support window",
        manifest.display()
    )
}

/// The keeperd's state, read ONCE before the swap so the upgrade can decide
/// its cycle path up front (M1). `relock_enabled` is the `[growlight]
/// allow_relock` opt-in surfaced in [`StatusReply`]; a daemon older than that
/// field reads `false` — the fail-closed default, i.e. no cycle.
struct DaemonState {
    running: bool,
    locked: bool,
    relock_enabled: bool,
    garden_root: Option<String>,
    /// The store schema the running daemon's build opens (`axes.store_schema`);
    /// `None` without a daemon or from a pre-stamp build.
    store_schema: Option<u32>,
}

/// Read the daemon's state in one `status` call. A missing daemon (or an
/// unparseable reply — a pre-stamp build, say) reports a fail-closed state:
/// no cycle, no garden.
fn daemon_state(socket: &Path) -> DaemonState {
    match try_daemon_call(socket, op::STATUS, serde_json::Value::Null) {
        Ok(Some(v)) => match serde_json::from_value::<StatusReply>(v) {
            Ok(r) => DaemonState {
                running: true,
                locked: r.state == "locked",
                relock_enabled: r.relock_enabled,
                store_schema: r.axes.as_ref().map(|a| a.store_schema),
                garden_root: (!r.garden_root.is_empty()).then_some(r.garden_root),
            },
            Err(_) => DaemonState {
                running: true,
                locked: false,
                relock_enabled: false,
                garden_root: None,
                store_schema: None,
            },
        },
        _ => DaemonState {
            running: false,
            locked: false,
            relock_enabled: false,
            garden_root: None,
            store_schema: None,
        },
    }
}

/// Can the upgrade cycle the daemon onto the new build? Only when a systemd
/// user bus will respawn it, the daemon is running and unlocked, and relock is
/// enabled (`[growlight] allow_relock`). Every other case takes the shutdown
/// path instead of a cycle that would bail mid-flight.
fn can_cycle(supervisor: Supervisor, daemon: &DaemonState) -> bool {
    supervisor == Supervisor::SystemdUser
        && daemon.running
        && !daemon.locked
        && daemon.relock_enabled
}

/// What to tell the human after the shutdown path stopped a daemon it could
/// not cycle. Under the `softfig-keeperd` unit (`Restart=always`) systemd
/// brings it straight back on the new binary, locked — a hand `daemon start`
/// would collide with it (report 081 item 8).
fn non_cycle_message(reason: &str, unit_managed: bool) -> String {
    if unit_managed {
        format!(
            "cannot cycle the daemon automatically ({reason}); stopped it, and its \
             systemd unit restarts it on the new binary, locked. Unlock it:\n  \
             softfig daemon unlock"
        )
    } else {
        format!(
            "cannot cycle the daemon automatically ({reason}); stopped it so it does not\n\
             keep running the pre-upgrade binary. Start + unlock it by hand:\n  \
             softfig daemon start\n  softfig daemon unlock"
        )
    }
}

/// Is the daemon running under its `softfig-keeperd` systemd user unit?
fn keeperd_unit_active() -> bool {
    Command::new("systemctl")
        .args(["--user", "is-active", "--quiet", "softfig-keeperd.service"])
        .status()
        .is_ok_and(|s| s.success())
}

/// The `--dry-run` plan: what the upgrade would do, with nothing cloned,
/// pulled, built, swapped or stopped. Only a read-only daemon `status`.
fn print_plan(args: &UpgradeArgs, prefix: &Path, recorded: Option<&Path>, socket: &Path) {
    let explicit = args.source.is_some() || args.repo.is_some() || recorded.is_some();
    let described = if explicit {
        source::describe(
            args.source.as_deref(),
            args.repo.as_deref(),
            args.r#ref.as_deref(),
            recorded,
        )
    } else {
        format!(
            "the newest release newer than {} at {} (looked up when run for real)",
            softfig_ipc::compat::binary_version(),
            source::REPOSITORY
        )
    };
    let supervisor = Supervisor::detect();
    let daemon = daemon_state(socket);
    println!("dry run — softfig upgrade would:");
    println!("  source        build {described}");
    if args.source.is_some() || recorded.is_some() {
        println!(
            "  pull          {}",
            if args.no_pull {
                "skipped (--no-pull)"
            } else {
                "git pull --ff-only"
            }
        );
    }
    println!("  check         the support window and the store schema, before the build");
    println!("  build         cargo build --release --locked");
    println!(
        "  install       swap the set into {} (previous set kept for --rollback)",
        prefix.display()
    );
    println!(
        "  migrate       {}",
        if args.no_migrate {
            "skipped (--no-migrate)"
        } else {
            "finish an unfinished M2a migration"
        }
    );
    let daemon_plan = if !daemon.running {
        "not running — nothing to cycle".to_string()
    } else if can_cycle(supervisor, &daemon) {
        "cycle it onto the new build (relock token)".to_string()
    } else {
        format!("stop it ({})", no_cycle_reason(supervisor, &daemon))
    };
    println!("  daemon        {daemon_plan}");
    println!(
        "  agents        {}",
        if args.no_agents_scaffold {
            "skipped (--no-agents-scaffold)"
        } else {
            "softfig agents scaffold with the new build (plugin, hook, garden agent config)"
        }
    );
    println!("nothing cloned, pulled, built or installed.");
}

/// Why a running daemon cannot be cycled, for the shutdown path's message. The
/// three cases are mutually exclusive by [`can_cycle`]'s construction (a
/// running, unlocked, relock-enabled daemon with a systemd bus cycles).
fn no_cycle_reason(supervisor: Supervisor, daemon: &DaemonState) -> &'static str {
    if supervisor != Supervisor::SystemdUser {
        "no systemd user bus detected"
    } else if daemon.locked {
        "the daemon is locked"
    } else {
        "relock is disabled (`[growlight] allow_relock` not set)"
    }
}

/// The live-loop caveat (`spec-growlight` §12): a running growlightd launches
/// agents with the binary it was started from, so it keeps executing the
/// pre-upgrade build until it is restarted. `upgrade` detects the orchestrator
/// socket and warns rather than silently stranding a stale loop.
fn warn_if_growlight_live() {
    if growlightd_runtime_socket_path().is_ok_and(|socket| socket.exists()) {
        println!(
            "WARNING: a growlight orchestrator appears to be running. It was started \
             with the pre-upgrade binary and will keep executing it until restarted — \
             restart the growlight loop by hand (`systemctl --user restart \
             softfig-growlightd.service`)."
        );
    }
}

/// Run pending migrations with the newly-installed `softfig` binary, BEFORE the
/// daemon cycle (report 055): print `migrate` status against the daemon's garden
/// (resolved explicitly — never from this process's cwd, which is the source
/// checkout), and if the garden is mid-migration (`prepared`), run
/// `migrate finalize`. A failed migration now fails the upgrade with the remedy
/// instead of being swallowed. The one-time `split` / `config` / `reindex`
/// conversions are idempotent and remain manual.
///
/// There is no store-schema migration to run: none exists yet, and step 2b
/// refuses a release whose store schema differs, so a schema change never
/// reaches this step (report 079).
fn run_migrations(prefix: &Path, garden_root: Option<&str>, socket: &Path) -> Result<()> {
    let softfig = prefix.join("softfig");

    // No daemon ⇒ no garden to check for an unfinished M2a migration.
    let Some(garden) = garden_root else {
        println!("daemon not running — no garden to check for an unfinished migration.");
        return Ok(());
    };
    let socket = socket.to_string_lossy();

    println!("checking migrations (`softfig migrate --garden {garden}`)…");
    let status = run_captured(&softfig, &["migrate", "--garden", garden])
        .with_context(|| "migration check failed — fix it by hand (`softfig migrate`), then re-run `softfig upgrade`")?;
    print!("{status}");
    if needs_finalize(&status) {
        println!("finalizing the migration (`softfig migrate finalize`)…");
        let out = run_captured(&softfig, &["migrate", "finalize", "--socket", &socket])
            .with_context(|| "migration failed — fix it by hand (`softfig migrate`), then re-run `softfig upgrade`")?;
        print!("{out}");
    }
    Ok(())
}

/// The store schema a source declares: `SCHEMA_VERSION` in
/// `crates/softfig-store/src/db.rs`, read before the build like the version.
/// A source this can't read is refused rather than guessed.
fn declared_store_schema(source: &Path) -> Result<u32> {
    let path = source.join("crates/softfig-store/src/db.rs");
    let text =
        std::fs::read_to_string(&path).with_context(|| format!("reading {}", path.display()))?;
    text.lines()
        .find_map(|line| {
            let rest = line
                .trim()
                .strip_prefix("pub const SCHEMA_VERSION: u32 =")?;
            rest.trim().trim_end_matches(';').trim().parse().ok()
        })
        .ok_or_else(|| {
            anyhow::anyhow!(
                "no `pub const SCHEMA_VERSION: u32` in {} — cannot check the store schema",
                path.display()
            )
        })
}

/// Refuse an upgrade across a store-schema change (report 079).
fn check_store_schema(current: u32, declared: u32) -> Result<()> {
    if current == declared {
        return Ok(());
    }
    bail!(
        "this release changes the store schema ({current} → {declared}), and soft-fig \
         has no store migration yet: the new daemon would refuse your store. \
         Nothing was built or installed."
    )
}

/// Does a `migrate` status output name a prepared-but-not-finalized garden?
fn needs_finalize(status: &str) -> bool {
    status.contains("prepared (or finalized)") && status.contains("run `softfig migrate finalize`")
}

/// Run `program args…`, returning combined stdout+stderr.
fn run_captured(program: &Path, args: &[&str]) -> Result<String> {
    let out = Command::new(program)
        .args(args)
        .output()
        .with_context(|| format!("running {} {}", program.display(), args.join(" ")))?;
    let mut combined = String::from_utf8_lossy(&out.stdout).into_owned();
    combined.push_str(&String::from_utf8_lossy(&out.stderr));
    if !out.status.success() {
        bail!("{} exited {}", program.display(), out.status);
    }
    Ok(combined)
}

/// Confirm the running daemon reports the *built* version, and that its
/// executable was not replaced on disk since it started (slice 002). This
/// process is the pre-upgrade binary, so the check is against `target`, not
/// `binary_version()`. A missing daemon is reported, not fatal — the swap and
/// cycle have already done their work.
fn confirm_upgraded(socket: &Path, target: &str) -> Result<()> {
    match try_daemon_call(socket, op::STATUS, serde_json::Value::Null) {
        Ok(Some(v)) => {
            let reply: StatusReply = serde_json::from_value(v)?;
            let mut problems = Vec::new();
            match reply.axes.as_ref().map(|a| a.binary.as_str()) {
                Some(b) if b == target => println!("daemon version  {b} (upgraded)"),
                Some(b) => {
                    println!("daemon version  {b}");
                    problems.push(format!(
                        "the running daemon reports {b}, expected {target} — the cycle \
                         did not land on the new build; cycle again (`softfig daemon cycle`)"
                    ));
                }
                None => problems.push(
                    "the daemon does not report a binary version (predates stamping) — \
                     cannot confirm the upgrade"
                        .to_string(),
                ),
            }
            if let Some(exe) = &reply.exe
                && let Some(replaced) = exe.strip_suffix(" (deleted)")
            {
                println!("daemon exe      {replaced} (replaced on disk since it started)");
                problems.push(format!(
                    "the running daemon's binary {replaced} was replaced on disk after it \
                     started — cycle the daemon again"
                ));
            }
            if problems.is_empty() {
                Ok(())
            } else {
                bail!("{}", problems.join("\n"))
            }
        }
        Ok(None) => {
            println!("daemon not running — start it with `softfig daemon start` to confirm.");
            Ok(())
        }
        Err(e) => Err(anyhow::anyhow!("{e}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::net::UnixListener;
    use std::thread::JoinHandle;

    use serde_json::json;
    use softfig_ipc::{PROTOCOL_VERSION, Request, Response};

    fn v(s: &str) -> Version {
        Version::parse(s).unwrap()
    }

    #[test]
    fn same_minor_and_previous_minor_are_allowed() {
        // Patch / pre-release within a minor.
        assert!(support_window_allows(&v("1.0.0"), &v("1.0.1")));
        assert!(support_window_allows(&v("1.0.0-alpha.1"), &v("1.0.0")));
        // Previous minor.
        assert!(support_window_allows(&v("1.0.0"), &v("1.1.0")));
        assert!(support_window_allows(&v("0.1.0"), &v("0.2.0")));
    }

    #[test]
    fn older_than_the_previous_minor_is_refused() {
        // Skipped a minor.
        assert!(!support_window_allows(&v("1.0.0"), &v("1.2.0")));
        // Cross-major.
        assert!(!support_window_allows(&v("0.1.0"), &v("1.0.0")));
        assert!(!support_window_allows(&v("1.9.0"), &v("2.0.0")));
    }

    #[test]
    fn a_downgrade_is_never_an_upgrade() {
        assert!(!support_window_allows(&v("1.1.0"), &v("1.0.0")));
        assert!(!support_window_allows(&v("1.0.1"), &v("1.0.0")));
    }

    #[test]
    fn finalize_is_gated_on_both_status_markers() {
        // A prepared-but-not-finalized garden prints both markers.
        let prepared = "phase             prepared (or finalized)\n\
                        next              run `softfig migrate finalize` once FUSE is mounted\n";
        assert!(needs_finalize(prepared));
        // A garden with a state_root but nothing left to delete prints the
        // phase marker without the finalize instruction — not a finalize.
        let migrated = "phase             prepared (or finalized)\n\
                        next              fully migrated; nothing to do\n";
        assert!(!needs_finalize(migrated));
        // An unmigrated garden prints neither.
        assert!(!needs_finalize(
            "phase             unmigrated (no keeper.toml)\n"
        ));
    }

    // ---- M1: the daemon-state preflight + cycle decision ----

    /// A one-connection mock keeperd answering `status` with `reply`, so
    /// `daemon_state` can be read against a scripted daemon (locked,
    /// relock-disabled, etc.).
    fn spawn_status_daemon(socket: &std::path::Path, reply: serde_json::Value) -> JoinHandle<()> {
        let listener = UnixListener::bind(socket).expect("bind mock socket");
        std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut line = String::new();
            BufReader::new(stream.try_clone().unwrap())
                .read_line(&mut line)
                .unwrap();
            let req: Request = serde_json::from_str(line.trim_end()).unwrap();
            assert_eq!(req.op, op::STATUS);
            let mut bytes = serde_json::to_vec(&Response::ok(reply)).unwrap();
            bytes.push(b'\n');
            stream.write_all(&bytes).unwrap();
        })
    }

    fn status_json(state: &str, relock_enabled: bool) -> serde_json::Value {
        json!({
            "state": state,
            "tip": null,
            "garden_root": "/g",
            "protocol_version": PROTOCOL_VERSION,
            "relock_enabled": relock_enabled,
        })
    }

    fn state(running: bool, locked: bool, relock_enabled: bool) -> DaemonState {
        DaemonState {
            running,
            locked,
            relock_enabled,
            garden_root: None,
            store_schema: None,
        }
    }

    #[test]
    fn daemon_state_reads_running_locked_and_relock() {
        let dir = tempfile::tempdir().unwrap();

        // Unlocked + relock-enabled: a cycle candidate.
        let socket = dir.path().join("unlocked.sock");
        let mock = spawn_status_daemon(&socket, status_json("unlocked", true));
        let s = daemon_state(&socket);
        mock.join().unwrap();
        assert!(s.running);
        assert!(!s.locked);
        assert!(s.relock_enabled);
        assert_eq!(s.garden_root.as_deref(), Some("/g"));

        // Locked.
        let socket = dir.path().join("locked.sock");
        let mock = spawn_status_daemon(&socket, status_json("locked", true));
        let s = daemon_state(&socket);
        mock.join().unwrap();
        assert!(s.running);
        assert!(s.locked);
        assert!(s.relock_enabled);

        // Relock-disabled.
        let socket = dir.path().join("relock-off.sock");
        let mock = spawn_status_daemon(&socket, status_json("unlocked", false));
        let s = daemon_state(&socket);
        mock.join().unwrap();
        assert!(s.running);
        assert!(!s.locked);
        assert!(!s.relock_enabled);
    }

    #[test]
    fn daemon_state_reports_an_absent_daemon_as_not_running() {
        let dir = tempfile::tempdir().unwrap();
        let s = daemon_state(&dir.path().join("absent.sock"));
        assert!(!s.running);
        assert!(!s.locked);
        assert!(!s.relock_enabled);
        assert_eq!(s.garden_root, None);
    }

    #[test]
    fn can_cycle_requires_supervisor_running_unlocked_and_relock() {
        // The one combination that cycles.
        assert!(can_cycle(
            Supervisor::SystemdUser,
            &state(true, false, true)
        ));
        // Supervisor::None → no respawn, shutdown path.
        assert!(!can_cycle(Supervisor::None, &state(true, false, true)));
        // Locked → cycle can only resume an unlocked session.
        assert!(!can_cycle(
            Supervisor::SystemdUser,
            &state(true, true, true)
        ));
        // Relock disabled → the mint would bail.
        assert!(!can_cycle(
            Supervisor::SystemdUser,
            &state(true, false, false)
        ));
        // Not running → nothing to cycle.
        assert!(!can_cycle(
            Supervisor::SystemdUser,
            &state(false, false, true)
        ));
    }

    #[test]
    fn a_stopped_or_locked_daemon_leaves_the_garden_agent_config_pending_unlock() {
        // review 064 D9: on the default configuration (allow_relock unset) the
        // upgrade stops the daemon, so its scaffold's garden half was skipped —
        // yet the banner said "upgrade complete".
        for after in [state(false, false, false), state(true, true, false)] {
            assert!(garden_pending(false, &after));
            let line = completion_line("1.2.3", garden_pending(false, &after));
            assert!(
                line.starts_with("garden agent config pending unlock"),
                "{line}"
            );
            assert!(!line.contains("upgrade complete"), "{line}");
            assert!(line.contains("softfig daemon unlock"), "{line}");
        }
        // The cycle path resumes unlocked, and the half ran.
        assert!(!garden_pending(false, &state(true, false, true)));
        assert_eq!(
            completion_line("1.2.3", false),
            "upgrade complete: soft-fig is now 1.2.3."
        );
        // `--no-agents-scaffold` asked for none.
        assert!(!garden_pending(true, &state(false, false, false)));
    }

    #[test]
    fn no_cycle_reason_names_each_failure() {
        assert_eq!(
            no_cycle_reason(Supervisor::None, &state(true, false, true)),
            "no systemd user bus detected"
        );
        assert_eq!(
            no_cycle_reason(Supervisor::SystemdUser, &state(true, true, true)),
            "the daemon is locked"
        );
        assert_eq!(
            no_cycle_reason(Supervisor::SystemdUser, &state(true, false, false)),
            "relock is disabled (`[growlight] allow_relock` not set)"
        );
    }

    // ---- M8: the pre-build support-window check reads the declared version ----

    #[test]
    fn declared_version_reads_the_workspace_version() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("Cargo.toml"),
            "[workspace]\n[workspace.package]\nversion = \"1.0.0-alpha.1\"\n",
        )
        .unwrap();
        assert_eq!(declared_version(dir.path()).unwrap(), "1.0.0-alpha.1");
    }

    #[test]
    fn declared_version_falls_back_to_the_package_version() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("Cargo.toml"),
            "[package]\nversion = \"0.1.0\"\n",
        )
        .unwrap();
        assert_eq!(declared_version(dir.path()).unwrap(), "0.1.0");
    }

    /// Report 079: the store schema a source declares is read before the
    /// build, and an upgrade across a schema change is refused.
    #[test]
    fn a_store_schema_change_is_refused_before_the_build() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("crates/softfig-store/src");
        std::fs::create_dir_all(&db).unwrap();
        std::fs::write(
            db.join("db.rs"),
            "use x;\n\npub const SCHEMA_VERSION: u32 = 2;\n",
        )
        .unwrap();
        assert_eq!(declared_store_schema(dir.path()).unwrap(), 2);

        let err = check_store_schema(1, 2).unwrap_err().to_string();
        assert!(err.contains("store schema (1 → 2)"), "{err}");
        assert!(check_store_schema(1, 1).is_ok());
    }

    #[test]
    fn a_source_without_a_store_schema_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        assert!(declared_store_schema(dir.path()).is_err());
    }

    /// This workspace's own source declares the schema this binary opens.
    #[test]
    fn this_source_declares_this_builds_store_schema() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        assert_eq!(
            declared_store_schema(&root).unwrap(),
            softfig_store::db::SCHEMA_VERSION
        );
    }

    /// Report 081 item 8: under the keeperd unit the human only unlocks; a
    /// hand `daemon start` would collide with systemd's respawn.
    #[test]
    fn the_non_cycle_message_fits_the_supervisor() {
        let unit = non_cycle_message("the daemon is locked", true);
        assert!(
            unit.contains("softfig daemon unlock") && !unit.contains("daemon start"),
            "{unit}"
        );
        let manual = non_cycle_message("no systemd user bus detected", false);
        assert!(manual.contains("softfig daemon start"), "{manual}");
    }

    #[test]
    fn a_versionless_manifest_is_an_error() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("Cargo.toml"), "[package]\nname = \"x\"\n").unwrap();
        assert!(declared_version(dir.path()).is_err());
    }

    // ---- release-pipeline: confirm_upgraded failure paths (slice 002) ----

    /// A `status` reply scripting the two fields `confirm_upgraded` reads: the
    /// daemon's build (`axes.binary`) and its executable path (`exe`).
    /// `binary: None` scripts a pre-stamp daemon (no `axes`), `exe: None` a
    /// daemon that does not report its executable.
    fn confirm_status_json(binary: Option<&str>, exe: Option<&str>) -> serde_json::Value {
        json!({
            "state": "unlocked",
            "tip": null,
            "garden_root": "/g",
            "protocol_version": PROTOCOL_VERSION,
            "relock_enabled": true,
            "axes": binary.map(|b| json!({
                "binary": b,
                "ipc_protocol": PROTOCOL_VERSION,
                "store_schema": 1,
                "wire_protocol": 1,
                "queue_v2_schema": 1,
            })),
            "exe": exe,
        })
    }

    #[test]
    fn confirm_upgraded_errors_when_the_daemon_did_not_land_on_the_new_build() {
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("stale.sock");
        let mock = spawn_status_daemon(
            &socket,
            confirm_status_json(Some("0.9.0"), Some("/usr/bin/softfig")),
        );
        let err = confirm_upgraded(&socket, "1.0.0-alpha.1").unwrap_err();
        mock.join().unwrap();
        assert!(err.to_string().contains("cycle again"), "got: {err}");
    }

    #[test]
    fn confirm_upgraded_errors_when_the_exe_was_replaced_on_disk() {
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("replaced.sock");
        let mock = spawn_status_daemon(
            &socket,
            confirm_status_json(Some("1.0.0-alpha.1"), Some("/usr/bin/softfig (deleted)")),
        );
        let err = confirm_upgraded(&socket, "1.0.0-alpha.1").unwrap_err();
        mock.join().unwrap();
        assert!(err.to_string().contains("replaced on disk"), "got: {err}");
        assert!(
            err.to_string().contains("cycle the daemon again"),
            "got: {err}"
        );
    }

    #[test]
    fn confirm_upgraded_accepts_a_clean_upgraded_daemon() {
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("clean.sock");
        let mock = spawn_status_daemon(
            &socket,
            confirm_status_json(Some("1.0.0-alpha.1"), Some("/usr/bin/softfig")),
        );
        confirm_upgraded(&socket, "1.0.0-alpha.1").unwrap();
        mock.join().unwrap();
    }

    #[test]
    fn confirm_upgraded_reports_an_absent_daemon_without_failing() {
        let dir = tempfile::tempdir().unwrap();
        confirm_upgraded(&dir.path().join("absent.sock"), "1.0.0-alpha.1").unwrap();
    }
}
