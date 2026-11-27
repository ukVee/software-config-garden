use std::path::PathBuf;
use std::thread;

use clap::Parser;
use signal_hook::consts::{SIGINT, SIGTERM};
use signal_hook::iterator::Signals;
use softfig_keeperd::{Daemon, KeeperConfig};

#[derive(Parser, Debug)]
#[command(
    name = "softfig-keeperd",
    version,
    about = "soft-fig per-device daemon",
    long_about = None,
)]
struct Cli {
    /// Garden root. Required.
    #[arg(long)]
    garden: PathBuf,
    /// Override the socket path. Defaults to
    /// `$XDG_RUNTIME_DIR/softfig-keeperd.sock`.
    #[arg(long)]
    socket: Option<PathBuf>,
    /// Don't start the filesystem watcher (useful for headless / test).
    #[arg(long)]
    no_watcher: bool,
}

fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    // A prior daemon that died abnormally (crash/SIGKILL, or a SIGTERM that
    // skipped graceful unmount) leaves a *dead* FUSE mount at the garden
    // root — reads through it fail with ENOTCONN. `discover` below reads
    // `<garden>/.softfig/keeper.toml` *through* that path, so a stale mount
    // would make it silently fall back to M1c-compat (no FUSE, wrong vault
    // path) and the daemon could never self-heal (the FUSE mount path that
    // also clears stale mounts is never reached in M1c-compat). Reclaim any
    // stale mount FIRST so discovery sees the real on-disk tree. No-op when
    // nothing is mounted there (the common case).
    softfig_fuse::clear_stale_mount(&cli.garden);
    // Resolve `state_root` from `<garden>/.softfig/keeper.toml` so a
    // born-in-FUSE (or migrated) garden boots straight into FUSE mode. A
    // garden without keeper.toml resolves to M1c-compat (state_root None),
    // identical to the old `KeeperConfig::new` behavior.
    let mut config = KeeperConfig::discover(&cli.garden)?;
    if let Some(s) = cli.socket {
        config = config.with_socket(s);
    }
    if cli.no_watcher {
        config = config.without_watcher();
    }
    // The real daemon manages the growlightd user unit (start on unlock when the
    // in-garden gate is on, stop on terminal lock). Gated on the env var only the
    // unit file exports — NOT opted in unconditionally here: integration tests
    // spawn this binary (CARGO_BIN_EXE), and a hardcoded opt-in made every
    // test-keeperd teardown stop the host's real growlightd unit
    // (incident-20260706, Bug A). See growlight_unit::SUPERVISE_ENV.
    if softfig_keeperd::growlight_unit::supervision_from_env() {
        config = config.with_growlight_supervision(true);
        // review 064 D9: the deployed instance also writes the garden half of the
        // agents scaffold on every unlock, so `softfig upgrade` (whose cycle needs
        // `allow_relock`, off by default) and a fresh install (which runs before
        // onboard creates the garden) still reach the garden. Same gate, same
        // reason: a test-spawned keeperd must not commit into its garden.
        config = config.with_scaffold_on_unlock(true);
    }
    // review 064 D10: the garden `opencode.json` turns compaction off only where
    // this device's depth plugin is current, so the scaffold needs to know where
    // the plugin lives and which `softfig` it was rendered to call (the sibling
    // of this binary — the install puts the whole set in one dir).
    if let Some(opencode_dir) = softfig_ipc::agents::opencode_config_dir() {
        config = config.with_agents_device(opencode_dir, sibling_softfig());
    }

    let daemon = Daemon::new(config);
    let handle = daemon.start()?;

    eprintln!(
        "softfig-keeperd: listening on {} (state: locked)",
        handle.socket_path().display()
    );

    // SIGTERM (`systemctl --user stop`, logout, shutdown) and SIGINT
    // (Ctrl-C) must run the SAME graceful teardown as `softfig daemon
    // stop`: unmount FUSE, stop net, zeroize the session. Without a
    // handler the default disposition kills the process mid-mount,
    // leaving the garden mountpoint wedged in ENOTCONN until a manual
    // `fusermount -u`. signal-hook delivers through a self-pipe, so the
    // teardown runs here in normal thread context (the OS handler only
    // writes a byte — staying async-signal-safe). Once `request_shutdown`
    // marks the daemon `Stopping`, the accept loop exits on its next poll
    // and `handle.join()` below returns for a clean process exit.
    let shutdown_daemon = handle.daemon.clone();
    let mut signals = Signals::new([SIGTERM, SIGINT])?;
    thread::Builder::new()
        .name("keeperd-signal".into())
        .spawn(move || {
            if let Some(sig) = signals.forever().next() {
                eprintln!("softfig-keeperd: caught signal {sig}; unmounting + shutting down");
                shutdown_daemon.request_shutdown();
            }
        })?;

    handle.join()?;
    Ok(())
}

/// The `softfig` beside this binary, else a bare `softfig` (a `PATH` lookup):
/// the same resolution growlightd's launch check uses, so the two agree on which
/// plugin render is current.
fn sibling_softfig() -> PathBuf {
    std::env::current_exe()
        .ok()
        .and_then(|exe| exe.parent().map(|dir| dir.join("softfig")))
        .filter(|p| p.is_file())
        .unwrap_or_else(|| PathBuf::from("softfig"))
}
