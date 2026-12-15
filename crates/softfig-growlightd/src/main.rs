use std::path::{Path, PathBuf};
use std::thread;

use anyhow::{Context, Result};
use clap::Parser;
use signal_hook::consts::{SIGINT, SIGTERM};
use signal_hook::iterator::SignalsInfo;
use signal_hook::iterator::exfiltrator::WithOrigin;

use std::sync::Arc;

use softfig_growlightd::baton_store::{FsEntryBatonStore, runtime_entries_dir};
use softfig_growlightd::claim::KeeperdV2Keeper;
use softfig_growlightd::fleet::garden_tag;
use softfig_growlightd::member_handoff::HandoffSeams;
use softfig_growlightd::singleton::InstanceLock;
use softfig_growlightd::telemetry_capture::TelemetrySink;
use softfig_growlightd::{
    BUS_POLL_MS, BusEmit, Daemon, GrowlightdConfig, KeeperdBusEmit, KeeperdBusSource,
    KeeperdItemResumer, KeeperdResourcePersister, NotifyEvent, Policy, STATE_FEED_MS,
    garden_root_via_keeperd, load_fleet_config, reconcile_on_boot, spawn_bus_tailer, spawn_fleet,
    spawn_state_feed,
};
use softfig_ipc::{growlightd_runtime_socket_path, runtime_socket_path};
use softfig_telemetry::{
    FlushHandle, FlushPolicy, Flusher, NullRecorder, PriceTable, RingRecorder, Store,
    default_db_path,
};

#[derive(Parser, Debug)]
#[command(
    name = "softfig-growlightd",
    version,
    about = "soft-fig multi-agent orchestrator daemon",
    long_about = None,
)]
struct Cli {
    /// growlightd's own listen socket. Defaults to
    /// `$XDG_RUNTIME_DIR/softfig-growlightd.sock`.
    #[arg(long)]
    socket: Option<PathBuf>,
    /// keeperd's socket, queried once (read-only `status`) to derive the garden
    /// root. Defaults to `$XDG_RUNTIME_DIR/softfig-keeperd.sock`.
    #[arg(long)]
    keeperd_socket: Option<PathBuf>,
    /// Use this garden root instead of asking keeperd (skips the `status`
    /// handshake; mainly for tests / unusual setups).
    #[arg(long)]
    garden_root: Option<PathBuf>,
    /// Override the per-device max concurrent agents (default: policy default).
    #[arg(long)]
    max_concurrent_agents: Option<u32>,
}

fn main() -> Result<()> {
    let cli = Cli::parse();

    // One growlightd per socket, decided before anything else: `Daemon::start`
    // unlinks and re-binds the socket and `reconcile_on_boot` requeues every
    // `active` entry it sees no holder for, so a second instance must not get as
    // far as either (review 061 F3). The kernel drops the lock on any exit.
    let socket = cli.socket.map_or_else(growlightd_runtime_socket_path, Ok)?;
    let _instance_lock = InstanceLock::acquire(&socket)?;

    // Derive the garden root the same way `softfig growlight start` does — a
    // read-only keeperd `status`, never a literal path (spec §2/§12). An
    // explicit `--garden-root` short-circuits it.
    let keeperd_socket = cli.keeperd_socket.map_or_else(runtime_socket_path, Ok)?;
    let garden_root = match cli.garden_root {
        Some(p) => p,
        None => {
            garden_root_via_keeperd(&keeperd_socket).context("deriving garden root from keeperd")?
        }
    };

    let mut policy = Policy::default();
    if let Some(n) = cli.max_concurrent_agents {
        policy.max_concurrent_agents = n;
    }
    let config = GrowlightdConfig::new(socket, garden_root.clone()).with_policy(policy);

    // Install the live item-resume hook (the `resume_item` verb un-blocks a
    // human-parked backlog item over keeperd's `set_item_status`) + the build-cap
    // persist hook (a live `set_resources` writes the new default back into
    // `config/growlight.toml` via keeperd's commit path) — both bound to the same
    // keeperd socket the queue source / claimer / parker use.
    // The queue-v2 handshake's server-side seams (queue-v2-scheduling slice
    // 009): keeperd's v2 write ops + the runtime per-entry baton store, the same
    // one the drive loop copies from at spawn. Inert under the legacy queue —
    // no member ever holds a v2 assignment there, so no verb reaches them.
    let daemon = Daemon::new(config)
        .with_item_resumer(Arc::new(KeeperdItemResumer::new(keeperd_socket.clone())))
        .with_resource_persister(Arc::new(KeeperdResourcePersister::new(
            keeperd_socket.clone(),
        )))
        .with_v2_handoff(HandoffSeams {
            keeper: Box::new(KeeperdV2Keeper::new(keeperd_socket.clone())),
            entries: FsEntryBatonStore::new(runtime_entries_dir(), garden_tag(&garden_root)),
        });
    let handle = daemon.start()?;

    eprintln!(
        "softfig-growlightd: listening on {} (garden: {})",
        handle.socket_path().display(),
        garden_root.display(),
    );

    // Fan the coordination bus onto `subscribe`: a background tailer polls
    // keeperd's read-only `tail_bus` and republishes each new message as an
    // `Event::BusMessage` (spec §13 Coordinate / the coordination-bus milestone).
    // keeperd owns the store; growlightd owns the stream — the tailer is the
    // one-way client bridge between the two separate daemons. A keeperd blip just
    // fails a poll and retries; it never brings growlightd down.
    let bus_tailer = spawn_bus_tailer(
        handle.daemon.clone(),
        Box::new(KeeperdBusSource::new(keeperd_socket.clone())),
        std::time::Duration::from_millis(BUS_POLL_MS),
    )?;

    // Publish `FleetStatus` / `Baton` frames onto `subscribe` when they change
    // (tui-split-subscribe D2), so a subscriber never polls `status` or `baton`.
    // Idle when no one subscribes; never touches the drive loop.
    let state_feed = spawn_state_feed(
        handle.daemon.clone(),
        std::time::Duration::from_millis(STATE_FEED_MS),
    )?;

    // Assemble + spawn the live fleet drive loop, but ONLY when the off-by-default
    // `fleet_enabled` gate in the in-garden `config/growlight.toml` (read through
    // the mount) is on. Gate off ⇒ `None`, nothing constructed or spawned, so
    // growlightd is byte-identical to today.
    let fleet_config = load_fleet_config(&garden_root);
    // Record the gate + roster so `growlight status` reports the configured fleet
    // even when it's disarmed (no drive loop spawned). config-in-garden slice 3.
    handle.daemon.set_fleet_config(fleet_config.clone());
    // `[policy]` (report 159): before the drive loop's first tick, so a restart
    // boots on the configured budget halts instead of the compiled 85/90. The
    // flag still wins for the cap, as it did over the defaults.
    match fleet_config.policy.apply(Policy::default()) {
        Ok(mut configured) => {
            if let Some(n) = cli.max_concurrent_agents {
                configured.max_concurrent_agents = n;
            }
            handle.daemon.set_policy(configured);
        }
        // Unreachable for a loaded config (parse refuses it), kept loud anyway.
        Err(e) => eprintln!("softfig-growlightd: [policy] {e}; keeping the compiled defaults"),
    }

    // Boot reconcile — ONLY when the fleet is armed, and BEFORE `spawn_fleet` starts
    // the drive loop's first claim tick (crash-diagnostics slice 002). It runs
    // synchronously here, so the reset always completes before the loop's first
    // `pick()`. Two steps: SIGKILL stray `growlight-agent-*.scope` units from a prior
    // generation, then reset every orphaned-`active` item (no live holder exists
    // post-restart) to `queued` so the scheduler can re-pick it — under
    // `queue = "v2"` that includes every `active` entry of `queue.toml` (report
    // 172), which the legacy snapshot never held. Gate off ⇒ skipped,
    // so growlightd stays byte-identical to today when disarmed.
    if fleet_config.enabled {
        reconcile_on_boot(
            &keeperd_socket,
            &garden_root,
            &handle.daemon.runtime_dir(),
            fleet_config.queue,
        );
    }

    // Token telemetry (token-telemetry-p1 slice 004): installed before
    // `spawn_fleet`, because the backends take their sink at assembly. Armed
    // fleet only, so a disarmed growlightd opens no db.
    let telemetry_flush = if fleet_config.enabled {
        let (sink, flush) = start_telemetry(&garden_root);
        handle.daemon.set_telemetry(sink);
        flush
    } else {
        None
    };

    let drive_loop = spawn_fleet(&handle.daemon, &fleet_config, &keeperd_socket)
        .context("spawning the live fleet drive loop")?;
    if drive_loop.is_some() {
        eprintln!(
            "softfig-growlightd: fleet ENABLED — drive loop running ({} member(s))",
            fleet_config.members.len(),
        );
    }

    // SIGTERM / SIGINT run the same graceful teardown as the `shutdown` IPC op,
    // delivered through signal-hook's self-pipe so the teardown runs in normal
    // thread context. Once `request_shutdown` flips the daemon to `Stopping`,
    // the accept loop exits on its next poll and `handle.join()` returns.
    // `WithOrigin` captures the sender's pid/uid (SA_SIGINFO) so an unexplained
    // stop names its sender in the journal (task 032, the 2026-07-05/06 phantom
    // StopUnit): si_pid = the user manager means a systemd StopUnit job (go find
    // its D-Bus caller); any other pid is a direct kill and names the culprit
    // outright (the sender may have exited by read time — correlate by uid/time).
    let shutdown_daemon = handle.daemon.clone();
    let mut signals = SignalsInfo::<WithOrigin>::new([SIGTERM, SIGINT])?;
    // Whether this signal is parking a *live* fleet. Captured (Copy) before the
    // handler closure so a clean stop is never *silent* about its blast radius —
    // the resilience half of task 032. A graceful signal handler exits 0, so
    // systemd's `Restart=on-failure` will NOT revive growlightd; the fleet then
    // stays parked until the next garden unlock (keeperd relaunches growlightd
    // on unlock) or an explicit restart. We log that consequence + the recovery
    // lever loudly. We deliberately do NOT auto-re-arm (exit non-zero to force a
    // Restart) — fighting an operator's deliberate stop is a behaviour change
    // that is the human's call; see the task's criterion-4 decision.
    let fleet_running = drive_loop.is_some();
    let member_count = fleet_config.members.len();
    // A keeperd-socket handle for the one final "page" the signal handler posts on
    // a stop-while-armed park (the FleetParked emit below). Moved into the closure.
    let keeperd_socket_for_signal = keeperd_socket.clone();
    thread::Builder::new()
        .name("growlightd-signal".into())
        .spawn(move || {
            if let Some(origin) = signals.forever().next() {
                match origin.process {
                    Some(p) => {
                        // /proc/<pid>/comm names the sender while it is still
                        // alive — a StopUnit job's sender is the user manager
                        // (`systemd`); a direct kill names the tool. The sender
                        // may have exited by read time, leaving only pid/uid.
                        match std::fs::read_to_string(format!("/proc/{}/comm", p.pid))
                            .ok()
                            .map(|s| s.trim().to_string())
                            .filter(|s| !s.is_empty())
                        {
                            Some(comm) => eprintln!(
                                "softfig-growlightd: caught signal {} from pid {} ({}, uid {}); shutting down",
                                origin.signal, p.pid, comm, p.uid,
                            ),
                            None => eprintln!(
                                "softfig-growlightd: caught signal {} from pid {} (uid {}); shutting down",
                                origin.signal, p.pid, p.uid,
                            ),
                        }
                    }
                    None => eprintln!(
                        "softfig-growlightd: caught signal {} (sender unknown); shutting down",
                        origin.signal,
                    ),
                }
                if fleet_running {
                    // Greppable marker `fleet-park`: the difference between a
                    // silent park and an explained one (task 032). Names the
                    // blast radius, the no-auto-restart consequence, and the
                    // recovery lever so the journal alone tells the operator why
                    // the fleet went dark and how to bring it back.
                    eprintln!(
                        "softfig-growlightd: [fleet-park] this clean stop is parking the ARMED fleet \
                         ({} member(s)) — a graceful exit is exit 0, so Restart=on-failure will NOT \
                         revive it; the fleet stays parked until the next garden unlock or an explicit \
                         `systemctl --user restart softfig-growlightd.service` / `softfig daemon cycle`. \
                         If this stop was not an intended lock/cycle, investigate the sender logged above.",
                        member_count,
                    );
                    // The loud *other* half of criterion 4: page the operator on
                    // keeperd's committed coordination bus (a durable `kind: alert`
                    // @human message) so a parked armed fleet is *announced*, not just
                    // left a journal line to go grep. The drive loop OWNS the live
                    // NotifyDispatcher and it is unreachable from this signal thread —
                    // and the fleet dispatcher has no bus/phone channel bound anyway —
                    // so we post the one final alert directly through a best-effort
                    // KeeperdBusEmit (the sanctioned growlightd→keeperd write). Sent
                    // BEFORE `request_shutdown` so it completes while the process is
                    // fully alive; bounded (RetryPolicy budget 3s) and best-effort, so
                    // a keeperd that is itself going down on a full-system shutdown is
                    // simply unreachable — the post is logged+dropped, never stalling
                    // our own graceful exit. Only the signal path reaches here, so an
                    // asked-for IPC `shutdown` never pages; an *expected* keeperd
                    // terminal-lock stop still does (indistinguishable from a phantom
                    // by pid — decision-growlightd-clean-stop-no-silent-fleet-park).
                    KeeperdBusEmit::new(keeperd_socket_for_signal).emit_alert(
                        &NotifyEvent::FleetParked {
                            members: member_count,
                        },
                    );
                }
                shutdown_daemon.request_shutdown();
            }
        })?;

    handle.join()?;
    // The daemon is `Stopping` now; the tailer + drive loop each notice on their
    // next tick and exit.
    let _ = bus_tailer.join();
    let _ = state_feed.join();
    if let Some(drive) = drive_loop {
        let _ = drive.join();
    }
    // After the drive loop, so the rows its last spawns recorded are flushed.
    // The counts go to the journal: the one place a rotted db, an overflowed
    // ring or a failed batch shows up without opening the db.
    if let Some(flush) = telemetry_flush {
        let s = flush.shutdown();
        eprintln!(
            "softfig-growlightd: telemetry: {} row(s) in {} batch(es), {} failed; {} dropped by the ring; {} rolled up in {} sweep(s)",
            s.rows_written, s.batches, s.failed_batches, s.dropped, s.rolled, s.sweeps
        );
    }
    Ok(())
}

/// The fleet's telemetry sink and the thread flushing it into the Layer-1 db.
/// Telemetry never stops the daemon: no db (no state dir, an open or spawn
/// failure) logs once and records into a [`NullRecorder`], and a missing or
/// bad `config/pricing.toml` logs once and leaves every row unpriced.
fn start_telemetry(garden_root: &Path) -> (TelemetrySink, Option<FlushHandle>) {
    let prices = match PriceTable::load(garden_root) {
        Ok(table) => Some(Arc::new(table)),
        Err(e) => {
            eprintln!("softfig-growlightd: telemetry: no price table, rows stay unpriced: {e}");
            None
        }
    };
    let flushing = default_db_path()
        .context("no state dir for the telemetry db")
        .and_then(|path| Store::open(&path).with_context(|| format!("opening {}", path.display())))
        .and_then(|store| {
            let ring = RingRecorder::new();
            let flush = Flusher::spawn(store, ring.clone(), FlushPolicy::default())
                .context("spawning the telemetry flush thread")?;
            Ok((ring, flush))
        });
    match flushing {
        Ok((ring, flush)) => (
            TelemetrySink {
                recorder: Arc::new(ring),
                prices,
            },
            Some(flush),
        ),
        Err(e) => {
            eprintln!("softfig-growlightd: telemetry: recording nothing: {e:#}");
            (
                TelemetrySink {
                    recorder: Arc::new(NullRecorder),
                    prices,
                },
                None,
            )
        }
    }
}
