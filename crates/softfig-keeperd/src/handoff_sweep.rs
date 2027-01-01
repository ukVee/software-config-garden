//! The keeperd handoff TTL sweep job (`meta/spec-handoff.md`).
//!
//! A background thread that runs
//! [`actions::sweep_expired_handoffs`](crate::actions::sweep_expired_handoffs)
//! once shortly after each unlock and then on a fixed cadence, archiving any
//! handoff whose last activity is older than `handoff_ttl_days` (daemon
//! config, default 30 days). A keeperd job, not an agent chore: no IPC verb,
//! no caller.
//!
//! Cadence: the TTL is measured in days, so an hourly pass is plenty — the
//! sweep is idempotent and silent (no commit when nothing is expired). The
//! short settle delay after unlock lets `config/keeper.toml` be applied (the
//! `handoff_ttl_days` overlay) and the FUSE mount come up first. The thread
//! exits when the daemon enters `Stopping`.

use std::time::{Duration, Instant};

use crate::daemon::Daemon;
use crate::state::State;

/// How often the sweep runs while the daemon is unlocked.
pub const SWEEP_INTERVAL: Duration = Duration::from_secs(60 * 60);

/// Settle delay after unlock before the first pass, so the in-garden config
/// overlay and the FUSE mount are in place.
pub const INITIAL_DELAY: Duration = Duration::from_secs(5);

/// How often the thread re-checks the daemon state while waiting.
const STATE_POLL: Duration = Duration::from_millis(500);

/// Spawn the sweep thread. Returns its join handle (joined on daemon
/// shutdown, like the watcher).
pub fn spawn(daemon: Daemon) -> std::thread::JoinHandle<()> {
    std::thread::Builder::new()
        .name("keeperd-handoff-sweep".into())
        .spawn(move || run(daemon))
        .expect("spawn handoff sweep thread")
}

fn run(daemon: Daemon) {
    let mut next_due: Option<Instant> = None;
    loop {
        match daemon.state() {
            State::Stopping => return,
            State::Locked => next_due = None,
            State::Unlocked => {
                let due = *next_due.get_or_insert_with(|| Instant::now() + INITIAL_DELAY);
                if Instant::now() >= due {
                    match crate::actions::sweep_expired_handoffs(&daemon) {
                        Ok(report) => {
                            if !report.archived.is_empty() {
                                let moved: Vec<&str> = report
                                    .archived
                                    .iter()
                                    .map(|(from, _)| from.as_str())
                                    .collect();
                                eprintln!(
                                    "keeperd: handoff sweep archived {} expired handoff(s): {}",
                                    report.archived.len(),
                                    moved.join(", ")
                                );
                            }
                            for s in &report.skipped {
                                eprintln!(
                                    "keeperd: handoff sweep skipped {s}: archive destination already exists"
                                );
                            }
                        }
                        Err((kind, why)) => {
                            eprintln!("keeperd: handoff sweep failed ({kind:?}): {why}")
                        }
                    }
                    next_due = Some(Instant::now() + SWEEP_INTERVAL);
                }
            }
        }
        std::thread::sleep(STATE_POLL);
    }
}
