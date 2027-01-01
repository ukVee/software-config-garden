//! soft-fig per-device daemon.
//!
//! Holds the unlocked `VaultSession` for the lifetime of the process,
//! serves the IPC verbs from `softfig-ipc` over a Unix socket, and runs
//! the filesystem watcher that fires `manual_edit` commits.
//!
//! Library entry: [`Daemon::start`] binds the socket, returns a handle
//! that owns the accept loop. The handle can be `join()`ed for blocking
//! mode (`softfig daemon start`) or driven by tests in-process.

#![deny(unsafe_code)]
#![warn(missing_debug_implementations)]

pub mod actions;
pub mod caller;
pub mod ceremony;
pub mod chain_health;
pub mod classify;
pub mod config;
pub mod daemon;
pub mod deploy;
pub mod fuse_sink;
pub mod growlight_unit;
pub mod handlers;
pub mod handoff_sweep;
pub mod keeper_toml;
pub mod layer_b;
pub mod migrate;
pub mod net;
pub mod peer;
pub mod pending_offers;
pub mod reads;
pub mod relock;
pub mod replica;
pub mod replica_health;
pub mod runner_jobs;
pub mod server;
pub mod state;
pub mod watcher;

pub use config::KeeperConfig;
pub use daemon::{Daemon, DaemonHandle, KeeperError};
pub use keeper_toml::KeeperToml;
pub use state::State;
