//! soft-fig IPC client: connect, call and reconnect over the daemons' Unix
//! sockets, the build stamp every request carries (`compat`), and the
//! `usage.json` budget file (`usage`).
//! `softfig-ipc` re-exports everything here. See
//! `meta/spec-softfig-tui-frontend-split.md` §3.3 in the soft-fig garden.

#![deny(unsafe_code)]
#![warn(missing_debug_implementations)]

pub mod client;
pub mod compat;
pub mod socket;
pub mod usage;

pub use client::{
    ClientError, ReconnectError, RetryPolicy, call, call_reconnecting, connect, connect_stream,
};
pub use socket::{NoRuntimeDir, growlightd_runtime_socket_path, runtime_dir, runtime_socket_path};

use softfig_protocol_keeperd::proto;
