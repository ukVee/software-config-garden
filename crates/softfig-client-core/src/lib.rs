//! soft-fig client derivations: the non-UI logic every frontend shares, so a
//! TUI, a GUI or a web bridge reuses it instead of copying it. See
//! `meta/spec-softfig-tui-frontend-split.md` §3.4 in the soft-fig garden.
//!
//! No IO and no toolkit. This crate may depend on the protocol crates for wire
//! types, but never on `softfig-ipc`, which depends on it, or `softfig-client`.

#![deny(unsafe_code)]
#![warn(missing_debug_implementations)]

pub mod baton;
pub mod command;
pub mod forms;
pub mod growlight_source;
pub mod slice_index;
