//! soft-fig terminal UI (M3b) — library half.
//!
//! A ratatui frontend over `softfig-keeperd`. The pure state model (tree,
//! forms, text area) lives here and carries the unit tests; the non-UI
//! derivations live in `softfig-client-core`; the binary (`src/main.rs`) is
//! the terminal lifecycle + event loop. Browse content arrives via the M3b
//! read-only `list_tree` / `read_file` verbs, which the daemon redacts
//! server-side, so the TUI never receives sealed plaintext.

pub mod app;
pub mod bionic;
pub mod clip;
pub mod editor;
pub mod event_loop;
pub mod fleet_stream;
pub mod forms;
pub mod hit;
pub mod ipc;
pub mod listpane;
pub mod prefs;
pub mod queue_v2_view;
pub mod redraw;
pub mod stage;
pub mod textarea;
pub mod tree;
pub mod ui;
