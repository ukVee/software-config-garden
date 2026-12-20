//! The stage front (J) with bottom sheets (K): the touch-first redesign of
//! the TUI. It grows here next to the classic tab UI (`app`/`ui`), which
//! stays untouched until parity.
//!
//! - [`touch`]: gesture recognition and the generic hit map.
//! - [`kit`]: theme and draw primitives: how things look.
//! - [`state`]: hit vocabulary, hints, toast, panes, flow, easing; no drawing.
//! - [`registry`]: every metric the front shows and the feed that fills it.
//! - [`model`]: what those feeds have said, and when; no timers and no IO.
//! - [`front`]: the front's state, input and frame; the event loop drives it.
//! - [`rail`]: the source pills and the notification bell.
//! - [`content`]: what the stage body and a sheet hold, and the state a frame
//!   is built from; no drawing.
//! - [`overview`]: how those blocks are drawn: NEEDS YOU, the cards, drilled views.
//! - [`detail`]: what a view of each subject holds, on a sheet or the stage.
//! - [`watch`]: the watch list's live tiles, beside the stage or under it.
//! - [`sheet`]: the sheet chrome, and the stack that drills over the stage.
//! - [`dock`]: the acts of what is in focus, then the palette and quit.
//! - [`overlay`]: the confirm sheet, the help table and the `:` palette.

pub mod content;
pub mod detail;
pub mod dock;
pub mod front;
pub mod kit;
pub mod model;
pub mod overlay;
pub mod overview;
pub mod rail;
pub mod registry;
pub mod sheet;
pub mod state;
pub mod touch;
pub mod watch;
