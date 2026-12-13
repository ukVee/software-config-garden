//! The stage front (J) with bottom sheets (K): the touch-first redesign of
//! the TUI. It grows here next to the classic tab UI (`app`/`ui`), which
//! stays untouched until parity.
//!
//! - [`touch`]: gesture recognition and the generic hit map.
//! - [`kit`]: theme, draw primitives, hit vocabulary, panes, flow, easing.

pub mod kit;
pub mod touch;
