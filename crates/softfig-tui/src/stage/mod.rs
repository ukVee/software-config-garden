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
//!
//! # Skeleton and look
//!
//! The stage is split in two, so its look can be changed by hand without
//! touching what it shows or how it behaves.
//!
//! **The look: restyle these.** [`kit`] (the theme, primitives, buttons, the
//! hint bar and the toast's painter), [`overview`] (how content blocks are
//! drawn), [`rail`], [`dock`], `front/draw.rs` (the frame's regions and their
//! painting), `watch/draw.rs`, `sheet/draw.rs` and `overlay/draw.rs`. They read
//! the state and the content and paint them. They decide nothing about what is
//! shown.
//!
//! **The skeleton: a restyle leaves these alone.** [`state`], [`content`],
//! [`detail`], [`model`], [`registry`], [`touch`], `front.rs`, `watch.rs`,
//! `sheet.rs` and `overlay.rs`. They decide what a view holds (which blocks,
//! rows, text and levels, in what order), keep the state and take the input.
//! None of them uses `Buffer`, `Style`, `Color` or `Theme`, with one exception:
//! `StageFront::th`, the theme the front paints with. It lives on the front
//! because the front is the one object the event loop holds.
//!
//! **Adding a view.** Add a `Subject` variant in [`model`], with its title and
//! its `Model::key` string (the key is what saves a pin across restarts). Then
//! add its arm to `detail::build`, built from the existing `content::Kind`
//! blocks. Only a new kind of block touches the look: a `Kind` variant in
//! [`content`], plus its height and painter in [`overview`]. The compiler
//! points at each match that is missing the new variant.
//!
//! **What a restyle can break.**
//! - The hit map. Each painter records a `state::Target` for what it draws,
//!   and every tap lands through those zones. A zone can move or change size
//!   freely. Dropping one breaks the interaction tests in `front.rs`, which
//!   find what they tap in the hit map, and the audit in `front/tests/audit.rs`.
//! - The lengths the state lays out by. `watch/draw.rs`, `sheet/draw.rs` and
//!   `overlay/draw.rs` each report theirs through `geom`. Change a size there,
//!   not in the state.
//! - The frame's breakpoints. `frame()` in `front/draw.rs` decides which
//!   regions exist at a size (`WIDE`, `ROOMY`, `SHELF_ROWS`, `SHELF_FITS`). The
//!   layout tests `wide_shell_…`, `narrow_shell_…`, `the_shelf_holds_chips_…`,
//!   `a_long_list_scrolls_…`, `a_shelf_chip_is_a_finger_tall_…` and
//!   `a_narrow_sheet_takes_the_full_width_…` assert on its rects, so moving a
//!   breakpoint fails them on purpose.
//! - A card's height. `every_key_metric_in_the_registry_has_a_card_row` wants
//!   a card at least two rows tall plus one row per key metric.
//!
//! Every other stage test asserts on state and content, not on cells, colours
//! or glyphs, so a restyle leaves it green.
//!
//! **Tests that still draw, by design.**
//! - The crash sweeps: `any_size_draws_without_panicking`,
//!   `every_width_and_height_draws_without_panicking` and
//!   `every_overlay_draws_at_any_size`. Their full versions are `#[ignore]`d
//!   (`every_width_with_a_few_heights_…`, `every_size_from_20x6_to_250x70_…`,
//!   `every_overlay_draws_at_every_height`): run them with `--ignored` after
//!   layout work.
//! - `front/tests/audit.rs`: every `Target` answers to touch, mouse and a key,
//!   no key takes Ctrl or Alt, and `Esc` takes back exactly one level.
//! - `narrow_snapshots`: the narrow frames' rows, compared as text.
//! - `typing_is_masked_and_every_printable_key_goes_to_the_field`: the stars
//!   in place of the passphrase are a security property of the drawing.
//! - `the_badge_counts_and_colours_what_is_unread`: the bell's glyph and colour
//!   are what it checks.
//!
//! Three lookups in the tests still find a row by its text, because what they
//! tap has no zone: the `form_field` helper (the passphrase field), and the
//! subject-less `@sched` notification in
//! `opening_the_bell_marks_all_read_and_keeps_the_new_ones_marked` and
//! `a_notification_about_something_drills_and_one_about_nothing_does_not`,
//! whose taps must go nowhere. Rewording those rows means updating them.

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
