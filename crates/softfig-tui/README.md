# softfig-tui

The terminal frontend over `softfig-keeperd`. How to use it is in
[`docs/onboard-laptop.md`](../../docs/onboard-laptop.md) §6. This file is for
working on the code.

## Two fronts, one loop

`event_loop.rs` owns the single keeperd IPC client, the growlightd stream and the
redraw gate, and drives one `Front`:

- `Stage` (the default): `src/stage/`, the touch-first design. The module list is
  in `src/stage/mod.rs`.
- `Classic`: `app.rs` + `ui.rs`, the tab UI. It stays until the stage covers
  Browse, History, the editor and the forms. It has its own hit map (`hit.rs`)
  and shares none of the stage's input code.

`--front stage|classic` picks one for a run; `--remember` saves it.

## The stage front

- **State.** `stage/model.rs` holds what the feeds have said. It has no timers
  and does no IO. `stage/front.rs` holds what the user has done: the drilled
  panes, the sheet, the watch list and the overlay.
- **Feeds.** The keeperd `status` reply, growlightd's `subscribe` stream,
  `usage.json`, and two listings asked for when their sheet opens. There is no
  polling of keeperd and no simulated data.
- **Metric registry.** `stage/registry.rs`: one `MetricDef` per number, naming
  its `Source`, unit, thresholds and `Feed`. The rail, the cards, the watch tiles
  and the sheets find metrics by `source` and `key`, so adding one is a
  `REGISTRY` entry plus the line in its feed's `Model` applier that reads the
  value (a test fails without it). A metric whose feed does not exist is not
  registered.
- **Input.** `stage/touch.rs` turns mouse events into gestures. Every frame
  records its targets (`state::Target`), so a press lands on what was drawn.
- **Acts.** Every act but refresh and unlock opens a confirm sheet, and
  confirming sends nothing until directord's grant model exists. The one place
  that would send is `StageFront::dispatch_act`.

### Skeleton and look

The stage's state and content are split from its drawing, so its look can be
restyled by hand. Which files hold the look and which hold the skeleton, how to
add a view, what a restyle can break and which tests still draw are all in the
module docs of `src/stage/mod.rs`.

### Rules the tests hold it to

`stage/front/tests/audit.rs`:

- every kind of `Target` answers to touch, mouse and a key (a new variant does
  not compile until it is added to the audit);
- no key does anything with Ctrl or Alt;
- from any stack of overlay, watch list, sheet levels and drilled views, `Esc`
  takes back exactly one and sends nothing.

## Preferences

`$XDG_STATE_HOME/softfig/tui-ui.json` (`~/.local/state/…` if unset), written by
`prefs.rs`. Per device and never in the garden. It holds the saved front, the
classic front's menu-button spot and view toggles, and the stage's theme,
density, pins, open counts and the bell's read mark. Subjects are saved as the
stable strings of `Model::key`, never as indices, and a field or a subject this
build does not know is dropped on its own.

## Gate

```bash
CARGO_INCREMENTAL=0 cargo test -p softfig-tui
cargo clippy -p softfig-tui --all-targets -- -D warnings
cargo fmt --all --check
```

`every_size_from_20x6_to_250x70_draws_without_panicking` is `#[ignore]` (about
13 minutes); run it with `--ignored` after layout work.
