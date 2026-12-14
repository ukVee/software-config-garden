# Onboarding soft-fig on a new device

This is the manual runbook for bringing soft-fig up on a new machine. It
produces **one standalone garden** that documents *that* machine — it does
**not** copy another device's garden content. Cloning moves the *program*
(the schema), never a garden's *instance* (the knowledge). Linking gardens
across your devices (`softfig pair`, replica backup, shared subtrees) is a
separate step after this one.

The AUR channel (`soft-fig` source + `soft-fig-bin` prebuilt) ships in this
release but is not yet published; building from source is the install path
until it is. `softfig upgrade` and `softfig uninstall` exist (release-pipeline
slices 007–008) but this runbook's from-source steps remain the manual path.

## Prerequisites

- Rust toolchain (the workspace targets Rust ≥ 1.88, edition 2024).
- Build-time system packages: `protoc` (`softfig-net` compiles protobuf
  definitions) and the libfuse3 development headers — Arch:
  `sudo pacman -S protobuf fuse3`; Debian/Ubuntu:
  `sudo apt install protobuf-compiler libfuse3-dev fuse3`.
- `fuse3` at runtime. The daemon serves the decrypted garden through a FUSE
  mount at the garden root; the on-disk `.softfig/` state stays encrypted
  under `~/.local/share/softfig/<name>/`.
- `~/.local/bin` on your `PATH`.

## 1. Clone the program

```bash
git clone https://github.com/ukVee/software-config-garden ~/projects/software-config_garden
cd ~/projects/software-config_garden
```

## 2. Build + install the binaries

Either run the helper script:

```bash
./scripts/onboard-device.sh
```

…which builds `--release`, installs `softfig`, `softfig-keeperd`,
`softfig-mcp`, `softfig-tui`, and `softfig-growlightd` into `~/.local/bin`,
checks for `fuse3`, then **prompts** before enabling the `softfig-keeperd`
systemd user unit and before registering the MCP server with Claude Code
(user scope, so every Claude session sees it — including one opened from the
garden).

Or do it by hand:

```bash
cargo build --release
install -m0755 target/release/softfig         ~/.local/bin/
install -m0755 target/release/softfig-keeperd  ~/.local/bin/
install -m0755 target/release/softfig-mcp      ~/.local/bin/
install -m0755 target/release/softfig-tui      ~/.local/bin/
install -m0755 target/release/softfig-growlightd ~/.local/bin/
claude mcp add --scope user softfig-mcp ~/.local/bin/softfig-mcp
```

The growlight fleet unit (`packaging/systemd/softfig-growlightd.service`) is
not installed by the script; copy it into `~/.config/systemd/user/` if you
plan to run the fleet (see `packaging/systemd/README.md`).

## 3. Scaffold the garden

`softfig onboard` is interactive — it prompts for a master passphrase at a
TTY, so it can't run fully non-interactively (a `--yes` run with no TTY
stops before the passphrase step with a message).

```bash
softfig onboard
# optional flags:
#   --garden-root PATH   (default ~/soft-fig_garden)
#   --state-root PATH    (default ~/.local/share/softfig/<garden-dir-name>/)
#   --machine NAME       (default: system hostname)
#   --customize          interactively toggle which concept dirs to include
#   --yes                accept the full default layout, skip dir prompts
```

What it does (born-in-FUSE — no plaintext ever lands at the garden root):

1. Resolves `garden_root` / `state_root` / machine identity.
2. `vault init` — prompts the passphrase twice, then prints the **12-word
   recovery phrase ONCE**. Write it down offline; it is the only way back
   in if you forget the passphrase, and it is never stored in plaintext.
3. Stamps the embedded default skeleton into a throwaway tempdir,
   substitutes `{{machine}}` / `{{date}}` placeholders.
4. Writes the genesis `init` commit, encrypting the skeleton into
   `state_root/.softfig/`, then discards the plaintext staging.
5. Writes the `keeper.toml` state-root pointer the daemon discovers (at
   `<garden_root>/.softfig/keeper.toml` and alongside the state), and
   scaffolds the in-garden `config/` (`keeper.toml`, `growlight.toml`).

## 4. Start the daemon + unlock

If you let the script enable the unit:

```bash
systemctl --user status softfig-keeperd   # confirm it's running (LOCKED)
softfig daemon unlock                      # once per boot — prompts passphrase
```

Otherwise start it in the foreground / by hand:

```bash
softfig daemon start --garden ~/soft-fig_garden
softfig daemon unlock
```

The daemon reads `~/soft-fig_garden/.softfig/keeper.toml`, sees the
`state_root`, enters FUSE mode, and mounts the decrypted garden at
`~/soft-fig_garden`. On unlock the tree becomes readable/writable through
the mount; saves are committed by the watcher.

> **Smoke check (do this on the real machine — FUSE can't mount in a dev
> sandbox):** after unlock, `ls ~/soft-fig_garden` should show `CLAUDE.md`,
> `meta/`, the concept-dir stubs, etc. Unmounting (stop the daemon) makes
> the garden root show only the hidden `.softfig/keeper.toml` pointer again
> (`ls -a`) — the plaintext only ever exists through the mount.

## 5. Fill the garden

Open a Claude session at `~/soft-fig_garden`. The stamped routing
`CLAUDE.md` carries a "how to behave on a fresh garden" note: Claude reads
the skeleton, then helps survey the machine (installed packages, enabled
services, hardware, your dotfile setup) and fill the concept
stubs. The `snapshots/` refresh-script pattern (e.g. `refresh-pacman.sh`)
is the model for capturing mutating state.

## 6. (optional) Drive the garden from the terminal (TUI)

`softfig-tui` is a ratatui frontend over the running daemon — handy on a
headless box over SSH, or just for a tactile view. It talks to the same
socket as the CLI and MCP; start the daemon + unlock first (the TUI can
also unlock in-app).

```bash
softfig-tui
```

The TUI has two fronts. `stage`, the touch-first design, is the default.
`classic` is the older tab UI, which still holds what the stage does not have:
Browse, History, the editor, the write forms, and the Vault, Peers, Backup,
Deploy, Shares and Growlight tabs. `softfig-tui --front classic` picks it for one
run. Add `--remember` to save the choice, so that later runs start it without the
flag (`softfig-tui --front classic --remember`); `--front` still wins for a
single run.

### The stage front

A status rail fed by keeperd and growlightd, the notification badge, an Overview
with what needs you and a card per system, a live watch list beside it (under it
below 110 columns), and a dock along the bottom. Every control works by touch,
mouse and keys. No key uses Ctrl or Alt, and `Esc` goes back one level at a time.

Below 110 columns the stage takes the full width and the watch list is a
three-row shelf under it: each tile is a chip, the wheel or a sideways drag
scrolls them, a tap selects, a double tap or `Enter` opens a sheet, and sliding
a chip down drops it. A sheet then takes the full width and covers the shelf.
In a frame narrower than 60 columns or shorter than 20 rows the shelf is hidden:
the dock's `≡` button (or `Tab`) shows it, and hides it again.

Tap or `hjkl` selects a card; tap it again or press `Enter` to drill into it.
That raises a sheet over the dimmed stage with the view and its metrics; a row
in a sheet drills further. Tapping a rail pill, or `Enter` or a double tap on a
watched tile, opens a sheet too. The rail stays live behind it, and so does the
watch list beside it from 110 columns. `◂ back`, a tap on the dimmed area or `Esc` goes back one level, closing
the sheet at the first. Drag the handle up for full height and down to dismiss
(`f`, or a double click on the handle, toggles the height), or use `✕`. The
`⇱ stage` button (`o`) gives the sheet's subject the stage itself; `o` on a
watched tile does the same.

What a sheet holds depends on its subject. A system shows its facts, a chart per
metric and its recent events. A metric shows its value in big digits, the chart
and its thresholds. The fleet sheet lists members, leases and the budget; a
member shows its context history and last activity. Chart windows are 30m, 2h
(the default) and 6h: tap or click a range button, or press `1`/`2`/`3`. The
keeperd sheet leads to the vault and peers sheets (also in the palette), which
ask keeperd for their listing once each time they are opened.

To watch a card or row, hold it and slide it right (drag with a mouse, `s` with
keys). On a watched tile, `★`/`p` pins it to the top, and `✕`, a sideways slide
or `x` drops it; `Tab` moves the keys to the list and back. Quit with `q` or the
dock's quit button.

The bell on the rail counts unread notifications, coloured by the most severe of
them. Tap or click it, or press `n`, to open the list: growlightd bus messages
and failed status requests, newest first. Opening it marks everything read; what
was unread says `new`. A row about a member or a system drills into its sheet. A
message about neither shows the start of its text and does not drill. The 100
newest are listed.

The stage saves what you shape by hand as you change it: the theme ("cycle
theme" in the palette), the density, the pinned tiles, how often you open each
thing, and which bus messages the bell has marked read. The density ("cycle
density" in the palette) is `auto` by default, which draws finger-sized targets
in touch and compact ones for mouse and keys; `compact` and `roomy` hold one size
whatever the input. Pinned tiles are back on the watch list at the next start;
tiles that are not pinned are not. All of it is per device, in
`$XDG_STATE_HOME/softfig/tui-ui.json` (`~/.local/state/…` if unset), never in
the garden.

The stage's bottom row is a dock of the acts for what is selected. A sheet
whose subject has acts shows them in a row at its own foot, and the dock leaves
them to it. The acts are `a` arm,
`z` pause/resume, `e` stop after the slice, `d` disarm, `c` cycle the daemon,
`u` lock/unlock, `g` run the gate, `r` refresh. Refresh asks keeperd for its
state again. Unlock opens a passphrase form. Every other act opens a confirm
sheet, and confirming it **sends nothing yet**: the grants it needs do not
exist. `☰ more` or `:` opens a palette of every act and view (type to filter),
and `?` (or the palette's help row) lists each gesture and key. `Esc` closes a
confirm sheet, the passphrase form, the palette or help first, then goes back.

To unlock, press `u` or use the unlock button: in the dock, in the keeperd
sheet (from its card or its `NEEDS YOU` row) or in the palette. The passphrase
is masked, and every printable key goes into it, `q` included. `Enter` or the
form's `unlock` button sends it; `Esc`, `cancel` or a tap above closes the form
and discards what was typed. If keeperd refuses, the form stays with its error
and an empty field.

### The classic front

`softfig-tui --front classic`. The rest of this section describes it.

Keys: `1`/`2`/`3` switch Browse / History / Vault · `j k ↑ ↓` move ·
`Enter`/`l`/`→` open file / expand dir / reveal (Vault) · `h`/`←` collapse ·
scroll the preview (right pane) vim-style: `^e`/`^y` line, `^d`/`^u`
half-page, `^f`/`^b` (or `PgDn`/`PgUp`) full-page, `g`/`G` top / bottom,
mouse wheel line-wise · `x` reveal selected sealed file · `c` copy the last
reveal's value · `u` unlock · `:` command palette (runs `log_decision`,
`log_incident`, `archive`, `add_project`, `refresh_snapshot`, `propose`,
`seal`, `unseal`) · `r` refresh · `?` help · `q` quit.

**Pointer / touch.** The TUI records its on-screen geometry every frame, so a
mouse click or a touchscreen tap works everywhere a key does: tap a header tab
to switch views; tap a Browse file/folder row (or a Growlight milestone) to
open/expand it immediately, while the flat lists (Vault, Peers, Backup, Deploy,
Shares, History, Coordination) still select on the first tap and act on the
second (a double-tap — a right click under the touch-pointer Wayfire plugin —
also activates directly); the wheel (two-finger drag) scrolls the pane under
the cursor, and a held drag scrolls the preview or the editor. In Browse and
History the preview carries a `[ bionic ]` chip at its top-left (it shows
`bionic ✓` while active; `b` works too, also listed as "b bionic" in the ☰
menu): it switches the selected file between raw source and the bionic reading
view — bionic bolds the leading portion of words and colours acronyms purple,
the editor's bionic styling — and the choice persists across runs in the same
prefs file as the editor's last view. The preview stays read-only.

A floating **☰ menu button** replaces the old footer action chips. Tap it to
open a large checklist of the current view's actions (tap a row to run it; tap
outside or Esc closes), and press-and-move it to reposition it — the spot
persists across runs in `$XDG_STATE_HOME/softfig/tui-ui.json` (interface
preferences only; never garden content). Dialogs carry `[y confirm]` /
`[n cancel]` / `[Enter …]` chips, forms focus the field you tap, and the
palette's command rows are tappable (and scrollable), so every feature is
reachable without a keyboard — text entry still needs the on-screen keyboard.

In the editor (`e` on a Browse file) a **raw ↔ bionic switch** sits at the top
of the pane: tap either label or the track, and new files open in whichever
view you last chose (persisted). Tap a line to place the caret, wheel to
scroll, and drag to select text. Selection works in **both** raw and bionic
views (in bionic a plain drag still free-scrolls until a selection starts). A
**text selection** is anchored by a double-tap on a word (or a right click),
then extended by dragging — a
**magnifier card follows above your finger** showing the caret and the
selected span, so the finger never hides what is being selected, and the
finished selection is **copied to the clipboard automatically** (Ctrl-C
re-copies; the first Esc clears it, the next closes the editor). Mouse
capture stays on for all of this, so terminal-native text selection needs the
terminal's Shift modifier (the usual full-screen-app trade-off).

**Saving.** `Ctrl-S` (and `s` on the unsaved-changes confirm) sends one
guarded `patch_file` through the daemon — old = the read content, new = the
edited buffer, `expected_version` = the version read from `read_file` — over
the async worker channel, so the UI never blocks; the TUI never touches the
filesystem itself. On success the editor clears dirty; on a conflict (the file
changed on the daemon) your buffer and edits are kept, with a re-read-and-retry
status. Daemon-managed `<!-- softfig:… -->` regions (index tables, backlinks,
growlight queue tables) are not editable by hand: a save that changes one is
refused. When the daemon re-derives a region under a save (a stale index cell
it corrected), the reply names it and a clean editor reloads from the daemon,
so the next save patches what is actually on disk. Sealed,
inline-`<vault>`-region, and truncated files stay read-only,
and empty files can't be saved yet (a v2 `write_file` verb is the follow-up).

Browse content comes through the daemon's read-only `list_tree` /
`read_file` verbs, which redact server-side: sealed files show
`[sealed:<path>]`, inline `<vault id="…">` regions show `[encrypted]` —
the TUI never receives sealed plaintext.

The **`3:Vault` tab** lists the sealed-path globs + the files they match.
`seal` / `unseal` (palette) add or remove a glob. **Reveal** (`x` or `Enter`)
prompts for the master password and shows only the daemon's `0600` temp-file
path + re-auth expiry — the plaintext is *never* rendered in the TUI. `c`
copies that value to the Wayland clipboard by piping the temp file straight
into `wl-copy` (needs `wl-clipboard`; the bytes never pass through the TUI's
memory). Whole-file reveal only — inline `<vault id="…">` region reveal stays
CLI-only (`softfig reveal --id`).

## Troubleshooting

### `softfig daemon unlock` fails with `Operation not permitted (os error 1)`

The daemon reached the FUSE-mount step and the `mount(2)` was denied with
EPERM. This identical symptom has had **two distinct, unrelated root causes**
on real devices — both are documented below. The quickest split: run the
daemon **outside** systemd (Cause 1's last block). If that *fixes* it, you
have Cause 1 (the unit). If it *still* fails the same way, you have Cause 2
(the mount options).

#### Cause 1 — systemd unit hardening fighting the FUSE mount (seen on the laptop)

The daemon mounts via the setuid-root `fusermount3` helper, which is broken by:

- `NoNewPrivileges=true` — makes `execve()` ignore the setuid bit, so
  `fusermount3` runs unprivileged and the `mount(2)` syscall returns EPERM.
- `ProtectSystem=` / `PrivateTmp=` and other namespacing options — give the
  unit its own mount namespace, so even a successful mount stays invisible
  to your shell (`ls -a ~/soft-fig_garden` shows only `.softfig/`).

The shipped `packaging/systemd/softfig-keeperd.service` carries none of
these. If you hit the error, you're likely running an **older copy of the
unit** — reinstall it and restart:

```bash
install -m0644 packaging/systemd/softfig-keeperd.service \
  ~/.config/systemd/user/softfig-keeperd.service
systemctl --user daemon-reload
systemctl --user restart softfig-keeperd
softfig daemon unlock
```

To confirm the unit is the culprit, run the daemon **outside systemd** —
if it works there, none of the hardening applies and the unit is the problem:

```bash
systemctl --user stop softfig-keeperd
softfig daemon start --garden "$HOME/soft-fig_garden"
softfig daemon unlock        # succeeds -> Cause 1; still EPERM -> Cause 2
```

#### Cause 2 — `allow_other` pulled in by `AutoUnmount` (seen on the tablet)

Independent of systemd. `fuser` silently appends `allow_other` whenever the
daemon requests the `AutoUnmount` mount option, and `fusermount3` rejects
`allow_other` unless `user_allow_other` is enabled in `/etc/fuse.conf` — which
surfaces as the same opaque EPERM. The tell is this line in the daemon's
stderr / journal:

```bash
journalctl --user -u softfig-keeperd -e | grep fusermount3
# fusermount3: option allow_other only allowed if 'user_allow_other' is set in /etc/fuse.conf
```

Fixed in `softfig-fuse`: the daemon no longer requests `AutoUnmount`, so the
garden mounts **owner-only** with no `/etc/fuse.conf` change. (Enabling
`user_allow_other` would "fix" it too, but it exposes the decrypted plaintext
to other uids/root — the wrong trade for a vault, so we don't.) The daemon
unmounts explicitly on every clean path and reclaims a crashed daemon's stale
mount on the next mount, so dropping `AutoUnmount` costs nothing. If you see
the line above, you're on a pre-fix build — rebuild and reinstall the binaries.

## What's not here yet

- **Templating + secret-aware deploy** — the static deploy step
  (`softfig deploy`) has landed, but onboarding still does one-shot
  `{{name}}` substitution, not a templating engine or render-time vault
  secrets/posthooks. A fresh garden has a `config/` dir but no `deploy.toml`;
  add one when you want to deploy dotfiles.
- **Prebuilt packages + post-install automation** — the release pipeline
  (slices 001–008, `feat/release-pipeline`, unmerged) builds the AUR channel
  (`soft-fig` + `soft-fig-bin`) and the `softfig-install` helper, but they are
  not yet published, so this runbook and `scripts/onboard-device.sh` remain the
  install path.
