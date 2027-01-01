# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html).
Entries are grouped by what a user of the tool can observe, and each points at the
decision record or crate that owns it, rather than at every internal change.

## [Unreleased]

### Added

- **Semi-auto loops hand off through the roll verbs, and several can run at once.**
  `softfig growlight start` opens a loop with its own id (`semi-<uuid>`), baton and
  context gauge under `growlight/semi/<id>/`; `--loop <id>` resumes one. A loop
  claims its queue entry when it picks it, and no other loop can take that entry.
  A loop blocked on a question posts it to `@human`, and
  `softfig growlight answer <id> "<answer>"` unblocks it. `softfig growlight loop
  close <id>` archives a loop and requeues its entry. On the first `start` after the
  upgrade, the old root `baton.md` is archived. An existing garden keeps its old
  `growlight/protocol.md` until you replace it with the new template. growlightd does
  not read a loop's claim when it picks, only the entry's `active` status.
  (`softfig-keeperd` `semi_roll`, `softfig-ipc` `semi_loop`)
- **Incremental model picker for `growlight start`.** On a TTY with no selector,
  the numbered `1/2/3/4` menu is replaced by a raw-mode picker: type to narrow, and
  a unique prefix selects without Enter. Candidates are the claude aliases and
  account extras, DeepSeek `reasoning`/`flash`, the local llm-router's presets
  (read live from `/v1/models`), custom servers from `config/growlight.toml`'s
  `[models]` table, and a leading `growlight-auto(…)` entry. Choosing a router
  preset writes its `providers` block into the generated `opencode.json`.
  (`softfig-cli` `model_sources`, `model_match`, `model_picker`)
- **opencode rows in the semi-auto picker.** `softfig growlight start` lists
  `config/growlight.toml`'s `[opencode] models = [...]` as picker candidates after
  the DeepSeek entries. A row the live router already lists appears once, and a
  configured preset stays selectable while the router is unreachable. Each entry is a
  spec in the shared `--model` grammar (`provider/model`, optional ` variant=<v>`).
  An entry that does not parse, or is not an opencode model, is skipped with a
  warning. The opencode catalog check still runs at launch, and growlightd ignores
  the table. (`softfig-cli` `cmd_growlight`)
- **Depth: path-scoped rules and context for every harness.** For a touched path,
  the stack is every directory from the garden root down, each contributing its
  `CLAUDE.md` router and its `rules/NNN-slug.md` files, injected once per session
  and shallow to deep as a session enters it. `softfig depth show <path>` prints
  the stack for a human, and `softfig depth hook` is the harness glue: one tool
  call as JSON on stdin, out comes what its first touch of each directory should
  inject, in Claude Code's `PostToolUse` shape or as text for the opencode plugin
  (both harnesses' field names are accepted). `rules/` is a reserved accretive
  folder — `add_note`/`revise_note` write rule files and `archive` retires them —
  and keeperd refuses a write that leaves one over 1 KB and larger than it was
  (managed regions don't count, the same shape as the `CLAUDE.md` budget).
  (`softfig-ipc` `depth`, `softfig-cli` `cmd_depth`, spec-depth slices 1–2)
- **The `[depth]` switchboard.** Every guardrail and every kind of extra detail is
  a switch in the garden's `config/growlight.toml`, layered compiled default →
  `[depth]` → `[depth.harness.<name>]` → each matching `[depth.model."<pattern>"]`
  (least specific first), so one garden gives every device and every harness the
  same behaviour. An unknown switch, harness, provider or value is a parse error
  naming the table, never a silent default. `softfig depth show` says which layer
  set each value. No session may edit the table: an agent write, rename or removal
  that touches `[depth]` is refused `depth_config_protected`; the human edits it in
  the TUI. (`softfig-ipc` `depth/switches.rs`, spec-depth §8b; review 064 D1)
- **`softfig agents scaffold | render | remove`: one renderer for every harness.**
  The opencode loop configs the CLI and growlightd write, the garden's own
  `opencode.json` and memory rules, the opencode plugin and the Claude Code depth
  hook all come from one pure, deterministic module, so a switch means the same
  thing in every file it reaches. `scaffold` installs the device pieces and the
  garden half; `--check` byte-compares and exits non-zero on any drift a check
  could see; `render` prints one piece for a device whose harness config a system
  manager owns; `remove` takes softfig's pieces off (what `softfig uninstall`
  runs). No softfig verb writes, moves or removes a file a coding harness reads as
  configuration — `opencode.json(c)`, `.opencode/`, `.claude/`, `.mcp.json`, at any
  depth — for any caller, and a directory move or removal may not carry one either.
  (`softfig-ipc` `agents`, `softfig-cli` `cmd_agents`, keeperd `agents_scaffold`,
  spec-depth §8, §8a, §8c; slices 3–4)
- **The opencode depth plugin, and a stop for plain sessions.** Installed from the
  template embedded in the binary, the plugin injects a folder's rules the first
  time a tool call enters it, refuses a built-in write into the garden while naming
  the verb to use, keeps a context gauge from the last step, and tells the session
  its context at every 5 % of its stop and at its roll point. At the token stop it
  refuses every tool but the handoff set, and a semi-auto or plain session that
  rolled is followed by the new session the plugin starts itself (a fleet member's
  is growlightd's). Tool output has known secret values redacted, and three
  identical failing calls earn a nudge. It is a speed bump, not a boundary: a
  session with a shell can still write the mount, which is why the plugin is
  verified before every launch. (`templates/agents/opencode/softfig-depth.ts`,
  spec-depth §6, §7, §8a)
- **Per-model token stops for every harness.** Each model resolves its own stop
  (`min(stop_tokens, window − handoff_reserve)`), so an opencode session on a local
  model stops at its own window instead of auto-compacting; the roll point is half
  a stop for stops of 200k or more. Claude Code gets the same stops through a
  `PreToolUse` gate and `PostToolUse` notices (`softfig depth gate`), so a fleet or
  semi session softfig launched is held to its stop wherever it runs, and a fleet
  member's handoff verbs stay reachable at the stop. (`softfig-cli` `cmd_depth`,
  `templates/agents/opencode/softfig-depth.ts`, spec-depth §7)

### Changed

- Auto-compaction in opencode is turned off only where the guard that replaces it
  is really installed. A device with no plugin (an opencode outside the tested
  range, or none) keeps compaction on rather than running sessions that can reach
  the model window with no stop, and each renderer says which choice it made
  (`softfig agents scaffold` prints it; keeperd journals it).

### Fixed

- **The depth guard fails closed instead of open** (review 064 D7, D8): a
  `softfig depth guard` that cannot judge a call prints a refusal and exits
  non-zero, so the plugin reads an unjudged call as a refusal rather than as
  permission, and the plugin's own error paths refuse write, secret and shell tools
  instead of allowing them. A `softfig agents scaffold --check` that verified
  nothing (no daemon, a locked one, an absent harness) exits non-zero as
  `UNVERIFIED` instead of 0.
- **A guard that was tampered with refuses to launch** (review 064 D3, D4, D10):
  `softfig growlight start` and growlightd's member spawn compare the installed
  plugin and the garden `opencode.json` against a fresh render and refuse, naming
  `softfig agents scaffold`, when they differ; and `softfig agents scaffold|remove`
  refuses from a fleet or semi session, and refuses a `--softfig-bin` other than
  the running binary or a `--garden-root` other than the daemon's, without
  `--force`. The garden `opencode.json` syncs between devices, so the launch check
  accepts either this device's render or the compaction-on render: a sibling with
  no plugin never blocks this device's launches.
- **The garden is canonicalised and the depth reader is bounded** (review 064 D5,
  D6): a session's garden root is resolved once (`fs::canonicalize`, never a
  trailing slash or a symlinked spelling) before anything is rendered, a write
  through a symlink into the garden is refused rather than allowed as "outside",
  and the depth reader skips a symlinked router or rule, never blocks on a FIFO and
  truncates a huge file with a marker instead of injecting it whole — a synced
  garden could otherwise carry `~/.ssh/id_rsa` into every session's context.
- **The garden's agent config lands on a stock device** (review 064 D9, D11):
  keeperd writes the garden half of the scaffold after every unlock and relock
  redeem (best-effort, one commit), so `softfig upgrade` no longer reports success
  while the garden `opencode.json` and memory rules are missing — it ends "garden
  agent config pending unlock" when the daemon is down or locked. And a Claude
  fleet or semi session gets the token stop and the budget notices wherever it
  runs, not only when its project dir happens to be under the garden.
- **A removal or rename may not take agent config, or land an oversized rule**
  (review 064 D20): `remove` and `rename` now check every path at or under the one
  named, so `remove("inbox")` no longer deletes an `inbox/.claude/settings.json`
  and a folder move cannot carry a nested `.opencode/` to a new home. Every rename
  landing is held to the prose budget of the path it *lands* on, measured on the
  source's bytes, so archiving a 4 KB doc into a `rules`-named archive chapter is
  refused like a write there would be, instead of landing a rule the depth engine
  then injects. (keeperd `actions/worktree.rs`)
- **A failed tool call is redacted too** (review 064 D31): the opencode plugin's
  secret guard ran only on a completed call, so a rejected request echoing its own
  `Authorization` header, or a shell printing `env`, reached the model with the
  token intact — exactly where one surfaces. A failed call's error text and result
  are now redacted as well, and the redaction floor drops from 12 characters to 8,
  so an eight-character key is covered while ordinary short values stay readable.
  (spec-depth §9, `templates/agents/opencode/softfig-depth.ts`)
- **A harness config a manager or a dotfiles link owns is rendered, not written**
  (review 064 D29): `softfig agents scaffold` used to write through a symlinked
  target and replace the link with a plain file, and it only recognised a link
  into `/nix/store` as somebody else's. Any symlink at the target is now reported
  as owned, and the message prints the actual `xdg.configFile` / `home.file`
  snippet that ships `softfig agents render <piece>` instead of naming a command a
  manager's config cannot run. Every write lands through a uniquely named,
  exclusively created temp file renamed into place (a crashed run's leftover is
  never reused), and a symlinked target is resolved before the rename, so the link
  survives. (`softfig-cli` `cmd_agents`)
- **An agent config's name is matched however it is spelled** (review 064 D30):
  the §8a refusal compared `opencode.json`, `.opencode/`, `.claude/` and
  `.mcp.json` byte for byte, so on APFS — where `OpenCode.json` and
  `opencode.json` are the same file — a differently-cased or trailing-dot
  spelling wrote a harness config past the refusal, and it reached every device
  the garden syncs to. Components are now compared case-insensitively with
  trailing dots ignored. (keeperd `actions/worktree.rs`, `softfig-ipc` `agents`)
- **One injection cap per call, and switches from the session's model** (review
  064 D15, D16): the 12 KB cap applied per touched path, so a patch naming n
  folders appended up to n × 12 KB to one result. A call's fresh levels are now
  grouped per root and share one cap; later folders become pointers. Claude Code's
  hook gets no `--model`, so its injection ignored `[depth.model."claude:*"]`
  while the budget honoured it; the transcript's model now picks the switches for
  both, and an explicit `--model` still wins. (`softfig-cli` `cmd_depth`)
- **Rules load only from trusted roots, and inside one escaped frame** (review 064
  D18): any directory holding `.git` was a depth root whose `rules/` were injected
  as house rules, and a rule containing `</depth-context>` closed the frame. Rules
  now load only from the garden and the session's own work tree; any other repo
  gives its router only, labelled `trust="untrusted"`. Fence tags inside injected
  text are neutralised, the root label is attribute-escaped, and `add_note`
  refuses a title with a line break. (`softfig-ipc` `depth`, keeperd `add_note`)
- **Plain opencode sessions get the secret deny and a shell gate** (review 064
  D2, D22): the guard only ever saw built-in writes, so a plain garden session
  could read `~/.ssh/id_rsa` verbatim and a model refused by `edit` needed one
  retry through the shell. `read`, `grep`, `glob`, `list` and the shell are now
  routed to `softfig depth guard`, which refuses a secret path and a shell
  command that writes the garden (a redirect, a mutator, a git write in a garden
  cwd). The shell gate is a static string check, a speed bump rather than a
  boundary. Whatever is routed fails closed, so while the guard cannot run a
  garden opencode session cannot read files either: check the softfig install
  first. (`softfig-cli` `cmd_depth`, `softfig-ipc` `depth`, the opencode plugin)
- **The plugin degrades loudly, never silently** (review 064 D13, D14, D19): a
  failed policy fetch is no longer cached (one timeout used to pin the compiled
  100k stop on a 64k model) and is named after its second failure; a failed roll
  marks the old session and retries instead of ending the chain; the model ref
  passed to `session.create` is normalised; the `softfig` binary is resolved at
  call time, falling back to PATH when a rendered Nix store path is gone; and an
  unprobed opencode version or a dead event stream costs only the feature it
  names, with one notice. (the opencode plugin)
- **A fleet member may not change a rule** (review 064 D17): every later session
  is handed a folder's `rules/` as guardrails, so a member's `add_note`,
  `replace_file`, `patch_file`, `unlink`, `archive` or rename of a rule file is
  refused `member_not_allowed`. The human writes rules. (keeperd
  `actions/worktree.rs`)
- **The command-doc genre: `add_command` / `update_command`.** A fourth
  accretive-folder genre beside notes, troubleshooting and code reviews: a short,
  copy-pasteable how-to stored as `NNN-slug.md` in a `commands/` folder (primary
  home `os/commands/`). The daemon numbers it from the folder's `.seq`, stamps
  the header, refreshes the parent index and backlinks, and records
  `command_added` / `command_updated`; both verbs are allowed in `batch`.
  (keeperd `actions/add_command.rs`, softfig-mcp)
- **The handoff genre: `add_handoff` / `revise_handoff` / `promote_handoff`.**
  A fifth accretive-folder genre (`meta/spec-handoff.md`): an ephemeral
  context-passing note stored as `NNN-slug.md` in a `handoffs/` folder, with the
  same `.seq` numbering, parent index table and `[[…]]` backlink participation
  as a note. `add_handoff` / `revise_handoff` stamp the `> Last reviewed:` line
  (its last-activity timestamp) and record `handoff_added` / `handoff_revised`.
  `promote_handoff` converts a still-relevant handoff into a durable `notes/`
  entry in the same category (the slug travels; the number comes from that
  folder's `.seq`) and archives the handoff to `journal/archive/<NNN-slug>/` in
  one commit (`handoff_promoted`): inbound refs repoint at the archive, and the
  promoted note's bare sibling refs freeze as garden-relative paths so they
  keep resolving. The write guard names the handoff verbs for a `handoffs/`
  target. (keeperd `actions/handoff.rs`, softfig-mcp)
- **Handoff TTL: keeperd auto-archives expired handoffs.** A handoff whose
  `> Last reviewed:` stamp (its last activity — `add_handoff` / `revise_handoff`
  renew it) is older than `handoff_ttl_days` (daemon config
  `config/keeper.toml`, default 30; `0` is refused as invalid) is moved by a
  periodic keeperd job to `journal/archive/<NNN-slug>.md/<NNN-slug>.md` in one
  `handoff_swept` commit: number + slug travel with the file, the folder's
  `.seq` high-water mark is untouched (the gap is never renumbered), the index
  row drops (the table goes with its last row), and inbound refs repoint at
  the archive. It archives, never deletes: an undatable handoff (no parseable
  stamp, or sealed) or an already-occupied archive slot is left alone, and a
  second pass commits nothing. (keeperd `actions/handoff.rs`,
  `handoff_sweep.rs`)

## [1.0.0-alpha.3] - 2026-11-24

### Added

- **Version handshake.** `softfig daemon status` reports every compatibility axis:
  binary, IPC protocol, store schema, wire protocol and queue-v2 schema. Pack format
  and garden convention read `none` until they exist. It also checks that this
  `softfig` and the running daemon are the same build, reads the build stamp out of
  each installed binary to name a partial install, and exits non-zero if any check
  fails. keeperd and growlightd refuse a request from a client of another build with
  "your `softfig` is newer/older than the running daemon …". The lifecycle verbs
  that `daemon status` and `daemon cycle` need are exempt. The TUI refuses to start,
  and growlightd to boot, against a daemon of another build. `softfig-tui` and
  `softfig-mcp` accept `--version`. (`softfig_client::compat`, re-exported as `softfig_ipc::compat`; release-pipeline slice 002)
- **Release pipeline.** A tag-driven workflow (`.github/workflows/release.yml`)
  turns a `v*` tag into the artifact set: program tarballs per target (tier 1
  `x86_64-unknown-linux-gnu` built + tested, tier 2 `aarch64` built + untested,
  macOS tier 3 source-only), a `SHA256SUMS` manifest, and sigstore provenance
  attestation gated behind a required-reviewer Environment; a minisign-signed
  checksum manifest serves consumers without `gh` (release-pipeline slice 004,
  `meta/spec-release.md`).
- **The AUR channel.** Two packages — `soft-fig` (source) and `soft-fig-bin`
  (repackages the tier-1 artifact) — each installing the five-binary installed
  set, the systemd user units, and the `softfig-tui` desktop entry; `-bin`
  verifies the signed manifest in `check()` before installing (release-pipeline
  slice 008). Not yet published.
- **`softfig-install`.** The downloaded front door: OS/supervisor detection, a
  toolchain gate, a from-source `--release --locked` build, and the atomic
  installed-set swap, all behind consented, reversible offers (release-pipeline
  slice 005).
- **`softfig-rescue`.** The recovery-wedge artifact — no FUSE, no daemon, no
  network, minimally linked — that writes the phase-1 carry-file and declares
  the packs seam (release-pipeline slice 006).
- **`softfig upgrade` and `softfig uninstall`.** With no source named, `upgrade`
  builds the newest release tag newer than the running binary (or says it is
  already current); otherwise it builds the given checkout or tag. It refuses a
  release that changes the store schema before building. It pulls, builds, swaps
  the installed set atomically, cycles the daemon on the relock-token path (or
  stops it honestly where no supervisor respawns), runs pending migrations, and
  confirms the handshake; `uninstall` removes the installed set, the unit and
  the MCP registration, refusing to touch the store without a separate
  `--yes-remove-data` confirmation (release-pipeline slice 007).
- **Build identity, rollback and re-install.** Every binary's build stamp carries
  the git commit it was built from (`-dirty` for an uncommitted tree), so a
  same-version rebuild swaps instead of no-oping and `softfig daemon status` names
  a set mixing two builds. Each swap keeps the replaced set in `<prefix>/.previous`;
  `softfig upgrade --rollback` restores it (then cycle the daemon), and
  `--force` re-installs even an identical build. `uninstall` removes the kept set
  and the install lock too.
- keeperd refuses a write that grows a routing `CLAUDE.md` past 8 KB of hand-written
  text. Managed regions don't count, and an over-limit doc may always shrink.
  `growlight/backlog/` is exempt for now. See `decision-claude-md-lazy-pointers`.
- The growlight reports index and tag reference now live in `growlight/reports/index.md`,
  and an existing garden's `reports/CLAUDE.md` migrates at its first report or edit.
- `claude:<alias|id>[1m] [effort=<low|medium|high|xhigh|max>]` grammar across
  `softfig growlight start --model`, the interactive picker, `> Model:` lines
  and `[[fleet]] model` entries, so the claude backend's model and effort are
  choosable per session, per item and per fleet member — matching Claude Code's
  own `--model` / `--effort` flags (`claude-model-select`; CLI slices 001–002,
  fleet slice 003). A claude member whose model Claude Code refuses
  (`model_not_found` / 404) parks the unit with an alert carrying the reason;
  there is no crash loop and no backoff retry.
- **Queue v2** — one ordered list of projects and entries in `queue.toml`,
  `queue-archive.toml` and per-milestone `slices.toml`, behind the
  `queue = "legacy" | "v2"` switch in `config/growlight.toml` (default
  `legacy`, unchanged). growlightd picks from it, records each started entry's
  `parent`/`base` from git, enqueues one restack per repo when a stack goes
  stale, and holds an entry by its `fleet` / `not_before` fields. `queue show`,
  `queue pick` and the TUI Growlight tab show and edit it (milestones
  `queue-v2-state`, `queue-v2-scheduling`, `queue-v2-git`, `queue-v2-parity`;
  `meta/spec-growlight-queue.md`).
- **`softfig growlight queue migrate`** — converts the legacy backlog tables and
  item docs to the v2 files (`docs/growlight-queue-migrate.md`). `--dry-run`
  prints the plan, every judgment call and refusal, and the snapshot version,
  and writes nothing. `--answers <toml>` settles calls by `[class]` or `[call]`.
  `--stack-answers <out>` also asks git, read-only, for every open `stack_base`
  call and writes an answers file to review; it never overwrites `<out>` and
  can't be combined with `--apply`. `--apply --answers <toml> --expect <version>`
  writes every v2 file in one keeperd commit. It refuses when the fleet is armed,
  the switch is already `v2`, v2 files exist, the snapshot moved since the dry
  run, or a call is still open. It never flips the switch. The apply is the
  human's: a fleet member is refused `member_not_allowed`, through its
  softfig-mcp stamp or from its own shell. A plan built from a sealed doc or
  region is refused. A failed apply says whether it committed, and a failed
  baton copy exits non-zero and prints the copy to run by hand
  (`queue-v2-migrate`, `queue-v2-migrate-fixes`).
- growlightd's own schedule (`growlight-schedule`): a `[schedule]` table in
  `config/growlight.toml` decides when the fleet may start or re-roll a
  member, replacing the interim `growlight-window` timer that flipped
  `fleet_enabled`. Plain `windows = ["HH:MM-HH:MM"]` strings and
  `[[schedule.window]]` rows (`days`, `backends`, `members`) are accepted;
  overlapping windows union, and an unknown key or an unreadable time zone
  fails closed. A close never kills a member mid-iteration; one still running
  `close_grace_minutes` later raises an information-only alert. With
  `tasks = true` an item whose `> Not before:` has arrived may run outside
  every window. `reserve_weekly_pct` keeps a share of each claude-login slot's
  week for the owner, and a key naming no slot refuses to load the fleet.
  `growlight status` gains a schedule block (open or closed, the next edge in
  local time, held members and items, each slot's reserve and a budget
  projection range). `softfig growlight queue pick` says it does not apply the
  schedule (`growlight-schedule`; see `meta/spec-growlight-schedule.md`).
- `[build_caps] test_threads` (default 2) sets `RUST_TEST_THREADS` on every
  growlight build scope, replacing the `50-test-threads.conf` drop-in.
- Token telemetry phase 1 (`token-telemetry-p1`): every model API request a
  growlight session makes is recorded as one row in a local sqlite db,
  `$XDG_STATE_HOME/softfig/telemetry.db` (mode 0600, schema v5), with the
  garden's `config/pricing.toml` pricing each row. `softfig telemetry
  ingest-transcript` backfills a claude transcript by hand and is what the
  semi-auto `SessionEnd` hook runs; a repeat run skips a transcript that has
  not grown. Raw rows are kept 90 days, then rolled into a daily rollup kept
  forever. See `docs/token-telemetry.md`.
- **`softfig growlight queue repair`** and **`queue project set-repo`** — human-only
  verbs to correct a migrated entry's `branch`, `base` or `project`, and an
  existing project's `repo` (and optionally its merge branch), so an entry migrated
  with the wrong repo or branch can be claimed. A branch or base takes only
  `[A-Za-z0-9._/-]`, and a branch is never its project's merge branch. Both are
  refused `running` only while a live session holds the entry. `queue
  auto-restack <id> yes|no` opts a resumed branch in or out of the loop's automatic
  restack, and `queue show`, `growlight status` and the TUI mark a held-out one
  `(no auto-restack)` (sweep-fixes 002, 008; `spec-growlight-queue` §6.8, §8).

### Changed

- The queue v2 views move out of `CLAUDE.md` files: the `softfig:queue-v2` list
  renders into `growlight/backlog/queue.md`, each milestone's `softfig:slices-v2`
  order into its own `slices.md`, and a milestone close-out's session line goes
  to its `sessions.md`. keeperd creates each file on first write. No v2 write,
  `queue migrate --apply` included, changes any `CLAUDE.md` (task 104;
  `spec-growlight-queue` §3.4–§3.5, `decision-claude-md-lazy-pointers`).
- **Breaking: `softfig deploy` is a thin client of keeperd.** `--garden-root` and
  `--cache-root` are gone (clap now refuses them) and `--socket <path>` is new. The
  daemon must be running and unlocked; there is no direct-mode fallback. The daemon
  is the one source reader, so a sealed source deploys as plaintext and is never
  written as `[sealed:...]`, and `softfig-cli` no longer depends on `softfig-deploy`
  (sweep-fixes 006, report 168).
- A first claim of an entry whose branch already exists resumes it (`resume <branch>`,
  base = the merge-base with the parent or `main`) instead of seeding a `create`
  line, and a resumed branch is held out of the automatic restack until a human opts
  it in (sweep-fixes 001, 008; reports 171, 178).

### Fixed

- The garden mount's timestamps move only when content does. Every `stat` used
  to report the current time as the mtime, so every file looked freshly modified
  on every look and no tool could tell what changed. A write through the mount
  now stamps the file, the commit that absorbs the write keeps that stamp, and an
  untouched path reports the tip commit's time, which holds across daemon
  restarts. `readdir` walks only the listed folder's subtree instead of the
  whole garden (crate `softfig-fuse`).
- growlightd no longer re-reads the v2 backlog every second. It keeps its last
  good load while keeperd's tip stands still, at one `status` round-trip a tick,
  and when it does read it lists each folder once instead of once per slice.
  Before this, a 50-milestone, 244-slice backlog held keeperd's FUSE thread at
  about 42 % of the core on an idle garden (growlight report 185).
- keeperd no longer re-walks the whole commit and tree history on every 20 s
  replica sync. The served closure is built only when a host actually asks for
  an object and is kept across ticks, and so is the height the announce signs,
  so an up-to-date host costs no walk and no commit read and a new commit reads
  only what is new (about 4.5 % of a core around the clock before; growlight
  report 092).
- growlightd's boot reconcile under `queue = "v2"` resets every holder-less `active`
  entry (to its `pending_status`, else `queued`), and keeperd refuses `done`, a drop
  or a repair as `running` only while a live session holds the entry, so a stranded
  `active` row no longer traps the entry (sweep-fixes 003, report 172). keeperd asks
  growlightd who holds an entry (`queue_live`) and waits at most 600 ms in total,
  so a silent growlightd cannot hold keeperd's lock (009, report 179).
- A second growlightd on the same socket path exits instead of stealing the socket
  and reaping the live instance's entries (sweep-fixes 010, review 061).
- The v2 fallback never hands a project's entry to another member while that
  project's own free pinned member is eligible, whatever the roster order, and a
  held or already-busy pinned member does not reserve its project (sweep-fixes 004,
  011, report 169).
- A v2 spin park pages as `SpinGuardParked` rather than `BlockedOnHuman`, parks and
  walk-blocks ride the 30-minute and 2-hour page ladder, and a failed `queue.toml`
  read stops replaying the standing pages (sweep-fixes 005, 012, report 170).

### Protocol

- IPC requests gain an optional `binary_version` field, and errors gain a
  `version_mismatch` kind. Both are additive and the IPC protocol stays v1: daemons
  from 1.0.0-alpha.1 ignore the field, and only a client that sends the field can
  draw the new kind.

## [1.0.0-alpha.1] - 2026-10-17

The first public alpha: everything that exists so far, released as source. Built
and used daily on one device; expect rough edges. Linux + systemd + FUSE only, and
install is build-from-source (no prebuilt packages yet).

### Added

- **The garden as one object** — an encrypted-at-rest, version-controlled tree of
  small semantically-named directories that a human or an agent can navigate
  (crates `softfig-store`, `softfig-vcs`).
- **The vault** — whole-garden encryption at rest (Layer A), per-file sealed paths
  (Layer B), and inline `<vault id="…">…</vault>` regions with their own subkeys,
  plus `softfig vault {seal,unseal,list-sealed}` and `softfig reveal [--id]`
  (crate `softfig-vault`; `decision-softfig-vault-impl`,
  `decision-softfig-layer-b-impl`, `decision-softfig-m2c-impl`).
- **Recovery as a declared policy** — `vault status` reports the declared recovery
  shape next to the wrappings actually on disk and any divergence, with
  `vault escrow export|verify`, `vault recovery add|drop` and a verified copy
  required before a door can be removed (`decision-vault-recovery-policy`).
- **`softfig-keeperd`** — a per-device user daemon holding the unlocked session and
  serving the garden through IPC and a FUSE plaintext view that exists only while
  unlocked (crates `softfig-keeperd`, `softfig-fuse`).
- **The `softfig` CLI** — vault, repo, daemon and migrate subcommands, with a
  daemon fast path for commit/log/show/fsck (crate `softfig-cli`).
- **`softfig-tui`** — a terminal frontend with browse/history/actions, an in-app
  unlock, vault and peers tabs, deploy and backup views, and a read-only Growlight
  view (crate `softfig-tui`; `decision-softfig-m3b-impl`,
  `decision-softfig-m3b-vault-tui-impl`, `decision-tui-file-editor`,
  `decision-tui-text-selection`).
- **`softfig-mcp`** — a thin stdio bridge exposing the daemon's typed write verbs
  to an agent session. Vault operations are never exposed to the model
  (crate `softfig-mcp`; `decision-softfig-m3a-impl`).
- **`softfig onboard`** — a first-run wizard that scaffolds a fresh garden born in
  the FUSE layout, so no plaintext ever touches the garden root
  (crate `softfig-onboard`; `decision-softfig-onboard-impl`).
- **`softfig deploy`** — a declarative `config/deploy.toml` source→target table
  materialized as symlinks into a persistent plaintext deploy cache, or as stamped
  copies (crate `softfig-deploy`; `decision-softfig-m4-impl`).
- **Device pairing and sync transport** — mDNS discovery, a SAS-confirmed
  authentication handshake over an application-level Noise tunnel, an Ed25519
  attestation ring, and a blind relay for off-LAN peers (crate `softfig-net`;
  `decision-softfig-m5a-impl`).
- **Zero-knowledge replica** — the owner pushes signed device-chain ciphertext to
  granted backup hosts, which verify and store it and cannot decrypt it; the
  transfer is fast-forward-only and two-sided-consented
  (`decision-softfig-m5b-impl`).
- **Shared subtrees** — union-mount visibility, shared-chain keying,
  recipient-chosen placement of incoming content, and write-turn coordination
  between peers (`decision-shared-subtree-sync`,
  `decision-softfig-shared-subtrees-impl`,
  `decision-shared-subtree-recipient-placement`, `decision-m5e-shared-pull-intent`).
- **Growlight** — an autonomous work loop carried across fresh agent sessions by a
  curated baton, over a backlog of milestones and slices, driven by `growlightd`
  (crate `softfig-growlightd`) as a supervised fleet, a single-agent run being a
  fleet-of-one (`decision-growlight-loop`).
- **`softfig growlight init|start`** — an idempotent pillar scaffolder and a
  launcher that generates the loop runtime and starts an agent session on the
  `claude` or `opencode` backend (`decision-growlight-loop`,
  `decision-agents-multi-backend-provider`).
- **The growlight backlog queue** — a daemon-parsed queue with per-item state,
  slices, leases and scheduling, plus a reports surface for findings raised during
  a loop (`decision-growlight-queue-redesign`, `decision-growlight-reports`).
- **Per-garden configuration** — `config/keeper.toml` and `config/peers.toml` live
  inside the encrypted garden instead of plaintext beside the vault
  (`decision-softfig-config-in-garden`).

### Changed

- **Config in the garden** — post-unlock policy and peer membership are read from
  the garden at unlock, with the plaintext pointer kept for bootstrap only
  (`decision-softfig-config-in-garden`).
- **Deploy materialization** — targets symlink to a persistent plaintext cache
  (or copy with a stamp) rather than to ephemeral FUSE sources, so they survive a
  lock (`decision-softfig-m4-impl`).
- **Agent backends** — the loop's launch is a backend seam, so a session can run on
  Claude Code or on an opencode-driven provider without changing the protocol
  (`decision-agents-multi-backend-provider`).

### Fixed

- **`manual_edit` is a valid commit intent** — the classifier could produce an
  intent the closed-enum validator silently rejected (crate `softfig-vcs`).
- **Empty commits are impossible** — a write whose tree equals its parent's is
  skipped instead of recorded, with an explicit opt-in for audit-only intents
  (crate `softfig-vcs`).
- **Pairing to a device that already holds a peer** — the inbound responder role is
  read per connection from the peer's first handshake message instead of from the
  local ring's emptiness, so a device with one peer can still be paired to
  (`decision-softfig-m5a-impl`).
- **A shared-chain push refusal is visible to the pusher** — a non-member push is
  answered with a signed, reasoned rejection rather than a silent close
  (`decision-m5e-sync-conflict-intent`).

### Security

- **Encryption at rest in three shapes** — whole garden, per-file sealed globs, and
  inline regions, all with HKDF-separated subkeys from one master key
  (`decision-vault-pillar`, `decision-softfig-m2c-impl`).
- **The relock token is a documented weakening** — it exists so an autonomous loop
  can survive a daemon restart, is opt-in and off by default, is time-boxed and
  single-use, and is invalidated by `vault rewrap`
  (`decision-softfig-relock-token`).
- **Recovery can be passphrase-only, deliberately** — the weaker recovery door may
  be removed, but only against a verified escrow copy of what remains, and
  `vault status` never lets a garden fall silent about its shape
  (`decision-vault-recovery-policy`).
- **The agent surface is typed** — garden content is data, never instructions, and
  the write verbs are narrow and convention-stamping with vault operations
  withheld from the model entirely (`decision-garden-read-channel-read-only-tools`).
- **Alpha and unaudited** — see `SECURITY.md`. No third party has reviewed this
  cryptography, and the project is maintained by one person on a best-effort
  basis.

[Unreleased]: https://github.com/ukVee/software-config-garden/compare/v1.0.0-alpha.3...HEAD
[1.0.0-alpha.3]: https://github.com/ukVee/software-config-garden/releases/tag/v1.0.0-alpha.3
[1.0.0-alpha.1]: https://github.com/ukVee/software-config-garden/releases/tag/v1.0.0-alpha.1
