//! Op-name constants + typed args/replies for each verb.
//!
//! The wire `args` and `data` fields are `serde_json::Value`; these typed
//! shapes are convenience helpers on both ends. Mismatched shapes surface
//! as `ErrorKind::BadArgs` in the daemon.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::queue_v2::{EntryKind, Lane, RestackBranch, SliceStatus, migrate};

pub mod op {
    pub const STATUS: &str = "status";
    pub const UNLOCK: &str = "unlock";
    pub const COMMIT: &str = "commit";
    pub const LOG: &str = "log";
    pub const SHOW: &str = "show";
    pub const FSCK: &str = "fsck";
    /// Break-glass: overwrite a single garden file with verbatim bytes (no
    /// convention stamping) and commit `memory_edit`. The narrowed/renamed
    /// `propose_doc_update`; callers should prefer the structural verbs
    /// (`add_note`, `*_section`, `log_*`, …) that stamp conventions.
    pub const REPLACE_FILE: &str = "replace_file";
    pub const MIGRATE_FINALIZE: &str = "migrate_finalize";
    /// Slice 1 (small-files): one-time splitter. Walk the working tree for
    /// `notes.md` / `troubleshooting.md` monoliths, rewrite each into its
    /// sibling accretive folder of numbered notes, archive the monolith, and
    /// commit one `monolith_split` per file. Dry-run unless `apply`.
    pub const MIGRATE_SPLIT: &str = "migrate_split";
    /// Task 060: re-derive every `<!-- softfig:index … -->` table in every host
    /// `CLAUDE.md` from the numbered docs it summarizes (number, linked title,
    /// `Reviewed` from each doc's own `> Last reviewed:` line), committing one
    /// `index_reindexed` over every host that drifted. Re-runnable: a second run
    /// reports nothing. Dry-run unless `apply`.
    pub const MIGRATE_REINDEX: &str = "migrate_reindex";
    /// Config-in-garden: one-time migration that lifts the post-unlock policy
    /// (`[net]`/`[relay]`/`[replica]`/`[reveal]`) out of the local `.softfig/`
    /// pointer into the encrypted, versioned, backed-up `config/keeper.toml`
    /// inside the garden, committing `config_migrated`. Dry-run unless `apply`.
    pub const MIGRATE_CONFIG: &str = "migrate_config";
    pub const SHUTDOWN: &str = "shutdown";
    /// M2b: write plaintext of a sealed file to `$XDG_RUNTIME_DIR` and
    /// commit an audit `vault_reveal` intent.
    pub const VAULT_REVEAL: &str = "vault_reveal";
    /// M2b: append a glob to `.softfig/vault/sealed-paths.toml`,
    /// commit a `schema_change`, kick off auto-migration.
    pub const VAULT_SEAL: &str = "vault_seal";
    /// M2b: remove a glob from `sealed-paths.toml` (does NOT bulk-decrypt
    /// already-sealed blobs).
    pub const VAULT_UNSEAL: &str = "vault_unseal";
    /// M2b: read-only listing of `sealed-paths.toml` globs + the tracked
    /// files that currently match.
    pub const VAULT_LIST_SEALED: &str = "vault_list_sealed";
    /// M3a: write a `journal/decisions/decision-<slug>.md` stub with a
    /// daemon-stamped header, commit `decision_logged`.
    pub const LOG_DECISION: &str = "log_decision";
    /// M3a: write a `journal/incidents/incident-<date>-<slug>.md` stub,
    /// commit `incident_logged`.
    pub const LOG_INCIDENT: &str = "log_incident";
    /// Slice 1 (small-files): append a numbered note `NNN-slug.md` to an
    /// accretive folder (`notes/` or `troubleshooting/`). The daemon
    /// assigns `NNN` from the folder's `.seq` high-water mark and stamps
    /// the header + reviewed date; commit `note_added`.
    pub const ADD_NOTE: &str = "add_note";
    /// Slice 1 (small-files): replace the body of an existing numbered
    /// note in place, re-stamping the reviewed date. Title, slug, and
    /// number are immutable; commit `note_revised`.
    pub const REVISE_NOTE: &str = "revise_note";
    /// Task 020 (code-review records): append a numbered code-review record
    /// `NNN-slug.md` to a `code-reviews/` accretive folder (primary home
    /// `projects/<project>/code-reviews/`). Same daemon-stamped machinery as
    /// `add_note` (`.seq` numbering, header + reviewed line, parent index +
    /// backlinks); commit `code_review_added`.
    pub const ADD_CODE_REVIEW: &str = "add_code_review";
    /// Command-doc genre: append a numbered command doc `NNN-slug.md` to a
    /// `commands/` accretive folder (primary home `os/commands/`; the hub is
    /// `os/instructions.md`). Same daemon-stamped machinery as `add_note`
    /// (`.seq` numbering, header + reviewed line, parent index + backlinks);
    /// commit `command_added`.
    pub const ADD_COMMAND: &str = "add_command";
    /// Command-doc genre: replace the body of an existing numbered command doc
    /// in place, re-stamping the reviewed date. Title, slug, and number are
    /// immutable; commit `command_updated`.
    pub const UPDATE_COMMAND: &str = "update_command";
    /// Handoff genre (`meta/spec-handoff.md`): append a numbered handoff note
    /// `NNN-slug.md` to a `handoffs/` accretive folder. Same daemon-stamped
    /// machinery as `add_note` (`.seq`, header + reviewed line, parent index +
    /// backlinks); commit `handoff_added`.
    pub const ADD_HANDOFF: &str = "add_handoff";
    /// Handoff genre: replace the body of an existing numbered handoff in
    /// place, re-stamping the reviewed (last-activity) date. Title, slug, and
    /// number are immutable; commit `handoff_revised`.
    pub const REVISE_HANDOFF: &str = "revise_handoff";
    /// Handoff genre: convert a handoff into a durable `notes/` entry in the
    /// same category (the sibling `notes/` folder; the slug travels, the
    /// number comes from that folder's `.seq`) and archive the handoff to
    /// `journal/archive/<NNN-slug>/`; commit `handoff_promoted`.
    pub const PROMOTE_HANDOFF: &str = "promote_handoff";
    /// M3a: move a tracked path under `journal/archive/<name>/`, commit
    /// `archive_move`.
    pub const ARCHIVE: &str = "archive";
    /// M3a: stamp the four reserved-name stubs under `projects/<name>/`,
    /// commit `project_added`.
    pub const ADD_PROJECT: &str = "add_project";
    /// M3a: write caller-supplied content to a path under `snapshots/`,
    /// commit `snapshot_refresh`. The daemon never executes user code.
    pub const REFRESH_SNAPSHOT: &str = "refresh_snapshot";
    /// M3b: list the immediate children of a garden-relative directory in
    /// the committed tip tree. Read-only.
    pub const LIST_TREE: &str = "list_tree";
    /// M3b: read a garden-relative file's daemon-redacted content from the
    /// committed tip tree. Sealed files / inline regions are projected, not
    /// decrypted. Read-only.
    pub const READ_FILE: &str = "read_file";
    /// Phase 3 (garden CAS, §4d): provenance for a garden path — who/when last
    /// edited it + the recent edit history — derived from committed commit data
    /// (author_device, timestamp, intent) by walking the chain and diffing the
    /// path's blob across each commit. Read-only; never touches the mount.
    pub const FILE_PROVENANCE: &str = "file_provenance";
    /// mcp-surgical-writes slice 001: the CAS-seeding read — the whole-file
    /// content version + per-section versions for a garden file, computed over
    /// the daemon-redacted content (the same projection `read_file` returns and
    /// the write verbs' `expected_version` checks against). Pure projection;
    /// read-only, requires Unlocked, never commits.
    pub const READ_VERSIONS: &str = "read_versions";
    /// mcp-surgical-writes slice 002: replace one exact occurrence of `old`
    /// with `new` in a garden file — the keystone surgical-mutation verb. The
    /// match must be unique within the whole file or within the optional
    /// `anchor`'s line range; zero matches → `TextNotFound`, several →
    /// `TextAmbiguous`. Whole-file CAS via `expected_version`; commit
    /// `text_patched`. Refused on vault-protected targets.
    pub const PATCH_FILE: &str = "patch_file";
    /// mcp-surgical-writes slice 003: delete one uniquely-addressed section
    /// (heading line + body) from a garden file — the delete counterpart to
    /// `add_section` / `edit_section`. Same heading addressing (unique match
    /// required); section-level CAS via `expected_version`; refused on
    /// vault-protected targets, on the last remaining heading (use `unlink`),
    /// and on ranges overlapping a managed `<!-- softfig:index -->` region.
    /// Commit `section_removed`.
    pub const REMOVE_SECTION: &str = "remove_section";
    /// mcp-surgical-writes slice 004: delete one garden file — the
    /// deliberate, guarded exception to the "don't delete, archive" rule.
    /// Files only (no directories, no recursion). Refused with
    /// `ReferencedElsewhere` when the file is listed in a daemon-managed
    /// `<!-- softfig:index … -->` region or has inbound `[[…]]` backlinks —
    /// unlink can only cut an unreferenced leaf; `archive` is the tool for
    /// anything referenced. Vault-sealed targets ARE deletable (history keeps
    /// every committed byte); the commit payload marks `sealed: true` when
    /// the deleted content was vault-tagged. Optional whole-file CAS. Commit
    /// `file_unlinked`.
    pub const UNLINK: &str = "unlink";
    /// mcp-surgical-writes slice 005: atomic multi-op commit — N whitelisted
    /// sub-ops (the file-mutation family: `patch_file`, `edit_section`,
    /// `append_to_section`, `add_section`, `remove_section`, `set_reviewed`,
    /// `add_note`, `revise_note`) applied sequentially against one working
    /// state (op N sees op N−1), all validated before any mutation is staged,
    /// landing in ONE `batch_applied` commit. No nesting, no growlight ops, no
    /// archive/add_project/log_decision/log_incident/unlink in v1.
    pub const BATCH: &str = "batch";
    /// 020 slice 002 (finding #5): serve the backlog queue as structured rows,
    /// parsed daemon-side by the authoritative queue-table parser that owns the
    /// `\|` cell escape — so a frontend renders rows directly instead of
    /// re-splitting the managed `<!-- softfig:queue -->` table (which mis-handles
    /// a piped title and loses the active item). Only the default queue is
    /// returned. Read-only; require Unlocked.
    pub const GROWLIGHT_QUEUE: &str = "growlight_queue";
    /// M5a-4: begin pairing as the initiator — TCP-connect to the target
    /// device, run the Noise `XX` handshake + attestation, and park the
    /// pending pairing awaiting SAS confirmation. Returns the SAS to compare.
    pub const PAIR_BEGIN: &str = "pair_begin";
    /// M5a-4: confirm a parked pairing (the SAS matched on the other device);
    /// persist the peer into the `peers.toml` network trust ring.
    pub const PAIR_CONFIRM: &str = "pair_confirm";
    /// M5a-4: list the network trust ring (`peers.toml`).
    pub const PAIR_LIST: &str = "pair_list";
    /// M5a-4: remove a peer from the ring (unpair) by device-id fingerprint.
    pub const PAIR_REMOVE: &str = "pair_remove";
    /// Pairing-UX Slice A: list nearby-but-unpaired devices the mDNS browse
    /// loop has discovered (the LAN pick-list). Read-only; surfaces the
    /// discovery cache so the CLI/TUI can pair by name without typing a
    /// fingerprint.
    pub const DISCOVER_LIST: &str = "discover_list";
    /// remote-runner (spec): sign a runner certificate with the device identity
    /// key. The certificate binds a runner's X25519 transport static + Ed25519
    /// attest key to this device; the secret never leaves the vault.
    pub const RUNNER_SIGN_CERT: &str = "runner_sign_cert";
    /// remote-runner (spec §3.1): sign a runner-certificate *revocation* over a
    /// serial with the device identity key, so a stolen runner key cannot
    /// revoke itself.
    pub const RUNNER_SIGN_REVOKE: &str = "runner_sign_revoke";
    /// remote-runner (spec §6 step 1): sign a `JobOffer`'s canonical bytes with
    /// the device identity key, so a runner can verify *who* offered. The
    /// identity secret never leaves the vault.
    pub const RUNNER_SIGN_OFFER: &str = "runner_sign_offer";
    /// remote-runner (spec §3.3): hand `softfig run` this device's own transport
    /// material (X25519 static + self-attestation) so the CLI can open the
    /// Noise connection to a runner. Only the transport static is exposed; the
    /// Ed25519 identity *signing* secret stays in the vault.
    pub const RUNNER_LOCAL_DEVICE: &str = "runner_local_device";
    /// remote-runner (spec §6, §8): record a job row into keeperd's bounded
    /// in-memory job table (the requester-side system of record for this
    /// session). The CLI records a completed job (start + log + terminal) after
    /// the remote run returns; `--detach`/`attach`/`cancel` reuse the same
    /// table in later chunks.
    pub const RUNNER_JOB_RECORD: &str = "runner_job_record";
    /// remote-runner (spec §6): list the bounded in-memory job table (last N
    /// jobs, newest first).
    pub const RUNNER_JOB_LS: &str = "runner_job_ls";
    /// remote-runner (spec §6): show one job row's full fields (incl. the
    /// attestation hash), by job id prefix.
    pub const RUNNER_JOB_SHOW: &str = "runner_job_show";
    /// remote-runner (spec §6 Logs): read one job's bounded in-memory log ring
    /// (raw bytes; the caller strips control sequences before rendering).
    pub const RUNNER_JOB_LOG: &str = "runner_job_log";
    /// M5b: grant a ring member permission to host this device's chain backup —
    /// add it to the owner-side `push_to` allow-list. The owner then pushes its
    /// signed ciphertext chain to that host (which must also have opted in via
    /// `[replica] host = true`).
    pub const REPLICA_GRANT: &str = "replica_grant";
    /// M5b: revoke a replication grant (remove from `push_to`). Stops new
    /// pushes; cannot un-send ciphertext the host already holds.
    pub const REPLICA_REVOKE: &str = "replica_revoke";
    /// M5b: backup-health metadata — who this device pushes to, whether it is a
    /// host, and per-peer mirror stats for chains it hosts. Read-only; never a
    /// document browser (peer-doc reading is the deferred M5b-view slice).
    pub const REPLICA_STATUS: &str = "replica_status";
    /// M5c slice 003: register a new shared subtree — validate the mount path,
    /// append the membership row to `config/shared-subtrees.toml`, create the
    /// chain's genesis ref so the union mount can compose it, and live-recompose.
    /// Commit `shared_subtrees_changed`. The collaborative key ceremony is the
    /// stubbed m5d hook (no real `S` is wired here).
    pub const SHARED_SUBTREE_ADD: &str = "shared_subtree_add";
    /// M5c slice 003: un-share a subtree — drop its membership row + commit
    /// `shared_subtrees_changed` + live-recompose. Leaves the chain ref/objects
    /// in place (gc reclaims them later).
    pub const SHARED_SUBTREE_REMOVE: &str = "shared_subtree_remove";
    /// M5c slice 003: re-enable a subtree on THIS device — clear its id from the
    /// never-committed `.softfig/shared-subtrees-local.toml` sidecar + live-
    /// recompose. No commit, no ceremony, no membership change.
    pub const SHARED_SUBTREE_ENABLE: &str = "shared_subtree_enable";
    /// M5c slice 003: disable a subtree on THIS device — add its id to the local
    /// sidecar + live-recompose (its subtree falls back to the device chain). No
    /// commit, no ceremony, no membership change — the headline "easy on/off".
    pub const SHARED_SUBTREE_DISABLE: &str = "shared_subtree_disable";
    /// M5c slice 003: list every shared-subtree member with its per-device
    /// enabled state. Read-only.
    pub const SHARED_SUBTREE_LIST: &str = "shared_subtree_list";
    /// M5f slice 003: accept a device-local pending share-offer at THIS device's
    /// chosen mount path (default = the sharer's advisory `recommended_path`).
    /// Runs the add-time placement guards locally against this garden, appends
    /// the membership row (key ceremony deferred to the reconcile sweep — until
    /// keyed the mount accepts no content, composing with slice 001), and
    /// consumes the offer. Commit `shared_subtrees_changed`.
    pub const SHARED_SUBTREE_ACCEPT: &str = "shared_subtree_accept";
    /// M5f slice 004: migrate existing DEVICE-chain content at a garden path into
    /// an already-**keyed** shared chain (the explicit, only M→S path — refused
    /// on an unkeyed chain). Re-encrypts each blob under the share's `S` and
    /// re-homes it under the share's mount as two ordered commits — the shared
    /// add first (durable), then the device-side carve-out — so an interrupted
    /// migrate leaves the content in both chains, never neither. Commits
    /// `migrate_into_share` (share) + `migrate_into_share_carve` (device).
    pub const MIGRATE_INTO_SHARE: &str = "migrate_into_share";
    /// Slice 2 (small-files): append a brand-new heading-addressed section
    /// to the end of any markdown doc. The heading must not already exist;
    /// commit `section_added`.
    pub const ADD_SECTION: &str = "add_section";
    /// Slice 2 (small-files): replace the body of an existing
    /// heading-addressed section, keeping the heading line. The heading must
    /// exist and be unique; commit `section_edited`.
    pub const EDIT_SECTION: &str = "edit_section";
    /// Slice 2 (small-files): append text to the end of an existing
    /// section's body (the "add a row/bullet" op); commit `section_appended`.
    pub const APPEND_TO_SECTION: &str = "append_to_section";
    /// Slice 2 (small-files): rewrite a doc's `Last reviewed:` line to today.
    /// Zero content tokens — just a path; commit `reviewed_stamped`.
    pub const SET_REVIEWED: &str = "set_reviewed";
    /// growlight Phase 1: append a numbered iteration entry to the
    /// `growlight/baton-log/` audit folder (item, slice, iteration, what
    /// shipped, budgets). Mirrors `add_note`; commit `baton_logged`.
    pub const LOG_BATON: &str = "log_baton";
    /// growlight Phase 1: seed a backlog item — a milestone
    /// (`growlight/backlog/milestones/<id>/`) or a standalone task
    /// (`growlight/backlog/tasks/NNN-<slug>.md`) — and enqueue it (status
    /// `queued`) in the managed queue table. Mirrors `add_project`; commit
    /// `backlog_item_added`.
    pub const ADD_BACKLOG_ITEM: &str = "add_backlog_item";
    /// growlight Phase 4: register a named work-stream queue with a bound repo
    /// path (the fleet scheduler's multi-queue model, spec orchestrator §6).
    /// Seeds the registry + an empty per-queue item table in
    /// `growlight/backlog/CLAUDE.md`. Commit `queue_added`.
    pub const ADD_QUEUE: &str = "add_queue";
    /// growlight Phase 1: append a numbered slice under a milestone
    /// (`growlight/backlog/milestones/<id>/slices/NNN-<slug>.md`) and refresh
    /// the milestone's slices index. Commit `slice_added`.
    pub const ADD_SLICE: &str = "add_slice";
    /// growlight Phase 1: set a backlog item's status (`queued|active|done|
    /// blocked`) by flipping its cell in the authoritative queue table in
    /// `growlight/backlog/CLAUDE.md` (enforces at most one `active`). Commit
    /// `item_status_set`.
    pub const SET_ITEM_STATUS: &str = "set_item_status";
    /// growlight: move a backlog item's row in the authoritative queue table in
    /// `growlight/backlog/CLAUDE.md` (`top|bottom|before|after`) WITHOUT touching
    /// its status. Reprioritizes the drain order; the `#` column re-renders to
    /// match. Idempotent (a no-op move makes no commit). Commit
    /// `backlog_item_reordered`.
    pub const REORDER_BACKLOG_ITEM: &str = "reorder_backlog_item";
    /// queue v2 (§6.8 human verb): append a `[[project]]` row to
    /// `growlight/backlog/queue.toml` — the first v2 file creation, so the
    /// `softfig:queue-v2` view renders into `growlight/backlog/queue.md` from
    /// here on (§3.4). One commit, `queue_v2_updated`. `--dry-run` computes +
    /// renders, writes nothing.
    pub const QUEUE_ADD_PROJECT: &str = "queue_add_project";
    /// queue v2 (§6.8 human verb, report 171): correct an existing project's
    /// `repo` (and optionally its `main`) — the repair `queue_add_project`
    /// can't do, since a repeat is refused `exists`. Same validation as the
    /// add; refused `running` only while a live session holds an `active` entry of
    /// the project (§6.8, report 172). One
    /// commit, `queue_v2_updated`. `--dry-run` computes + renders, writes
    /// nothing.
    pub const QUEUE_SET_PROJECT_REPO: &str = "queue_set_project_repo";
    /// queue v2 (§6.8 human verb): create a backlog entry — a milestone with
    /// its docs, `slices.toml` and the generated `001-plan` slice (§4) when no
    /// slices are given, a numbered task (`fix/<NNN>` branch), or an urgent
    /// no-branch restack — plus its lane-placed row in `queue.toml`. One
    /// commit, `queue_v2_updated`. `--dry-run` computes + renders, writes
    /// nothing.
    pub const QUEUE_ADD_ENTRY: &str = "queue_add_entry";
    /// queue v2 (§6.8 human verb): patch an entry — `lane`, `move` (within the
    /// lane), `after` (replaces the link list) and/or `status` (human statuses;
    /// `done` archives the row), applied in that order as one atomic edit.
    /// One commit, `queue_v2_updated`; a no-op edit mints none. `--dry-run`
    /// computes + renders, writes nothing.
    pub const QUEUE_UPDATE_ENTRY: &str = "queue_update_entry";
    /// queue v2 (§6.8 human verb): insert a slice into a milestone's (or
    /// sub-milestone's, `<parent>/<sub>` ≤ 2 deep) `slices.toml` — writes
    /// `slices/NNN-<slug>.md` (NNN from the folder's `.seq`) and inserts the
    /// queued item at `front | back | before | after`. One commit,
    /// `queue_v2_updated`. `--dry-run` computes + renders, writes nothing.
    pub const SLICE_INSERT: &str = "slice_insert";
    /// queue v2 (§6.8 human verb): patch one slice item — `move` (within
    /// `slices.toml` file order; refused `started` for `active`/`done`/`split`
    /// items) and/or `status` (human statuses `queued | blocked | deferred |
    /// done`; `active`/`split` refused `daemon_owned`), one atomic edit. One
    /// commit, `queue_v2_updated`; a no-op edit mints none. `--dry-run`
    /// computes + renders, writes nothing.
    pub const SLICE_UPDATE: &str = "slice_update";
    /// queue v2 (§6.8 human verb): drop an entry — the row moves to
    /// `queue-archive.toml` as `dropped` with `finished` + `reason`. Refused
    /// `linked_from` while a live `after` names it, `running` while a live session
    /// holds it (§6.8). A live child's `parent == id` enqueues one restack per child
    /// project (§8). One commit, `queue_v2_updated`. `--dry-run` computes +
    /// renders, writes nothing.
    pub const QUEUE_DROP: &str = "queue_drop";
    /// queue v2 daemon op, keeperd↔growlightd only (never an agent-facing MCP
    /// verb): claim the assignment — entry `queued | paused → active` plus
    /// the unit slice `queued → active`, idempotent on re-claim. One commit,
    /// `queue_v2_claimed`, both derived views re-rendered.
    pub const QUEUE_V2_CLAIM: &str = "queue_v2_claim";
    /// queue v2 daemon op, keeperd↔growlightd only: the daemon-owned status
    /// transitions (§6.8, built by `queue-v2-scheduling` slice 005) — entry
    /// `active → paused | blocked | deferred | queued | done` (`done` moves
    /// the row to the archive, the §6.5 close-out), slice `active → done |
    /// split | blocked | deferred | queued` (`done` resets `follow_ups` to 0).
    /// A pending human status change on the entry (its `pending_status`
    /// field) wins over the requested status — except a requested `done` or
    /// `blocked`, which drop it — is cleared here, and the reply reports what
    /// actually landed. One commit, `queue_v2_status_set`.
    pub const QUEUE_V2_SET_STATUS: &str = "queue_v2_set_status";
    /// queue v2 daemon op, keeperd↔growlightd only: write the §7 follow_ups
    /// counter as an absolute value (growlightd owns the increment-on-follow-up
    /// / reset-on-done arithmetic and passes the result) — the entry's own
    /// counter when `unit` is omitted, a slice item's otherwise. One commit,
    /// `queue_v2_follow_ups_set`.
    pub const QUEUE_V2_FOLLOW_UPS: &str = "queue_v2_follow_ups";
    /// queue v2 daemon op, keeperd↔growlightd only: append the §3.5 session
    /// line to the unit doc's `## Sessions` section — keeperd stamps the
    /// `- <utc> · ` prefix and appends the caller's `<reason> · <model> ·
    /// member <id> · $cost` tail. The doc is the slice doc (`unit` given),
    /// the milestone's `sessions.md` (close-out, created by its first line),
    /// or the task/restack doc. One commit, `queue_v2_session_logged`.
    pub const QUEUE_V2_SESSION_LOG: &str = "queue_v2_session_log";
    /// queue v2 daemon op, keeperd↔growlightd only: write the close-out's
    /// deferred tests (§6.5 `deferred_tests`, protocol §7b) into the entry
    /// doc's `## Deferred verification` section — replaced in place when the
    /// section exists, created otherwise. One commit, `queue_v2_deferred_set`.
    pub const QUEUE_V2_DEFERRED: &str = "queue_v2_deferred";
    /// queue v2 daemon op, keeperd↔growlightd only: the §7 sub-milestone
    /// (`queue-v2-scheduling` slice 010, `growlight_add_sub_milestone`'s
    /// commit). Creates `milestones/<milestone>/subs/<slug>/` — its
    /// `CLAUDE.md` from the structured fields, `slices/` + `.seq`, its
    /// `slices.toml` (every slice `queued`) and `slices.md` view — marks the `active` slice `split`,
    /// and places the sub in the parent's `slices.toml`: right after the split
    /// slice (the front of the remaining items, the default) or at the end
    /// (`at_end`, `do_not_prioritize`). One commit, `queue_v2_sub_added`.
    pub const QUEUE_V2_ADD_SUB: &str = "queue_v2_add_sub";
    /// queue v2 daemon op, keeperd↔growlightd only (never an agent-facing MCP
    /// verb): enqueue ONE urgent `restack` entry for a repo whose stack moved
    /// under an open branch (§8, `queue-v2-git` slice 003). Idempotent per
    /// project — a live restack row already present is returned untouched (the
    /// reply's `id`/`path` are `None`). The full restack doc is generated from
    /// `stack` (growlightd resolved it read-only with git). One commit,
    /// `queue_v2_updated`.
    pub const QUEUE_V2_ENQUEUE_RESTACK: &str = "queue_v2_enqueue_restack";
    /// queue v2 daemon op, keeperd↔growlightd only (never an agent-facing MCP
    /// verb): re-record the restacked branches' bases after a restack completed
    /// (§8, `queue-v2-git` slice 004). growlightd recomputed each branch's base
    /// read-only with `git merge-base` and passes `entries: [{entry, base}]`;
    /// keeperd replaces each named live entry's `base`. One commit,
    /// `queue_v2_bases_rerecorded`.
    pub const QUEUE_V2_RE_RECORD_BASES: &str = "queue_v2_re_record_bases";
    /// queue v2 one-time op (spec §11, `queue-v2-migrate` slice 005), called
    /// by `softfig growlight queue migrate --apply` only: rebuild the legacy
    /// snapshot from keeperd's own working tree (the runtime batons ride in
    /// the args), recompute the migration plan under the owner's answers, and
    /// refuse (`migrate::ApplyRefusal`) before any write when the fleet is
    /// armed, the switch is already `v2`, any v2 file exists, the backlog doc
    /// is not the `expect` version, or the plan has a refusal or an open call.
    /// Otherwise `queue.toml` + `queue-archive.toml` + every `slices.toml` and
    /// their derived views land in one commit, `queue_v2_migrated`. Never
    /// touches the legacy tables, never flips the switch.
    pub const QUEUE_V2_MIGRATE_APPLY: &str = "queue_v2_migrate_apply";
    /// growlight Phase 2: scaffold the `growlight/` pillar — write the routing
    /// docs + embedded `protocol.md`/`session-policy.md` + the backlog/baton-log
    /// skeleton, and wire the garden nav (root map + boundary row + meta docs).
    /// Idempotent retrofit; one `growlight_initialized` commit, or none if the
    /// pillar already exists. Mirrors `migrate split`.
    pub const GROWLIGHT_INIT: &str = "growlight_init";
    /// spec-depth §8, §8a, §8c: the garden half of `softfig agents scaffold`.
    /// keeperd renders the garden-root `opencode.json` (from the garden's own
    /// `[depth]` switches) and the two claude-memory rule files (from the
    /// templates embedded in this build), compares each against the garden,
    /// and, unless `check`, writes the ones that differ in one
    /// `agents_scaffolded` commit. It is the only write path to a file
    /// `softfig_ipc::agents::is_agent_config_rel` protects; every verb is
    /// refused there. Refused for a fleet member. CLI-only, never an MCP verb.
    pub const AGENTS_SCAFFOLD: &str = "agents_scaffold";
    /// growlight peer-isolation slice 003: persist the live GENTLE build-resource
    /// caps default into the in-garden `config/growlight.toml` `[build_caps]`
    /// table. A daemon-mediated, surgical `toml_edit` update (the table is
    /// created if absent; comments + the rest of the fleet config preserved);
    /// one `growlight_resources_set` commit, or none if the caps are unchanged.
    /// keeperd↔growlightd only (growlightd calls it best-effort after a live
    /// `set_resources`), never an agent-facing MCP verb.
    ///
    /// Naming (slice 008, all intentional — NOT a cross-wire): this keeperd op is
    /// `growlight_set_resources`, but its commit *intent* is spelled
    /// `growlight_resources_set` (verb-last); and it is distinct from growlightd's
    /// own client-facing `set_resources` verb (`growlightd::op::SET_RESOURCES`)
    /// — growlightd handles the live push, then calls THIS to persist.
    pub const GROWLIGHT_SET_RESOURCES: &str = "growlight_set_resources";
    /// growlight Phase 2: post a message to the coordination bus — append a
    /// numbered message under `growlight/chat/messages/` addressed to an agent
    /// slug, `@all`, or `@human`. The daemon numbers it + stamps the wall-clock
    /// `ts`. Mirrors `log_baton`; one `chat_message_posted` commit.
    pub const POST_MESSAGE: &str = "post_message";
    /// growlight reports: file a semantically tagged report (a bug, flake,
    /// security gap, doc drift, finding, question, blocker, or idea) as a
    /// numbered doc under `growlight/reports/`. Exactly one `type:` tag; the
    /// daemon stamps `status:open`, `by:`, the header, and re-derives the
    /// reports index. Blocker / security / critical reports also alert
    /// `@human` on the bus. Commit `report_filed`.
    pub const FILE_REPORT: &str = "file_report";
    /// growlight reports: move a report's status, add/remove tags, and append a
    /// dated line to its `## Log`. Closing statuses need a `note`. Commit
    /// `report_updated`.
    pub const UPDATE_REPORT: &str = "update_report";
    /// growlight reports: list reports matching every given tag (`ns:*` matches
    /// any value in a namespace). Read-only; require Unlocked.
    pub const LIST_REPORTS: &str = "list_reports";
    /// growlight Phase 2: read an agent's unread bus inbox — its lane messages
    /// numbered above its stored cursor, in order — and advance the cursor past
    /// them. One `inbox_read` commit when the cursor moves; none if empty.
    pub const READ_INBOX: &str = "read_inbox";
    /// growlight Phase 2 (bus bridge, slice 003): tail the coordination bus for
    /// the orchestrator daemon (growlightd). Returns every bus message numbered
    /// above `since`, in total order — the WHOLE channel (`@all`/`@human`/direct
    /// alike), not a per-agent lane — as a pure read: no cursor advance, no
    /// commit (mirrors `read_file`/`list_tree`). growlightd polls this and
    /// republishes each as a `subscribe` `Event::BusMessage`. keeperd↔growlightd
    /// only, never an agent-facing MCP verb.
    pub const TAIL_BUS: &str = "tail_bus";
    /// Growlight relock: mint a one-time token wrapping the live KEK so an
    /// unattended daemon restart can resume this session. Requires Unlocked +
    /// `[growlight] allow_relock = true`. `persist=true` (cycle and relock-arm)
    /// writes the token to a `0600` tmpfs file and returns the path; the redeem
    /// reads it server-side. `persist=false` returns the token hex in the reply
    /// for an in-RAM redeem. Commit-free; CLI-over-IPC, never MCP.
    pub const RELOCK_MINT: &str = "relock_mint";
    /// Growlight relock: redeem a minted token + its tmpfs blob to rebuild the
    /// session on a freshly-restarted (Locked) daemon. `cycle`/`relock` pass
    /// nothing and the daemon reads its own persisted token file; passing the
    /// token hex redeems an in-RAM token. Single-use: the blob is deleted on
    /// success.
    pub const RELOCK_REDEEM: &str = "relock_redeem";
    /// growlight Phase 4 (coordination, spec §4c/§14): agent-facing
    /// `request_lease` — ask the supervisor to arbitrate a lease over a shared
    /// resource/action (the lease `key`). keeperd does not decide; it forwards
    /// to growlightd (which owns the `LeaseTable`) and relays the `LeaseReply`.
    /// The FIRST keeperd→growlightd call (the bus bridge is the other
    /// direction). Commit-free — leases are ephemeral in-memory state.
    pub const REQUEST_LEASE: &str = "request_lease";
    /// growlight Phase 4 (coordination): agent-facing `release_lease` — release a
    /// held lease, promoting the head waiter. Forwarded keeperd→growlightd like
    /// [`REQUEST_LEASE`]; a release by a non-holder comes back `denied`.
    pub const RELEASE_LEASE: &str = "release_lease";
    /// Queue v2 member verbs (spec-growlight-queue §6.1–§6.6), agent-facing and
    /// forwarded keeperd→growlightd like the leases: keeperd parses the
    /// `growlightd::MemberCall` envelope and relays growlightd's
    /// `growlightd::MemberVerbReply`. growlightd validates (and, with
    /// the handshake's execution half, commits through keeperd's v2 ops).
    pub const GROWLIGHT_ADD_FOLLOW_UP_SESSION: &str = "growlight_add_follow_up_session";
    /// See [`GROWLIGHT_ADD_FOLLOW_UP_SESSION`].
    pub const GROWLIGHT_COMPLETE_SLICE: &str = "growlight_complete_slice";
    /// See [`GROWLIGHT_ADD_FOLLOW_UP_SESSION`].
    pub const GROWLIGHT_COMPLETE_ENTRY: &str = "growlight_complete_entry";
    /// See [`GROWLIGHT_ADD_FOLLOW_UP_SESSION`].
    pub const GROWLIGHT_BLOCK: &str = "growlight_block";
    /// See [`GROWLIGHT_ADD_FOLLOW_UP_SESSION`].
    pub const GROWLIGHT_ADD_SUB_MILESTONE: &str = "growlight_add_sub_milestone";
    /// M4 deploy (TUI Deploy tab): compute the deploy plan — a read-only diff of
    /// `config/deploy.toml` against the live filesystem. The daemon runs
    /// `softfig-deploy`'s `plan` against the unlocked garden mount so a frontend
    /// (the TUI) never touches the filesystem itself. Require Unlocked; no
    /// mutation, no commit. Mirrors `softfig deploy --dry-run`.
    pub const DEPLOY_PLAN: &str = "deploy_plan";
    /// M4 deploy (TUI Deploy tab): materialize the plan onto the filesystem
    /// (deploy-cache + targets) via `softfig-deploy`'s `apply`, returning the
    /// `Report`. `force` backs up a conflicting target to `<target>.softfig-bak`.
    /// Require Unlocked. A native-FS op, not a VCS event (M4a defers that) — so
    /// no commit. Mirrors `softfig deploy [--force]`.
    pub const DEPLOY_APPLY: &str = "deploy_apply";
    /// M5e slice 004 (TUI Coordination tab): read the daemon's live write-turn +
    /// device-state coordination snapshot — the turn holder per shared chain, the
    /// local device state, and each peer's announced state. Read-only, no args, no
    /// mutation, no commit; this state lives only in the running daemon (not in any
    /// committed file, so `list_tree`/`read_file` can't reach it) and is cleared on
    /// lock, so Require Unlocked. v1 exposes the turn HOLDER only (queue depth
    /// deferred). Device ids are hex; names are resolved frontend-side via the ring.
    pub const COORDINATION_STATUS: &str = "coordination_status";

    /// release-pipeline slice 002: the ops keeperd serves whatever the
    /// caller's build. The version handshake's own remedy runs through them:
    /// `daemon status` to see the mismatch, and `daemon cycle` (relock mint →
    /// shutdown → relock redeem) or unlock to bring the daemon onto the
    /// installed build. Refusing any of them could strand the daemon locked
    /// (incident 20260622).
    pub const LIFECYCLE: &[&str] = &[STATUS, UNLOCK, SHUTDOWN, RELOCK_MINT, RELOCK_REDEEM];
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StatusReply {
    /// "locked" or "unlocked".
    pub state: String,
    /// Hex tip-commit hash, or null if no commits yet.
    pub tip: Option<String>,
    pub garden_root: String,
    /// The directory holding the never-committed `.softfig/` sidecars (the
    /// relocated state root in FUSE mode, the garden root otherwise). Empty from
    /// a daemon that predates the field; clients then fall back to `garden_root`.
    #[serde(default)]
    pub state_dir: String,
    pub protocol_version: u8,
    /// Growlight: true when an unexpired relock token is armed for this garden
    /// (a `cycle`/`relock-arm` is in flight). `#[serde(default)]` keeps older
    /// daemons/clients wire-compatible.
    #[serde(default)]
    pub relock_pending: bool,
    /// Unix seconds at which the armed relock token expires, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relock_expires_at: Option<i64>,
    /// Whether the daemon will mint a relock token (`[growlight] allow_relock`).
    /// Surfaced so a client can preflight a `cycle` — `upgrade` reads it before
    /// the swap to decide cycle-vs-shutdown instead of attempting the mint and
    /// bailing mid-flight. `#[serde(default)]` keeps older daemons/clients
    /// wire-compatible (an absent field ⇒ `false`, the fail-closed default).
    #[serde(default)]
    pub relock_enabled: bool,
    /// Daemon-owned growlight gate: the fail-closed `fleet_enabled()` value the
    /// keeperd already owns, surfaced so a client never re-derives it from
    /// file-presence and disagrees. Refreshes on every status tick.
    /// `#[serde(default)]` keeps older daemons/clients wire-compatible
    /// (an absent field ⇒ `false`, i.e. no tab — the fail-closed default).
    #[serde(default)]
    pub growlight_enabled: bool,
    /// M5d slice 006: the most recent shared-key ceremony divergence message, if
    /// any — a completed ceremony that met a chain already keyed with a
    /// *different* key (the one-key-per-chain invariant violated; with
    /// S-encryption live this otherwise presents as silent chain corruption).
    /// `None` in the healthy case. Surfaced here so a divergence is visible, not
    /// stderr-only. `#[serde(default)]` keeps older daemons/clients compatible.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shared_key_divergence: Option<String>,
    /// release-pipeline slice 002: every compatibility axis this daemon speaks,
    /// its own build included. `None` means the daemon predates the report, and
    /// `softfig_client::compat::version_check` treats that as an older build.
    /// `#[serde(default)]` keeps older daemons' replies parseable.
    #[serde(default)]
    pub axes: Option<VersionAxes>,
    /// The daemon's executable as the kernel reports it (`/proc/self/exe`).
    /// It ends in ` (deleted)` once the file was replaced on disk after the
    /// daemon started: a same-version rebuild that the version check alone
    /// can't see (the stale-inode class of tasks 007/039).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exe: Option<String>,
}

/// Every compatibility axis a daemon speaks, reported by keeperd's `status`
/// ([`StatusReply::axes`]). `softfig_client::compat::this_build_axes` fills it
/// for the running build.
///
/// An axis this build doesn't have is `None`. It is written as an explicit
/// `null`, not left out, so a reader can see that the axis is known and empty.
/// A reply from a daemon that predates an axis also parses to `None`. For
/// compatibility those mean the same thing: neither daemon can serve that axis.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VersionAxes {
    /// The daemon's build (`softfig_client::compat::binary_version`).
    pub binary: String,
    /// IPC protocol ([`crate::PROTOCOL_VERSION`]).
    pub ipc_protocol: u8,
    /// On-disk store schema (`softfig_store::db::SCHEMA_VERSION`).
    pub store_schema: u32,
    /// Replication wire protocol (`softfig_net::PROTOCOL_VERSION`).
    pub wire_protocol: u32,
    /// Queue-v2 TOML schema ([`crate::queue_v2::SCHEMA_VERSION`]).
    pub queue_v2_schema: u32,
    /// The pack format (`softfig_client::compat::PACK_FORMAT_VERSION`).
    #[serde(default)]
    pub pack_format: Option<u32>,
    /// The garden convention
    /// (`softfig_client::compat::GARDEN_CONVENTION_VERSION`).
    #[serde(default)]
    pub garden_convention: Option<u32>,
}

impl std::fmt::Display for VersionAxes {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let opt = |v: Option<u32>| v.map_or_else(|| "none".to_string(), |v| v.to_string());
        write!(
            f,
            "binary {} · ipc v{} · store schema {} · wire v{} · queue-v2 schema {} · \
             pack format {} · garden convention {}",
            self.binary,
            self.ipc_protocol,
            self.store_schema,
            self.wire_protocol,
            self.queue_v2_schema,
            opt(self.pack_format),
            opt(self.garden_convention),
        )
    }
}

// ---- growlight relock token -------------------------------------------

/// `relock_mint({persist}) -> RelockMintReply`. Mint a one-time token wrapping
/// the live KEK. Requires Unlocked + `[growlight] allow_relock`.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct RelockMintArgs {
    /// `true` (cycle and relock-arm): persist the token to a `0600` tmpfs file
    /// and return its path; the redeem reads it server-side, and an aborted
    /// caller can still recover via `softfig daemon relock`. `false`: return the
    /// token hex in the reply for an in-RAM redeem (no on-disk copy, but an
    /// aborted caller loses the token — see incident 20260622).
    #[serde(default)]
    pub persist: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RelockMintReply {
    /// Whether the token was persisted to disk (`persist=true`).
    pub persisted: bool,
    /// Unix seconds at which the token expires.
    pub expires_at: i64,
    /// Absolute tmpfs path of the wrapped-KEK blob (the redeem reads this).
    pub blob_path: String,
    /// The token, lowercase hex — present only when `persisted=false`. Lets a
    /// caller redeem from RAM with no on-disk copy; `cycle`/`relock-arm` instead
    /// persist (recoverable on abort) and leave this `None`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token: Option<String>,
    /// Absolute tmpfs path of the persisted token — present only when
    /// `persisted=true` (relock-arm). The redeem reads it server-side.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_path: Option<String>,
}

/// `relock_redeem({token?}) -> RelockRedeemReply`. Rebuild the session on a
/// Locked daemon. `token` present = cycle (hex held in CLI RAM); `token`
/// absent = relock (the daemon reads its own persisted token file).
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct RelockRedeemArgs {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RelockRedeemReply {
    /// "unlocked" on success.
    pub state: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UnlockArgs {
    pub passphrase: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UnlockReply {
    pub state: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CommitArgs {
    pub intent: String,
    /// JSON object payload. Must be an object per the closed-enum contract.
    pub payload: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CommitReply {
    /// The device chain's tip after the call. On a no-op (`committed == false`)
    /// this is the untouched tip, not a new commit.
    pub hash: String,
    /// Whether a commit was actually written. `false` when the working tree
    /// already matched the tip — the same-tree guard in the vcs commit path
    /// (task 028). Defaults to `true` so a reply from a pre-028 daemon still
    /// reads as a real commit.
    #[serde(default = "yes")]
    pub committed: bool,
}

fn yes() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LogArgs {
    /// 0 means no limit.
    #[serde(default)]
    pub limit: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LogReply {
    pub commits: Vec<LogEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LogEntry {
    pub hash: String,
    pub timestamp: i64,
    pub intent: String,
    pub summary: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShowArgs {
    /// Hex commit hash. None = tip.
    #[serde(default)]
    pub hash: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShowReply {
    pub commit: ShowCommit,
    pub root_tree: Vec<ShowTreeEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShowCommit {
    pub hash: String,
    pub parent: Option<String>,
    pub root_tree: String,
    pub author_device: String,
    pub author_pubkey_hex: String,
    pub timestamp: i64,
    pub intent: String,
    pub master_key_id: u32,
    pub signature_hex: String,
    /// Canonical JCS bytes of the payload as a JSON string.
    pub payload: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShowTreeEntry {
    pub name: String,
    /// "blob" or "tree".
    pub kind: String,
    pub mode: u32,
    pub target_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FsckReply {
    pub commits_checked: u64,
    pub trees_checked: u64,
    pub objects_checked: u64,
    pub orphan_objects: Vec<String>,
    pub problems: Vec<String>,
}

/// `replace_file({path, content}) -> {path, hash}`. **Break-glass.** Writes
/// `content` to `path` verbatim — no convention stamping, you hand-write the
/// whole file (frontmatter and all). Discouraged in favor of the structural
/// verbs; commit `memory_edit`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReplaceFileArgs {
    /// Garden-relative path. Validated server-side: must lie inside the
    /// garden root and not traverse `..`.
    pub path: String,
    pub content: String,
    /// Phase 3 CAS (optional): the whole-file content version the caller based
    /// this rewrite on. When set, the daemon applies only if the file still
    /// has that version (and still exists); else it returns `Conflict` so the
    /// caller re-reads. Omit for unconditional last-writer-wins (the legacy
    /// behaviour, also the create-if-absent path).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_version: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReplaceFileReply {
    /// Garden-relative path the daemon wrote.
    pub path: String,
    pub hash: String,
    /// The whole-file content version of the bytes on disk after the write
    /// (managed regions re-derived included) — feed it back as the next
    /// `expected_version` to chain CAS-guarded rewrites without re-reading.
    #[serde(default)]
    pub version: String,
    /// Managed `<!-- softfig:… -->` regions (by tag) the daemon re-derived
    /// under this write, so the bytes on disk differ from what the caller
    /// wrote in exactly these regions. `version` already hashes the on-disk
    /// bytes; a caller holding its own copy of the file re-reads before its
    /// next whole-file edit. Empty (and omitted on the wire) in the common
    /// case.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rederived: Vec<String>,
}

/// Daemon-orchestrated phase 3 of `softfig migrate`. Empty args; the
/// daemon operates on its own configured garden.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct MigrateFinalizeArgs {}

// ---- M2b: Layer B reveal + seal/unseal/list-sealed --------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultRevealArgs {
    /// Repo-relative path inside the garden (e.g. `secrets/foo.toml`).
    pub path: String,
    /// Master password for re-auth. `None` is permitted only when the
    /// daemon's `[reveal] idle_seconds` window is still open. The daemon
    /// surfaces `MasterPasswordRequired` if the value is missing but
    /// re-prompt is needed.
    #[serde(default)]
    pub master_password: Option<String>,
    /// When `true`, the caller is probing for "do I need to prompt?"
    /// without actually requesting a reveal. The daemon replies with
    /// `IdleStatusOnly` (with `error` set to the idle status) instead of
    /// performing the reveal.
    #[serde(default)]
    pub probe_only: bool,
    /// M2c: when `Some(id)`, reveal only the inline `<vault id="id">`
    /// region's plaintext into the temp file. `None` preserves M2b
    /// behavior (whole-file reveal). Skip-serialized when `None` so
    /// existing M2b callers and recorded payloads stay bit-identical.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultRevealReply {
    /// Absolute path of the temp file holding the plaintext (mode 0600,
    /// tmpfs-backed in `$XDG_RUNTIME_DIR`).
    pub temp_path: String,
    /// Unix seconds at which the next reveal would require a fresh
    /// master-password prompt. Equals the operation's timestamp when
    /// `idle_seconds = 0` (i.e., always re-prompt).
    pub expires_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultSealArgs {
    /// Glob pattern (`globset` syntax — `**`, `*`, `?`, `[…]`,
    /// `{a,b}`). Appended to `.softfig/vault/sealed-paths.toml`.
    pub pattern: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultSealReply {
    /// The device chain's tip after the call. Task 028 folded the seal flow
    /// into a single commit, so this is the `vault_seal` migration commit when
    /// one was minted — and the untouched tip when there was nothing to seal
    /// (`sealed-paths.toml` lives under `.softfig/` and is never in the tree,
    /// so a glob edit alone changes no content and mints no commit).
    pub schema_commit: String,
    /// Hash of the `vault_seal` commit that performed the auto-migration, or
    /// `None` when no tracked file newly matched the added glob (or they were
    /// already sealed, leaving the tree unchanged).
    pub seal_commit: Option<String>,
    /// Tracked files that were just sealed (Layer-B-encrypted) by the
    /// auto-migration pass.
    pub newly_sealed: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultUnsealArgs {
    pub pattern: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultUnsealReply {
    /// The device chain's tip after the call. Unsealing deliberately re-seals
    /// every still-matching file to its identical blob (no bulk-decrypt), and
    /// `sealed-paths.toml` is not in the tree — so this commit is empty by
    /// construction. It is minted anyway (`SameTreePolicy::Record`) when a
    /// pattern was actually `removed`, because it is the only trace the history
    /// keeps of a security downgrade; unsealing a pattern that was not there
    /// records nothing and this is the untouched tip.
    pub schema_commit: String,
    /// Whether the pattern was actually present (false = no-op).
    pub removed: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct VaultListSealedArgs {}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultListSealedReply {
    /// Current contents of `sealed-paths.toml`, in file order.
    pub globs: Vec<String>,
    /// Tracked files in the working tree that match at least one glob.
    pub matching_files: Vec<String>,
}

// ---- M3a: typed garden-write action surface ---------------------------

/// `log_decision({slug, summary?, body}) -> {path, hash}`.
///
/// The daemon stamps the `# decision: <title>` header + `Date:` line and
/// writes the body below — the caller supplies only the slug, an optional
/// title (defaults to the slug), and the body.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LogDecisionArgs {
    /// `[a-z0-9-]+`, length 1–64. Becomes `decision-<slug>.md`.
    pub slug: String,
    /// Title used in the `# decision: <summary>` header line. Defaults to
    /// the slug when omitted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub summary: Option<String>,
    /// Markdown body written below the daemon-stamped header.
    pub body: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LogDecisionReply {
    /// Garden-relative path the daemon wrote.
    pub path: String,
    pub hash: String,
}

/// `log_incident({slug, summary, body, date?}) -> {path, hash}`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LogIncidentArgs {
    /// `[a-z0-9-]+`, length 1–64. Becomes the trailing `-<slug>` of the
    /// `incident-<date>-<slug>.md` filename.
    pub slug: String,
    /// One-line summary stamped into the `# <YYYY-MM-DD> — <summary>`
    /// header.
    pub summary: String,
    /// Markdown body written below the header.
    pub body: String,
    /// `YYYYMMDD` date for the filename. Defaults to today.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub date: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LogIncidentReply {
    pub path: String,
    pub hash: String,
}

// ---- Slice 1 (small-files): numbered notes -----------------------------

/// `add_note({dir, slug, title?, body}) -> {path, hash}`.
///
/// `dir` is the garden-relative path of an accretive folder (its basename
/// must be `notes` or `troubleshooting`). The daemon assigns the next
/// number from the folder's `.seq` high-water mark, writes
/// `dir/NNN-slug.md`, and stamps the `# <title>` header + `> Last
/// reviewed:` line — the caller supplies only the slug, an optional title
/// (defaults to the slug), and the body.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AddNoteArgs {
    /// Garden-relative accretive folder, e.g. `services/waydroid/notes`.
    pub dir: String,
    /// `[a-z0-9-]+`, length 1–64. The terse filename address; immutable.
    pub slug: String,
    /// Human title used in the `# <title>` header. Defaults to the slug.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    /// Markdown body written below the daemon-stamped header.
    pub body: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AddNoteReply {
    /// Garden-relative path the daemon wrote (`dir/NNN-slug.md`).
    pub path: String,
    pub hash: String,
}

/// `revise_note({dir, id, body}) -> {path, hash}`. Replace the body of
/// `dir/NNN-*.md` (the note numbered `id`), re-stamping the reviewed date.
/// The header (title), slug, and number are left untouched.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReviseNoteArgs {
    pub dir: String,
    /// The note's creation-order number (the `NNN` in its filename).
    pub id: u32,
    pub body: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReviseNoteReply {
    pub path: String,
    pub hash: String,
}

// ---- task 020: code-review records --------------------------------------

/// `add_code_review({dir, slug, title?, body}) -> {path, hash}`.
///
/// The code-review sibling of `add_note`: `dir` is the garden-relative path
/// of an accretive folder whose basename must be `code-reviews` (primary
/// home `projects/<project>/code-reviews/`). The daemon assigns the next
/// number from the folder's `.seq` high-water mark, writes `dir/NNN-slug.md`,
/// and stamps the `# <title>` header + `> Last reviewed:` line. The body is
/// the caller's review markdown (see the review template in the garden's
/// code-review-records decision file); the daemon never parses it.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AddCodeReviewArgs {
    /// Garden-relative `code-reviews/` folder, e.g.
    /// `projects/software-config_garden/code-reviews`.
    pub dir: String,
    /// `[a-z0-9-]+`, length 1–64. The terse filename address; immutable.
    pub slug: String,
    /// Human title used in the `# <title>` header. Defaults to the slug.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    /// Markdown review body written below the daemon-stamped header.
    pub body: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AddCodeReviewReply {
    /// Garden-relative path the daemon wrote (`dir/NNN-slug.md`).
    pub path: String,
    pub hash: String,
}

// ---- command-doc genre: add_command / update_command -------------------

/// `add_command({dir, slug, title?, body}) -> {path, hash}`.
///
/// The command-doc genre: `dir` is the garden-relative path of an accretive
/// folder whose basename must be `commands` (primary home `os/commands/`).
/// The daemon assigns the next number from the folder's `.seq` high-water
/// mark, writes `dir/NNN-slug.md`, and stamps the `# <title>` header + `> Last
/// reviewed:` line — the caller supplies only the slug, an optional title
/// (defaults to the slug), and the body (a short, copy-pasteable how-to).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AddCommandArgs {
    /// Garden-relative `commands/` folder, e.g. `os/commands`.
    pub dir: String,
    /// `[a-z0-9-]+`, length 1–64. The terse filename address; immutable.
    pub slug: String,
    /// Human title used in the `# <title>` header. Defaults to the slug.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    /// Markdown body written below the daemon-stamped header.
    pub body: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AddCommandReply {
    /// Garden-relative path the daemon wrote (`dir/NNN-slug.md`).
    pub path: String,
    pub hash: String,
}

/// `update_command({dir, id, body}) -> {path, hash}`. The command-doc sibling
/// of `revise_note`: replace the body of `dir/NNN-*.md` (the command doc
/// numbered `id`), re-stamping the reviewed date. Title, slug, and number are
/// immutable; commit `command_updated`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateCommandArgs {
    pub dir: String,
    /// The command doc's creation-order number (the `NNN` in its filename).
    pub id: u32,
    pub body: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateCommandReply {
    pub path: String,
    pub hash: String,
}

// ---- handoff genre: add_handoff / revise_handoff / promote_handoff -----

/// `add_handoff({dir, slug, title?, body}) -> {path, hash}`.
///
/// The handoff genre (`meta/spec-handoff.md`): `dir` is the garden-relative
/// path of an accretive folder whose basename must be `handoffs`. Same
/// machinery as `add_note` — the daemon assigns the next number from the
/// folder's `.seq` high-water mark, writes `dir/NNN-slug.md`, stamps the
/// `# <title>` header + `> Last reviewed:` line (its last-activity stamp),
/// refreshes the parent index and the `[[…]]` backlink graph — and mints
/// `handoff_added`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AddHandoffArgs {
    /// Garden-relative `handoffs/` folder, e.g. `services/waydroid/handoffs`.
    pub dir: String,
    /// `[a-z0-9-]+`, length 1–64. The terse filename address; immutable.
    pub slug: String,
    /// Human title used in the `# <title>` header. Defaults to the slug.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    /// Markdown body written below the daemon-stamped header.
    pub body: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AddHandoffReply {
    /// Garden-relative path the daemon wrote (`dir/NNN-slug.md`).
    pub path: String,
    pub hash: String,
}

/// `revise_handoff({dir, id, body}) -> {path, hash}`. Replace the body of
/// `dir/NNN-*.md` (the handoff numbered `id`), re-stamping the last-activity
/// (`> Last reviewed:`) date. Title, slug, and number are immutable; commit
/// `handoff_revised`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReviseHandoffArgs {
    pub dir: String,
    /// The handoff's creation-order number (the `NNN` in its filename).
    pub id: u32,
    pub body: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReviseHandoffReply {
    pub path: String,
    pub hash: String,
}

/// `promote_handoff({dir, id}) -> {note_path, archived_from, archived_to,
/// hash}`. Convert the still-relevant handoff into a durable `notes/` entry
/// in the same category (the sibling `notes/` folder of its parent concept
/// dir, keeping the slug, taking its number from that folder's `.seq`), then
/// archive the handoff to `journal/archive/<NNN-slug>/<NNN-slug>.md`. One
/// commit, intent `handoff_promoted`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PromoteHandoffArgs {
    /// The handoff's `handoffs/` folder.
    pub dir: String,
    /// The handoff's creation-order number (the `NNN` in its filename).
    pub id: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PromoteHandoffReply {
    /// Garden-relative path of the note the handoff became
    /// (`<category>/notes/NNN-slug.md`).
    pub note_path: String,
    /// Garden-relative path the handoff lived at (`<category>/handoffs/NNN-slug.md`).
    pub archived_from: String,
    /// Garden-relative path the handoff was archived to
    /// (`journal/archive/<NNN-slug>/<NNN-slug>.md`).
    pub archived_to: String,
    pub hash: String,
}

// ---- Slice 2 (small-files): universal section editing ------------------

/// `add_section({path, heading, body}) -> {path, hash}`. Append a brand-new
/// section to the end of `path`. `heading` is the section's heading text
/// (matched case-sensitively, level-agnostically); include leading `#`s to
/// choose the level (defaults to `##`). Errors: heading already present
/// (`PathAlreadyExists`), target whole-file-sealed or containing an inline
/// `<vault>` region (`VaultProtected`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AddSectionArgs {
    /// Garden-relative path of the markdown doc.
    pub path: String,
    /// Heading text. Leading `#`s set the level (`## Foo` → level 2); bare
    /// text defaults to `##`.
    pub heading: String,
    /// Markdown body written below the daemon-stamped heading line.
    pub body: String,
}

/// `edit_section({path, heading, body}) -> {path, hash}`. Replace the body
/// of an existing section, keeping its heading line. `heading` matches by
/// text (level-agnostic); the match must be unique. Errors: no such heading
/// (`NotFound`), ambiguous heading (`BadArgs`), vault target
/// (`VaultProtected`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EditSectionArgs {
    pub path: String,
    pub heading: String,
    pub body: String,
    /// Phase 3 CAS (optional): the addressed section's content version the
    /// caller read. When set, the daemon applies only if that section is still
    /// unchanged; else it returns `Conflict`. Editing a *different* section of
    /// the same file never conflicts (versions are per-section). Omit for
    /// unconditional last-writer-wins.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_version: Option<String>,
    /// Phase 3 thrash detection (optional): the per-agent editor identity, fed
    /// to the daemon's ping-pong detector (spec §4d). Absent → a generic
    /// `"anon"`, so a single-editor loop never self-trips; the concurrent fleet
    /// (phase 6) passes real per-agent slugs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub editor: Option<String>,
}

/// `append_to_section({path, heading, text}) -> {path, hash}`. Add `text`
/// after the last content line of an existing section (before the next
/// heading) — the "add a row/bullet" op. Same matching + error contract as
/// `edit_section`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppendToSectionArgs {
    pub path: String,
    pub heading: String,
    /// The new content to append (one or more lines, e.g. a list row).
    pub text: String,
    /// Phase 3 CAS (optional): the addressed section's content version the
    /// caller read; see [`EditSectionArgs::expected_version`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_version: Option<String>,
    /// Phase 3 thrash detection (optional): the per-agent editor identity; see
    /// [`EditSectionArgs::editor`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub editor: Option<String>,
}

/// `set_reviewed({path}) -> {path, hash}`. Rewrite the doc's `Last
/// reviewed:` line (optionally `> `-quoted) to today's date. Errors: no
/// such line (`NotFound`), vault target (`VaultProtected`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SetReviewedArgs {
    pub path: String,
}

/// Shared reply for the Slice 2 doc-editing verbs (`add_section`,
/// `edit_section`, `append_to_section`, `set_reviewed`): the daemon owns
/// every mechanical field, so the caller only learns where it landed.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DocEditReply {
    /// Garden-relative path the daemon rewrote.
    pub path: String,
    pub hash: String,
    /// Phase 3 CAS: the content version of the affected target *after* the
    /// edit. For the section verbs it's the addressed section's new version
    /// (feed it back as the next `expected_version`); for `set_reviewed` it's
    /// the whole-file version. `#[serde(default)]` keeps older clients
    /// wire-compatible.
    #[serde(default)]
    pub version: String,
    /// Managed `<!-- softfig:… -->` regions (by tag) the daemon re-derived
    /// under this write, so the bytes on disk differ from what the caller
    /// wrote in exactly these regions. `version` already hashes the on-disk
    /// bytes; a caller holding its own copy of the file re-reads before its
    /// next whole-file edit. Empty (and omitted on the wire) in the common
    /// case.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rederived: Vec<String>,
}

/// `archive({src, archive_name?}) -> {from, to, hash}`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArchiveArgs {
    /// Garden-relative path of the file or directory to archive.
    pub src: String,
    /// Single path component naming the archive bucket under
    /// `journal/archive/<archive_name>/`. Defaults to the basename of
    /// `src`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub archive_name: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArchiveReply {
    /// Source path (garden-relative) that was moved.
    pub from: String,
    /// Destination path (garden-relative) it now lives at.
    pub to: String,
    pub hash: String,
}

/// `add_project({name, repo_path?, summary?}) -> {path, hash, files}`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AddProjectArgs {
    /// `[a-z0-9]([a-z0-9-]*[a-z0-9])?`, length 1–64. Becomes
    /// `projects/<name>/`.
    pub name: String,
    /// Absolute path of the real code repo, inlined into the `CLAUDE.md`
    /// stub when present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repo_path: Option<String>,
    /// One-line description stamped into the stubs when present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub summary: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AddProjectReply {
    /// The created `projects/<name>/` directory (garden-relative).
    pub path: String,
    pub hash: String,
    /// The four reserved-name stub files written, garden-relative.
    pub files: Vec<String>,
}

/// `refresh_snapshot({path, content}) -> {path, hash}`. Path must lie
/// under `snapshots/` and its parent dir must already exist.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RefreshSnapshotArgs {
    pub path: String,
    pub content: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RefreshSnapshotReply {
    pub path: String,
    pub hash: String,
}

// ---- M3b: read-only browse surface ------------------------------------

/// `list_tree({path?}) -> {entries}`. Lists the immediate children of a
/// garden-relative directory in the committed tip tree. `path` omitted (or
/// empty) means the garden root.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ListTreeArgs {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ListTreeReply {
    pub entries: Vec<TreeEntry>,
}

/// One child of a directory listing. `path` is the full garden-relative
/// path of the entry (e.g. `journal/decisions`), suitable for feeding back
/// into `list_tree`/`read_file`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TreeEntry {
    pub name: String,
    pub path: String,
    pub is_dir: bool,
}

/// `read_file({path}) -> {path, content, sealed, version, sections, region_ids}`.
/// Returns the file's daemon-redacted content from the committed tip tree.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReadFileArgs {
    pub path: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReadFileReply {
    pub path: String,
    /// Daemon-redacted UTF-8 content: whole-file-sealed paths surface as
    /// `[sealed:<path>]`, inline `<vault id="…">` regions as `[encrypted]`.
    /// Never raw ciphertext or sealed plaintext. Non-UTF-8 content is
    /// replaced by a short placeholder; very large files are truncated.
    pub content: String,
    /// True when the whole file is sealed (Layer B).
    pub sealed: bool,
    /// Phase 3 CAS: whole-file content version of the (redacted) content —
    /// pass to `replace_file`'s `expected_version`. `#[serde(default)]` keeps
    /// older clients/daemons wire-compatible.
    #[serde(default)]
    pub version: String,
    /// Phase 3 CAS: per-section content versions for every addressable ATX
    /// heading, in document order. Pick the one for the heading you intend to
    /// edit and pass it as the section verb's `expected_version`. Empty for
    /// sealed / non-markdown / sectionless content.
    #[serde(default)]
    pub sections: Vec<SectionVersion>,
    /// M2c (020 slice 003): the ids of the file's inline `<vault id="…">`
    /// *sealed* regions — those projected as `[encrypted]` and revealable via
    /// `vault_reveal --id`. Computed daemon-side with the authoritative region
    /// grammar (`layer_b/regions.rs`), in document order; a frontend consumes
    /// these directly instead of re-parsing the projected content (which can't
    /// tell a real region from an inline-code `<vault>` mention). Empty for
    /// sealed / non-region / malformed content. `#[serde(default)]` keeps older
    /// clients/daemons wire-compatible.
    #[serde(default)]
    pub region_ids: Vec<String>,
}

/// One addressable section's CAS handle: its heading text + current content
/// version. Surfaced by `read_file` so a caller can guard a section edit.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SectionVersion {
    /// The heading text (no leading `#`s), as `edit_section`/`append_to_section`
    /// address it.
    pub heading: String,
    /// The section's content version (heading line + body).
    pub version: String,
}

/// `read_versions({path}) -> {path, version, sections, sealed}` (mcp-surgical-
/// writes slice 001). The CAS-seeding read: a file's current version tokens,
/// without its content — how a caller learns the FIRST version in a session
/// (before any edit has handed one back), so the write verbs' `expected_version`
/// guards are usable from step one rather than only once a chain is started.
/// Versions are computed over the daemon-redacted content the write verbs would
/// check against. Read-only; no commit, no intent, no thrash registration.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReadVersionsArgs {
    /// Garden-relative path to the file whose versions to project.
    pub path: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReadVersionsReply {
    /// The projected garden-relative path.
    pub path: String,
    /// Whole-file content version of the (redacted) content — pass to
    /// `replace_file`'s `expected_version`.
    pub version: String,
    /// Per-section content versions for every addressable ATX heading, in
    /// document order. Empty for sealed / non-markdown / sectionless content.
    pub sections: Vec<SectionVersion>,
    /// True when the whole file is sealed (Layer B) — write verbs will refuse
    /// it, and `version` is the version of the `[sealed:<path>]` placeholder.
    pub sealed: bool,
}

/// `patch_file({path, old, new, expected_version?, anchor?, editor?}) ->
/// {path, hash, version}` (mcp-surgical-writes slice 002). Surgical old→new
/// exact string replacement — the keystone of the middle write band between
/// whole-file `replace_file` and the section verbs.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PatchFileArgs {
    /// Garden-relative path of the file to patch.
    pub path: String,
    /// The exact text to replace (may be multi-line). Must occur exactly once
    /// within the search window (the whole file, or the `anchor`'s line
    /// range); zero → `TextNotFound`, several → `TextAmbiguous`.
    pub old: String,
    /// The replacement text. May be empty — that's the sanctioned
    /// "delete this text" path (`remove_section`/`unlink` own whole-section /
    /// whole-file deletion).
    pub new: String,
    /// Phase 3 CAS (optional): the whole-file content version the caller
    /// based this patch on (from `read_versions` / a prior reply). When set,
    /// the daemon applies only if the file still carries it, else `Conflict`.
    /// Whole-file (not section-level) because a patch may span any byte range.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_version: Option<String>,
    /// Optional disambiguator: a string that must occur exactly once in the
    /// file; its line range becomes the search window for `old`. Zero matches
    /// → `TextNotFound`, several → `TextAmbiguous` — an agent's retry
    /// strategy differs (pick a better needle vs. add/narrow the anchor).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub anchor: Option<String>,
    /// Phase 3 thrash detection (optional): the per-agent editor identity,
    /// fed to the daemon's ping-pong detector (spec §4d). Absent → `"anon"`,
    /// so a single-editor loop never self-trips.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub editor: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PatchFileReply {
    /// Garden-relative path the daemon patched.
    pub path: String,
    pub hash: String,
    /// Phase 3 CAS: the whole-file content version of the bytes on disk after
    /// the patch and the daemon's region upkeep — feed it back as the next
    /// `expected_version` to chain patches without re-reading.
    #[serde(default)]
    pub version: String,
    /// Managed `<!-- softfig:… -->` regions (by tag) the daemon re-derived
    /// under this write, so the bytes on disk differ from what the caller
    /// wrote in exactly these regions. `version` already hashes the on-disk
    /// bytes; a caller holding its own copy of the file re-reads before its
    /// next whole-file edit. Empty (and omitted on the wire) in the common
    /// case.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rederived: Vec<String>,
}

/// `remove_section({path, heading, expected_version?, editor?}) ->
/// {path, hash, version}` (mcp-surgical-writes slice 003). Heading-addressed
/// section deletion — the delete counterpart to `add_section`/`edit_section`.
/// The caller emits no content: the daemon owns the deletion window (the
/// heading line + its body, through the line before the next same-or-higher
/// heading — subsections included). Reply reuses [`DocEditReply`]; its
/// `version` is the new **whole-file** version (the section no longer exists,
/// so there is no post-delete section version to chain).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RemoveSectionArgs {
    /// Garden-relative path of the file to delete a section from.
    pub path: String,
    /// The heading to delete, addressed like `edit_section` (`'#'` prefix
    /// optional, case-sensitive, level-agnostic). Must match exactly one
    /// heading; ambiguous → `BadArgs`, absent → `NotFound`.
    pub heading: String,
    /// Phase 3 CAS (optional): the **section-level** content version the
    /// caller read for this heading (from `read_versions` / a prior
    /// `edit_section` reply). When set, the daemon deletes only if the
    /// section still carries it, else `Conflict` — the guard proves you're
    /// deleting what you read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_version: Option<String>,
    /// Phase 3 thrash detection (optional): the per-agent editor identity,
    /// fed to the daemon's ping-pong detector (spec §4d). Absent → `"anon"`,
    /// so a single-editor loop never self-trips.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub editor: Option<String>,
}

/// `unlink({path, expected_version?, editor?}) -> {path, hash}`
/// (mcp-surgical-writes slice 004). Deliberate whole-file deletion — the
/// narrow, guarded exception to the garden's "don't delete, archive" rule.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UnlinkArgs {
    /// Garden-relative path of the file to delete. Files only — a directory
    /// target is refused (no recursion; `archive` moves trees).
    pub path: String,
    /// Phase 3 CAS (optional): the whole-file content version the caller
    /// based the deletion on (from `read_versions`). When set, the daemon
    /// deletes only if the file still carries it, else `Conflict` — the
    /// guard proves you're deleting what you read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_version: Option<String>,
    /// Phase 3 thrash detection (optional): the per-agent editor identity,
    /// fed to the daemon's ping-pong detector (spec §4d). Absent → `"anon"`,
    /// so a single-editor loop never self-trips.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub editor: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UnlinkReply {
    /// Garden-relative path the daemon deleted.
    pub path: String,
    pub hash: String,
}

/// One sub-op of a [`BatchArgs`] — the whitelisted verb name plus that verb's
/// own typed args shape. The daemon parses `args` against the named verb's
/// `*Args` struct during the validation pass, so a malformed sub-op aborts the
/// whole batch before anything is staged.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BatchOp {
    /// One of the batch whitelist: `patch_file`, `edit_section`,
    /// `append_to_section`, `add_section`, `remove_section`, `set_reviewed`,
    /// `add_note`, `revise_note`. Anything else (incl. `batch` itself, `unlink`,
    /// and every growlight/archive/log verb) is refused for the whole batch.
    pub op: String,
    /// That verb's arguments (its typed `*Args` JSON shape).
    pub args: Value,
}

/// `batch({ops, editor?}) -> {hash, ops, paths}` (mcp-surgical-writes slice
/// 005). The atomic multi-op commit: several file-mutation sub-ops compose one
/// logical change into ONE commit — no intermediate history entries, and a
/// failure anywhere leaves the garden untouched.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BatchArgs {
    /// The ordered sub-ops, applied sequentially against one working state (op
    /// N sees op N−1's result — two ops on the same file compose). Non-empty.
    /// Each sub-op may carry its own `expected_version` (whole-file or
    /// section, per that verb's contract); a `batch`-level guard is redundant.
    pub ops: Vec<BatchOp>,
    /// Phase 3 thrash detection (optional): the per-agent editor identity,
    /// propagated to every sub-op's contention-detector touch. Absent →
    /// `"anon"`, so a single-editor loop never self-trips.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub editor: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BatchReply {
    /// The single commit hash the whole batch landed in.
    pub hash: String,
    /// How many sub-ops were applied.
    pub ops: usize,
    /// The mutated garden-relative paths, deduped in first-touch order (a
    /// multi-op change to one file lists it once).
    pub paths: Vec<String>,
}

/// `growlight_queue() -> {rows}` (020 slice 002, finding #5). The default
/// backlog queue parsed daemon-side with the authoritative table parser that
/// owns the `\|` cell escape, so a frontend renders structured rows and never
/// re-splits the managed `<!-- softfig:queue -->` table itself.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GrowlightQueueReply {
    pub rows: Vec<GrowlightQueueRow>,
}

/// One backlog item's authoritative queue state, as served over the wire: its
/// id, title, and status. A title carrying a literal `|` round-trips intact
/// (the daemon un-escapes the `\|` cell escape); the frontend never
/// string-parses the table, so the active item is always found.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GrowlightQueueRow {
    pub id: String,
    pub title: String,
    pub status: String,
}

// ---- Phase 3 (garden CAS §4d): file provenance ------------------------

/// `file_provenance({path, limit?}) -> {path, edits}`. Who/when last edited a
/// garden path, plus its recent edit history — the §4d awareness query. Pure
/// read over committed commit data (no mount I/O): the daemon walks the commit
/// chain and reports each commit whose tree changed `path`'s blob.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileProvenanceArgs {
    /// Garden-relative path to trace.
    pub path: String,
    /// Cap on how many recent edits to return (most-recent first). 0 / omitted
    /// uses the daemon default.
    #[serde(default)]
    pub limit: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileProvenanceReply {
    /// The traced garden-relative path.
    pub path: String,
    /// Edits that changed this path's content, most recent first. Empty when
    /// the path has never been committed. `edits[0]` is the last editor.
    pub edits: Vec<ProvenanceEntry>,
}

/// One commit that changed the traced path's blob.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProvenanceEntry {
    /// The commit hash (hex).
    pub hash: String,
    /// The committing device's id (the "who").
    pub author_device: String,
    /// Unix seconds of the commit (the "when").
    pub timestamp: i64,
    /// The commit intent (the "what kind", e.g. `section_edited`, `memory_edit`).
    pub intent: String,
}

// ---- M5a-4: network pairing (transport + trust ring) ------------------

/// `pair_begin({fingerprint, endpoint?}) -> {pairing_id, sas, fingerprint,
/// name}`. The daemon connects to the peer (LAN-direct TCP), runs the Noise
/// `XX` pairing handshake, verifies the peer's attestation, derives the SAS,
/// and parks the live session keyed by `pairing_id`. The caller shows the SAS
/// to the user, who confirms it matches the peer device, then calls
/// `pair_confirm`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PairBeginArgs {
    /// The target device's Ed25519 identity fingerprint (lowercase hex), full
    /// or a unique prefix. Used to resolve the endpoint from mDNS discovery and
    /// to verify the peer that answers is the intended one.
    pub fingerprint: String,
    /// Explicit `host:port` to dial, overriding mDNS discovery. Required while
    /// the peer is not yet discoverable (e.g. headless / no multicast).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoint: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PairBeginReply {
    /// Opaque handle for the parked pairing; pass to `pair_confirm`.
    pub pairing_id: String,
    /// The SAS short code, grouped `"XXX XXX"`, to compare with the peer.
    pub sas: String,
    /// The peer's actual device-id fingerprint (lowercase hex), as
    /// authenticated by the handshake.
    pub fingerprint: String,
    /// The peer's advertised device name.
    pub name: String,
}

/// `pair_confirm({pairing_id}) -> {fingerprint, name}`. The user confirmed the
/// SAS matched; persist the parked peer into the ring.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PairConfirmArgs {
    pub pairing_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PairConfirmReply {
    pub fingerprint: String,
    pub name: String,
}

/// `pair_list({}) -> {peers, pending}`. Read-only listing of the network trust
/// ring plus any pairings awaiting SAS confirmation.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct PairListArgs {}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PairListReply {
    pub peers: Vec<PairPeer>,
    /// Pairings whose handshake completed but whose SAS the user has not yet
    /// confirmed (initiator-side from `pair_begin`, or responder-side parked by
    /// the inbound listener). Confirm with `pair_confirm`.
    #[serde(default)]
    pub pending: Vec<PendingPairing>,
}

/// One parked pairing awaiting confirmation, as surfaced to `softfig peers`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PendingPairing {
    pub pairing_id: String,
    /// SAS short code, grouped `"XXX XXX"`, to compare with the peer.
    pub sas: String,
    pub fingerprint: String,
    pub name: String,
}

/// One ring member, as surfaced to `softfig peers`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PairPeer {
    /// Device-id fingerprint (lowercase hex of the Ed25519 identity).
    pub fingerprint: String,
    pub name: String,
    /// X25519 transport public key (lowercase hex).
    pub transport_pubkey: String,
    /// Reachable `host:port` endpoints discovered for this peer (may be empty).
    pub endpoints: Vec<String>,
    /// When pairing happened, Unix seconds.
    pub paired_at: i64,
}

/// `pair_remove({fingerprint}) -> {removed, fingerprint}`. Unpair by device-id
/// fingerprint (full or unique prefix).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PairRemoveArgs {
    pub fingerprint: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PairRemoveReply {
    pub removed: bool,
    /// The full fingerprint that was matched and removed.
    pub fingerprint: String,
}

// ---- Pairing-UX Slice A: LAN pick-list --------------------------------

/// `discover_list({}) -> {devices}`. Read-only snapshot of the daemon's mDNS
/// discovery cache, filtered to devices **not yet in the ring** (and not this
/// device). The pick-list that lets a user pair by name instead of typing a
/// fingerprint. Empty when networking is off or nothing has been discovered.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct DiscoverListArgs {}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiscoverListReply {
    pub devices: Vec<DiscoveredDevice>,
}

/// One nearby, unpaired device seen over mDNS. `name`/`endpoint` are
/// convenience hints from the broadcast — pairing still authenticates via the
/// Noise handshake + SAS, so neither is security-load-bearing; they only
/// *address* the peer for `pair_begin`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DiscoveredDevice {
    /// The peer's advertised friendly name (TXT `nm`), if it published one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// The peer's device-id fingerprint (lowercase hex of its Ed25519
    /// identity) — what `pair_begin` resolves and authenticates against.
    pub fingerprint: String,
    /// A reachable `host:port` to dial, if discovery resolved one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoint: Option<String>,
    /// Seconds since this device was last seen on the LAN (0 = just now).
    pub last_seen_secs: u64,
}

// ---- remote runner (delegated identity, spec §3.1) ---------------------
//
// The runner certificate's *wire* form. This duplicates the hex-string serde
// shape of `softfig-net::runner_cert::RunnerCert` (softfig-ipc deliberately
// does not depend on softfig-net — it would drag in snow/prost/mdns-sd for a
// six-field struct). The two must stay byte-compatible: a `RunnerCertWire`
// serializes to the same TOML/JSON a `RunnerCert` does, so the CLI can store
// it verbatim as `cert.toml`. Field names are the serde contract.

/// One delegated runner certificate in hex-string wire form. `device_id`,
/// `runner_transport_pubkey`, `runner_attest_pubkey` are 32-byte keys as
/// lowercase hex; `serial` is the 16-byte serial as lowercase hex.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunnerCertWire {
    pub device_id: String,
    pub runner_transport_pubkey: String,
    pub runner_attest_pubkey: String,
    pub serial: String,
    pub issued_at: i64,
    pub expires_at: i64,
}

/// `runner_sign_cert({runner_transport_pubkey, runner_attest_pubkey,
/// issued_at, expires_at}) -> {cert, signature}`. keeperd generates a fresh
/// 128-bit serial, fills in `device_id` from its own identity, and signs the
/// certificate's canonical bytes. The caller supplies the runner's two public
/// keys and the validity window; the identity secret stays in the vault.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RunnerSignCertArgs {
    /// The runner's X25519 transport static (lowercase hex, 64 chars).
    pub runner_transport_pubkey: String,
    /// The runner's Ed25519 attest pubkey (lowercase hex, 64 chars).
    pub runner_attest_pubkey: String,
    /// Issue time, Unix seconds.
    pub issued_at: i64,
    /// Expiry time, Unix seconds (exclusive).
    pub expires_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RunnerSignCertReply {
    /// The complete certificate (with `device_id` + generated `serial`), ready
    /// to store verbatim as `cert.toml`.
    pub cert: RunnerCertWire,
    /// The device identity's signature over the canonical bytes (hex, 128 chars).
    pub signature: String,
}

/// `runner_sign_revoke({serial}) -> {device_id, signature}`. The device
/// identity signs a revocation record over the serial (domain
/// `softfig/runner/revocation/v1`); the caller holds it locally until slice
/// 003's `RunnerCertRevoke` wire frame distributes it.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RunnerSignRevokeArgs {
    /// The 16-byte certificate serial to revoke (lowercase hex, 32 chars).
    pub serial: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RunnerSignRevokeReply {
    /// This device's identity key (lowercase hex).
    pub device_id: String,
    /// The identity key's signature over the revocation message (hex, 128 chars).
    pub signature: String,
}

/// One named env binding in a signed offer (`JobOffer.env`). `softfig-ipc`
/// cannot depend on softfig-net's protobuf, so this mirrors the two-string
/// `EnvEntry` shape for the `runner_sign_offer` args.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunnerOfferEnv {
    pub name: String,
    pub value: String,
}

/// `runner_sign_offer({job_id, repo_key, source_id, snapshot_commit, profile,
/// cmd, env, toolchain, network, cache, artifacts, requested_at, runner_serial})
/// -> {device_id, signature}`. keeperd rebuilds the offer, derives its canonical
/// signing bytes (`offer_signing_bytes`), and signs them with the device
/// identity key — the secret never leaves the vault. Byte fields are lowercase
/// hex (`job_id` 32 chars, `repo_key` 64, `source_id` a format tag + root,
/// `snapshot_commit` 40 or 64).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunnerSignOfferArgs {
    /// Random 128-bit job id (lowercase hex).
    pub job_id: String,
    /// BLAKE3 repo key (lowercase hex).
    pub repo_key: String,
    /// Typed source id (format tag + root, lowercase hex).
    pub source_id: String,
    /// Snapshot commit id (lowercase hex).
    pub snapshot_commit: String,
    pub profile: String,
    pub cmd: Vec<String>,
    #[serde(default)]
    pub env: Vec<RunnerOfferEnv>,
    pub toolchain: String,
    pub network: String,
    pub cache: String,
    /// Fetch kind: "cargo" | "none" (spec §7.2).
    #[serde(default)]
    pub fetch: String,
    /// Requested per-job time cap ("45m"); empty = no request (spec §6 step 1).
    #[serde(default)]
    pub time_max: String,
    #[serde(default)]
    pub artifacts: Vec<String>,
    /// Unix seconds.
    pub requested_at: i64,
    /// Serial of the runner certificate the offer is addressed to (lowercase
    /// hex, 32 chars). Signed, so the offer cannot be replayed to another runner.
    pub runner_serial: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunnerSignOfferReply {
    /// This device's identity key (lowercase hex).
    pub device_id: String,
    /// The identity key's signature over the offer bytes (hex, 128 chars).
    pub signature: String,
}

/// `runner_local_device({}) -> {device_id, device_name, transport_secret,
/// static_attestation}`. The requester's own transport material for the
/// one-connection-per-job Noise session to a runner (spec §3.3). The X25519
/// transport static is handed to the owner-run CLI process (the same trust
/// boundary as the owner, who can unlock the vault directly); the Ed25519
/// identity signing secret stays in keeperd.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunnerLocalDeviceReply {
    /// This device's Ed25519 identity key (lowercase hex).
    pub device_id: String,
    /// Human-readable device name.
    pub device_name: String,
    /// The X25519 transport secret (lowercase hex, 64 chars).
    pub transport_secret: String,
    /// The self-attestation signature over the transport static (hex, 128 chars).
    pub static_attestation: String,
}

/// `runner_job_record({...}) -> {}`. Record (or update) one job row in
/// keeperd's bounded in-memory job table (spec §6, §8). The CLI records a
/// completed job after the remote run returns. Byte fields are lowercase hex;
/// the log ring bytes are base64.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RunnerJobRecordArgs {
    /// Random 128-bit job id (lowercase hex).
    pub job_id: String,
    /// This (requester) device's human-readable name.
    #[serde(default)]
    pub requester_device: String,
    /// BLAKE3 repo key (lowercase hex).
    #[serde(default)]
    pub repo_key: String,
    /// Typed source id (format tag + root, lowercase hex).
    #[serde(default)]
    pub source_id: String,
    /// Snapshot commit id (lowercase hex).
    #[serde(default)]
    pub snapshot_commit: String,
    #[serde(default)]
    pub profile: String,
    #[serde(default)]
    pub cmd: Vec<String>,
    /// The env *names* only (values never leave the runner — spec §6 row).
    #[serde(default)]
    pub env_names: Vec<String>,
    #[serde(default)]
    pub toolchain: String,
    #[serde(default)]
    pub cache: String,
    /// Where the job ran: `remote` | `local`.
    #[serde(default, rename = "where")]
    pub where_: String,
    /// Unix seconds the run began.
    pub started_at: i64,
    /// The job's own exit code (present once the job finished).
    #[serde(default)]
    pub exit: Option<i32>,
    /// The canonical `JobAttestation::hash()` (lowercase hex) — the same digest
    /// the runner journals; `None` for local runs.
    #[serde(default)]
    pub attestation_hash: Option<String>,
    /// The signed attestation (`SignedAttestation` JSON) the runner returned and
    /// the requester verified; `None` for local runs. `show --attestation`
    /// prints it.
    #[serde(default)]
    pub attestation: Option<String>,
    /// Unix seconds the run finished.
    #[serde(default)]
    pub finished_at: Option<i64>,
    /// The job's log ring bytes (base64), appended to the per-job ring.
    #[serde(default)]
    pub log_base64: String,
    /// The runner's dial endpoint (`host:port`), stored so `attach`/`cancel`
    /// can re-dial without re-resolving (spec §6).
    #[serde(default)]
    pub endpoint: String,
    /// The runner owner's identity (device id, lowercase hex), for re-verifying
    /// the certificate on `attach`/`cancel`.
    #[serde(default)]
    pub runner_identity: String,
    /// `cancel` marks the row `cancelled` (a terminal state).
    #[serde(default)]
    pub cancelled: bool,
    /// The attempt never started on the runner: drop its `running` row (a row
    /// that already holds an outcome is kept, and none is ever inserted).
    #[serde(default)]
    pub discard: bool,
}

/// One job's summary row, for `runner_job_ls`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RunnerJobSummary {
    pub job_id: String,
    pub started_at: i64,
    pub finished_at: Option<i64>,
    pub exit: Option<i32>,
    /// `remote` | `local`.
    #[serde(rename = "where")]
    pub where_: String,
    pub profile: String,
    pub cmd: Vec<String>,
    /// `running` until finished, then `done`/`failed`/`cancelled`/`lost`.
    pub state: String,
}

/// `runner_job_ls({}) -> {jobs}`. Newest first.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RunnerJobLsReply {
    #[serde(default)]
    pub jobs: Vec<RunnerJobSummary>,
}

/// `runner_job_show({job_id}) -> {…}`. The full row for one job.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RunnerJobShowReply {
    pub job_id: String,
    pub requester_device: String,
    pub repo_key: String,
    pub source_id: String,
    pub snapshot_commit: String,
    pub profile: String,
    pub cmd: Vec<String>,
    pub env_names: Vec<String>,
    pub toolchain: String,
    pub cache: String,
    pub started_at: i64,
    pub finished_at: Option<i64>,
    pub exit: Option<i32>,
    pub attestation_hash: Option<String>,
    /// The verified signed attestation (JSON), when the run had one.
    #[serde(default)]
    pub attestation: Option<String>,
    #[serde(rename = "where")]
    pub where_: String,
    pub state: String,
    /// The runner's dial endpoint (`host:port`), stored at start for
    /// `attach`/`cancel` re-dial.
    #[serde(default)]
    pub endpoint: String,
    /// The runner owner's identity (device id, lowercase hex), for re-verifying
    /// the certificate on `attach`/`cancel`.
    #[serde(default)]
    pub runner_identity: String,
    /// The log ring's current byte count (the bytes themselves come via
    /// `runner_job_log`).
    pub log_bytes: usize,
}

/// `runner_job_log({job_id}) -> {job_id, log_base64}`. The raw ring bytes; the
/// caller strips terminal control sequences before rendering (spec §6 Logs).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RunnerJobLogReply {
    pub job_id: String,
    pub log_base64: String,
}

// ---- M5b: replication (zero-knowledge device-chain backup) ------------

/// `replica_grant({fingerprint}) -> {fingerprint, granted}`. Add a ring member
/// (by device-id fingerprint, full or unique prefix) to the owner's `push_to`
/// allow-list, authorizing it to host this device's chain backup.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReplicaGrantArgs {
    pub fingerprint: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReplicaGrantReply {
    /// The full fingerprint that was matched and granted.
    pub fingerprint: String,
    /// False when it was already granted (idempotent no-op).
    pub granted: bool,
}

/// `replica_revoke({fingerprint}) -> {fingerprint, revoked}`. Remove a host from
/// `push_to`. Stops future pushes; the host keeps any ciphertext already sent.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReplicaRevokeArgs {
    pub fingerprint: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReplicaRevokeReply {
    pub fingerprint: String,
    /// False when it was not in the allow-list (idempotent no-op).
    pub revoked: bool,
}

/// `replica_status({}) -> {host, push_to, hosted}`. Backup-health metadata only.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ReplicaStatusArgs {}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReplicaStatusReply {
    /// Whether this device hosts backups (`[replica] host`).
    pub host: bool,
    /// The hosts this device pushes its chain to (`push_to`), each with the
    /// push health the daemon has recorded for it (task `058`).
    pub push_to: Vec<PushTarget>,
    /// Per-peer mirror stats for chains this device hosts (empty unless `host`).
    pub hosted: Vec<HostedChain>,
}

/// One granted host this device pushes its chain to, with backup health.
///
/// Health, not just membership: a grant alone says nothing about whether the
/// backup is actually running, and a host that quietly stopped being reachable
/// used to be indistinguishable from one that synced a second ago (task `058`).
/// The staleness judgement is the **daemon's** — the threshold lives beside the
/// reconcile loop that feeds it, so every frontend agrees on what "stale" means.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PushTarget {
    /// The host's device-id fingerprint (lowercase hex).
    pub fingerprint: String,
    /// The host's advertised name, if it is a loaded ring member.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Unix seconds of the last successful push, or null if there has never
    /// been one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_ok: Option<i64>,
    /// Seconds since `last_ok` — null when it has never succeeded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_ok_age_secs: Option<u64>,
    /// True when no successful push is on record, or the last one is older than
    /// the daemon's staleness threshold.
    #[serde(default)]
    pub stale: bool,
    /// Current reachability class: `ok` | `no-route` | `unpaired` | `error`.
    /// `no-route`/`unpaired` mean we never dialed (fix discovery, the endpoint,
    /// or the pairing); `error` means a route existed and the push failed (fix
    /// transport or auth). Empty when the daemon has not yet observed the host.
    #[serde(default)]
    pub state: String,
    /// Unix seconds at which `state` began.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state_since: Option<i64>,
    /// For `error`, the last failure text.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// One peer chain this device mirrors, as surfaced to `softfig replica status`.
/// Metadata only — the mirror is opaque ciphertext this device cannot read.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostedChain {
    /// The owner's device-id fingerprint (lowercase hex of its Ed25519 identity).
    pub fingerprint: String,
    /// The owner's advertised name, if known from the ring.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// The mirror's current tip commit hash (hex), or null if nothing synced.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tip: Option<String>,
    /// Chain height (commit count) at the mirror's tip.
    pub height: u64,
    /// Number of ciphertext objects stored in the mirror.
    pub objects: u64,
    /// Total bytes of stored ciphertext objects.
    pub bytes: u64,
    /// Unix seconds of the last successful sync, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_sync: Option<i64>,
    /// Seconds since `last_sync` — null when nothing has ever synced.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_sync_age_secs: Option<u64>,
    /// True when nothing has ever synced, or the last sync is older than the
    /// daemon's staleness threshold — a mirror nobody has updated in weeks
    /// should say so rather than print a timestamp the reader must age by hand.
    #[serde(default)]
    pub stale: bool,
}

// ---- M5e slice 004: coordination-status read ------------------------------

/// `coordination_status({}) -> {local_device_id, local_state, peers, turns}`.
/// A read-only snapshot of the daemon's live write-turn + device-state
/// coordination surface (the TUI Coordination tab renders it). Device ids are
/// lowercase hex; frontends resolve them to names via the peer ring.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct CoordinationStatusArgs {}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct CoordinationStatusReply {
    /// This device's own id (hex of its Ed25519 identity pubkey).
    pub local_device_id: String,
    /// This device's coordination state: `offline` / `online-idle` / `online-active`.
    pub local_state: String,
    /// Each peer's most-recently-announced coordination state, sorted by device id.
    pub peers: Vec<PeerCoordRow>,
    /// The current write-turn holder per shared chain, sorted by chain ref name.
    pub turns: Vec<TurnCoordRow>,
}

/// One peer's announced coordination state (from `DaemonInner::peer_states`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeerCoordRow {
    /// The peer's device id (lowercase hex).
    pub device_id: String,
    /// The peer's announced state: `offline` / `online-idle` / `online-active`.
    pub state: String,
}

/// The write-turn holder for one shared chain (from `DaemonInner::write_turns`).
/// v1 exposes the holder only; the waiter queue depth is deferred.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TurnCoordRow {
    /// The shared chain's ref name (its `write_turns` map key).
    pub chain: String,
    /// The current turn holder's device id (hex), or null when the turn is free.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub holder_device_id: Option<String>,
}

// ---- M5c slice 003: shared-subtree lifecycle -------------------------------

/// `shared_subtree_add({mount_path, id?}) -> {id, mount_path, ref_name}`. Register
/// a new shared subtree (ring membership); the daemon validates the mount path,
/// assigns an id (derived from `mount_path` when omitted), and creates the chain.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SharedSubtreeAddArgs {
    /// Garden-relative mount prefix to share, `/`-separated (e.g. `projects/journals`).
    pub mount_path: String,
    /// Stable id for the share; when absent the daemon derives one from
    /// `mount_path`'s last component.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SharedSubtreeAddReply {
    /// The id assigned to the new share.
    pub id: String,
    /// The garden-relative mount prefix that was registered.
    pub mount_path: String,
    /// The `refs`-table ref holding the new chain's tip (`chain/<id>`).
    pub ref_name: String,
}

/// `shared_subtree_remove({id}) -> {id, removed}`. Drop a share's membership row.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SharedSubtreeRemoveArgs {
    pub id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SharedSubtreeRemoveReply {
    pub id: String,
    /// False when no member had this id (idempotent no-op).
    pub removed: bool,
}

/// `shared_subtree_enable`/`disable({id}) -> {id, enabled, changed}`. Flip the
/// per-device local toggle only — never the committed membership or `key_id`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SharedSubtreeToggleArgs {
    pub id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SharedSubtreeToggleReply {
    pub id: String,
    /// The resulting per-device state (`true` = enabled on this device).
    pub enabled: bool,
    /// False when the toggle was already in this state (idempotent no-op).
    pub changed: bool,
}

/// `shared_subtree_list({}) -> {subtrees}`. Every member + its per-device state.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct SharedSubtreeListArgs {}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SharedSubtreeListReply {
    pub subtrees: Vec<SharedSubtreeInfo>,
    /// Device-local pending share-offers awaiting `accept` (M5f slice 006).
    /// `#[serde(default)]` so a pre-m5f reply (subtrees only) still decodes.
    #[serde(default)]
    pub offers: Vec<PendingShareOfferInfo>,
    /// Live membership disagreements the daemon has observed for these chains
    /// (task `059`). Empty in the healthy case, so a non-empty vec is itself the
    /// signal. `#[serde(default)]` so a pre-059 reply still decodes.
    #[serde(default)]
    pub divergences: Vec<ChainDivergenceInfo>,
}

/// One shared-subtree member as surfaced to `softfig shared-subtree list`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SharedSubtreeInfo {
    pub id: String,
    /// Where THIS device mounts the share — per-device placement, never sent to
    /// peers ([[decision-shared-subtree-recipient-placement]]).
    pub mount_path: String,
    pub ref_name: String,
    /// Per-device enabled state (`!local.is_disabled(id)`).
    pub enabled: bool,
    /// The collaborative key id — a placeholder (`None`) until m5d.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_id: Option<String>,
    /// The sharer's advisory placement hint (M5f slice 002). Shown alongside
    /// `mount_path` when they differ; `None` = no hint. Advisory only — this
    /// device's actual placement is always `mount_path`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recommended_path: Option<String>,
}

/// One device-local pending share-offer surfaced to `softfig shared-subtree
/// list` + the TUI Shares tab (M5f slice 006). Held only until this device
/// accepts it at a placement of its own choosing; read-only on both surfaces
/// (accept stays a CLI verb in v1).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PendingShareOfferInfo {
    /// The offered share's stable id (what `accept` names).
    pub id: String,
    /// The chain ref (`chain/<id>`) an accepted mount would track.
    pub ref_name: String,
    /// The sharer's advisory placement hint (the accept default); `None` = the
    /// recipient must name a mount path.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recommended_path: Option<String>,
    /// The offering peer's device fingerprint (lowercase hex) — provenance only,
    /// not an authorization input.
    pub offered_by: String,
}

/// One live shared-chain membership disagreement, as surfaced to `softfig
/// shared-subtree list` and the TUI's Shares tab (task `059`).
///
/// The split this reports is the one that cannot heal itself: two ring devices
/// disagree about whether one of them is a member of a chain, so one keeps
/// pushing and the other keeps refusing, forever, because neither side's
/// journal is read by the side able to fix it. The live case ran 12,854
/// identical rejections over 27 days.
///
/// The judgement is the **daemon's** — `terminal`, the reason slug and the age
/// all come from the same module that gates the pushing, so no frontend has to
/// re-derive when a disagreement is waiting on a human.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChainDivergenceInfo {
    /// The chain ref (`chain/<id>`) the two devices disagree about.
    pub chain: String,
    /// The peer on the other side of the disagreement (lowercase hex id).
    pub peer: String,
    /// The peer's advertised name, when it is a loaded ring member.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer_name: Option<String>,
    /// Which side we are on: `inbound` = we are refusing their pushes (the fix
    /// is on their device), `outbound` = they are refusing ours (the fix is
    /// here). Both can hold at once, as two rows.
    pub role: String,
    /// Short phrase for the surface, e.g. `being rejected by`.
    pub verb: String,
    /// The reason slug the wire carried: `unknown-chain` | `not-a-member` |
    /// `not-ready` | `other`.
    pub reason: String,
    /// Unix seconds at which this disagreement began.
    pub since: i64,
    /// Seconds it has held — render with [`human_age_secs`].
    pub age_secs: u64,
    /// Refusals observed since `since`. The flood size, and the reason a
    /// four-figure count reads as "this is not a blip".
    pub count: u64,
    /// True when the reason means "stop and ask a human" rather than "retry":
    /// pushes to this peer for this chain are being suppressed.
    #[serde(default)]
    pub terminal: bool,
}

/// `shared_subtree_accept({id, mount_path?}) -> {id, mount_path, ref_name,
/// already_accepted}`. Accept a device-local pending share-offer at a placement
/// of this device's own choosing (default = the offer's advisory
/// `recommended_path`). Placement is per-device state and never crosses the wire
/// ([[decision-shared-subtree-recipient-placement]]).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SharedSubtreeAcceptArgs {
    /// The offered share's id (as fanned by the sharer).
    pub id: String,
    /// Where THIS device mounts the share; defaults to the offer's
    /// `recommended_path` when omitted. Validated locally, never sent to peers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mount_path: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SharedSubtreeAcceptReply {
    pub id: String,
    /// The garden-relative mount prefix this device chose.
    pub mount_path: String,
    /// The `refs`-table ref holding the adopted chain's tip (`chain/<id>`).
    pub ref_name: String,
    /// True when the id was already a member (idempotent no-op; the offer was
    /// consumed and the existing placement returned).
    pub already_accepted: bool,
}

/// `migrate_into_share({id, from}) -> {id, mount_path, from, files}`. Move the
/// device-chain content at garden path `from` into the already-keyed shared
/// chain `id`, re-encrypting each blob under the share's `S`. Refused on an
/// unkeyed chain (key-before-content) and when `from` overlaps any share.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MigrateIntoShareArgs {
    /// The target share's id (must already exist and be keyed).
    pub id: String,
    /// Garden-relative device path whose content moves into the share.
    pub from: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MigrateIntoShareReply {
    /// The share the content was migrated into.
    pub id: String,
    /// This device's mount path for the share (where the content now lives).
    pub mount_path: String,
    /// The device path the content was migrated out of.
    pub from: String,
    /// How many files were re-homed into the share.
    pub files: usize,
}

/// `migrate split [--apply]` — one-time monolith → numbered-notes splitter.
/// Dry-run (preview only, no writes) unless `apply` is set.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct MigrateSplitArgs {
    /// Commit the split. Without it the daemon only discovers + plans.
    #[serde(default)]
    pub apply: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MigrateSplitReply {
    /// True when the splits were committed; false for a dry-run preview.
    pub applied: bool,
    /// One entry per monolith that was (or would be) split.
    pub splits: Vec<SplitOutcome>,
    /// Monoliths found but not split, with the reason (already-migrated
    /// folder, no `## ` sections, read error).
    pub skipped: Vec<SplitSkip>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SplitOutcome {
    /// Garden-relative monolith path (e.g. `projects/foo/notes.md`).
    pub from: String,
    /// Garden-relative accretive folder it split into (e.g.
    /// `projects/foo/notes`).
    pub folder: String,
    /// Number of numbered notes produced.
    pub notes: usize,
    /// Where the monolith was archived. `None` in a dry-run.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub archived_to: Option<String>,
    /// Hash of the `monolith_split` commit. `None` in a dry-run.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hash: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SplitSkip {
    pub path: String,
    pub reason: String,
}

/// `migrate reindex [--apply]` — re-derive every daemon-managed index table
/// (task 060). Dry-run (no writes) unless `apply` is set.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct MigrateReindexArgs {
    /// Write + commit the re-derived tables. Without it the daemon only reports
    /// the drift.
    #[serde(default)]
    pub apply: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MigrateReindexReply {
    /// True when `apply` was requested (a commit happens only if something
    /// drifted — see `hash`); false for a dry-run report.
    pub applied: bool,
    /// One entry per index region whose rendered rows differ from the derived
    /// ones. Empty means every table already matches its folder.
    pub regions: Vec<ReindexRegion>,
    /// Index regions the sweep found but will not touch, with the reason.
    pub skipped: Vec<ReindexSkip>,
    /// The `index_reindexed` commit. `None` in a dry run or when nothing drifted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hash: Option<String>,
}

/// One drifted index region: the stale rows the table carries and the rows
/// derived from the folder, each in document order. A changed `Reviewed` cell
/// shows up as one row in each list.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ReindexRegion {
    /// Garden-relative host doc, e.g. `storage/CLAUDE.md`.
    pub host: String,
    /// The region tag, e.g. `index notes`.
    pub region: String,
    pub removed: Vec<String>,
    pub added: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ReindexSkip {
    pub host: String,
    pub region: String,
    pub reason: String,
}

/// `migrate config [--apply]` — one-time lift of the post-unlock daemon policy
/// and the trust-ring membership out of the local `.softfig/` files into the
/// in-garden `config/{keeper,peers}.toml`. Dry-run (no writes) unless `apply` is
/// set. Both files migrate in one `config_migrated` commit.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct MigrateConfigArgs {
    /// Write + commit the in-garden config files. Without it the daemon only
    /// reports what it would write.
    #[serde(default)]
    pub apply: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MigrateConfigReply {
    /// Garden-relative paths written + committed this run (in a dry-run, the
    /// paths that *would* be written). Handles the partial state where one file
    /// is already migrated and the other isn't.
    pub migrated: Vec<String>,
    /// Garden-relative paths skipped because they already exist in the garden
    /// (an idempotent re-run, or a partial earlier migration).
    pub skipped: Vec<String>,
    /// True when at least one file was written + committed (false for a dry-run
    /// preview or an all-skipped / nothing-to-migrate no-op).
    pub applied: bool,
    /// Hash of the single `config_migrated` commit. `None` in a dry-run or no-op.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hash: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MigrateFinalizeReply {
    /// True if the FUSE mount was unmounted as part of the dance.
    pub unmounted: bool,
    /// Plaintext working-tree entries deleted from `garden_root/`.
    pub plaintext_deleted: usize,
    /// Per-path failures during the plaintext sweep. Best-effort
    /// semantics per the M2a open-question #2 lean: failures don't
    /// abort `finalize`.
    pub plaintext_skipped: Vec<String>,
    /// True if the old `garden_root/.softfig/` was removed.
    pub old_state_deleted: bool,
    pub old_state_skipped: Vec<String>,
    /// True if FUSE was remounted at the end. False means the user
    /// should `softfig daemon stop && softfig daemon start` to recover.
    pub remounted: bool,
}

// ---- growlight Phase 1: the work-loop pillar verbs ---------------------

/// `log_baton({item, iteration, summary, ...}) -> {path, hash}`. Append a
/// numbered audit entry to `growlight/baton-log/`. The daemon assigns the
/// number from the folder's `.seq` high-water mark, derives the filename
/// slug (`<item>-iter-<iteration>` unless `slug` is given), and stamps the
/// iteration-metadata header above `summary`. Audit-only; never injected.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LogBatonArgs {
    /// Backlog item id this iteration worked (milestone id or task `NNN`).
    pub item: String,
    /// Monotonic iteration counter carried by the baton.
    pub iteration: u32,
    /// What shipped this iteration + pointers (the entry body).
    pub summary: String,
    /// `milestone | task`; informational. Defaults to `milestone`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub item_type: Option<String>,
    /// Active slice id (milestones only); `None` for tasks.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slice: Option<String>,
    /// Loop status at handoff (`IN_PROGRESS`, `HALTED_RATE_LIMIT`, …).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
    /// Last observed context-window used %.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ctx_pct: Option<u32>,
    /// Last observed 5h-session rate used %.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_5h_pct: Option<u32>,
    /// Override the derived filename slug (`[a-z0-9-]+`, 1–64).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slug: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LogBatonReply {
    /// Garden-relative path the daemon wrote (`growlight/baton-log/NNN-slug.md`).
    pub path: String,
    pub hash: String,
}

/// `add_backlog_item({item_type, slug, title, mission, finish_criteria}) ->
/// {id, path, hash}`. Seed a milestone or task and enqueue it (`queued`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AddBacklogItemArgs {
    /// `milestone | task`.
    pub item_type: String,
    /// `[a-z0-9-]+`, 1–64. For a milestone this is its id + dir name
    /// (`milestones/<slug>/`); for a task it's the filename slug under
    /// `tasks/` (the daemon assigns the task's numeric id).
    pub slug: String,
    /// Human title shown in the queue table + the item doc heading.
    pub title: String,
    /// Why this item exists (the item doc's `## Mission`).
    pub mission: String,
    /// Checkable completion criteria (the item doc's `## Finish criteria`).
    pub finish_criteria: String,
    /// Which named work-stream queue to enqueue into. Omitted/`default` →
    /// the implicit default queue (back-compat). A named queue must already be
    /// registered via `add_queue`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub queue: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AddBacklogItemReply {
    /// The item's queue id (milestone slug, or the task's `NNN`).
    pub id: String,
    /// Garden-relative path of the item's main doc.
    pub path: String,
    pub hash: String,
}

/// `add_queue({name, repo}) -> {name, repo, path, hash}`. Register a named
/// work-stream queue with a bound repo path (the fleet scheduler's multi-queue
/// model). The implicit `default` queue is never registered here.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AddQueueArgs {
    /// `[a-z0-9-]+`, 1–64; the queue name. `default` is reserved (implicit).
    pub name: String,
    /// The repo path the queue's parts build against (advisory; non-empty).
    pub repo: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AddQueueReply {
    pub name: String,
    pub repo: String,
    /// The backlog doc the daemon rewrote (`growlight/backlog/CLAUDE.md`).
    pub path: String,
    pub hash: String,
}

/// `add_slice({milestone, slug, title?, body}) -> {path, hash}`. Append a
/// numbered slice doc under an existing milestone and refresh its slices
/// index. The daemon assigns the slice number from `slices/.seq`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AddSliceArgs {
    /// The owning milestone's id (its `milestones/<id>/` dir name).
    pub milestone: String,
    /// `[a-z0-9-]+`, 1–64; the slice's terse filename address.
    pub slug: String,
    /// Slice heading title. Defaults to the slug.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    /// The slice's plan/spec markdown body.
    pub body: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AddSliceReply {
    /// Garden-relative path the daemon wrote.
    pub path: String,
    pub hash: String,
}

/// `set_item_status({id, status, holder?}) -> {id, status, path, hash}`. Flip a
/// backlog item's status cell in the authoritative queue table. Setting
/// `active` is refused when a different item in the same queue is already
/// `active`, and (the holder-identity CAS) when the part is already `active`
/// under a *different* `holder` — a fleet member never double-claims a part a
/// live peer holds.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SetItemStatusArgs {
    /// The item's queue id (milestone slug or task `NNN`).
    pub id: String,
    /// `queued | active | done | blocked`.
    pub status: String,
    /// Which queue the item lives in. Omitted → the id is located across all
    /// queues (unique today); pass it to disambiguate a cross-queue collision.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub queue: Option<String>,
    /// The claiming agent's id, for the holder-identity compare-and-swap on an
    /// `active` claim (milestone #40). When set, keeperd records this agent as
    /// the part's holder and refuses a later `active` claim from a *different*
    /// agent; the same holder's re-claim stays idempotent. `None` (the CLI/MCP
    /// default) opts out of the CAS — back-compat, unchanged behaviour.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub holder: Option<String>,
    /// Apply the change only while the item's status is still this one;
    /// otherwise the call is a no-op (`Ok`, no write, no holder change, the
    /// reply's `status` = the status the item actually has). growlightd's claim
    /// re-assert (`active` + `holder` + `if_status = "active"`) uses it to
    /// re-record a live member's holder after a keeperd cycle without ever
    /// flipping an item its member just handed off back to `active` (review 042
    /// G74-5). `None` (every other caller) applies unconditionally.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub if_status: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SetItemStatusReply {
    pub id: String,
    pub status: String,
    /// The queue doc the daemon rewrote (`growlight/backlog/CLAUDE.md`).
    pub path: String,
    pub hash: String,
}

/// `reorder_backlog_item({id, position, ref_id?}) -> {id, index, path, hash}`.
/// Move an item's row in the queue table without changing its status. Order is
/// the round-tripped row order of the managed `queue` region, so the move just
/// relocates the row and the `#` column re-renders to match.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReorderBacklogItemArgs {
    /// The item's queue id (milestone slug or task `NNN`) to move.
    pub id: String,
    /// Where to move it: `top | bottom | before | after`.
    pub position: String,
    /// The reference item's id, required for `before`/`after` and rejected for
    /// `top`/`bottom`. Must differ from `id`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ref_id: Option<String>,
    /// Which queue the item lives in (reorder is per-queue). Omitted → the id
    /// is located across all queues; pass it to disambiguate a collision.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub queue: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReorderBacklogItemReply {
    pub id: String,
    /// The item's 1-based row number (`#` column) after the move.
    pub index: usize,
    /// The queue doc the daemon rewrote (`growlight/backlog/CLAUDE.md`).
    pub path: String,
    pub hash: String,
}

/// `queue_add_project({name, repo, main = "main", dry_run}) -> {name, view,
/// hash}` — queue v2 §6.8. Appends a `[[project]]` row to `queue.toml`; on a
/// fresh garden this creates the first v2 file, so the `softfig:queue-v2`
/// view renders from then on (§3.4).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QueueAddProjectArgs {
    /// `[a-z0-9-]+` — the project name entries reference. Refused `bad_name`
    /// outside the charset, `exists` when already present.
    pub name: String,
    /// A local path (`~` allowed) or `host:path`. Non-empty.
    pub repo: String,
    /// The branch merges land on; defaults to `"main"`. Refused `bad_name` when
    /// it is no branch name, by `git check-ref-format --branch`'s rule.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub main: Option<String>,
    /// Compute + validate + render the would-be state, write nothing (§6.9).
    #[serde(default)]
    pub dry_run: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QueueAddProjectReply {
    pub name: String,
    /// The projects table after the write (the would-be state on a dry run) —
    /// what the §6.9 CLI prints. Projects appear in no §3.4 derived view, so
    /// the reply renders its own.
    pub view: String,
    /// Commit hash; on a dry run the untouched tip.
    pub hash: String,
}

/// `queue_set_project_repo({name, repo, main?, dry_run}) -> {name, view, hash}`
/// — queue v2 §6.8 (report 171). Rewrites an existing `[[project]]` row's
/// `repo`, and its `main` when given (an omitted `main` keeps the row's own).
/// The checks are `queue_add_project`'s: `repo` non-empty and not
/// `ambiguous_repo`, `main` a branch name. Refused `unknown_project` for a name
/// with no row, and `running` while one of the project's entries is `active`
/// (its session is probing the old repo). A repeat of the stored values mints
/// no commit.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QueueSetProjectRepoArgs {
    /// The existing project's name.
    pub name: String,
    /// A local path (`~` allowed) or `host:path`. Non-empty.
    pub repo: String,
    /// The branch merges land on; omitted keeps the project's current one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub main: Option<String>,
    /// Compute + validate + render the would-be state, write nothing (§6.9).
    #[serde(default)]
    pub dry_run: bool,
}

/// The reply has [`QueueAddProjectReply`]'s shape: the project name, the
/// projects table after the write (the would-be one on a dry run) and the
/// commit hash (the untouched tip on a dry run or a no-op).
pub type QueueSetProjectRepoReply = QueueAddProjectReply;

/// One slice passed to [`QueueAddEntryArgs::slices`] — the §7 sub-milestone
/// slice shape `{slug, title, body}` (the §6.8 signature leaves the shape
/// unstated; finding 2 in the milestone doc). Written as the next numbered
/// slice doc plus its `slices.toml` item.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QueueSliceSpec {
    /// `[a-z0-9-]+`; the slice's terse filename address (`NNN-<slug>.md`).
    pub slug: String,
    /// Slice heading title. Defaults to the slug.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    /// The slice's plan/spec markdown body.
    pub body: String,
}

/// `queue_add_entry({kind, slug?, title?, mission?, finish_criteria?,
/// project, lane = "normal", after = [], position = "back", ref?,
/// slices = [], fleet?, not_before?, dry_run}) -> {id, path, view, hash}` — queue v2 §6.8. Creates
/// the docs as the legacy `add_backlog_item` does and places the lane row in
/// `queue.toml` — one commit:
///
/// - `milestone`: `milestones/<slug>/CLAUDE.md`, `slices/`, `slices.toml`
///   and its `slices.md` view (plus the generated `001-plan` slice when
///   `slices` is empty, §4);
///   `slug`/`title`/`mission`/`finish_criteria` required.
/// - `task`: `tasks/NNN-<slug>.md` (NNN from the tasks `.seq`), id = the NNN,
///   `branch = fix/<NNN>` (§3.1: the id exists only after numbering, finding
///   4). `slices` refused — tasks have no `slices.toml` (§4).
/// - `restack`: generated `tasks/NNN-restack-<project>.md`, urgent lane, no
///   branch. `project` only — every other arg is refused as `BadArgs`
///   (finding 5).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QueueAddEntryArgs {
    /// `milestone | task | restack`.
    pub kind: EntryKind,
    /// The entry id; for a milestone also its dir name
    /// (`milestones/<slug>/`). Required for `milestone`/`task`; forbidden for
    /// `restack` (its slug is `restack-<project>`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slug: Option<String>,
    /// Human title shown in the queue view + the doc heading.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    /// Why this entry exists (the doc's `## Mission`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mission: Option<String>,
    /// Checkable completion criteria (the doc's `## Finish criteria`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub finish_criteria: Option<String>,
    /// The owning project's name — must already exist.
    pub project: String,
    /// `urgent | normal`; defaults to `normal`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lane: Option<Lane>,
    /// Ids that must finish first. Each must resolve to a live entry or a
    /// `done` archive row.
    #[serde(default)]
    pub after: Vec<String>,
    /// `front | back | before | after` (with `ref` for the last two), inside
    /// the entry's lane. Defaults to `back`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub position: Option<String>,
    /// The reference entry for `before`/`after` placement.
    #[serde(default, skip_serializing_if = "Option::is_none", rename = "ref")]
    pub ref_id: Option<String>,
    /// Slices to seed `slices.toml` with (each `{slug, title, body}`). Empty
    /// generates the `001-plan` slice (§4).
    #[serde(default)]
    pub slices: Vec<QueueSliceSpec>,
    /// The row's `fleet` field (§3.1): `false` makes the entry human-only, so
    /// the fleet never claims it. Absent writes the default, `true`. Refused
    /// for `restack` (finding 5) and for a fleet member (§6.7: a member's
    /// found work is the fleet's by definition, and a hold is the human's).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fleet: Option<bool>,
    /// The row's `not_before` start time (§3.1), in the
    /// [`crate::fleet::parse_not_before`] grammar, kept as written. A value
    /// that does not parse is refused `bad_start_time`. Refused for `restack`
    /// and for a fleet member, like `fleet`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub not_before: Option<String>,
    /// Compute + validate + render the would-be state, write nothing (§6.9).
    #[serde(default)]
    pub dry_run: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QueueAddEntryReply {
    /// The entry id (the milestone slug, or a task's/restack's NNN).
    pub id: String,
    /// Garden-relative path of the entry's main doc.
    pub path: String,
    /// The `softfig:queue-v2` view region body after the write (the would-be
    /// state on a dry run) — what the §6.9 CLI prints.
    pub view: String,
    /// Commit hash; on a dry run the untouched tip.
    pub hash: String,
}

/// The `queue_update_entry` `status` argument (§6.8): the human statuses plus
/// the daemon-owned ones as parseable wire values, so `done` reaches the verb
/// as an explicit archive move and `active`/`paused`/`split` produce the
/// `daemon_owned` refusal instead of a serde shape error. The live entry
/// status vocabulary (`queue_v2::EntryStatus`) has no `done` or
/// `split` — both exist only on this wire enum, where `done` means "archive
/// the row" and `split` (a slice-status word) is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QueueStatusArg {
    Queued,
    Blocked,
    Deferred,
    Done,
    Active,
    Paused,
    Split,
}

/// The `queue_update_entry` `move` argument (§6.8): `front | back | before |
/// after` (with `ref` for the last two), inside the entry's own lane. The
/// keyword is kept as a string so keeperd owns the closed-vocabulary check
/// (like `position` on `queue_add_entry`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QueueMoveSpec {
    pub to: String,
    #[serde(default, skip_serializing_if = "Option::is_none", rename = "ref")]
    pub ref_id: Option<String>,
}

/// `queue_update_entry({id, lane?, move = {to, ref?}?, after?, status?,
/// fleet?, not_before?, branch?, base?, project?, dry_run}) -> {id, view, hash}` — queue v2 §6.8. One atomic edit
/// applied in the order lane → move → after → fleet → not_before → branch/base/project → status, committed once with the queue view
/// re-rendered. A no-op edit mints no commit (the legacy reorder verb's
/// idempotence).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QueueUpdateEntryArgs {
    /// The live entry id to edit.
    pub id: String,
    /// To `urgent` appends at the urgent lane's back; to `normal` puts it at
    /// the normal lane's front (§6.8). `parent`/`base`/`claimed` stay.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lane: Option<Lane>,
    /// A within-lane move; refused `started` once the entry is claimed.
    #[serde(default, skip_serializing_if = "Option::is_none", rename = "move")]
    pub move_spec: Option<QueueMoveSpec>,
    /// Replaces the whole link list (`[]` clears it); every id must resolve
    /// and the links must stay acyclic.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after: Option<Vec<String>>,
    /// `queued` (also unblocks and un-defers) | `blocked` | `deferred` |
    /// `done` (human override → archive, no open-items check; refused
    /// `running` while a live session holds the entry). `active`/`paused`/`split` are refused
    /// `daemon_owned`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<QueueStatusArg>,
    /// Sets the row's `fleet` field (§3.1): `false` holds the entry for the
    /// human, `true` releases it. Takes effect at the next pick; a live-held
    /// `active` entry keeps running (§2 **Holds**).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fleet: Option<bool>,
    /// Sets the row's `not_before` start time (§3.1); `""` clears it. A value
    /// that does not parse is refused `bad_start_time`. Holds a `queued`
    /// entry only: one that has started ignores it (§2 **Holds**).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub not_before: Option<String>,
    /// Sets the row's `auto_restack` field (§8): `true` opts a resumed branch
    /// (one the first claim found already existing) into the loop's automatic
    /// restack, `false` holds a fleet-cut branch out of it. Human-only, like
    /// `fleet`; refused for a restack row, which has no branch.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auto_restack: Option<bool>,
    /// A semi loop's pick only (report 203, ruling 10): the slice the loop
    /// starts on, written to its baton's `slice:` so its first
    /// `growlight_complete_slice` knows what it closes. Needs `status =
    /// active` and a semi-stamped call; the human path refuses it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slice: Option<String>,
    /// Repairs the row's `branch` (report 171): the branch the entry's work
    /// lives on, which a migrated row names wrongly. A valid git branch name
    /// (`bad_name` otherwise) drawn from `[A-Za-z0-9._/-]`, and never the project's
    /// own merge branch; a restack has none, and is refused. Refused `running`
    /// only while a live session holds the entry (§6.8).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub branch: Option<String>,
    /// Repairs the row's `base` (§8), the commit or parent branch it was cut
    /// from; `""` clears it. A non-empty value is checked like a branch name
    /// (it reaches git as a rev) and drawn from `[A-Za-z0-9._/-]`. Refused
    /// `running` only while a live session holds the entry.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base: Option<String>,
    /// Moves the entry to another project, which must already exist
    /// (`unknown_project`). Refused `running` only while a live session holds the
    /// entry; the §3.1 invariants are re-checked, so a move that would start a second
    /// entry in the new repo is refused `started`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project: Option<String>,
    /// Compute + validate + render the would-be state, write nothing (§6.9).
    #[serde(default)]
    pub dry_run: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QueueUpdateEntryReply {
    pub id: String,
    /// The `softfig:queue-v2` view region body after the write (the would-be
    /// state on a dry run) — what the §6.9 CLI prints.
    pub view: String,
    /// Commit hash; on a dry run or a no-op edit the untouched tip.
    pub hash: String,
    /// What the edit kept but does not do, one sentence each — today, a
    /// `not_before` set on a `paused` or `active` entry, which gates only a
    /// `queued` entry's claim (F2). Empty, and absent on the wire, otherwise;
    /// an older daemon sends none.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
}

/// `slice_insert({milestone, slug, title?, body, position = "back", ref?,
/// dry_run}) -> {milestone, id, path, view, hash}` — queue v2 §6.8. Writes
/// `slices/NNN-<slug>.md` (NNN from the milestone's `slices/.seq`) and inserts
/// the queued `{kind = slice, id = NNN, follow_ups = 0}` item into the
/// milestone's `slices.toml` at the given position in file order. `milestone`
/// is a top-level id or a sub-milestone `"<parent>/<sub>"` (≤ 2 deep, §3.3).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SliceInsertArgs {
    /// The owning milestone: a top-level id, or `"<parent>/<sub>"` for a
    /// sub-milestone. Must resolve to an existing `slices.toml` (refused
    /// `unknown_id` otherwise); deeper than 2 levels is refused `bad_name`.
    pub milestone: String,
    /// `[a-z0-9-]+`; the slice's terse filename address (`NNN-<slug>.md`).
    pub slug: String,
    /// Slice heading title. Defaults to the slug.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    /// The slice's plan/spec markdown body. Non-empty.
    pub body: String,
    /// `front | back | before | after` (with `ref` for the last two), inside
    /// `slices.toml` file order. Defaults to `back`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub position: Option<String>,
    /// The reference item for `before`/`after` placement.
    #[serde(default, skip_serializing_if = "Option::is_none", rename = "ref")]
    pub ref_id: Option<String>,
    /// Compute + validate + render the would-be state, write nothing (§6.9).
    #[serde(default)]
    pub dry_run: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SliceInsertReply {
    /// The owning milestone identity, as given.
    pub milestone: String,
    /// The new item's id (`NNN`).
    pub id: String,
    /// Garden-relative path of the slice doc.
    pub path: String,
    /// The `softfig:slices-v2` view region body after the write (the
    /// would-be state on a dry run) — what the §6.9 CLI prints.
    pub view: String,
    /// Commit hash; on a dry run the untouched tip.
    pub hash: String,
}

/// `slice_update({milestone, id, move = {to, ref?}?, status?, dry_run}) ->
/// {milestone, id, view, hash}` — queue v2 §6.8. One atomic edit applied in
/// the order move → status. `move` stays within `slices.toml` file order and
/// is refused `started` for `active`/`done`/`split` items (§6.8: the slice
/// order is the run order). `status` takes the human statuses
/// `queued | blocked | deferred | done` (a `done` reset of `follow_ups` to 0,
/// §3.3); `active`/`split` are refused `daemon_owned`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SliceUpdateArgs {
    /// The owning milestone identity (see [`SliceInsertArgs::milestone`]).
    pub milestone: String,
    /// The `[[item]]` id to edit (the `NNN`, or a sub-milestone slug).
    pub id: String,
    /// A move within `slices.toml` file order.
    #[serde(default, skip_serializing_if = "Option::is_none", rename = "move")]
    pub move_spec: Option<QueueMoveSpec>,
    /// The human statuses, `queued` (also unblocks and un-defers) |
    /// `blocked` | `deferred` | `done`. `active`/`split` are refused
    /// `daemon_owned`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<SliceStatus>,
    /// Compute + validate + render the would-be state, write nothing (§6.9).
    #[serde(default)]
    pub dry_run: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SliceUpdateReply {
    /// The owning milestone identity, as given.
    pub milestone: String,
    /// The edited item's id.
    pub id: String,
    /// The `softfig:slices-v2` view region body after the write (the
    /// would-be state on a dry run) — what the §6.9 CLI prints.
    pub view: String,
    /// Commit hash; on a dry run or a no-op edit the untouched tip.
    pub hash: String,
}

/// `queue_drop({id, reason, dry_run}) -> {id, view, hash}` — queue v2 §6.8.
/// Moves the row to `queue-archive.toml` as `dropped` with `finished` +
/// `reason` (a dropped row satisfies no `after` links, §3.2). Refused
/// `linked_from` while a live entry's `after` names the id, `running` for an
/// `active` entry. If a live entry's `parent` is the dropped id (§8: a
/// stacked branch was cut from it), one restack entry is enqueued per child
/// project.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QueueDropArgs {
    /// The live entry id to drop.
    pub id: String,
    /// Why the work is abandoned — recorded on the archived row. Non-empty.
    pub reason: String,
    /// Compute + validate + render the would-be state, write nothing (§6.9).
    #[serde(default)]
    pub dry_run: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QueueDropReply {
    /// The dropped entry's id.
    pub id: String,
    /// The `softfig:queue-v2` view region body after the write (the would-be
    /// state on a dry run) — the dropped entry has left the list — what the
    /// §6.9 CLI prints.
    pub view: String,
    /// Commit hash; on a dry run the untouched tip.
    pub hash: String,
}

// ---- queue v2 daemon ops (keeperd↔growlightd, slice 005) --------------
//
// The handshake's commit path: growlightd's §6.3 step 3 calls these over
// keeperd's socket (the `set_item_status` client pattern). They are not
// agent-facing MCP verbs and have no `dry_run`.

/// The `queue_v2_set_status` target status (`new`). One closed vocabulary for
/// both levels; keeperd validates per level: entry takes `paused | blocked |
/// deferred | queued | done`, a slice takes `done | split | blocked |
/// deferred | queued` — an out-of-level value is a `BadArgs` refusal, not a
/// serde shape error (the same reasoning as [`QueueStatusArg`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DaemonStatusArg {
    Paused,
    Blocked,
    Deferred,
    Queued,
    Done,
    Split,
}

/// One deferred manual test (§6.5 `deferred_tests`): what to run and the
/// expected result, rendered into the entry doc's `## Deferred verification`
/// section by [`super::super::verbs::op::QUEUE_V2_DEFERRED`]`queue_v2_deferred`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeferredTestSpec {
    /// What the human runs (the pending manual test).
    pub what: String,
    /// The expected result, so the pass/fail judgement is pre-written.
    pub expected: String,
}

/// `queue_v2_claim({entry, unit?, parent?, base?}) -> {entry, unit, hash}` —
/// the daemon claim (spec §6.3 step 3's claim at assignment,
/// `queue-v2-scheduling` slice 005). Entry `queued | paused → active`; `unit`
/// (a slice id) `queued → active`. `unit` is omitted for a task/restack or a
/// milestone close-out. A re-claim of an already-active unit is an idempotent
/// no-op; a different already-active slice of the same entry is refused
/// `started`.
///
/// `parent`/`base` are the §8 first-claim recording (`queue-v2-git` slice 002):
/// growlightd computes them from the stack and passes them only on a first
/// claim (a never-claimed entry). keeperd records them — and stamps `claimed`
/// itself — only when the entry's `claimed` is still empty, so a resume or a
/// re-claim never overwrites an already-recorded base.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QueueV2ClaimArgs {
    /// The live entry id (a milestone identity, a task's NNN, or a restack's
    /// NNN).
    pub entry: String,
    /// The unit slice's id within the entry's `slices.toml`; omitted for a
    /// task, restack or close-out.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unit: Option<String>,
    /// §8 `parent` — the entry whose branch this was cut from (`""` = `main`).
    /// First claim only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent: Option<String>,
    /// §8 `base` — the commit cut from (local) or the parent branch name
    /// (remote). First claim only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base: Option<String>,
    /// The entry's branch already existed when this first claim resumed it
    /// (report 171). keeperd records `auto_restack = false` on the row, so the
    /// loop never restacks a branch it did not cut (review 061 F1). First
    /// claim only; omitted when false.
    #[serde(default, skip_serializing_if = "is_false")]
    pub existing: bool,
    /// Also take `blocked → active` in one write (report 203 ruling 11). Only
    /// keeperd's semi answer hook sets it: the owner's answer unblocks a loop
    /// that still holds the entry, and a `blocked → queued → active` pair of
    /// writes would let an armed fleet claim it in between. A fleet claim
    /// leaves it false, so a member never takes a blocked entry. Omitted when
    /// false.
    #[serde(default, skip_serializing_if = "is_false")]
    pub from_blocked: bool,
}

fn is_false(b: &bool) -> bool {
    !*b
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QueueV2ClaimReply {
    pub entry: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unit: Option<String>,
    /// Commit hash; on an idempotent re-claim the untouched tip.
    pub hash: String,
}

/// `queue_v2_set_status({entry, unit?, new}) -> {entry, unit, status, hash}` —
/// the daemon-owned status transitions (§6.8; the handshake's status write).
/// Entry level (`unit` omitted): `active → paused | blocked | deferred |
/// queued | done`, where `done` archives the row (`final_status = done`, the
/// §6.5 close-out). Slice level (`unit` given): `active → done | split |
/// blocked | deferred | queued` (`done` resets the slice's `follow_ups` to 0,
/// §3.3). A recorded `pending_status` on the entry wins over `new`, is
/// cleared, and is reported as the reply's `status` (finding 8's boundary) —
/// except under a `new` of `done` or `blocked` (the member's own stop, review
/// R4), which lands and drops the pending change.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QueueV2SetStatusArgs {
    pub entry: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unit: Option<String>,
    pub new: DaemonStatusArg,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QueueV2SetStatusReply {
    pub entry: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unit: Option<String>,
    /// The status that actually landed (a pending human change overrides
    /// `new`; `done` means the row was archived).
    pub status: String,
    /// Commit hash; on a no-op write the untouched tip.
    pub hash: String,
}

/// `queue_v2_follow_ups({entry, unit?, count}) -> {entry, unit, hash}` — the
/// §7 bookkeeping. `count` is absolute: growlightd owns the
/// increment-on-accepted-follow-up / reset-on-done arithmetic and passes the
/// result. `unit` omitted writes the entry's own counter (task, restack,
/// close-out); `unit` given writes the slice item's (`slices.toml`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QueueV2FollowUpsArgs {
    pub entry: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unit: Option<String>,
    pub count: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QueueV2FollowUpsReply {
    pub entry: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unit: Option<String>,
    /// Commit hash; on a no-op write (the same count) the untouched tip.
    pub hash: String,
}

/// `queue_v2_session_log({entry, unit?, line}) -> {entry, unit, path, hash}` —
/// the §3.5 session log. keeperd stamps the `- <utc> · ` prefix and appends
/// `line` (the `<reason> · <model ref> · member <id> · $cost` tail) to the
/// unit doc's `## Sessions` section: the slice doc for `unit`, the
/// milestone's `sessions.md` for a close-out (created by its first line), the
/// task/restack doc otherwise. The section is created when absent.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QueueV2SessionLogArgs {
    pub entry: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unit: Option<String>,
    /// The roll line's tail (reason · model ref · member id · cost) — the
    /// part after keeperd's stamped timestamp.
    pub line: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QueueV2SessionLogReply {
    pub entry: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unit: Option<String>,
    /// The doc the line landed in (garden-relative).
    pub path: String,
    pub hash: String,
}

/// `queue_v2_deferred({entry, tests}) -> {entry, path, hash}` — the §6.5 /
/// protocol §7b deferred-verification write. Renders each test into the entry
/// doc's `## Deferred verification` section (`milestone` → its `CLAUDE.md`,
/// `task`/`restack` → its tasks doc), replacing the section in place when it
/// exists, creating it otherwise.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QueueV2DeferredArgs {
    pub entry: String,
    /// At least one pending manual test.
    pub tests: Vec<DeferredTestSpec>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QueueV2DeferredReply {
    pub entry: String,
    /// The doc the section landed in (garden-relative).
    pub path: String,
    pub hash: String,
}

/// `queue_v2_add_sub({milestone, slice, slug, title, mission, finish_criteria,
/// slices, at_end}) -> {milestone, slices, path, hash}` — the §7 sub-milestone,
/// filed when a slice's work outgrows it. `milestone` is the identity holding
/// the slice (a top-level id or `"<parent>/<sub>"`); the new sub's identity is
/// `"<milestone>/<slug>"`, at most 2 deep (§3.3). Refused: a slice that is not
/// an `active` slice item, a taken slug (in the parent's list or on disk), a
/// sub past the depth bound, and (the §6.7 backstop) `> Model:` / `> Grants:` /
/// `> Worktree:` lines in the member's text.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QueueV2AddSubArgs {
    /// The milestone identity holding the slice that splits.
    pub milestone: String,
    /// The `active` slice whose remaining work moves into the sub; it becomes
    /// `split`.
    pub slice: String,
    /// The sub-milestone's slug (`[a-z0-9-]+`, 1–64): its folder and the
    /// parent item's id.
    pub slug: String,
    pub title: String,
    pub mission: String,
    pub finish_criteria: String,
    /// At least one; numbered `001…` in order (the sub's folder is new).
    pub slices: Vec<QueueSliceSpec>,
    /// `true` appends the sub at the end of the parent's list
    /// (`do_not_prioritize`); `false` places it right after the split slice.
    #[serde(default)]
    pub at_end: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QueueV2AddSubReply {
    /// The new sub-milestone's identity (`"<milestone>/<slug>"`).
    pub milestone: String,
    /// Its slice ids, in order.
    pub slices: Vec<String>,
    /// Its `CLAUDE.md` (garden-relative).
    pub path: String,
    pub hash: String,
}

/// `queue_v2_enqueue_restack({project, stack}) -> {id?, path?, hash}` — the §8
/// auto-restack enqueue (`queue-v2-git` slice 003), keeperd↔growlightd only.
/// growlightd detected a stale stack (read-only git) and passes the ordered
/// stack; keeperd enqueues ONE urgent restack row for `project` and generates
/// the full restack doc from `stack`, or merges `stack` into the live row's doc.
/// Idempotent per project: if that doc already carries the stack, or a session
/// holds it, `id`/`path` are `None` and nothing is written.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QueueV2EnqueueRestackArgs {
    /// The project whose repo needs a restack.
    pub project: String,
    /// The ordered stack (claim order) growlightd resolved with git — each
    /// branch, its recorded `parent`/`base`, and the resolved `--onto` target.
    pub stack: Vec<RestackBranch>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QueueV2EnqueueRestackReply {
    /// The restack entry's id (`NNN`), new or merged into; `None` on the
    /// idempotent no-op.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    /// The restack doc (garden-relative); `None` on the idempotent no-op.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /// The commit hash, or the untouched tip on the idempotent no-op.
    pub hash: String,
}

/// One restacked branch's re-recorded base (§8, `queue-v2-git` slice 004):
/// growlightd recomputed it read-only with `git merge-base` after the restack
/// completed, and keeperd writes it back onto the named live entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QueueV2BaseRecord {
    /// The live entry whose `base` is re-recorded.
    pub entry: String,
    /// The new base (a commit hash for a local repo).
    pub base: String,
}

/// `queue_v2_re_record_bases({entries}) -> {hash}` — the §8 re-record
/// (`queue-v2-git` slice 004), keeperd↔growlightd only. growlightd recomputed
/// each restacked branch's base after the restack completed and passes the
/// `(entry, base)` pairs; keeperd replaces each named live entry's `base` and
/// clears `re_record_due` on each `settled` archive row, in one commit.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QueueV2ReRecordBasesArgs {
    /// The re-recorded `(entry, base)` pairs.
    pub entries: Vec<QueueV2BaseRecord>,
    /// The archived restack rows this pass answers. Empty pairs with a settled
    /// row is a pass that found nothing to move.
    #[serde(default)]
    pub settled: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QueueV2ReRecordBasesReply {
    /// The commit hash, or the untouched tip on an all-no-op write.
    pub hash: String,
}

/// `queue_v2_migrate_apply({answers, expect, batons}) -> {hash, entries,
/// archived, slices, batons}` — the §11 converter's apply (`queue-v2-migrate`
/// slice 005).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QueueV2MigrateApplyArgs {
    /// The owner's settlements, the parsed `--answers` file.
    pub answers: migrate::Answers,
    /// The snapshot version the dry run printed (`--expect`), a CAS over
    /// every backlog file and baton the plan reads ([`migrate::LegacyFiles::digest`]).
    pub expect: String,
    /// The runtime batons (runtime-relative path → content), read by the
    /// caller as the dry run reads them; keeperd cannot see runtime state.
    #[serde(default)]
    pub batons: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QueueV2MigrateApplyReply {
    /// The `queue_v2_migrated` commit hash.
    pub hash: String,
    /// Entries written to `queue.toml`.
    pub entries: usize,
    /// Rows written to `queue-archive.toml`.
    pub archived: usize,
    /// `slices.toml` files written.
    pub slices: usize,
    /// The baton copies the caller makes now that the commit landed (§3.6).
    pub batons: Vec<migrate::BatonMove>,
}

/// `growlight_init({}) -> {created, skipped, nav_wired, committed, hash}`.
/// Scaffold the `growlight/` pillar (Phase 2). Idempotent: only writes what's
/// missing, so a re-run on an already-set-up garden creates nothing and makes
/// no commit.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct GrowlightInitArgs {}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GrowlightInitReply {
    /// Garden-relative pillar paths newly created this run.
    pub created: Vec<String>,
    /// Pillar paths already present, left untouched.
    pub skipped: Vec<String>,
    /// Existing nav docs the daemon edited (root `CLAUDE.md`, `meta/*`).
    pub nav_wired: Vec<String>,
    /// False on a fully-idempotent re-run (nothing changed, no commit).
    pub committed: bool,
    /// The resulting commit hash, or the current tip if nothing changed.
    pub hash: String,
}

/// `agents_scaffold({check}) -> {files, unexpected, config_warning, committed,
/// hash}` (see [`op::AGENTS_SCAFFOLD`]).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AgentsScaffoldArgs {
    /// Compare only; write nothing and make no commit.
    #[serde(default)]
    pub check: bool,
}

/// How a scaffold-owned garden file stood against its fresh render, before
/// this call wrote anything.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScaffoldFileState {
    /// Byte-identical to the render.
    Current,
    /// Absent from the garden.
    Missing,
    /// Present with other bytes: a hand edit, or a build older or newer than
    /// this one.
    Drifted,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentsScaffoldFile {
    /// Garden-relative path.
    pub path: String,
    pub state: ScaffoldFileState,
    /// Whether this call wrote it (never under `check`).
    pub written: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentsScaffoldReply {
    /// Every scaffold-owned garden file, in render order.
    pub files: Vec<AgentsScaffoldFile>,
    /// Agent-config entries at the garden root the scaffold did not write and
    /// never would (`.opencode/`, `opencode.jsonc`, `.claude/`, `.mcp.json`):
    /// each can start code in a session opened there. Reported, not removed.
    #[serde(default)]
    pub unexpected: Vec<String>,
    /// Set when `config/growlight.toml`'s `[depth]` table didn't parse; the
    /// render then used the compiled defaults.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config_warning: Option<String>,
    /// Set when the `[depth]` switches would turn opencode's automatic
    /// compaction off but this device has no current depth plugin to enforce
    /// the stop, so the garden `opencode.json` left it on (review 064 D10).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compaction_note: Option<String>,
    /// False under `check` and when nothing differed.
    pub committed: bool,
    /// The new commit, or the current tip when nothing was written.
    pub hash: String,
}

/// `growlight_set_resources({cargo_build_jobs?, memory_high?, cpu_weight?}) ->
/// {committed, hash, path}`. Persist the live build-resource caps default into
/// `config/growlight.toml` `[build_caps]` (peer-isolation slice 003). Each field
/// is the FULL desired state of that key: `Some` writes it, `None` removes it
/// from the table. Surgical (`toml_edit`) — the comments + `fleet_enabled` /
/// `claude_bin` / `prompt` / `[[fleet]]` are preserved, and the table is created
/// if absent. There is deliberately **no** hard-cap field (throttle-not-kill).
///
/// **`None` semantics differ from the live `growlightd::SetResourcesArgs`**
/// (slice 008, intentional): here `None` = *remove the key* (the persisted table
/// mirrors the desired caps exactly); in the live args `None` = *leave untouched*
/// (a partial merge). They never cross because growlightd always sends the FULL
/// merged caps (every field `Some`) to this verb — so in practice the remove branch
/// is unreachable, and even a removed key would be refilled on reload from
/// `BuildCaps`'s all-`Some` default (`FleetConfig`'s `#[serde(default)]`): a cap can
/// never actually become runtime-unset (by design — there is always a throttle).
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct GrowlightSetResourcesArgs {
    /// `CARGO_BUILD_JOBS` to persist (the parallel-`rustc` ceiling). `None` ⇒ the
    /// key is removed from `[build_caps]`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cargo_build_jobs: Option<u32>,
    /// `MemoryHigh` SOFT throttle to persist (a systemd memory value, e.g. `"3G"`).
    /// `None` ⇒ removed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory_high: Option<String>,
    /// `CPUWeight` to persist (1..=10000). `None` ⇒ removed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu_weight: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GrowlightSetResourcesReply {
    /// False when the surgery produced byte-identical content (an idempotent
    /// re-persist of the current caps) — no commit was minted.
    pub committed: bool,
    /// The resulting commit hash, or the current tip if nothing changed.
    pub hash: String,
    /// The garden-relative config path written (`config/growlight.toml`).
    pub path: String,
}

// ---- growlight Phase 2: the coordination bus verbs ---------------------

/// `post_message({from, to, kind, body}) -> {number, path, hash}`. Append a
/// message to the coordination bus. `to` selects the recipient lane (an agent
/// slug, `@all` to fan into every agent's lane, or `@human`); `kind` is one of
/// the six bus tokens. The daemon assigns the number and stamps `ts`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PostMessageArgs {
    /// Sender: an agent slug, or `@human` (the human is a first-class member).
    pub from: String,
    /// Addressee: an agent slug, `@all` (every agent's lane), or `@human`.
    pub to: String,
    /// Message kind: `info | coord-request | lease-request | question | alert |
    /// restart-request | answer`. An unknown token is rejected. `answer` from
    /// `@human` to a semi loop id unblocks that loop (report 203).
    pub kind: String,
    /// The message text (non-empty).
    pub body: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PostMessageReply {
    /// The message's monotonic number (its total-order position on the bus).
    pub number: u32,
    /// Garden-relative path the daemon wrote (`growlight/chat/messages/NNN-…`).
    pub path: String,
    pub hash: String,
    /// What the post did to a blocked semi loop it answered (report 203,
    /// ruling 7): only an `@human` message addressed to a semi loop id sets it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub semi_unblock: Option<String>,
}

/// `read_inbox({agent}) -> {messages}`. The agent's unread lane messages since
/// its cursor, in total order; delivering them advances the cursor past the
/// last one (one `inbox_read` commit, or none when the inbox is empty).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReadInboxArgs {
    /// The reading agent's slug.
    pub agent: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReadInboxReply {
    /// Unread messages in total order (oldest first).
    pub messages: Vec<ChatMessage>,
}

/// One coordination-bus message as it crosses the wire. `to`/`kind` are the
/// wire-token forms (`@all`/`@human`/slug; `coord-request`; …).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChatMessage {
    /// The message's monotonic number (its total-order position).
    pub number: u32,
    /// Sender slug, or `@human`.
    pub from: String,
    /// Addressee wire form: an agent slug, `@all`, or `@human`.
    pub to: String,
    /// Kind wire token.
    pub kind: String,
    /// The message text.
    pub body: String,
    /// Daemon-stamped wall-clock timestamp (informational; order is by number).
    pub ts: String,
}

/// `tail_bus({since}) -> {messages}`. Every bus message numbered above `since`,
/// in total order — the whole channel, not a per-agent lane, and a pure read
/// (no cursor advance, no commit). The orchestrator daemon (growlightd) polls
/// this to fan the bus onto its `subscribe` stream (spec §13 Coordinate);
/// `since = 0` returns the full log.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TailBusArgs {
    /// Return messages with number strictly greater than this watermark.
    pub since: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TailBusReply {
    /// Matching messages in total order (ascending number).
    pub messages: Vec<ChatMessage>,
}

// ---- growlight reports --------------------------------------------------

/// `file_report({title, body, tags, slug?, item?, from?}) -> FileReportReply`.
/// Tags are `namespace:value` (or a bare word), lowercased by the daemon.
/// Exactly one `type:` from the daemon's vocabulary (bug, regression, flake,
/// security, doc-drift, finding, question, blocker, idea); at most one
/// `severity:` (critical, high, medium, low); `status:` and `by:` are stamped
/// by the daemon and refused from the caller. Every other namespace
/// (`area:`, `verb:`, `repo:`, …) is free-form.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileReportArgs {
    /// One-line title (becomes the `# ` header).
    pub title: String,
    /// Markdown body under `## Report`: what happened, how to reproduce, and
    /// the evidence (paths, commits, test names).
    pub body: String,
    pub tags: Vec<String>,
    /// Filename slug; defaults to a slug of the title.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slug: Option<String>,
    /// The backlog item the report concerns, stamped as an `item:<id>` tag.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub item: Option<String>,
    /// Who is filing (an agent slug or `human`), stamped as a `by:<from>` tag.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileReportReply {
    /// Garden-relative path of the new report.
    pub path: String,
    pub number: u32,
    pub hash: String,
    /// The report's full, normalized tag set as written.
    pub tags: Vec<String>,
    /// Whether an `@human` alert was posted to the coordination bus.
    #[serde(default)]
    pub alerted: bool,
}

/// `update_report({number, status?, add_tags?, remove_tags?, note?, from?})`.
/// `status` is one of open, triaged, resolved, wontfix, duplicate; moving to a
/// closed status (resolved / wontfix / duplicate) requires a `note` saying
/// why. Adding a `type:` or `severity:` tag replaces the current one.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateReportArgs {
    pub number: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub add_tags: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub remove_tags: Vec<String>,
    /// One line for the report's `## Log`: the fixing commit, the task it
    /// moved to, the duplicate's number, or any other context.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    /// Who is updating (an agent slug or `human`), recorded in the log line.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateReportReply {
    pub path: String,
    pub hash: String,
    /// The report's tag set after the update.
    pub tags: Vec<String>,
}

/// `list_reports({tags?}) -> ListReportsReply`. Returns every report carrying
/// all of `tags`; `ns:*` matches any value in that namespace. No tags → all.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ListReportsArgs {
    #[serde(default)]
    pub tags: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReportRow {
    pub number: u32,
    pub path: String,
    pub title: String,
    pub tags: Vec<String>,
    /// The `> Filed:` date (`YYYY-MM-DD`), empty if absent.
    #[serde(default)]
    pub filed: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ListReportsReply {
    /// Matching reports, ascending by number.
    pub reports: Vec<ReportRow>,
}

// ---- M4 deploy (TUI Deploy tab) ---------------------------------------

/// `deploy_plan({}) -> DeployPlanReply`. Read-only — the daemon runs
/// `softfig-deploy`'s `plan` against the unlocked garden mount and returns a
/// metadata-only projection (no source bytes cross the boundary).
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct DeployPlanArgs {}

/// `deploy_apply({force}) -> DeployApplyReply`. Materialize the plan onto the
/// filesystem (deploy-cache + targets).
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct DeployApplyArgs {
    /// Back up a conflicting target to `<target>.softfig-bak` and overwrite it
    /// instead of refusing (mirrors `softfig deploy --force`).
    #[serde(default)]
    pub force: bool,
}

/// What `apply` would do with one dot — the wire projection of
/// `softfig_deploy::Action`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeployAction {
    /// Target absent → create the cache file + symlink.
    CreateSymlink,
    /// Target is ours but stale → refresh it.
    ReplaceManaged,
    /// `method = "copy"`, target absent → write the stamped copy.
    CopyStamped,
    /// Target already matches the desired state → nothing to do.
    SkipUnchanged,
    /// Target exists and is not ours → refused unless `force`.
    Conflict,
}

impl DeployAction {
    /// The compact verb rendered for this action. Must mirror
    /// `softfig_deploy::Action::verb` (the impl-side enum in the deploy crate;
    /// no crate dependency couples them, so the two stay in sync by hand).
    pub const fn verb(&self) -> &'static str {
        match self {
            DeployAction::CreateSymlink => "symlink",
            DeployAction::ReplaceManaged => "replace",
            DeployAction::CopyStamped => "copy",
            DeployAction::SkipUnchanged => "skip",
            DeployAction::Conflict => "CONFLICT",
        }
    }
}

/// One planned dot as surfaced to the Deploy tab. Metadata only — the source
/// bytes never cross IPC.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeployPlanEntry {
    /// The dot's name (its `config/deploy.toml` key).
    pub name: String,
    pub action: DeployAction,
    /// Resolved absolute target path (for display).
    pub target: String,
    /// Human reason, set only when `action == Conflict`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub conflict_reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct DeployPlanReply {
    /// Planned dots in stable (name) order.
    pub entries: Vec<DeployPlanEntry>,
    /// True when any entry is a `Conflict` — `apply` would refuse it without
    /// `force`.
    pub has_conflicts: bool,
}

/// The wire projection of `softfig_deploy::Report` — what `apply` actually did,
/// by category. Each vec holds dot names (conflicts carry their reason inline).
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct DeployApplyReply {
    pub created: Vec<String>,
    pub replaced: Vec<String>,
    pub copied: Vec<String>,
    pub skipped: Vec<String>,
    /// Conflicts that were refused (no `force`), with their reasons.
    pub conflicts: Vec<String>,
    /// Conflicts overridden with `force` (target backed up first).
    pub forced: Vec<String>,
    pub warnings: Vec<String>,
}

// ---- shared display helpers ------------------------------------------------

/// Render an age in seconds as a short human phrase ("3w", "4h", "40s").
///
/// It lives here, beside the wire types, because both frontends render the same
/// numbers: `softfig replica status` and the TUI's Backup tab each turn a
/// daemon-supplied age into a staleness phrase, and two copies of this would
/// drift into disagreeing about the same backup. Deliberately calendar-free
/// (no chrono dep): the units are fixed-length — a week is 7×24h — because the
/// question it answers is "how long has this been silent", not "what date".
pub fn human_age_secs(secs: u64) -> String {
    const MINUTE: u64 = 60;
    const HOUR: u64 = 60 * MINUTE;
    const DAY: u64 = 24 * HOUR;
    const WEEK: u64 = 7 * DAY;
    match secs {
        s if s < MINUTE => format!("{s}s"),
        s if s < HOUR => format!("{}m", s / MINUTE),
        s if s < DAY => format!("{}h", s / HOUR),
        s if s < WEEK => format!("{}d", s / DAY),
        s => format!("{}w", s / WEEK),
    }
}

/// The five member-verb `op` strings are a wire contract with every already
/// deployed fleet member. D2 single-sources them so the crates cannot
/// *diverge*; it cannot stop a *value* change, which would keep every crate
/// agreeing and break every deployed client (review 060 F5). Pin the strings.
#[cfg(test)]
mod op_wire_values {
    use super::op;

    #[test]
    fn member_verb_op_values_are_frozen() {
        assert_eq!(
            op::GROWLIGHT_ADD_FOLLOW_UP_SESSION,
            "growlight_add_follow_up_session"
        );
        assert_eq!(op::GROWLIGHT_COMPLETE_SLICE, "growlight_complete_slice");
        assert_eq!(op::GROWLIGHT_COMPLETE_ENTRY, "growlight_complete_entry");
        assert_eq!(op::GROWLIGHT_BLOCK, "growlight_block");
        assert_eq!(
            op::GROWLIGHT_ADD_SUB_MILESTONE,
            "growlight_add_sub_milestone"
        );
    }
}

#[cfg(test)]
mod display_tests {
    use super::human_age_secs;

    #[test]
    fn age_scales_through_every_unit() {
        assert_eq!(human_age_secs(0), "0s");
        assert_eq!(human_age_secs(59), "59s");
        assert_eq!(human_age_secs(60), "1m");
        assert_eq!(human_age_secs(3_599), "59m");
        assert_eq!(human_age_secs(3_600), "1h");
        assert_eq!(human_age_secs(86_399), "23h");
        assert_eq!(human_age_secs(86_400), "1d");
        assert_eq!(human_age_secs(6 * 86_400), "6d");
        assert_eq!(human_age_secs(7 * 86_400), "1w");
        // The case that motivated task 058: a backup that stopped 27 days ago.
        assert_eq!(human_age_secs(27 * 86_400), "3w");
    }
}
