//! The growlight runtime baton stores — two sibling namespaces under
//! `$XDG_CONFIG_HOME/softfig/growlight/`:
//!
//! - [`FsBatonStore`] — the per-MEMBER store (`fleet-loop-spin` slice 002): the
//!   WRITE + READ sides of `agents/<id>/baton.md`, the durable carried state
//!   slice 001 reads on exit.
//! - [`FsEntryBatonStore`] — queue v2's per-ENTRY store
//!   (`entries/<entry-id>/baton.md`, spec §3.6), keyed to the work rather than
//!   the worker, because a paused entry may be resumed by a different member
//!   (spec §2). The legacy member store is untouched — v2 ADDS this beside it.
//!
//! ## The gap this closes
//!
//! [`crate::preapproval`] wires only the *injection* side: each agent's generated
//! `inject.sh` does `cat agents/<id>/baton.md || '(no baton yet)'`. Nothing ever
//! **seeded** that file on spawn and nothing **read it back** on exit, so a fleet
//! member booted stateless (`(no baton yet)`) and slice 001's
//! [`crate::drive_loop::BatonStatusSource`] had no real source — it shipped as the
//! deferred [`crate::drive_loop::DeferredBatonStatus`] (always `None`). This module
//! is that source, plus the seeder that gives an assigned member its baton.
//!
//! ## One file, two halves, no drift
//!
//! [`FsBatonStore`] owns the runtime `agents/` namespace and derives the per-agent
//! baton path through [`crate::preapproval::agent_paths`] — the SAME scheme the
//! pre-approval generator and fleet assembly use, so the file the seeder writes,
//! the file `inject.sh` cats, and the file the reader parses can never diverge.
//! `Arc<FsBatonStore>` implements BOTH seams (mirroring `Arc<ClaudeBackend>`
//! standing behind health + budget + baton): the live assembly builds one store
//! and clones it into the [`BatonSeeder`](crate::drive_loop::BatonSeeder) box and
//! the [`BatonStatusSource`](crate::drive_loop::BatonStatusSource) box.
//!
//! ## Seed vs carry (the re-roll contract)
//!
//! The drive loop seeds **only on a fresh start** — the step-3 spawn of an
//! un-registered member, where the claimed `(queue, part)` is known. A **re-roll**
//! ([`crate::supervisor::Supervisor::tick`]) re-spawns through the backend WITHOUT
//! re-seeding, so the member's own write-back from the prior iteration is what its
//! next session boots from — curated state carried across iterations, exactly like
//! the single-agent loop's baton survives its `claude -p` re-invocations. The seed
//! is therefore the fleet analog of the single-agent loop's bootstrap reseed: it
//! names the assigned item and points the agent at the spec to flesh out (the agent
//! rewrites the baton at its handoff, protocol step 5).

use std::fs;
use std::path::{Path, PathBuf};

use softfig_ipc::baton::parse_baton;

use crate::drive_loop::{BatonRead, BatonSeeder, BatonStatusSource, SeedOutcome};
use crate::preapproval::agent_paths;

/// The filesystem-backed per-member baton store over the runtime `agents/`
/// namespace (`$XDG_CONFIG_HOME/softfig/growlight/agents/` in production — the
/// same dir [`crate::preapproval::PreApproval`] writes each agent's `loop.json`
/// into, derived in [`crate::fleet::assemble_fleet`]). Holds the dir + the garden
/// name (a cosmetic `loop:` tag in the seed, matching the single-agent baton's
/// frontmatter).
#[derive(Debug, Clone)]
pub struct FsBatonStore {
    agents_dir: PathBuf,
    garden_name: String,
}

impl FsBatonStore {
    /// Build a store over `agents_dir` (the runtime per-agent namespace) tagging
    /// seeds with `garden_name` (the garden root's file name, purely cosmetic).
    pub fn new(agents_dir: impl Into<PathBuf>, garden_name: impl Into<String>) -> Self {
        Self {
            agents_dir: agents_dir.into(),
            garden_name: garden_name.into(),
        }
    }

    /// This agent's baton path under `agents/<id>/baton.md` — the one file the
    /// seeder writes, `inject.sh` cats, and the reader parses.
    fn baton_path(&self, agent: &str) -> PathBuf {
        agent_paths(&self.agents_dir, agent).baton
    }

    /// The LEGACY single-agent baton path — `<growlight>/baton.md`, one level ABOVE
    /// the per-agent `agents/` namespace. A fleet member that follows the
    /// single-agent protocol's "rewrite THIS baton" WITHOUT knowing its per-member
    /// file writes HERE by mistake (task 035), so growlightd's read of the
    /// per-member path finds only the stale spawn seed and misclassifies the exit —
    /// the 2026-07-07 `ITEM_COMPLETE`-into-a-stall bug (task 042). Read as a
    /// fresher-wins fallback (+ a misroute diagnostic the caller routes through the
    /// tick log's exit entry-edge, so a latched member warns once — not once per
    /// tick) so a misrouting member's terminal status is still honored until task 035
    /// makes the member write the right file.
    fn legacy_baton_path(&self) -> Option<PathBuf> {
        self.agents_dir.parent().map(|p| p.join("baton.md"))
    }
}

impl BatonSeeder for FsBatonStore {
    fn seed(&self, agent: &str, queue: &str, part: &str) -> Result<SeedOutcome, String> {
        let path = self.baton_path(agent);
        // A fresh start on the SAME item keeps the member's own baton: after a
        // growlightd restart the boot reaper resets the orphaned-`active` item to
        // `queued`, so the loop resumes it through this fresh-start path — but the
        // baton on disk is the member's curated write-back from its last
        // iteration (branch, done criteria, next step), which is exactly the
        // carry-forward a re-roll would have preserved. Overwriting it with the
        // generic template would throw that context away on every daemon bounce
        // (the task-032 phantom stops made bounces a live concern). A baton for a
        // DIFFERENT item (or none, or unparseable) seeds fresh as before.
        // The kept baton's last write is the item's last handoff (task 064
        // review G64-2) — the boot dirty-tree guard compares the tree against it.
        if let Ok(existing) = fs::read_to_string(&path)
            && parse_baton(&existing).item.as_deref() == Some(part)
        {
            let handoff = fs::metadata(&path).and_then(|md| md.modified()).ok();
            return Ok(SeedOutcome::Kept { handoff });
        }
        // The agent dir is created by the pre-approval generator on spawn, but the
        // seed is written BEFORE that spawn (so the SessionStart hook finds a
        // baton), so create it here too — idempotent with `generate`'s create.
        if let Some(dir) = path.parent() {
            fs::create_dir_all(dir)
                .map_err(|e| format!("create agent dir {}: {e}", dir.display()))?;
        }
        let body = seed_baton(&self.garden_name, agent, queue, part, &path);
        fs::write(&path, body).map_err(|e| format!("write baton {}: {e}", path.display()))?;
        Ok(SeedOutcome::Fresh)
    }

    /// The warning replaces any earlier one in place (review 043 G64-8): a
    /// guard that fires again on a later spawn leaves one current section, not
    /// a growing stack, and the baton's frontmatter and sections parse as before.
    fn warn_dirty_tree(&self, agent: &str, signal: &str) -> Result<(), String> {
        let path = self.baton_path(agent);
        let existing = fs::read_to_string(&path).unwrap_or_default();
        fs::write(&path, with_dirty_tree_section(&existing, signal)).map_err(|e| {
            format!(
                "write the dirty-tree warning to baton {}: {e}",
                path.display()
            )
        })
    }
}

/// The heading of the boot dirty-tree warning (task 064) in a member's baton.
const DIRTY_TREE_HEADING: &str = "# ⚠️ PRE-EXISTING DIRTY TREE";

/// `baton` with its boot dirty-tree warning set to one for `signal`: an earlier
/// warning is removed wherever it stands (its heading to the next `# ` heading,
/// or the end) and the current one is appended last. Everything else is kept
/// byte for byte, and the `# ` heading that closes the section keeps NEXT
/// ACTION and every other section parsing as before (review 043 G64-8).
fn with_dirty_tree_section(baton: &str, signal: &str) -> String {
    let mut kept: Vec<&str> = Vec::new();
    let mut in_warning = false;
    for line in baton.lines() {
        if line.trim_end() == DIRTY_TREE_HEADING {
            in_warning = true;
            continue;
        }
        if in_warning && line.starts_with("# ") {
            in_warning = false;
        }
        if !in_warning {
            kept.push(line);
        }
    }
    let body = kept.join("\n");
    format!(
        "{}\n\n{DIRTY_TREE_HEADING}\n\n\
         growlightd, before this session spawned: {signal}.\n\n\
         A prior session likely worked there and was cut off before committing. Review\n\
         `git status` in that repo before starting new work, and never discard changes\n\
         you have not reviewed. This guard is read-only: it reverted, staged and\n\
         committed nothing.\n",
        body.trim_end()
    )
}

/// The v2 member-baton copy (queue-v2-scheduling slice 006): write an entry
/// baton's contents VERBATIM into the member's baton path at spawn (§3.6 "At
/// spawn, growlightd copies the entry's baton into the member's baton path").
/// Unlike [`BatonSeeder::seed`] — the legacy template seed keyed to a
/// `(queue, part)` — this carries the exact per-entry state a paused entry
/// hands to its (possibly different) resuming member, with no re-templating.
impl crate::drive_loop::MemberBatonWriter for FsBatonStore {
    fn write(&self, agent: &str, baton: &str) -> Result<(), String> {
        let path = self.baton_path(agent);
        // The agent dir is created by the pre-approval generator on spawn, but
        // this write happens BEFORE that spawn (the SessionStart hook must find
        // it) — idempotent with `generate`'s create, same as the seeder.
        if let Some(dir) = path.parent() {
            fs::create_dir_all(dir)
                .map_err(|e| format!("create agent dir {}: {e}", dir.display()))?;
        }
        fs::write(&path, baton).map_err(|e| format!("write baton {}: {e}", path.display()))
    }
}

impl BatonStatusSource for FsBatonStore {
    fn baton_mtime(&self, agent: &str) -> Option<std::time::SystemTime> {
        fs::metadata(self.baton_path(agent))
            .and_then(|md| md.modified())
            .ok()
    }

    fn baton_slice(&self, agent: &str, item: &str) -> Option<String> {
        let raw = fs::read_to_string(self.baton_path(agent)).ok()?;
        let view = parse_baton(&raw);
        if view.item.as_deref() != Some(item) {
            return None;
        }
        // The frontmatter parse keeps a quoted value's quotes (`slice: "004"`).
        let slice = view.slice?.trim_matches('"').to_string();
        (!slice.is_empty()).then_some(slice)
    }

    fn status(&self, agent: &str) -> BatonRead {
        let per_member_path = self.baton_path(agent);
        let per_member_raw = fs::read_to_string(&per_member_path).ok();

        // Misroute fallback (task 042 / 035). A fleet member that rewrote its baton
        // to the LEGACY single-agent path instead of its per-member file left the
        // per-member baton as the stale spawn seed; reading THAT would misclassify
        // the exit (the 2026-07-07 `ITEM_COMPLETE` stall — the member finished but
        // growlightd read `IN_PROGRESS` from the seed). Honor the legacy baton over
        // the stale seed ONLY when every guard holds, so the fallback fires on an
        // ACTUAL misroute and never lets a stray single-agent baton shadow a live
        // member's real status:
        //   - stamped for THIS agent (`agent:` frontmatter) — one member's misroute
        //     is never read as another's;
        //   - carries a `status:` — a truncated legacy baton (frontmatter but no
        //     status) falls THROUGH to the per-member file instead of forcing a
        //     re-roll (hardening (b));
        //   - FRESHER than the per-member file — the member's most recent write
        //     landed on the legacy path (in normal operation the per-member write is
        //     always the fresher of the two);
        //   - does not CONTRADICT the per-member seed's `item:` — a real misroute
        //     writes the member's CURRENT item to the wrong path, so when BOTH
        //     sides name an item they must agree; a genuinely-stale single-agent
        //     baton for OTHER work names a different item and must not shadow,
        //     even if fresher (hardening (a) — correctness stops resting on the
        //     mtime invariant alone). An item ABSENT on either side is
        //     match-UNKNOWN, not a mismatch (task 044): the fleet protocol's
        //     step-7 "SHORT terminal baton (status ITEM_COMPLETE + one line)"
        //     legitimately omits `item:`, and that terminal handoff is exactly
        //     the misrouted write this fallback exists to honor — treating the
        //     omission as a mismatch silently read the stale seed's IN_PROGRESS
        //     and relapsed the 042 stall. The agent-stamp + freshness checks
        //     above stay the load-bearing guards in the unknown case.
        // The misroute is RETURNED as a diagnostic (not logged here): the drive loop
        // routes it through the tick log's exit entry-edge dedup, so a member latched
        // `Exited` and re-read every ~1s tick warns ONCE, not once per tick (task
        // 042; the eMMC/log-churn fix). The real fix (the member writes its own path
        // deterministically) is task 035; this keeps the fleet self-sustaining until
        // that lands.
        if let Some(legacy_path) = self.legacy_baton_path()
            && let Ok(legacy_raw) = fs::read_to_string(&legacy_path)
        {
            let legacy = parse_baton(&legacy_raw);
            // Hardening (a): the seed `item:` to cross-check against (absent when
            // the per-member file is missing/unparseable → the guard is
            // inapplicable and defers to the agent-stamp + fresher checks).
            let seed_item = per_member_raw
                .as_deref()
                .and_then(|raw| parse_baton(raw).item);
            // Reject only a POSITIVE mismatch (both sides name an item and they
            // differ); either side silent → match-unknown, defer to the guards
            // above (see the block comment — task 044).
            let item_matches = match (seed_item.as_deref(), legacy.item.as_deref()) {
                (Some(seed), Some(legacy_item)) => seed == legacy_item,
                _ => true,
            };
            if frontmatter_agent(&legacy_raw).as_deref() == Some(agent)
                && legacy.status.is_some()
                && legacy_is_fresher(&legacy_path, &per_member_path)
                && item_matches
            {
                return BatonRead {
                    status: legacy.status,
                    // The NEXT ACTION comes from the SAME (legacy) baton the status
                    // was read from, so the spin guard compares like with like even
                    // through the misroute fallback (task 038).
                    next_action: legacy.next_action,
                    misroute: Some((
                        legacy_path.display().to_string(),
                        per_member_path.display().to_string(),
                    )),
                };
            }
        }

        // A missing/unreadable baton is the clean-exit fallback (None → re-roll),
        // identical to the deferred source slice 001 shipped against. Parse ONCE and
        // carry both the status and the NEXT ACTION (the spin-guard progress signal,
        // task 038) off the same read.
        let view = per_member_raw
            .as_deref()
            .map(parse_baton)
            .unwrap_or_default();
        BatonRead {
            status: view.status,
            next_action: view.next_action,
            misroute: None,
        }
    }
}

/// The `agent:` frontmatter field of a baton, if present — used to confirm a
/// legacy-path write belongs to the agent being polled before falling back to it,
/// so one member's misroute can never be read as another member's status. Kept
/// local (the shared [`parse_baton`] intentionally does not surface `agent:`,
/// which single-agent batons omit).
fn frontmatter_agent(baton: &str) -> Option<String> {
    let mut lines = baton.lines();
    if lines.next().map(str::trim) != Some("---") {
        return None;
    }
    for line in lines {
        let line = line.trim();
        if line == "---" {
            break;
        }
        if let Some(v) = line.strip_prefix("agent:") {
            let v = v.trim();
            if !v.is_empty() {
                return Some(v.to_string());
            }
        }
    }
    None
}

/// Whether `legacy` was modified strictly AFTER `per_member` — the misroute signal
/// (the member's most recent baton write landed on the legacy path). A
/// missing/unreadable per-member file counts as older than any existing legacy
/// write; an unreadable legacy mtime never wins (no fallback).
fn legacy_is_fresher(legacy: &Path, per_member: &Path) -> bool {
    let mtime = |p: &Path| fs::metadata(p).and_then(|md| md.modified()).ok();
    match (mtime(legacy), mtime(per_member)) {
        (Some(l), Some(pm)) => l > pm,
        (Some(_), None) => true,
        _ => false,
    }
}

/// The per-member seed baton (pure) — the fleet analog of the single-agent loop's
/// bootstrap reseed (`softfig-cli`'s `seed_baton`), but keyed to the already-claimed
/// item instead of "read the queue and pick one". `status: IN_PROGRESS` so a member
/// that exits cleanly without rewriting the baton still re-rolls (a continue
/// status); the `item:`/`queue:` frontmatter is the slice's "reflects the claimed
/// item"; the NEXT ACTION + READ FIRST point the agent at the spec to flesh the
/// baton out from (mission + finish criteria live in the item doc, which the agent
/// reads — growlightd does not embed them, matching the single-agent reseed where
/// the agent fills them in on its first iteration).
fn seed_baton(
    garden_name: &str,
    agent: &str,
    queue: &str,
    part: &str,
    baton_path: &Path,
) -> String {
    // The full status vocabulary, sourced from the single shared list so the seed
    // can never drift from the classifier (cosmetic gap #3). A fleet member may
    // legitimately write any of these.
    let statuses = softfig_ipc::baton::STATUS_VOCABULARY.join(" / ");
    // The absolute per-member baton path, stamped into BOTH a `baton-path:`
    // frontmatter field and a prose "YOUR BATON FILE" anchor so the member knows
    // deterministically which file to rewrite at handoff — it can never guess the
    // legacy single-agent root `baton.md` and silently misroute its terminal
    // status (task 035). This is the WRITE-side root cure that makes 042's
    // read-side legacy fallback belt-and-suspenders.
    let baton_path = baton_path.display().to_string();
    format!(
        "---\n\
         loop: {garden_name}\n\
         mode: fleet\n\
         agent: {agent}\n\
         status: IN_PROGRESS\n\
         item: {part}\n\
         queue: {queue}\n\
         iteration: 0\n\
         baton-path: {baton_path}\n\
         ---\n\n\
         > YOUR BATON FILE — rewrite THIS exact path at every handoff: {baton_path}\n\n\
         # NEXT ACTION\n\
         You are fleet member `{agent}`, assigned backlog item `{part}` on queue `{queue}`.\n\
         Read its spec (the item doc under `growlight/backlog/`) and the protocol injected\n\
         above, reseed this baton from that spec (mission + finish criteria + the first\n\
         slice/step), then execute one coherent chunk of work. Hand off by rewriting your\n\
         baton at the path in `baton-path:` / the 'YOUR BATON FILE' anchor above (your\n\
         per-member `agents/<id>/baton.md` — NEVER the legacy root `baton.md`): set\n\
         `status:` to the right value from the growlight baton vocabulary\n\
         ({statuses}) — `IN_PROGRESS` carries the SAME part forward; at an item boundary\n\
         (`ITEM_COMPLETE` / `ITEM_DEFERRED`) run `set_item_status` then EXIT and the\n\
         orchestrator claims your next part (a fleet member never self-pulls).\n\n\
         # MISSION\n\
         Drive backlog item `{part}` to completion, handing off via this baton instead of\n\
         `/compact`.\n\n\
         # FINISH CRITERIA\n\
         (reseed from the item's spec on your first iteration)\n\n\
         # READ FIRST\n\
         - the item doc for `{part}` (its mission + finish criteria)\n\
         - `growlight/backlog/CLAUDE.md` — the queue table (status + order)\n\
         - `growlight/protocol.md` — your operating contract\n\n\
         # STATE\n\
         Seeded by growlightd on spawn (fleet member `{agent}`, item `{part}`).\n"
    )
}

/// The runtime **entries** dir — `$XDG_CONFIG_HOME/softfig/growlight/entries/`
/// in production — the per-entry baton namespace (queue v2 spec §3.6), sibling
/// to the runtime `agents/` dir [`FsBatonStore`] covers. Public (like
/// [`crate::fleet::runtime_growlight_dir`], the dir it extends) so
/// queue-v2-scheduling — and any verb that resolves a runtime baton path
/// without an assembled fleet — derives the SAME directory the store was built
/// over, and so the `entries/` tree can ride the same runtime-grant-root rule
/// the `agents/` tree already does.
pub fn runtime_entries_dir() -> PathBuf {
    crate::fleet::runtime_growlight_dir().join("entries")
}

/// The filesystem-backed **per-entry** baton store (queue v2 §3.6) over the
/// runtime `entries/` namespace — the sibling of [`FsBatonStore`] that v2 adds
/// WITHOUT touching the legacy per-member store. Where the member store keys
/// batons by agent id, this keys them by ENTRY id, because a paused entry may
/// be resumed by a different member (spec §2): the carried state follows the
/// work, not the worker. The member's own `agents/<id>/baton.md` still exists
/// and still feeds the SessionStart hook — at spawn, growlightd copies this
/// store's baton into it (spec §3.6). That copy is the drive loop's job, not
/// this store's; and growlightd is this store's only writer (the §6.3 roll
/// verbs), a member never touches `entries/` directly.
#[derive(Debug, Clone)]
pub struct FsEntryBatonStore {
    entries_dir: PathBuf,
    garden_name: String,
}

impl FsEntryBatonStore {
    /// Build a store over `entries_dir` (the runtime per-entry namespace)
    /// tagging seeds with `garden_name` (the garden root's file name, purely
    /// cosmetic — the same `loop:` tag as the member store).
    pub fn new(entries_dir: impl Into<PathBuf>, garden_name: impl Into<String>) -> Self {
        Self {
            entries_dir: entries_dir.into(),
            garden_name: garden_name.into(),
        }
    }

    /// This entry's baton path under `entries/<entry-id>/baton.md` (§3.6) — the
    /// one file `seed`, `read` and `write` share. The entry id is the TOP-LEVEL
    /// entry's id (a milestone dir name or a task NNN) — never a
    /// `<parent>/<sub>` path, because sub-milestones run inside their top-level
    /// entry and share its baton (§3.6).
    fn entry_path(&self, entry_id: &str) -> PathBuf {
        self.entries_dir.join(entry_id).join("baton.md")
    }

    /// Seed (or re-seed) an entry's baton from the template. Unlike the member
    /// store's same-item keep, a re-seed OVERWRITES: the entry baton is
    /// growlightd's template state, not a member's curated write-back, so a
    /// fresh template is always the correct contents when the caller says
    /// "seed". The entry dir is created here, mirroring the member store's
    /// create-dir-on-seed convention (idempotent with [`Self::write`]'s
    /// create), and a failed create errors fail-closed.
    ///
    /// `base_line` is the §8 first step — the drive loop's values, computed at
    /// first claim, where §8 says growlightd puts `create <branch> from <base>`
    /// (or `resume <branch>` for a branch that already exists) in the seeded
    /// baton. `None` seeds no line: an entry with no branch (a restack) has
    /// nothing to create. This store never computes git state.
    pub fn seed(&self, entry_id: &str, base_line: Option<FirstStep<'_>>) -> Result<(), String> {
        let path = self.entry_path(entry_id);
        if let Some(dir) = path.parent() {
            fs::create_dir_all(dir)
                .map_err(|e| format!("create entry dir {}: {e}", dir.display()))?;
        }
        let body = seed_entry_baton(&self.garden_name, entry_id, base_line, &path);
        fs::write(&path, body).map_err(|e| format!("write baton {}: {e}", path.display()))
    }

    /// Read an entry's baton. Fails closed: a missing dir, a missing file or an
    /// unreadable file all read as `None` (no baton — the caller's
    /// never-claimed signal), and `read` NEVER creates anything (seed is the
    /// only creator). Same convention as the member store's missing-baton read.
    pub fn read(&self, entry_id: &str) -> Option<String> {
        fs::read_to_string(self.entry_path(entry_id)).ok()
    }

    /// When an entry's baton was last written — its last handoff, since the
    /// §6.3 store step is this store's only post-seed writer. `None` when
    /// there is no baton or its metadata is unreadable.
    pub fn mtime(&self, entry_id: &str) -> Option<std::time::SystemTime> {
        fs::metadata(self.entry_path(entry_id))
            .and_then(|md| md.modified())
            .ok()
    }

    /// Write an entry's baton — the §6.3 handshake's store step ("growlightd
    /// stores the baton as the entry's baton"). Creates the entry dir when
    /// absent (idempotent with [`Self::seed`]'s create); a failed create or
    /// write errors fail-closed — the handshake turns that into a refusal,
    /// never a silent loss of the baton.
    pub fn write(&self, entry_id: &str, baton: &str) -> Result<(), String> {
        let path = self.entry_path(entry_id);
        if let Some(dir) = path.parent() {
            fs::create_dir_all(dir)
                .map_err(|e| format!("create entry dir {}: {e}", dir.display()))?;
        }
        fs::write(&path, baton).map_err(|e| format!("write baton {}: {e}", path.display()))
    }
}

/// The heading the §8 base line sits under in an entry baton.
const FIRST_STEP_HEADING: &str = "# FIRST STEP";

/// The §8 first step an entry baton carries: cut the entry's branch from the
/// recorded base, or — when the branch already exists with work on it (report
/// 171) — resume it as it is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FirstStep<'a> {
    Create { branch: &'a str, base: &'a str },
    Resume { branch: &'a str },
}

/// The §8 base line.
fn render_base_line(step: FirstStep<'_>) -> String {
    match step {
        FirstStep::Create { branch, base } => format!("create {branch} from {base}"),
        FirstStep::Resume { branch } => format!("resume {branch}"),
    }
}

/// Is `line` (no newline) exactly a base line [`render_base_line`] writes:
/// `create <branch> from <base>` or `resume <branch>`, single-space separated?
/// Anything longer (a hand-seeded `resume the WIP tree at ~/w/089 - do not
/// rebuild it`) is the human's prose, not the store's line (review 061 F13).
/// A branch or base never holds a space, so the shape is unambiguous.
fn is_seeded_base_line(line: &str) -> bool {
    let words: Vec<&str> = line.split(' ').collect();
    let named = |w: &&str| !w.is_empty();
    match words.as_slice() {
        ["create", branch, "from", base] => named(branch) && named(base),
        ["resume", branch] => named(branch),
        _ => false,
    }
}

/// `baton` with its §8 base line set to `step` (V18): the seed of a first claim
/// that failed still names the base that attempt computed, and the retry may
/// record another (or find the branch now exists, and swap `create` for
/// `resume`). Only a line of the exact shape the store seeds is rewritten
/// ([`is_seeded_base_line`]). Everything else is kept byte for byte, and a
/// baton with no such line is returned as it is, since it states no base to
/// disagree with.
pub(crate) fn with_base_line(baton: &str, step: FirstStep<'_>) -> String {
    let mut out = String::with_capacity(baton.len());
    let mut in_first_step = false;
    for line in baton.split_inclusive('\n') {
        if line.starts_with("# ") {
            in_first_step = line.trim_end() == FIRST_STEP_HEADING;
        } else if in_first_step && is_seeded_base_line(line.trim_end_matches('\n')) {
            out.push_str(&render_base_line(step));
            out.push('\n');
            continue;
        }
        out.push_str(line);
    }
    out
}

/// The per-entry seed baton (pure) — queue v2 §3.6's "seeded from the
/// template": today's member seed, re-keyed from the member to the ENTRY and
/// stripped of the member-specific fields (no `agent:`, no `queue:` — an entry
/// has neither; `item:` is the entry id, so the shared [`parse_baton`] still
/// reads it). `status: IN_PROGRESS` (a continue status, as in the member seed);
/// the NEXT ACTION is a placeholder — the entry's doc holds the real mission
/// and finish criteria, and the working member reseeds this baton from it on
/// its first iteration (growlightd does not embed them, matching the member
/// seed). The §8 base line is the drive loop's, passed in at first claim (spec
/// §8); `None` leaves the FIRST STEP section out.
fn seed_entry_baton(
    garden_name: &str,
    entry_id: &str,
    base_line: Option<FirstStep<'_>>,
    baton_path: &Path,
) -> String {
    let baton_path = baton_path.display().to_string();
    let first_step = base_line.map_or(String::new(), |step| {
        format!("{FIRST_STEP_HEADING}\n{}\n\n", render_base_line(step))
    });
    format!(
        "---\n\
         loop: {garden_name}\n\
         mode: fleet\n\
         status: IN_PROGRESS\n\
         item: {entry_id}\n\
         iteration: 0\n\
         baton-path: {baton_path}\n\
         ---\n\n\
         > ENTRY BATON for `{entry_id}` — growlightd's stored copy at `{baton_path}`. A member\n\
         > hands off through the roll verb's `baton` field (spec §6.3), which growlightd stores\n\
         > here; at spawn this file is copied into the member's own `agents/<id>/baton.md`, the\n\
         > file the SessionStart hook reads.\n\n\
         # NEXT ACTION\n\
         (placeholder — reseed this baton from the entry's doc on your first iteration)\n\n\
         {first_step}\
         # MISSION\n\
         Drive backlog entry `{entry_id}` to completion, handing off via this baton instead of\n\
         `/compact`.\n\n\
         # FINISH CRITERIA\n\
         (reseed from the entry's spec on your first iteration)\n\n\
         # READ FIRST\n\
         - the entry doc for `{entry_id}` (its mission + finish criteria)\n\
         - `growlight/backlog/queue.md` — the queue view (status + order)\n\
         - `growlight/protocol-fleet-v2.md` — your operating contract\n\n\
         # STATE\n\
         Seeded by growlightd (entry `{entry_id}`).\n"
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;
    use std::sync::Arc;

    fn store(dir: &Path) -> Arc<FsBatonStore> {
        Arc::new(FsBatonStore::new(dir.join("agents"), "garden"))
    }

    #[test]
    fn seed_then_read_back_round_trips_the_status() {
        let tmp = tempfile::tempdir().unwrap();
        let s = store(tmp.path());

        // No baton yet → the clean-exit fallback (None → re-roll), exactly like the
        // deferred source slice 001 shipped against.
        assert_eq!(
            s.status("builder").status,
            None,
            "no baton yet reads as None"
        );

        // Seed it: the member boots WITH a baton (no `(no baton yet)`), and the
        // reader reads back the seed's IN_PROGRESS continue status.
        s.seed("builder", "queue:build", "001-foo").expect("seeds");
        assert_eq!(
            s.status("builder").status.as_deref(),
            Some("IN_PROGRESS"),
            "a seeded member reads back its continue status",
        );

        // The seed reflects the claimed item: id + queue in the frontmatter, and a
        // runnable NEXT ACTION naming both.
        let raw = fs::read_to_string(s.baton_path("builder")).unwrap();
        let view = parse_baton(&raw);
        assert_eq!(
            view.item.as_deref(),
            Some("001-foo"),
            "seed names the claimed item"
        );
        assert!(
            raw.contains("queue: queue:build"),
            "seed names the claimed queue"
        );
        assert!(
            view.next_action
                .is_some_and(|na| na.contains("001-foo") && na.contains("queue:build")),
            "NEXT ACTION names the assigned item + queue",
        );
    }

    #[test]
    fn seed_next_action_enumerates_the_full_status_vocabulary() {
        // Cosmetic gap #3: the seed lists EVERY status an agent may write, sourced
        // from the shared `softfig-ipc` vocabulary so it can't drift.
        let tmp = tempfile::tempdir().unwrap();
        let s = store(tmp.path());
        s.seed("a1", "default", "t1").expect("seeds");
        let na = parse_baton(&fs::read_to_string(s.baton_path("a1")).unwrap())
            .next_action
            .expect("seed has a NEXT ACTION");
        for status in softfig_ipc::baton::STATUS_VOCABULARY {
            assert!(na.contains(status), "NEXT ACTION must list {status}");
        }
    }

    #[test]
    fn seed_stamps_the_per_member_baton_path() {
        // 035 write-side determinism: the member must be told its OWN absolute
        // baton path — in the `baton-path:` frontmatter AND a prose "YOUR BATON
        // FILE" anchor — so it can never guess the legacy single-agent root
        // `baton.md` and silently misroute its terminal status. Guards finish
        // criteria #1/#3 (042 owns the read-side fallback; this is the write cure).
        let tmp = tempfile::tempdir().unwrap();
        let s = store(tmp.path());
        s.seed("a", "default", "035").expect("seeds");

        let abs = s.baton_path("a").to_str().unwrap().to_string();
        assert!(
            abs.ends_with("/agents/a/baton.md"),
            "sanity: per-member baton path"
        );

        let raw = fs::read_to_string(s.baton_path("a")).unwrap();
        assert!(
            raw.contains(&format!("baton-path: {abs}")),
            "seed stamps the absolute baton path in a `baton-path:` frontmatter field",
        );
        assert!(
            raw.contains(&format!(
                "YOUR BATON FILE — rewrite THIS exact path at every handoff: {abs}"
            )),
            "seed stamps the absolute baton path in a prose anchor near the top of the body",
        );
        assert!(
            raw.contains("NEVER the legacy root `baton.md`"),
            "the NEXT ACTION steers the member away from the legacy root baton.md",
        );
        // The old, path-less "rewriting THIS baton" phrasing is what let a member
        // guess the legacy location — it must be gone.
        assert!(
            !raw.contains("rewriting THIS"),
            "seed no longer uses the ambiguous path-less 'rewriting THIS baton' phrasing",
        );
    }

    #[test]
    fn a_same_item_seed_keeps_the_members_own_baton() {
        // The restart-resume path: growlightd bounces, the boot reaper resets the
        // orphaned-`active` item to `queued`, and the loop fresh-starts the member
        // on the SAME item — through `seed`. The baton on disk is the member's
        // curated write-back from its last iteration; a same-item seed must keep
        // it (it IS the carry-forward), while a different-item seed replaces it.
        let tmp = tempfile::tempdir().unwrap();
        let s = store(tmp.path());
        s.seed("a1", "default", "020").expect("seeds");

        let curated = "---\nstatus: IN_PROGRESS\nitem: 020\n---\n\
                       # NEXT ACTION\nslice B on branch feat/020 — design is locked.\n";
        fs::write(s.baton_path("a1"), curated).unwrap();

        s.seed("a1", "default", "020")
            .expect("same-item re-seed is a keep");
        let kept = fs::read_to_string(s.baton_path("a1")).unwrap();
        assert_eq!(
            kept, curated,
            "a same-item seed preserves the curated baton"
        );

        s.seed("a1", "default", "021")
            .expect("new-item seed writes fresh");
        let fresh = parse_baton(&fs::read_to_string(s.baton_path("a1")).unwrap());
        assert_eq!(
            fresh.item.as_deref(),
            Some("021"),
            "a different-item seed replaces the stale baton",
        );
    }

    #[test]
    fn read_back_returns_the_agents_own_write_back() {
        let tmp = tempfile::tempdir().unwrap();
        let s = store(tmp.path());
        s.seed("a1", "default", "t1").expect("seeds");

        // The agent rewrites its baton at handoff (protocol step 5) — the store
        // reads back THAT terminal status, which is what slice 001's poll consumes.
        let rewritten =
            "---\nstatus: QUEUE_EMPTY\nitem: t1\niteration: 3\n---\n# NEXT ACTION\ndrained\n";
        fs::write(s.baton_path("a1"), rewritten).unwrap();
        assert_eq!(
            s.status("a1").status.as_deref(),
            Some("QUEUE_EMPTY"),
            "the read-back is the agent's own terminal status, not the seed",
        );
    }

    #[test]
    fn seed_carry_then_reseed_a_new_item_overwrites() {
        // A fresh start on a NEW item overwrites the prior baton (new work, fresh
        // seed); the carry-across-re-rolls property is the drive loop NOT calling
        // seed on a re-roll (proven in drive_loop), not anything the store enforces.
        let tmp = tempfile::tempdir().unwrap();
        let s = store(tmp.path());
        s.seed("a1", "default", "t1").expect("seeds");
        // Agent worked t1 then it drained; later a fresh start assigns t2.
        s.seed("a1", "default", "t2").expect("reseeds");
        let view = parse_baton(&fs::read_to_string(s.baton_path("a1")).unwrap());
        assert_eq!(
            view.item.as_deref(),
            Some("t2"),
            "a fresh seed reflects the new item"
        );
        assert_eq!(view.status.as_deref(), Some("IN_PROGRESS"));
    }

    #[test]
    fn baton_mtime_reads_the_file_metadata() {
        let tmp = tempfile::tempdir().unwrap();
        let s = store(tmp.path());
        assert_eq!(s.baton_mtime("a"), None, "no baton yet reads as no mtime");

        s.seed("a", "default", "t1").expect("seeds");
        let mtime = s.baton_mtime("a").expect("a seeded baton has an mtime");
        let file_mtime = std::fs::metadata(s.baton_path("a"))
            .unwrap()
            .modified()
            .unwrap();
        assert_eq!(mtime, file_mtime, "the trait reads the real file mtime");
    }

    #[test]
    fn baton_slice_reads_the_slice_only_for_the_same_item() {
        let tmp = tempfile::tempdir().unwrap();
        let s = store(tmp.path());
        assert_eq!(
            s.baton_slice("a", "t1"),
            None,
            "no baton yet reads as no slice"
        );

        std::fs::create_dir_all(s.baton_path("a").parent().unwrap()).unwrap();
        std::fs::write(
            s.baton_path("a"),
            "---\nstatus: IN_PROGRESS\nitem: t1\nslice: \"004\"\n---\n",
        )
        .unwrap();
        assert_eq!(
            s.baton_slice("a", "t1").as_deref(),
            Some("004"),
            "quotes are trimmed"
        );
        assert_eq!(
            s.baton_slice("a", "t2"),
            None,
            "a baton on another item names no slice"
        );

        std::fs::write(
            s.baton_path("a"),
            "---\nstatus: IN_PROGRESS\nitem: t1\n---\n",
        )
        .unwrap();
        assert_eq!(
            s.baton_slice("a", "t1"),
            None,
            "a task baton names no slice"
        );
    }

    /// A first spawn is attributed to the slice the baton on disk names, read
    /// before the claim's seed runs. A kept baton (same item) carries its slice
    /// through the seed; a fresh seed names none, so a first spawn on it is
    /// unattributed rather than guessed.
    #[test]
    fn a_first_spawn_reads_the_slice_a_kept_baton_names_and_never_guesses_for_a_fresh_seed() {
        let tmp = tempfile::tempdir().unwrap();
        let s = store(tmp.path());
        std::fs::create_dir_all(s.baton_path("a").parent().unwrap()).unwrap();
        std::fs::write(
            s.baton_path("a"),
            "---\nstatus: IN_PROGRESS\nitem: t1\nslice: \"004\"\n---\n",
        )
        .unwrap();

        // Same item: the seed keeps the baton, and the slice read before it is the baton's.
        assert_eq!(s.baton_slice("a", "t1").as_deref(), Some("004"));
        assert!(matches!(
            s.seed("a", "default", "t1"),
            Ok(SeedOutcome::Kept { .. })
        ));
        assert_eq!(
            s.baton_slice("a", "t1").as_deref(),
            Some("004"),
            "kept through the seed"
        );

        // Another item: the old baton's slice is not this item's, and the fresh seed names none.
        assert_eq!(s.baton_slice("a", "t2"), None);
        assert!(matches!(
            s.seed("a", "default", "t2"),
            Ok(SeedOutcome::Fresh)
        ));
        assert_eq!(
            s.baton_slice("a", "t2"),
            None,
            "a fresh seed names no slice"
        );
    }

    /// Review 043 G64-8: a second warning replaces the first in place — one
    /// current section, the rest of the baton byte for byte — and the baton
    /// parses exactly as it did before either.
    #[test]
    fn the_dirty_tree_warning_replaces_itself_and_leaves_the_parse_unchanged() {
        let tmp = tempfile::tempdir().unwrap();
        let s = store(tmp.path());
        let body = "---\nstatus: IN_PROGRESS\nitem: 064\nslice: 001\niteration: 3\n---\n\n\
                    # NEXT ACTION\n\nwire the guard\n\n# READ FIRST\n\n- the review\n";
        std::fs::create_dir_all(s.baton_path("a").parent().unwrap()).unwrap();
        std::fs::write(s.baton_path("a"), body).unwrap();

        s.warn_dirty_tree(
            "a",
            "boot dirty tree: x: /r has 2 uncommitted path(s), newest ~5s newer",
        )
        .unwrap();
        s.warn_dirty_tree(
            "a",
            "boot dirty tree: x: /r has 3 uncommitted path(s), newest ~9s newer",
        )
        .unwrap();
        let after = std::fs::read_to_string(s.baton_path("a")).unwrap();
        assert_eq!(
            after.matches(DIRTY_TREE_HEADING).count(),
            1,
            "one section: {after}"
        );
        assert!(
            after.contains("3 uncommitted") && !after.contains("2 uncommitted"),
            "{after}"
        );
        assert!(
            after.starts_with(body.trim_end()),
            "the rest is untouched: {after}"
        );
        assert_eq!(
            parse_baton(&after),
            parse_baton(body),
            "the parse is unchanged"
        );

        // A member that kept the warning above its own sections still loses
        // only the warning.
        let mid = format!("{}\n\n# NOTES\n\nmine\n", after.trim_end());
        let again =
            with_dirty_tree_section(&mid, "boot dirty tree: x: /r has 1 uncommitted path(s)");
        assert!(
            again.contains("# NOTES\n\nmine") && again.matches(DIRTY_TREE_HEADING).count() == 1
        );
    }

    #[test]
    fn seed_creates_the_agent_dir_when_absent() {
        // The seed runs BEFORE the pre-approval generator's create_dir_all on a
        // fresh start, so it must create the per-agent dir itself.
        let tmp = tempfile::tempdir().unwrap();
        let s = store(tmp.path());
        assert!(!s.baton_path("new").parent().unwrap().exists());
        s.seed("new", "default", "t9")
            .expect("creates the dir + seeds");
        assert!(
            s.baton_path("new").exists(),
            "the baton was written under a freshly-created dir"
        );
    }

    #[test]
    fn seed_fails_closed_when_the_dir_cannot_be_created() {
        // A FILE where the agents dir should be → create_dir_all under it fails →
        // the seed errors, which the drive loop turns into a fail-closed no-spawn.
        let tmp = tempfile::tempdir().unwrap();
        let blocker = tmp.path().join("agents");
        fs::write(&blocker, b"x").unwrap();
        let s = Arc::new(FsBatonStore::new(&blocker, "garden"));
        assert!(
            s.seed("a1", "default", "t1").is_err(),
            "an un-creatable dir fails closed"
        );
    }

    /// The legacy single-agent baton lives one level ABOVE the `agents/` namespace.
    fn legacy_path(dir: &Path) -> PathBuf {
        dir.join("baton.md")
    }
    /// Stamp a file's mtime deterministically so the fresher-wins comparison is not
    /// at the mercy of filesystem timestamp resolution.
    fn set_mtime(path: &Path, secs: u64) {
        std::fs::OpenOptions::new()
            .write(true)
            .open(path)
            .unwrap()
            .set_modified(std::time::UNIX_EPOCH + std::time::Duration::from_secs(secs))
            .unwrap();
    }

    /// TASK 042 / 035 — the misroute fallback. A fleet member that rewrote its
    /// terminal baton to the LEGACY single-agent path (the 2026-07-07 stall) left
    /// its per-member file as the stale spawn seed. When the legacy baton is fresher
    /// AND stamped for this agent, the store honors it — so growlightd reads the
    /// member's real `ITEM_COMPLETE` instead of the seed's `IN_PROGRESS` and the
    /// fleet-of-one continues.
    #[test]
    fn a_fresher_legacy_baton_stamped_for_this_agent_is_honored_over_the_stale_seed() {
        let tmp = tempfile::tempdir().unwrap();
        let s = store(tmp.path());

        // The per-member file is the stale spawn seed (IN_PROGRESS).
        s.seed("a", "default", "020").expect("seeds");
        assert_eq!(
            s.status("a").status.as_deref(),
            Some("IN_PROGRESS"),
            "seed reads IN_PROGRESS"
        );

        // The member wrote its REAL terminal handoff to the legacy path instead.
        let legacy = legacy_path(tmp.path());
        std::fs::write(
            &legacy,
            "---\nmode: fleet\nagent: a\nstatus: ITEM_COMPLETE\nitem: 020\niteration: 4\n---\n# NEXT ACTION\ndone\n",
        )
        .unwrap();
        set_mtime(&s.baton_path("a"), 1_000); // seed: older
        set_mtime(&legacy, 2_000); // misrouted terminal handoff: fresher

        let read = s.status("a");
        assert_eq!(
            read.status.as_deref(),
            Some("ITEM_COMPLETE"),
            "the fresher agent-stamped legacy write is honored over the stale per-member seed",
        );
        // The misroute is SURFACED (not logged per-call): the drive loop routes this
        // through the tick log's exit entry-edge so it warns once, not once per tick.
        assert!(
            read.misroute.is_some(),
            "honoring the legacy baton surfaces the misroute diagnostic to the caller",
        );
    }

    /// The fallback is PRECISE: a live member's own per-member write (the normal
    /// path) is always the freshest of the two, so an old legacy baton lying around
    /// on disk never shadows the real status.
    #[test]
    fn a_stale_legacy_baton_never_shadows_a_fresh_per_member_write() {
        let tmp = tempfile::tempdir().unwrap();
        let s = store(tmp.path());
        s.seed("a", "default", "020").expect("seeds");

        // A member that DID write its own per-member baton, freshly.
        std::fs::write(
            s.baton_path("a"),
            "---\nmode: fleet\nagent: a\nstatus: ITEM_COMPLETE\nitem: 020\n---\n# NEXT ACTION\ndone\n",
        )
        .unwrap();
        // A stale legacy baton (older) also stamped for this agent.
        let legacy = legacy_path(tmp.path());
        std::fs::write(&legacy, "---\nagent: a\nstatus: QUEUE_EMPTY\n---\n").unwrap();
        set_mtime(&legacy, 1_000); // older
        set_mtime(&s.baton_path("a"), 2_000); // the real write: fresher

        let read = s.status("a");
        assert_eq!(
            read.status.as_deref(),
            Some("ITEM_COMPLETE"),
            "the fresher per-member write wins — the stale legacy baton is ignored",
        );
        assert!(
            read.misroute.is_none(),
            "the normal per-member read reports no misroute"
        );
    }

    /// One member's misroute can never be read as ANOTHER member's status: the
    /// legacy baton is honored only when its `agent:` frontmatter matches the agent
    /// being polled.
    #[test]
    fn a_legacy_baton_for_a_different_agent_is_ignored() {
        let tmp = tempfile::tempdir().unwrap();
        let s = store(tmp.path());
        s.seed("b", "default", "021").expect("seeds"); // b's per-member seed

        // A fresher legacy baton — but stamped for agent `a`, not `b`.
        let legacy = legacy_path(tmp.path());
        std::fs::write(&legacy, "---\nagent: a\nstatus: ITEM_COMPLETE\n---\n").unwrap();
        set_mtime(&s.baton_path("b"), 1_000);
        set_mtime(&legacy, 2_000);

        assert_eq!(
            s.status("b").status.as_deref(),
            Some("IN_PROGRESS"),
            "a legacy write stamped for agent `a` is not honored when polling agent `b`",
        );
    }

    /// Hardening (a) — the item cross-check. A fresher, agent-stamped legacy baton
    /// that names a DIFFERENT item than the per-member seed is a genuinely-stale
    /// single-agent baton from OTHER work, not this member's misrouted handoff. It
    /// must NOT shadow the per-member status even though it is fresher: correctness
    /// no longer rests on the mtime invariant alone.
    #[test]
    fn a_fresher_legacy_baton_for_a_different_item_is_not_honored() {
        let tmp = tempfile::tempdir().unwrap();
        let s = store(tmp.path());
        s.seed("a", "default", "020").expect("seeds"); // per-member seed names item 020

        // A fresher, agent-stamped legacy baton — but for item 099, not 020.
        let legacy = legacy_path(tmp.path());
        std::fs::write(
            &legacy,
            "---\nmode: fleet\nagent: a\nstatus: ITEM_COMPLETE\nitem: 099\n---\n# NEXT ACTION\ndone\n",
        )
        .unwrap();
        set_mtime(&s.baton_path("a"), 1_000); // seed: older
        set_mtime(&legacy, 2_000); // stale single-agent leftover: fresher, wrong item

        let read = s.status("a");
        assert_eq!(
            read.status.as_deref(),
            Some("IN_PROGRESS"),
            "a fresher legacy baton for a DIFFERENT item does not shadow the per-member seed",
        );
        assert!(
            read.misroute.is_none(),
            "a mismatched-item legacy baton is not a misroute"
        );
    }

    /// TASK 044 — the protocol-shaped SHORT terminal baton. Fleet protocol step 7
    /// says "write a SHORT terminal baton (status ITEM_COMPLETE + one line)", so a
    /// misrouted terminal handoff plausibly OMITS `item:` — in exactly the terminal
    /// case the fallback exists to honor. An absent legacy `item:` is
    /// match-UNKNOWN (the agent-stamp + freshness guards carry the decision), not
    /// a mismatch: before this, `None != Some(seed)` silently failed the guard —
    /// no fallback AND no misroute diagnostic — so growlightd read the stale
    /// seed's IN_PROGRESS and the 042 stall relapsed.
    #[test]
    fn a_terminal_legacy_baton_missing_its_item_is_still_honored_and_diagnosed() {
        let tmp = tempfile::tempdir().unwrap();
        let s = store(tmp.path());
        s.seed("a", "default", "020").expect("seeds"); // per-member seed names item 020

        // The step-7 SHORT terminal handoff, misrouted to the legacy path:
        // agent-stamped, carries a status, fresher — but no `item:` line at all.
        let legacy = legacy_path(tmp.path());
        std::fs::write(
            &legacy,
            "---\nmode: fleet\nagent: a\nstatus: ITEM_COMPLETE\n---\n# NEXT ACTION\nfinished.\n",
        )
        .unwrap();
        set_mtime(&s.baton_path("a"), 1_000); // seed: older
        set_mtime(&legacy, 2_000); // misrouted terminal handoff: fresher

        let read = s.status("a");
        assert_eq!(
            read.status.as_deref(),
            Some("ITEM_COMPLETE"),
            "an item-less terminal legacy baton is honored (match-unknown, not mismatch)",
        );
        assert!(
            read.misroute.is_some(),
            "and the misroute diagnostic is surfaced — never a silent stale-seed read",
        );
    }

    /// Hardening (b) — the status-less fall-through. A truncated legacy baton with
    /// frontmatter but NO `status:` (a member killed mid-write) must fall THROUGH to
    /// the per-member file rather than force a re-roll on a `None` legacy status.
    #[test]
    fn a_status_less_legacy_baton_falls_through_to_the_per_member_file() {
        let tmp = tempfile::tempdir().unwrap();
        let s = store(tmp.path());
        s.seed("a", "default", "020").expect("seeds");

        // A fresher, agent-stamped, same-item legacy baton — but truncated: no status.
        let legacy = legacy_path(tmp.path());
        std::fs::write(
            &legacy,
            "---\nmode: fleet\nagent: a\nitem: 020\n---\n# NEXT ACTION\n",
        )
        .unwrap();
        set_mtime(&s.baton_path("a"), 1_000);
        set_mtime(&legacy, 2_000);

        let read = s.status("a");
        assert_eq!(
            read.status.as_deref(),
            Some("IN_PROGRESS"),
            "a status-less legacy baton falls through to the per-member file, not a re-roll",
        );
        assert!(
            read.misroute.is_none(),
            "a status-less legacy baton is not honored as a misroute"
        );
    }

    // --- queue v2 §3.6: the per-entry store (slice 007) -----------------------

    fn entry_store(dir: &Path) -> FsEntryBatonStore {
        FsEntryBatonStore::new(dir.join("entries"), "garden")
    }

    /// The seed→read round-trip: a never-claimed entry's template reads back
    /// with its continue status, the entry id, no §8 base line (none was given),
    /// and the stamped baton path; a read of a DIFFERENT entry stays `None`.
    #[test]
    fn seed_then_read_round_trips_the_template() {
        let tmp = tempfile::tempdir().unwrap();
        let s = entry_store(tmp.path());

        // No baton yet → `None` (the caller's never-claimed signal).
        assert_eq!(s.read("queue-v2-state"), None, "no baton yet reads as None");

        s.seed("queue-v2-state", None).expect("seeds");
        let raw = s.read("queue-v2-state").expect("reads back the seed");
        let view = parse_baton(&raw);
        assert_eq!(
            view.status.as_deref(),
            Some("IN_PROGRESS"),
            "a seeded entry reads back its continue status",
        );
        assert_eq!(
            view.item.as_deref(),
            Some("queue-v2-state"),
            "the seed names the entry in the `item:` field",
        );
        assert!(raw.contains("loop: garden"), "the seed tags the garden");
        assert!(
            !raw.contains("FIRST STEP") && !raw.contains("create "),
            "with no base line the seed names nothing to create: {raw}",
        );
        assert!(
            raw.contains("# NEXT ACTION"),
            "the seed has a NEXT ACTION section (the placeholder)",
        );
        let abs = s.entry_path("queue-v2-state").to_str().unwrap().to_string();
        assert!(
            abs.ends_with("/entries/queue-v2-state/baton.md"),
            "sanity: per-entry baton path"
        );
        assert!(
            raw.contains(&format!("baton-path: {abs}")),
            "the seed stamps the entry baton path in a `baton-path:` frontmatter field",
        );
        assert_eq!(
            s.read("other-entry"),
            None,
            "entries are isolated by id — another entry's read stays None",
        );
    }

    /// §8 at first claim: scheduling computes the branch/base values and
    /// re-seeds, so the stored baton carries the CONCRETE line, not the tokens.
    #[test]
    fn seed_renders_the_concrete_base_line_when_given() {
        let tmp = tempfile::tempdir().unwrap();
        let s = entry_store(tmp.path());
        s.seed(
            "queue-v2-state",
            Some(FirstStep::Create {
                branch: "feat/queue-v2-state",
                base: "main",
            }),
        )
        .expect("seeds");
        let raw = s.read("queue-v2-state").unwrap();
        assert!(
            raw.contains("create feat/queue-v2-state from main"),
            "the concrete §8 base line lands in the baton",
        );
        assert!(
            raw.contains(FIRST_STEP_HEADING),
            "the line sits under its heading"
        );
    }

    /// V18: a rewrite touches the base line alone, and only under FIRST STEP.
    #[test]
    fn with_base_line_changes_only_that_line() {
        let baton = "# NEXT ACTION\ncreate the fixture\n\n# FIRST STEP\ncreate feat/x from old\n\n\
                     # STATE\ncreate nothing\nno trailing newline";
        assert_eq!(
            with_base_line(
                baton,
                FirstStep::Create {
                    branch: "feat/x",
                    base: "new"
                }
            ),
            baton.replace("from old", "from new"),
        );
    }

    /// Report 171: a retry that finds the branch now exists swaps the line for
    /// `resume`, and back again, leaving the rest of the baton alone.
    #[test]
    fn with_base_line_swaps_create_and_resume() {
        let baton = "# FIRST STEP\ncreate feat/x from old\n\n# STATE\nresume nothing\n";
        let resumed = with_base_line(baton, FirstStep::Resume { branch: "feat/x" });
        assert_eq!(
            resumed,
            "# FIRST STEP\nresume feat/x\n\n# STATE\nresume nothing\n"
        );
        assert_eq!(
            with_base_line(
                &resumed,
                FirstStep::Create {
                    branch: "feat/x",
                    base: "abc"
                }
            ),
            "# FIRST STEP\ncreate feat/x from abc\n\n# STATE\nresume nothing\n",
        );
    }

    /// Review 061 F13: a hand-seeded FIRST STEP that merely begins `resume ` or
    /// `create ` is the human's instruction, not the store's one-line seed.
    #[test]
    fn with_base_line_keeps_hand_seeded_prose() {
        for line in [
            "resume the WIP tree at ~/w/089 - do not rebuild it",
            "create the branch by hand, then tell me",
            "resume  feat/x",
            "create feat/x from  main",
            "resume ",
        ] {
            let baton = format!("# FIRST STEP\n{line}\n\n# STATE\nx\n");
            assert_eq!(
                with_base_line(&baton, FirstStep::Resume { branch: "feat/x" }),
                baton,
                "{line:?} must survive",
            );
        }
    }

    /// A baton with no base line states no base, so there is nothing to rewrite.
    #[test]
    fn with_base_line_leaves_a_baton_without_one_alone() {
        for baton in [
            "",
            "# NEXT ACTION\ngo\n",
            "# FIRST STEP\nread the doc\n# STATE\ncreate x\n",
        ] {
            assert_eq!(
                with_base_line(
                    baton,
                    FirstStep::Create {
                        branch: "feat/x",
                        base: "new"
                    }
                ),
                baton
            );
        }
    }

    /// Unlike the member store's same-item keep, an entry re-seed OVERWRITES:
    /// the entry baton is growlightd's template state, so a same-entry re-seed
    /// (e.g. §8's first-claim re-seed with the base line) lands the new
    /// template, not the member's stored handoff.
    #[test]
    fn reseed_overwrites_the_stored_baton() {
        let tmp = tempfile::tempdir().unwrap();
        let s = entry_store(tmp.path());
        s.seed("e1", None).expect("seeds");

        s.write(
            "e1",
            "---\nstatus: ITEM_COMPLETE\nitem: e1\n---\n# NEXT ACTION\ndone\n",
        )
        .expect("writes");
        assert_eq!(
            parse_baton(&s.read("e1").unwrap()).status.as_deref(),
            Some("ITEM_COMPLETE"),
            "the handoff write lands",
        );

        s.seed("e1", None).expect("re-seeds");
        assert_eq!(
            parse_baton(&s.read("e1").unwrap()).status.as_deref(),
            Some("IN_PROGRESS"),
            "a re-seed overwrites the stored baton with the fresh template",
        );
    }

    /// §6.3's store step: growlightd writes the handoff baton verbatim, and the
    /// read back is byte-for-byte what was stored (write creates the dir when
    /// the entry was never seeded).
    #[test]
    fn write_round_trips_exactly_and_creates_the_dir() {
        let tmp = tempfile::tempdir().unwrap();
        let s = entry_store(tmp.path());
        let baton =
            "---\nstatus: ITEM_DEFERRED\nitem: t9\niteration: 3\n---\n# NEXT ACTION\ndeferred\n";
        s.write("t9", baton).expect("write creates the dir + file");
        assert_eq!(
            s.read("t9").unwrap(),
            baton,
            "read returns the stored baton verbatim"
        );
    }

    /// A FILE where the entries dir should be → `create_dir_all` under it fails
    /// → both writers error (the §6.3 handshake turns that into a refusal,
    /// never a silent loss of the baton).
    #[test]
    fn seed_and_write_fail_closed_when_the_dir_cannot_be_created() {
        let tmp = tempfile::tempdir().unwrap();
        let blocker = tmp.path().join("entries");
        fs::write(&blocker, b"x").unwrap();
        let s = FsEntryBatonStore::new(&blocker, "garden");
        assert!(
            s.seed("e1", None).is_err(),
            "an un-creatable dir fails the seed"
        );
        assert!(
            s.write("e1", "x").is_err(),
            "an un-creatable dir fails the write"
        );
    }

    /// A missing dir reads fail-closed as `None` — and read NEVER creates it
    /// (seed is the only creator, so a read can never fabricate state).
    #[test]
    fn read_fails_closed_on_a_missing_dir_and_never_creates() {
        let tmp = tempfile::tempdir().unwrap();
        let s = entry_store(tmp.path());
        let parent = s.entry_path("e1").parent().unwrap().to_path_buf();
        assert!(!parent.exists(), "fresh tempdir: no entries dir yet");
        assert_eq!(s.read("e1"), None, "a missing dir reads as no baton");
        assert!(
            !parent.exists(),
            "read never creates the entry dir — seed is the only creator"
        );
    }
}
