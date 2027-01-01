//! growlight Phase 2 — `softfig growlight init`, the pillar scaffolder.
//!
//! Idempotent retrofit (mirrors `migrate split`): materializes the `growlight/`
//! pillar via the same write/commit machinery as the Phase-1 MCP verbs, writes
//! the embedded templates (`protocol.md`, `protocol-fleet.md`, `memory-read.md`,
//! `memory-write.md`, `session-policy.md`), and performs
//! the spec §14 nav wiring (root `CLAUDE.md` top-level map + boundary row,
//! `meta/reserved-filenames.md`, `meta/conventions.md`). The garden/runtime
//! split is honoured: only the durable garden pillar is created here — the
//! churny runtime (`baton.md`, `usage.json`, `loop.json`, `questions.md` under
//! `$XDG_CONFIG_HOME/softfig/growlight/`) belongs to the Phase-2b launcher and
//! is written CLI-side, never committed.
//!
//! Everything folds into one `growlight_initialized` commit. A re-run on an
//! already-scaffolded garden creates nothing and makes no commit (no empty
//! commits) — only the missing pieces are filled, so the action is also
//! self-healing for a partially-built pillar.

use softfig_ipc::ErrorKind;
use softfig_ipc::verbs::{GrowlightInitArgs, GrowlightInitReply};
use softfig_vcs::Intent;

use super::super::{WorkTree, commit_now};
use super::paths;
use crate::daemon::{Daemon, DaemonInner};
use crate::handlers::{HandlerResult, require_unlocked};
use crate::server::err_to_response;

// ---- embedded templates (spec §11: "from embedded templates") ----------

/// The fixed operating contract, injected into every semi-auto loop session
/// (spec §7). It shares the intro through step 4, and step 6, byte for byte
/// with [`PROTOCOL_FLEET_V2_MD`], and ends on the same roll verbs, which keeperd
/// serves against the loop's own baton (report 203, ruling 4).
const PROTOCOL_MD: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../templates/growlight/protocol.md"
));
/// The legacy fleet-member variant of the contract — identical to
/// [`PROTOCOL_FLEET_V2_MD`] through step 2b; step 7 does NOT self-pull (the
/// orchestrator owns the queue). growlightd injects it under the legacy queue
/// (fleet-member-model slice 002); it retires with the legacy backend (report 204).
const PROTOCOL_FLEET_MD: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../templates/growlight/protocol-fleet.md"
));
/// The queue-v2 fleet-member variant (queue-v2-git slice 005) — the legacy
/// [`PROTOCOL_FLEET_MD`] plus the §10 v2 changes (roll verbs, the cap, planning,
/// declared lines). growlightd injects this instead of the legacy file only when
/// `queue = "v2"`; the legacy file is byte-unchanged.
const PROTOCOL_FLEET_V2_MD: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../templates/growlight/protocol-fleet-v2.md"
));
/// The claude-memory rules opencode sessions get by `{file:}` reference: the read
/// half always, the write half only where memory is writable (opencode-v2-repin
/// slice 005).
/// Embedded once, in `softfig_ipc::agents`, which `softfig agents scaffold`
/// also rewrites them from on every install and upgrade (spec-depth §8c).
use softfig_ipc::agents::{MEMORY_READ_MD, MEMORY_WRITE_MD};
/// The editable two-budget policy (spec §8).
const SESSION_POLICY_MD: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../templates/growlight/session-policy.md"
));
/// The commented default `config/growlight.toml` fleet config (config-in-garden):
/// the SAME template onboard ships for fresh gardens, included so the
/// retrofit-scaffold and the fresh-scaffold can't drift. Seeded gate-off.
const GROWLIGHT_TOML: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../templates/default-garden/config/growlight.toml"
));

// ---- nav-wiring content (spec §14) -------------------------------------

/// Boundary-table heading in both the prototype and default-garden `CLAUDE.md`.
const BOUNDARY_HEADING: &str = "Where does X belong? (boundary decision table)";

const MAP_BULLET: &str = "- `growlight/` — the autonomous work-loop pillar: protocol, backlog \
(milestones + tasks), and the append-only baton-log. Set up by `softfig growlight init`, driven \
by `softfig growlight start`.";

const BOUNDARY_ROW: &str = "| the autonomous work loop, the build queue/baton, handing off \
between sessions | `growlight/` | `meta/spec-growlight.md` for the design |";

const RESERVED_HEADING: &str = "growlight pillar reserved names";
const RESERVED_BODY: &str = "The growlight work-loop pillar (`growlight/`, set up by \
`softfig growlight init`) reserves four more names *within it*:\n\n\
- `backlog/` — the work queue (milestones + tasks); status/order live in its managed queue \
table.\n\
- `baton-log/` — append-only numbered iteration entries (audit; never injected).\n\
- `protocol.md` — the fixed loop operating contract, injected each session.\n\
- `session-policy.md` — the editable two-budget policy.\n\n\
See `meta/spec-growlight.md` and `journal/decisions/decision-growlight-loop.md`.";

const CONVENTIONS_HEADING: &str = "Agent runtime state lives outside the garden";
const CONVENTIONS_BODY: &str = "The `growlight/` work-loop pillar holds **durable** loop \
knowledge (protocol, backlog, baton-log) in the garden, but the loop's **churny runtime** — the \
current baton, the budget `usage.json`, the offline `questions.md` form, and the generated \
launcher settings — does **not** live in the garden. It lives in the app's own config namespace \
(`$XDG_CONFIG_HOME/softfig/growlight/`), regenerated by the app and never hand-placed.\n\n\
This is a deliberate exception to \"concept folders hold stable knowledge; `snapshots/` holds \
mutating state\": that rule covers state worth versioning in the garden, whereas agent scratch is \
disposable per-session runtime, not garden history. See `meta/spec-growlight.md` and \
`journal/decisions/decision-growlight-loop.md`.";

// ---- handler -----------------------------------------------------------

pub fn growlight_init(daemon: &Daemon, args: serde_json::Value) -> HandlerResult {
    let _args: GrowlightInitArgs = serde_json::from_value(args)
        .map_err(|e| (ErrorKind::BadArgs, format!("growlight_init args: {e}")))?;

    let mut inner = daemon.inner.lock().unwrap();
    require_unlocked(&inner)?;
    let keyfile = inner.keyfile().to_string();

    let mut created = Vec::new();
    let mut skipped = Vec::new();
    let mut nav_wired = Vec::new();

    {
        let wt = WorkTree::new(daemon, &inner);

        // Pillar files (create-if-absent; status/order in backlog/CLAUDE.md is
        // never clobbered if the MCP verbs already seeded it). The numbered
        // folders get a `.seq` seed so their first entry counts from 001,
        // materializing the dir as a tracked entity at the same time.
        let pillar: [(String, String); 14] = [
            (paths::pillar_claude(&keyfile), paths::pillar_claude_stub()),
            (paths::protocol_md(), PROTOCOL_MD.to_string()),
            (paths::protocol_fleet_md(), PROTOCOL_FLEET_MD.to_string()),
            (
                paths::protocol_fleet_v2_md(),
                PROTOCOL_FLEET_V2_MD.to_string(),
            ),
            (paths::memory_read_md(), MEMORY_READ_MD.to_string()),
            (paths::memory_write_md(), MEMORY_WRITE_MD.to_string()),
            (paths::session_policy_md(), SESSION_POLICY_MD.to_string()),
            (paths::backlog_claude(&keyfile), paths::backlog_claude_stub()),
            (format!("{}/.seq", paths::tasks_dir()), "0\n".to_string()),
            (paths::baton_log_claude(&keyfile), paths::baton_log_claude_stub()),
            (
                format!("{}/.seq", paths::baton_log_dir()),
                "0\n".to_string(),
            ),
            (
                super::reports::reports_claude(),
                super::reports::reports_claude_stub(),
            ),
            (
                super::reports::reports_index(),
                super::reports::reports_index_stub(),
            ),
            (
                format!("{}/.seq", super::reports::reports_dir()),
                "0\n".to_string(),
            ),
        ];
        for (rel, content) in &pillar {
            create_if_absent(&wt, rel, content, &mut created, &mut skipped)?;
        }

        // config-in-garden: the fleet config gate lives in `config/growlight.toml`
        // (daemon config, NOT a pillar file), seeded commented-off so an existing
        // garden gets the file the new growlightd reads through the mount. Onboard
        // ships the same template for fresh gardens.
        let growlight_toml = format!(
            "{}/{}",
            softfig_ipc::GARDEN_CONFIG_DIR,
            softfig_ipc::GROWLIGHT_CONFIG_FILE
        );
        create_if_absent(
            &wt,
            &growlight_toml,
            GROWLIGHT_TOML,
            &mut created,
            &mut skipped,
        )?;

        // §14 nav wiring — best-effort + idempotent. Each edit is skipped when
        // the doc is absent (a minimal garden), sealed, or already wired.
        wire_nav_doc(&wt, &inner, &keyfile, &mut nav_wired, |content| {
            let mut doc = content.to_string();
            let mut changed = false;
            if let Some(new) = nav::insert_after_last_prefixed(
                &doc,
                "Top-level map",
                "- ",
                "growlight/",
                MAP_BULLET,
            ) {
                doc = new;
                changed = true;
            }
            if let Some(new) = nav::insert_after_last_prefixed(
                &doc,
                BOUNDARY_HEADING,
                "|",
                "growlight/",
                BOUNDARY_ROW,
            ) {
                doc = new;
                changed = true;
            }
            changed.then_some(doc)
        })?;
        wire_nav_doc(
            &wt,
            &inner,
            "meta/reserved-filenames.md",
            &mut nav_wired,
            |content| add_section_opt(content, RESERVED_HEADING, RESERVED_BODY),
        )?;
        wire_nav_doc(
            &wt,
            &inner,
            "meta/conventions.md",
            &mut nav_wired,
            |content| add_section_opt(content, CONVENTIONS_HEADING, CONVENTIONS_BODY),
        )?;
    }

    // Nothing to do → don't mint an empty commit (mirrors set_item_status).
    if created.is_empty() && nav_wired.is_empty() {
        let tip = current_tip(&inner)?;
        return Ok(serde_json::to_value(GrowlightInitReply {
            created,
            skipped,
            nav_wired,
            committed: false,
            hash: tip,
        })
        .unwrap());
    }

    let payload = serde_json::json!({ "created": created, "nav_wired": nav_wired });
    let intent = Intent::new("growlight_initialized", payload)
        .map_err(|e| (ErrorKind::Internal, e.to_string()))?;
    let hash = commit_now(&mut inner, intent)?;

    Ok(serde_json::to_value(GrowlightInitReply {
        created,
        skipped,
        nav_wired,
        committed: true,
        hash: hash.to_string(),
    })
    .unwrap())
}

// ---- helpers -----------------------------------------------------------

/// Write `content` to `rel` only if it doesn't already exist, recording the
/// outcome. Routes through the [`WorkTree`] so a FUSE-mode scaffold stages into
/// the overlay instead of self-writing the mount under `inner`.
fn create_if_absent(
    wt: &WorkTree,
    rel: &str,
    content: &str,
    created: &mut Vec<String>,
    skipped: &mut Vec<String>,
) -> Result<(), (ErrorKind, String)> {
    if wt.exists(rel) {
        skipped.push(rel.to_string());
        return Ok(());
    }
    wt.write(rel, content.as_bytes())?;
    created.push(rel.to_string());
    Ok(())
}

/// Read an existing nav doc (skipping absent/sealed/non-UTF-8 ones), apply
/// `edit`, and write it back when `edit` reports a change. Best-effort: a
/// missing doc on a minimal garden is a no-op, not an error.
fn wire_nav_doc(
    wt: &WorkTree,
    inner: &DaemonInner,
    rel: &str,
    nav_wired: &mut Vec<String>,
    edit: impl FnOnce(&str) -> Option<String>,
) -> Result<(), (ErrorKind, String)> {
    let Some(content) = crate::actions::sections::read_if_unprotected(wt, inner, rel) else {
        return Ok(());
    };
    if let Some(new) = edit(&content) {
        wt.write(rel, new.as_bytes())?;
        nav_wired.push(rel.to_string());
    }
    Ok(())
}

/// `add_section`, mapping any error (incl. an already-present heading) to
/// `None` so the nav wiring stays idempotent + best-effort.
fn add_section_opt(content: &str, heading: &str, body: &str) -> Option<String> {
    crate::actions::sections::edit::add_section(content, heading, body).ok()
}

/// The current tip as a hex string (empty if there are no commits yet).
fn current_tip(inner: &DaemonInner) -> Result<String, (ErrorKind, String)> {
    Ok(inner
        .repo
        .as_ref()
        .expect("unlocked")
        .tip()
        .map_err(|e| err_to_response(e.into()))?
        .map(|h| h.to_string())
        .unwrap_or_default())
}

// ---- embedded-template content guard -----------------------------------

#[cfg(test)]
mod template_tests {
    use super::{PROTOCOL_FLEET_MD, PROTOCOL_FLEET_V2_MD, PROTOCOL_MD};

    /// The text between `from` and `to` in `doc`; panics naming the marker that
    /// is missing.
    fn between<'a>(doc: &'a str, from: &str, to: &str) -> &'a str {
        doc.split_once(from)
            .unwrap_or_else(|| panic!("protocol has {from:?}"))
            .1
            .split_once(to)
            .unwrap_or_else(|| panic!("{from:?} is followed by {to:?}"))
            .0
    }

    /// Report 203, ruling 4: semi and fleet share the roll verbs, so the semi
    /// protocol is the v2 fleet protocol up to the handoff. The intro through
    /// step 4 is the SAME text; step 5 (handoff) differs, because keeperd writes
    /// the loop baton and the human runs /clear, where growlightd stores the
    /// entry's baton and picks for a member.
    #[test]
    fn semi_and_v2_protocols_share_the_intro_through_step_4() {
        let head = |doc: &'static str| {
            doc.split_once("\n5. HANDOFF.")
                .expect("protocol has a step 5")
                .0
        };
        assert_eq!(
            head(PROTOCOL_MD),
            head(PROTOCOL_FLEET_V2_MD),
            "the shared semi/v2 prefix must stay byte-identical"
        );
    }

    #[test]
    fn semi_and_v2_protocols_share_step_6() {
        assert_eq!(
            between(PROTOCOL_MD, "\n6. STUCK.", "\n7. DONE."),
            between(PROTOCOL_FLEET_V2_MD, "\n6. STUCK.", "\n7. DONE."),
            "step 6 must stay byte-identical between the semi and v2 protocols"
        );
    }

    #[test]
    fn semi_protocol_ends_on_the_roll_verbs_and_picks_through_keeperd() {
        // Rewrapped prose: compare on single-spaced text.
        let s = PROTOCOL_MD.split_whitespace().collect::<Vec<_>>().join(" ");
        for verb in [
            "`growlight_add_follow_up_session`",
            "`growlight_complete_slice`",
            "`growlight_complete_entry`",
            "`growlight_block`",
        ] {
            assert!(s.contains(verb), "semi protocol must name {verb}");
        }
        // Ruling 10: the pick is a semi-stamped `queue_update_entry … active`.
        let pick = between(PROTOCOL_MD, "\n7c. PICK.", "\n8. PLANNING.");
        let pick = pick.split_whitespace().collect::<Vec<_>>().join(" ");
        assert!(pick.contains("`queue_update_entry`") && pick.contains("`status = active`"));
        assert!(pick.contains("`slice = <its first open slice>`"));
        for code in ["`entry_claimed_by_semi`", "`not_queued`", "`bad_baton`"] {
            assert!(pick.contains(code), "step 7c must say what {code} means");
        }
        // The claims list boot-check injects (cmd_growlight `render_other_claims`).
        assert!(pick.contains("OTHER SEMI LOOPS' CLAIMS (do not pick these)"));
        // Rulings 3 and 7: a block asks @human, and the owner's answer unblocks.
        assert!(s.contains("`softfig growlight answer <loop id> \"...\"`"));
        // keeperd stamps the loop baton: the session keeps `session:` and `item:`.
        assert!(s.contains("`session:` (your loop id; never change it)"));
        // The legacy single-agent endings are gone: keeperd applies the queue
        // change and logs the baton, and the root baton is not the loop's.
        for legacy in [
            "set_item_status <id> deferred",
            "pull the next active backlog item",
            "root `baton.md` IS your baton",
            "7. QUEUE",
        ] {
            assert!(
                !s.contains(legacy),
                "semi protocol must not keep {legacy:?}"
            );
        }
    }

    /// The boundary between the shared steps (intro–2b) and the v2-specific
    /// continuation (step 3, WORK) for the fleet/v2 pair (queue-v2-git slice
    /// 005). The v2 protocol is the fleet protocol plus §10's changes, so
    /// everything before step 3 is the SAME text. Step 3 itself differs on
    /// purpose (V9: a v2 entry's branch lives in queue.toml, not a `## Branch
    /// policy`), so the guard stops before it.
    const STEP_3: &str = "\n3. WORK.";

    #[test]
    fn fleet_and_v2_protocols_share_the_intro_through_step_2b() {
        let f = PROTOCOL_FLEET_MD
            .split_once(STEP_3)
            .expect("fleet protocol has a step 3")
            .0;
        let v = PROTOCOL_FLEET_V2_MD
            .split_once(STEP_3)
            .expect("v2 protocol has a step 3")
            .0;
        // The intro + steps 1–2b are the SAME text — the v2 file is the legacy
        // fleet protocol plus §10's changes, so a shared step edited in one file
        // fails this until both are synced.
        assert_eq!(f, v, "the shared fleet/v2 prefix must stay byte-identical");
    }

    #[test]
    fn v2_protocol_commits_on_the_entry_branch_never_main() {
        // V9: v2 entry docs never declare a `## Branch policy` (the branch lives
        // in queue.toml), so the legacy "per its `## Branch policy` … main only
        // if it declares none" wording read as permission to commit on main.
        let v = PROTOCOL_FLEET_V2_MD;
        let work = between(v, "\n3. WORK.", "\n3b. DAEMON RESTART");
        let handoff = between(v, "\n5. HANDOFF.", "\n6. STUCK.");
        for (name, step) in [("step 3", work), ("step 5", handoff)] {
            // Rewrapped prose: compare on single-spaced text.
            let step = step.split_whitespace().collect::<Vec<_>>().join(" ");
            assert!(
                step.contains("entry's `branch`") && step.contains("FIRST STEP"),
                "v2 {name} must say to commit on the entry's `branch` (queue.toml / baton FIRST STEP)"
            );
            assert!(step.contains("never main"), "v2 {name} must say never main");
            assert!(
                !step.contains("Branch policy") && !step.contains("main only"),
                "v2 {name} must not keep the legacy branch-policy / main-only wording"
            );
        }
        // The legacy fleet protocol keeps the `## Branch policy` wording.
        let legacy = PROTOCOL_FLEET_MD
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ");
        assert!(legacy.contains("commit on main only when the item declares no branch policy"));
    }

    #[test]
    fn v2_protocol_leaves_deferred_verification_to_the_verb() {
        // V10: `queue_v2_deferred` replaces the whole `## Deferred verification`
        // section (down to the next same-or-higher heading), so a runbook the
        // member hand-wrote there is lost. The verb is the only writer; step 7b
        // must not tell the member to write the section itself.
        let step = PROTOCOL_FLEET_V2_MD
            .split_once("\n7b. DEFERRED VERIFICATION.")
            .expect("v2 protocol has a step 7b")
            .1
            .split_once("\n8. THE CAP.")
            .expect("step 7b is followed by step 8")
            .0;
        let step = step.split_whitespace().collect::<Vec<_>>().join(" ");
        assert!(
            !step.contains("in the item doc under"),
            "v2 step 7b must not tell the member to hand-write the section"
        );
        assert!(
            step.contains("only writer of the item doc's `## Deferred verification` section"),
            "v2 step 7b must name the verb as the only writer"
        );
        // The legacy fleet protocol (no such verb) still hand-writes it.
        assert!(PROTOCOL_FLEET_MD.contains("under a `## Deferred verification`"));
    }

    #[test]
    fn v2_protocol_keeps_step_3c_byte_identical() {
        // Step 3c (REPORT) sits between the changed 3b and 4, so it is outside the
        // shared-prefix guard — assert it stays byte-identical on its own.
        fn section(doc: &str) -> &str {
            doc.split_once("3c. REPORT.")
                .expect("protocol has a step 3c")
                .1
                .split_once("4. HUMAN CHECKPOINTS.")
                .expect("step 3c is followed by step 4")
                .0
        }
        assert_eq!(
            section(PROTOCOL_FLEET_MD),
            section(PROTOCOL_FLEET_V2_MD),
            "step 3c must stay byte-identical between the fleet and v2 protocols"
        );
    }

    #[test]
    fn v2_protocol_carries_the_section_10_changes() {
        // Each §10 change is pinned so an edit can't silently regress the v2
        // contract: the roll/close verbs must be named, and the legacy handoff
        // endings it replaces must be gone.
        let v = PROTOCOL_FLEET_V2_MD;
        for verb in [
            "`growlight_add_follow_up_session`",
            "`growlight_complete_slice`",
            "`growlight_block`",
            "`growlight_complete_entry`",
            "`growlight_add_sub_milestone`",
            "`slice_insert`",
        ] {
            assert!(v.contains(verb), "v2 protocol must name {verb}");
        }
        assert!(v.contains("Never edit a `> Model:`, `> Grants:` or `> Worktree:` line"));
        assert!(v.contains("Do NOT call `set_item_status`"));
        // V1: a restack never rewrites a branch that tracks an upstream.
        let restack = v
            .split_once("11. RESTACK.")
            .expect("v2 protocol has a restack step")
            .1;
        assert!(restack.contains("never rewrite a branch that tracks an upstream"));
        assert!(restack.contains("git for-each-ref --format='%(upstream)' refs/heads/<branch>"));
        assert!(restack.contains("`growlight_block`, `kind = human`"));
        // The legacy endings §10 replaces are gone from the v2 text.
        assert!(
            !v.contains("log_baton"),
            "v2 protocol must not keep log_baton"
        );
        assert!(
            !v.contains("set status STUCK"),
            "v2 protocol must not keep the legacy STUCK ending"
        );
        assert!(
            !v.contains("status BLOCKED_ON_HUMAN"),
            "v2 protocol must not keep the legacy BLOCKED_ON_HUMAN ending"
        );
    }

    /// Task 048 leg C: §2b's budget rule must stay a `resets_at` judgement, not
    /// an age one. The prose is the only thing that makes a *member* refuse to
    /// echo a fossil's percentage into its baton head (there is no code path
    /// between the file and the member), so an edit that drops the rule is a
    /// silent regression of the 048 fix — this pins it.
    #[test]
    fn session_budget_step_judges_a_window_by_its_reset_boundary() {
        // §2b lives in the shared prefix, so asserting once per protocol keeps
        // both honest even if the drift guard above is ever relaxed.
        for (name, doc) in [
            ("single-agent", PROTOCOL_MD),
            ("fleet", PROTOCOL_FLEET_MD),
            ("v2", PROTOCOL_FLEET_V2_MD),
        ] {
            let step = doc
                .split_once("2b. SESSION BUDGET")
                .unwrap_or_else(|| panic!("{name} protocol has a step 2b"))
                .1
                .split_once("\n\n3. ")
                .unwrap_or_else(|| panic!("{name} step 2b is followed by step 3"))
                .0;

            // The judgement: per-window boundary, explicitly not the file's age.
            assert!(
                step.contains("`resets_at`") && step.contains("never by the file's age"),
                "{name} §2b must judge a window by its own resets_at, not the reading's age",
            );
            // The honesty rule: an unusable window is omitted, never carried over.
            assert!(
                step.contains("OMIT `session_5h_pct` / `session_7d_pct`"),
                "{name} §2b must tell the member to omit an unvouchable percentage",
            );
            assert!(
                step.contains("instead of carrying the previous baton's number forward"),
                "{name} §2b must name the fossil-echo it is forbidding",
            );
            // Halting is gated on a vouchable reading, and only on that.
            assert!(
                step.contains("vouchable 5h reading is >= 85%")
                    && step.contains("vouchable 7d >= 90%"),
                "{name} §2b must gate the halt thresholds on a vouchable reading",
            );
            assert!(
                step.contains("An unusable reading is not a halt"),
                "{name} §2b must say an unusable reading does not itself halt the loop",
            );
            // And the prose points at the same judgement in code, so the two
            // cannot drift apart unnoticed.
            assert!(
                step.contains("`RateWindow::vouchable_pct_at`"),
                "{name} §2b must name the code that implements the same rule",
            );
        }
    }

    #[test]
    fn only_the_semi_loop_picks_and_only_in_its_next_session() {
        // Semi (no orchestrator): step 7 ends the session on the verb, and the
        // loop's next session picks through keeperd (step 7c), never by hand.
        let done = between(PROTOCOL_MD, "\n7. DONE.", "\n7b. DEFERRED VERIFICATION.");
        let done = done.split_whitespace().collect::<Vec<_>>().join(" ");
        assert!(
            done.contains("the loop's next session picks (step 7c)"),
            "semi step 7 hands the pick to the next session",
        );
        assert!(
            !done.contains("pull the next"),
            "semi step 7 must not self-pull"
        );

        // A legacy fleet member NEVER self-pulls — the orchestrator owns
        // continuation.
        let fleet_tail = &PROTOCOL_FLEET_MD[PROTOCOL_FLEET_MD.find("7. QUEUE").unwrap()..];
        assert!(
            !fleet_tail.contains("pull the next"),
            "fleet step 7 must NOT self-pull",
        );
        assert!(
            fleet_tail.contains("orchestrator") && fleet_tail.contains("self-pull"),
            "fleet step 7 names the orchestrator-owns-continuation contract",
        );
    }
}

// ---- pure nav-table editing -------------------------------------------
//
// Split out so it's daemon-free unit-testable. The transforms target the two
// shared headings present in both the prototype and the default-garden
// `CLAUDE.md`; everything outside the touched line is byte-preserved across the
// `split('\n')` / `join('\n')` round-trip.

mod nav {
    /// Parse an ATX heading line → `(level, text)`. `None` for a non-heading
    /// (`#hashtag`, `#!/bin/sh`, plain text).
    fn atx(line: &str) -> Option<(usize, &str)> {
        let t = line.trim_start();
        let hashes = t.bytes().take_while(|&b| b == b'#').count();
        if hashes == 0 || hashes > 6 {
            return None;
        }
        let rest = &t[hashes..];
        if rest.is_empty() {
            return Some((hashes, ""));
        }
        if !rest.starts_with(' ') {
            return None;
        }
        Some((hashes, rest.trim()))
    }

    /// `[heading_line, section_end)` for the first section whose heading text
    /// equals `heading`, fence-aware. `None` if the heading is absent.
    fn section_range(lines: &[&str], heading: &str) -> Option<(usize, usize)> {
        let mut in_fence = false;
        let mut start = None;
        for (i, line) in lines.iter().enumerate() {
            let t = line.trim_start();
            if t.starts_with("```") || t.starts_with("~~~") {
                in_fence = !in_fence;
                continue;
            }
            if in_fence {
                continue;
            }
            if let Some((level, text)) = atx(line)
                && text == heading
            {
                start = Some((i, level));
                break;
            }
        }
        let (hline, hlevel) = start?;
        let mut in_fence = false;
        let mut end = lines.len();
        for (i, line) in lines.iter().enumerate().skip(hline + 1) {
            let t = line.trim_start();
            if t.starts_with("```") || t.starts_with("~~~") {
                in_fence = !in_fence;
                continue;
            }
            if in_fence {
                continue;
            }
            if let Some((level, _)) = atx(line)
                && level <= hlevel
            {
                end = i;
                break;
            }
        }
        Some((hline, end))
    }

    /// Insert `new_line` immediately after the last line in section `heading`
    /// whose trimmed text starts with `line_prefix` (a list bullet `- `, or a
    /// table row `|`). `None` — leaving the doc untouched — if the section is
    /// absent, already contains `marker`, or has no `line_prefix` line. This is
    /// what makes the wiring idempotent and table/list aware (naive
    /// section-append would land after the section's trailing prose / `---`).
    pub fn insert_after_last_prefixed(
        content: &str,
        heading: &str,
        line_prefix: &str,
        marker: &str,
        new_line: &str,
    ) -> Option<String> {
        let lines: Vec<&str> = content.split('\n').collect();
        let (hline, end) = section_range(&lines, heading)?;
        if lines[hline..end].iter().any(|l| l.contains(marker)) {
            return None;
        }
        let pos = (hline + 1..end)
            .rev()
            .find(|&i| lines[i].trim_start().starts_with(line_prefix))?;
        let mut out: Vec<String> = lines[..=pos].iter().map(|s| s.to_string()).collect();
        out.push(new_line.to_string());
        out.extend(lines[pos + 1..].iter().map(|s| s.to_string()));
        Some(out.join("\n"))
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        // A doc shaped like the default-garden CLAUDE.md: a boundary table that
        // is followed by prose, then a top-level map of bullets followed by a
        // `---` rule. Both traps that defeat a naive section-append.
        const DOC: &str = "# garden\n\n\
            ## Where does X belong? (boundary decision table)\n\n\
            intro line\n\n\
            | about | read | then |\n\
            |---|---|---|\n\
            | packages | `packages/` | snap |\n\
            | how the garden works | `meta/` | — |\n\n\
            Boundary rule: own each concept once.\n\n\
            ---\n\n\
            ## Top-level map\n\n\
            - `meta/` — docs about the garden.\n\
            - `journal/` — dated decisions.\n\n\
            ---\n\n\
            ## How to behave\n\n\
            do things\n";

        #[test]
        fn map_bullet_lands_after_last_bullet_not_after_the_rule() {
            let out = insert_after_last_prefixed(DOC, "Top-level map", "- ", "growlight/", "- NEW")
                .unwrap();
            assert!(out.contains("- `journal/` — dated decisions.\n- NEW\n"));
            // The trailing `---` and the next heading are untouched.
            assert!(out.contains("- NEW\n\n---\n\n## How to behave"));
        }

        #[test]
        fn table_row_lands_after_last_row_not_after_the_prose() {
            let out =
                insert_after_last_prefixed(DOC, BOUNDARY, "|", "growlight/", "| R |").unwrap();
            assert!(out.contains("| how the garden works | `meta/` | — |\n| R |\n"));
            assert!(out.contains("| R |\n\nBoundary rule:"));
        }

        const BOUNDARY: &str = "Where does X belong? (boundary decision table)";

        #[test]
        fn idempotent_when_marker_present() {
            let once = insert_after_last_prefixed(
                DOC,
                "Top-level map",
                "- ",
                "growlight/",
                "- `growlight/` x",
            )
            .unwrap();
            assert!(
                insert_after_last_prefixed(
                    &once,
                    "Top-level map",
                    "- ",
                    "growlight/",
                    "- `growlight/` x"
                )
                .is_none()
            );
        }

        #[test]
        fn absent_section_or_prefix_is_none() {
            assert!(insert_after_last_prefixed(DOC, "No Such Heading", "- ", "x", "- y").is_none());
            // A section with no matching prefixed line (How to behave has prose).
            assert!(insert_after_last_prefixed(DOC, "How to behave", "|", "x", "| y |").is_none());
        }

        #[test]
        fn headings_inside_a_fence_do_not_end_the_section() {
            let doc = "## Top-level map\n\n- a\n\n```\n## fake\n```\n\n- b\n\n## Real\n\nx\n";
            let out = insert_after_last_prefixed(doc, "Top-level map", "- ", "zz", "- c").unwrap();
            // The fenced `## fake` is not a heading, so `- b` is still in-section.
            assert!(out.contains("- b\n- c\n"));
        }
    }
}
