//! A semi-auto loop's roll verbs, served in keeperd (report 203, slice 2a).
//!
//! A fleet member's roll verb is relayed to growlightd ([`super::member_verbs`]).
//! A semi loop has no member: softfig-mcp forwards the verb with no member on
//! the envelope and the loop's id stamped on the request
//! ([`softfig_ipc::Request::semi_loop`]). keeperd serves it here, against the
//! loop's own baton (`<runtime>/semi/<id>/baton.md`), not a growlightd registry
//! (owner ruling 2). The checks run in this order, and a refusal leaves the
//! session running, as on the fleet path:
//!
//! 1. the stamp names an open loop (`not_a_semi_loop`);
//! 2. the handed-on baton's head carries the status the verb implies and keeps
//!    `session: <id>` (`bad_baton`);
//! 3. a loop that still claims an item hands on that same item (`bad_baton`),
//!    so a loop closes one entry out before it takes another;
//! 4. no other open loop claims the baton's item (`entry_claimed_by_semi`).
//!
//! Then the queue effects run (slice 2b), through the human v2 verbs a semi
//! session would otherwise call itself. The unit a roll closes is the one the
//! loop's **on-disk** baton holds: the handed-on baton names what runs next,
//! not what finished.
//!
//! - `complete_slice`: `slice_update` the held slice `done`;
//! - `complete_entry`: `queue_update_entry` `done` (archives the row), or the
//!   `## Deferred verification` section from `deferred_tests` and then
//!   `deferred`;
//! - `block`: `queue_update_entry` `blocked`;
//! - `add_follow_up_session`: none (a semi loop keeps no follow-up count).
//!
//! The effects are fail-closed: the first refusal ends the call with the loop
//! baton unchanged, so the session can fix the cause and retry. A retry is
//! safe: `done` on a `done` slice is a no-op, and the deferred section is
//! replaced whole. Then the baton is written, which is the commit point.
//! Last, `log_baton` records the roll, its summary prefixed with the loop id.
//! It is audit only, so a failure is a reply warning, never a refusal.
//!
//! The block's @human post and the bus-answer unblock are slice 2c.

use std::path::Path;

use serde::de::DeserializeOwned;
use serde_json::json;
use softfig_ipc::baton::validate_head;
use softfig_ipc::growlightd::{
    AddFollowUpSessionArgs, BlockArgs, BlockKind, CompleteEntryArgs, CompleteSliceArgs,
    EntryOutcome, MemberCall, MemberVerbReply, RefusalCode,
};
use softfig_ipc::semi_loop::{self, SemiRollRefusal};
use softfig_ipc::verbs::DeferredTestSpec;
use softfig_ipc::{ErrorKind, op};

use crate::daemon::Daemon;
use crate::handlers::HandlerResult;

/// Whether `verb` is one a semi loop may call (the fleet's four roll verbs;
/// a sub-milestone stays fleet-only).
pub fn is_semi_roll_verb(verb: &str) -> bool {
    matches!(
        verb,
        op::GROWLIGHT_ADD_FOLLOW_UP_SESSION
            | op::GROWLIGHT_COMPLETE_SLICE
            | op::GROWLIGHT_COMPLETE_ENTRY
            | op::GROWLIGHT_BLOCK
    )
}

/// Serve one semi loop roll verb for the loop `stamp`.
pub fn semi_roll(
    daemon: &Daemon,
    stamp: &str,
    verb: &str,
    args: serde_json::Value,
) -> HandlerResult {
    let runtime = daemon.growlight_runtime_dir().ok_or_else(|| {
        (
            ErrorKind::Io,
            "no growlight runtime dir: neither XDG_CONFIG_HOME nor HOME is set".to_string(),
        )
    })?;
    roll_at(&runtime, &DaemonQueue(daemon), stamp, verb, args)
}

/// One queue write a semi roll makes before its baton write.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum SemiOp {
    /// `slice_update` the slice `done`. `milestone` is the identity the baton
    /// names (`<entry>` or `<entry>/<sub>`).
    SliceDone { milestone: String, slice: String },
    /// `queue_v2_deferred`: the entry doc's `## Deferred verification`.
    Deferred {
        entry: String,
        tests: Vec<DeferredTestSpec>,
    },
    /// `queue_update_entry` to `status` (`done`, `deferred` or `blocked`).
    EntryStatus { entry: String, status: &'static str },
}

impl SemiOp {
    fn name(&self) -> &'static str {
        match self {
            SemiOp::SliceDone { .. } => "slice_update",
            SemiOp::Deferred { .. } => "queue_v2_deferred",
            SemiOp::EntryStatus { .. } => "queue_update_entry",
        }
    }
}

/// keeperd's queue seam for a semi roll: the live impl calls the verb
/// handlers in-process; tests record the calls.
pub(crate) trait SemiQueue {
    fn apply(&self, op: &SemiOp) -> Result<(), (ErrorKind, String)>;
    /// `log_baton`, with its wire args.
    fn log(&self, args: serde_json::Value) -> Result<(), (ErrorKind, String)>;
}

struct DaemonQueue<'a>(&'a Daemon);

impl SemiQueue for DaemonQueue<'_> {
    fn apply(&self, op: &SemiOp) -> Result<(), (ErrorKind, String)> {
        let d = self.0;
        match op {
            SemiOp::SliceDone { milestone, slice } => super::slice_update(
                d,
                json!({ "milestone": milestone, "id": slice, "status": "done" }),
            ),
            SemiOp::Deferred { entry, tests } => {
                super::queue_v2_deferred(d, json!({ "entry": entry, "tests": tests }))
            }
            SemiOp::EntryStatus { entry, status } => {
                super::queue_update_entry(d, json!({ "id": entry, "status": status }))
            }
        }
        .map(drop)
    }

    fn log(&self, args: serde_json::Value) -> Result<(), (ErrorKind, String)> {
        super::log_baton(self.0, args).map(drop)
    }
}

/// The frontmatter `iteration:` of a baton, 0 when absent or unparsable
/// (`log_baton` needs a number; the head check does not read it).
fn baton_iteration(baton: &str) -> u32 {
    baton
        .lines()
        .skip(1)
        .take_while(|l| l.trim() != "---")
        .find_map(|l| l.strip_prefix("iteration:"))
        .and_then(|v| v.trim().trim_matches(['"', '\'']).parse().ok())
        .unwrap_or(0)
}

fn reply(r: MemberVerbReply) -> HandlerResult {
    Ok(serde_json::to_value(r).unwrap())
}

fn refuse(verb: &str, code: RefusalCode, message: impl Into<String>) -> HandlerResult {
    reply(MemberVerbReply::refused(
        verb,
        code,
        format!("{} This session keeps running.", message.into()),
    ))
}

fn unwrap_args<A: DeserializeOwned>(
    verb: &str,
    args: serde_json::Value,
) -> Result<A, (ErrorKind, String)> {
    let call: MemberCall<A> = serde_json::from_value(args)
        .map_err(|e| (ErrorKind::BadArgs, format!("{verb} args: {e}")))?;
    if call.member.is_some() {
        return Err((
            ErrorKind::BadArgs,
            format!("{verb}: a semi loop call carries no member"),
        ));
    }
    Ok(call.args)
}

/// What a roll closes, read from its args before any check.
enum Roll {
    FollowUp,
    Slice,
    Entry {
        outcome: EntryOutcome,
        tests: Vec<DeferredTestSpec>,
    },
    Block,
}

fn non_empty(verb: &str, field: &str, value: &str) -> Result<(), (ErrorKind, String)> {
    if value.trim().is_empty() {
        return Err((ErrorKind::BadArgs, format!("{verb}: `{field}` is empty")));
    }
    Ok(())
}

/// [`semi_roll`] against an explicit runtime dir and queue (the testable seam).
pub(crate) fn roll_at(
    runtime: &Path,
    queue: &dyn SemiQueue,
    stamp: &str,
    verb: &str,
    args: serde_json::Value,
) -> HandlerResult {
    // The argument shape checks run first, as on the fleet path, so a bad
    // call writes nothing (`member_verbs::check_shape` in growlightd).
    let (roll, summary, baton, statuses): (Roll, String, String, &[&str]) = match verb {
        op::GROWLIGHT_ADD_FOLLOW_UP_SESSION => {
            let a = unwrap_args::<AddFollowUpSessionArgs>(verb, args)?;
            non_empty(verb, "reason", &a.reason)?;
            let summary = format!("follow-up: {}", a.reason.trim());
            (Roll::FollowUp, summary, a.baton, &["IN_PROGRESS"])
        }
        op::GROWLIGHT_COMPLETE_SLICE => {
            let a = unwrap_args::<CompleteSliceArgs>(verb, args)?;
            non_empty(verb, "summary", &a.summary)?;
            (Roll::Slice, a.summary, a.baton, &["IN_PROGRESS"])
        }
        op::GROWLIGHT_COMPLETE_ENTRY => {
            let a = unwrap_args::<CompleteEntryArgs>(verb, args)?;
            non_empty(verb, "summary", &a.summary)?;
            let tests = match (a.outcome, a.deferred_tests) {
                (EntryOutcome::Deferred, Some(t)) if !t.is_empty() => {
                    for (i, t) in t.iter().enumerate() {
                        non_empty(verb, &format!("deferred_tests[{i}].what"), &t.what)?;
                        non_empty(verb, &format!("deferred_tests[{i}].expected"), &t.expected)?;
                    }
                    t
                }
                (EntryOutcome::Deferred, _) => {
                    return Err((
                        ErrorKind::BadArgs,
                        format!("{verb}: `outcome = deferred` needs at least one `deferred_tests`"),
                    ));
                }
                (EntryOutcome::Done, Some(_)) => {
                    return Err((
                        ErrorKind::BadArgs,
                        format!("{verb}: `deferred_tests` is only for `outcome = deferred`"),
                    ));
                }
                (EntryOutcome::Done, None) => Vec::new(),
            };
            let status: &[&str] = match a.outcome {
                EntryOutcome::Done => &["ITEM_COMPLETE"],
                EntryOutcome::Deferred => &["ITEM_DEFERRED"],
            };
            let outcome = a.outcome;
            (Roll::Entry { outcome, tests }, a.summary, a.baton, status)
        }
        op::GROWLIGHT_BLOCK => {
            let a = unwrap_args::<BlockArgs>(verb, args)?;
            non_empty(verb, "reason", &a.reason)?;
            let kind = match a.kind {
                BlockKind::Human => "human",
                BlockKind::Stuck => "stuck",
            };
            let summary = format!("blocked ({kind}): {}", a.reason.trim());
            (
                Roll::Block,
                summary,
                a.baton,
                &["BLOCKED_ON_HUMAN", "STUCK"],
            )
        }
        other => {
            return Err((
                ErrorKind::BadArgs,
                format!("{other} is not a semi loop roll verb"),
            ));
        }
    };

    let current = match semi_loop::authorize(runtime, stamp) {
        Ok(l) => l,
        Err(r) => return refuse(verb, RefusalCode::NotASemiLoop, r.to_string()),
    };
    let view = match validate_head(&baton, statuses) {
        Ok(v) => v,
        Err(e) => return refuse(verb, RefusalCode::BadBaton, e.to_string()),
    };
    if semi_loop::baton_session(&baton) != Some(stamp) {
        return refuse(
            verb,
            RefusalCode::BadBaton,
            format!("the baton head must keep `session: {stamp}`, this loop's id."),
        );
    }
    let Some(item) = view.item.as_deref() else {
        return refuse(
            verb,
            RefusalCode::BadBaton,
            "the baton head names no `item:`; name the entry this session worked.",
        );
    };
    if let Some(held) = current.claim()
        && held != item
    {
        return refuse(
            verb,
            RefusalCode::BadBaton,
            format!(
                "this loop still holds `{held}`; close it out with growlight_complete_entry \
                 or growlight_block before handing on `{item}`."
            ),
        );
    }
    if let Err(r @ SemiRollRefusal::EntryClaimedBySemi { .. }) =
        semi_loop::check_claim(runtime, stamp, item)
    {
        return refuse(verb, RefusalCode::EntryClaimedBySemi, r.to_string());
    }

    // The queue effects. A completion closes what the loop holds, so a loop
    // that holds nothing (fresh, or released) has nothing to complete; by
    // check 3 a held item is the handed-on `item`.
    let entry = item.split('/').next().unwrap_or(item).to_string();
    let held = current.claim().is_some();
    let ops = match roll {
        Roll::FollowUp => Vec::new(),
        Roll::Slice => {
            let slice = current
                .slice
                .as_deref()
                .map(|s| s.trim().trim_matches(['"', '\'']))
                .filter(|s| held && !s.is_empty() && *s != "null");
            let Some(slice) = slice else {
                return refuse(
                    verb,
                    RefusalCode::BadBaton,
                    "this loop's baton holds no `slice:` to complete. growlight_complete_slice \
                     closes the slice the loop's baton names; seed `item:` and `slice:` first, \
                     or hand on with growlight_add_follow_up_session.",
                );
            };
            vec![SemiOp::SliceDone {
                milestone: item.to_string(),
                slice: slice.to_string(),
            }]
        }
        Roll::Entry { .. } if !held => {
            return refuse(
                verb,
                RefusalCode::BadBaton,
                format!(
                    "this loop holds no entry, so it has none to complete. \
                     growlight_complete_entry closes the item the loop's baton holds, not `{item}`."
                ),
            );
        }
        Roll::Entry {
            outcome: EntryOutcome::Done,
            ..
        } => vec![SemiOp::EntryStatus {
            entry: entry.clone(),
            status: "done",
        }],
        Roll::Entry {
            outcome: EntryOutcome::Deferred,
            tests,
        } => vec![
            SemiOp::Deferred {
                entry: entry.clone(),
                tests,
            },
            SemiOp::EntryStatus {
                entry: entry.clone(),
                status: "deferred",
            },
        ],
        Roll::Block => vec![SemiOp::EntryStatus {
            entry: entry.clone(),
            status: "blocked",
        }],
    };
    for (i, op) in ops.iter().enumerate() {
        if let Err((kind, msg)) = queue.apply(op) {
            let landed: Vec<&str> = ops[..i].iter().map(SemiOp::name).collect();
            let landed = if landed.is_empty() {
                "nothing".to_string()
            } else {
                landed.join(", ")
            };
            return Err((
                kind,
                format!(
                    "{verb}: {} refused: {msg}. The loop baton is unchanged (landed before \
                     it: {landed}); fix the cause and call {verb} again.",
                    op.name()
                ),
            ));
        }
    }

    let path = semi_loop::loop_baton(runtime, stamp);
    let tmp = path.with_extension("md.tmp");
    std::fs::write(&tmp, &baton)
        .and_then(|()| std::fs::rename(&tmp, &path))
        .map_err(|e| (ErrorKind::Io, format!("writing {}: {e}", path.display())))?;

    // Audit only: the roll already stands.
    let mut warnings = Vec::new();
    let mut log = json!({
        "item": item,
        "iteration": baton_iteration(&baton),
        "summary": format!("{stamp} {verb}: {}", summary.trim()),
    });
    if let Some(s) = view.slice.as_deref() {
        log["slice"] = json!(s);
    }
    if let Some(s) = view.status.as_deref() {
        log["status"] = json!(s);
    }
    if let Err((_, msg)) = queue.log(log) {
        warnings.push(format!("log_baton failed (the roll stands): {msg}"));
    }
    reply(MemberVerbReply::ok(
        verb,
        item,
        view.slice.as_deref().unwrap_or(item),
        None,
        warnings,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const A: &str = "semi-0f8e2c4a-1b2c-4d3e-8f9a-0123456789ab";
    const B: &str = "semi-1f8e2c4a-1b2c-4d3e-8f9a-0123456789ab";

    fn baton(session: &str, status: &str, item: &str) -> String {
        format!(
            "---\nmode: semi\nsession: {session}\nstatus: {status}\nitem: {item}\n\
             slice: 002\niteration: 1\n---\n\n# NEXT ACTION\ngo\n"
        )
    }

    fn seed(rt: &Path, id: &str, text: &str) {
        std::fs::create_dir_all(semi_loop::loop_dir(rt, id)).unwrap();
        std::fs::write(semi_loop::loop_baton(rt, id), text).unwrap();
    }

    fn slice(b: &str) -> serde_json::Value {
        json!({ "args": { "summary": "s", "baton": b } })
    }

    fn code(r: &HandlerResult) -> Option<String> {
        r.as_ref().unwrap()["code"].as_str().map(str::to_string)
    }

    /// Records the queue writes; `fail` refuses the op with that name.
    #[derive(Default)]
    struct Rec {
        ops: std::cell::RefCell<Vec<SemiOp>>,
        logs: std::cell::RefCell<Vec<serde_json::Value>>,
        fail: Option<&'static str>,
    }

    impl SemiQueue for Rec {
        fn apply(&self, op: &SemiOp) -> Result<(), (ErrorKind, String)> {
            if self.fail == Some(op.name()) {
                return Err((ErrorKind::BadArgs, "unknown_id".into()));
            }
            self.ops.borrow_mut().push(op.clone());
            Ok(())
        }
        fn log(&self, args: serde_json::Value) -> Result<(), (ErrorKind, String)> {
            if self.fail == Some("log_baton") {
                return Err((ErrorKind::Io, "disk full".into()));
            }
            self.logs.borrow_mut().push(args);
            Ok(())
        }
    }

    fn follow_up(b: &str) -> serde_json::Value {
        json!({ "args": { "reason": "context", "baton": b } })
    }

    #[test]
    fn an_open_loop_takes_an_item_then_completes_its_held_slice() {
        let rt = tempfile::tempdir().unwrap();
        let rt = rt.path();
        let q = Rec::default();
        seed(rt, A, &baton(A, "QUEUE_EMPTY", "null"));
        // A fresh loop holds nothing, so it has no slice to complete.
        let next = baton(A, "IN_PROGRESS", "acv-m2");
        let r = roll_at(rt, &q, A, op::GROWLIGHT_COMPLETE_SLICE, slice(&next));
        assert_eq!(code(&r).as_deref(), Some("bad_baton"));
        // A follow-up takes the item: no queue write, one log line.
        let r = roll_at(
            rt,
            &q,
            A,
            op::GROWLIGHT_ADD_FOLLOW_UP_SESSION,
            follow_up(&next),
        );
        assert_eq!(code(&r), None, "{r:?}");
        assert_eq!(r.unwrap()["entry"], "acv-m2");
        assert!(q.ops.borrow().is_empty());
        let on_disk = std::fs::read_to_string(semi_loop::loop_baton(rt, A)).unwrap();
        assert_eq!(on_disk, next);
        // Now it holds acv-m2 slice 002, and complete_slice marks that slice.
        let r = roll_at(rt, &q, A, op::GROWLIGHT_COMPLETE_SLICE, slice(&next));
        assert_eq!(code(&r), None, "{r:?}");
        assert_eq!(
            *q.ops.borrow(),
            vec![SemiOp::SliceDone {
                milestone: "acv-m2".into(),
                slice: "002".into()
            }]
        );
        let logs = q.logs.borrow();
        assert_eq!(logs.len(), 2);
        assert_eq!(logs[1]["item"], "acv-m2");
        assert_eq!(logs[1]["iteration"], 1);
        assert_eq!(logs[1]["status"], "IN_PROGRESS");
        assert!(
            logs[1]["summary"]
                .as_str()
                .unwrap()
                .starts_with(&format!("{A} growlight_complete_slice: s"))
        );
    }

    #[test]
    fn each_close_out_maps_to_its_entry_writes() {
        let deferred = json!({ "args": { "outcome": "deferred", "summary": "s",
            "deferred_tests": [{ "what": "boot it", "expected": "it boots" }],
            "baton": baton(A, "ITEM_DEFERRED", "acv-m2/sub") } });
        let done = json!({ "args": { "outcome": "done", "summary": "s",
            "baton": baton(A, "ITEM_COMPLETE", "acv-m2/sub") } });
        let block = json!({ "args": { "kind": "human", "reason": "which?",
            "baton": baton(A, "BLOCKED_ON_HUMAN", "acv-m2/sub") } });
        let status = |s| SemiOp::EntryStatus {
            entry: "acv-m2".into(),
            status: s,
        };
        let cases = [
            (op::GROWLIGHT_COMPLETE_ENTRY, done, vec![status("done")]),
            (
                op::GROWLIGHT_COMPLETE_ENTRY,
                deferred,
                vec![
                    SemiOp::Deferred {
                        entry: "acv-m2".into(),
                        tests: vec![DeferredTestSpec {
                            what: "boot it".into(),
                            expected: "it boots".into(),
                        }],
                    },
                    status("deferred"),
                ],
            ),
            (op::GROWLIGHT_BLOCK, block, vec![status("blocked")]),
        ];
        for (verb, args, want) in cases {
            let rt = tempfile::tempdir().unwrap();
            let rt = rt.path();
            let q = Rec::default();
            seed(rt, A, &baton(A, "IN_PROGRESS", "acv-m2/sub"));
            let r = roll_at(rt, &q, A, verb, args);
            assert_eq!(code(&r), None, "{verb}: {r:?}");
            assert_eq!(*q.ops.borrow(), want, "{verb}");
        }
    }

    #[test]
    fn a_refused_queue_write_leaves_the_baton_and_a_failed_log_only_warns() {
        let rt = tempfile::tempdir().unwrap();
        let rt = rt.path();
        let held = baton(A, "IN_PROGRESS", "acv-m2");
        seed(rt, A, &held);
        let q = Rec {
            fail: Some("slice_update"),
            ..Rec::default()
        };
        let r = roll_at(rt, &q, A, op::GROWLIGHT_COMPLETE_SLICE, slice(&held));
        let (_, msg) = r.unwrap_err();
        assert!(msg.contains("loop baton is unchanged"), "{msg}");
        assert_eq!(
            std::fs::read_to_string(semi_loop::loop_baton(rt, A)).unwrap(),
            held
        );
        assert!(q.logs.borrow().is_empty());

        let q = Rec {
            fail: Some("log_baton"),
            ..Rec::default()
        };
        let next = baton(A, "BLOCKED_ON_HUMAN", "acv-m2");
        let block = json!({ "args": { "kind": "stuck", "reason": "r", "baton": next } });
        let r = roll_at(rt, &q, A, op::GROWLIGHT_BLOCK, block).unwrap();
        assert_eq!(r["code"], serde_json::Value::Null);
        assert!(r.to_string().contains("log_baton failed"), "{r}");
        assert_eq!(
            std::fs::read_to_string(semi_loop::loop_baton(rt, A)).unwrap(),
            next
        );
    }

    #[test]
    fn bad_close_out_args_are_refused_before_any_write() {
        let rt = tempfile::tempdir().unwrap();
        let rt = rt.path();
        let q = Rec::default();
        seed(rt, A, &baton(A, "IN_PROGRESS", "acv-m2"));
        let deferred_no_tests = json!({ "args": { "outcome": "deferred", "summary": "s",
            "baton": baton(A, "ITEM_DEFERRED", "acv-m2") } });
        let done_with_tests = json!({ "args": { "outcome": "done", "summary": "s",
            "deferred_tests": [{ "what": "w", "expected": "e" }],
            "baton": baton(A, "ITEM_COMPLETE", "acv-m2") } });
        for args in [deferred_no_tests, done_with_tests] {
            let r = roll_at(rt, &q, A, op::GROWLIGHT_COMPLETE_ENTRY, args);
            assert_eq!(r.unwrap_err().0, ErrorKind::BadArgs);
        }
        assert!(q.ops.borrow().is_empty() && q.logs.borrow().is_empty());
    }

    #[test]
    fn baton_iteration_reads_the_frontmatter_only() {
        assert_eq!(baton_iteration(&baton(A, "IN_PROGRESS", "x")), 1);
        assert_eq!(baton_iteration("---\niteration: \"14\"\n---\n"), 14);
        assert_eq!(baton_iteration("---\nstatus: X\n---\niteration: 9\n"), 0);
    }

    #[test]
    fn refusals_leave_the_loop_baton_untouched() {
        let rt = tempfile::tempdir().unwrap();
        let rt = rt.path();
        let q = Rec::default();
        let held = baton(A, "IN_PROGRESS", "acv-m2");
        seed(rt, A, &held);
        seed(rt, B, &baton(B, "BLOCKED_ON_HUMAN", "other"));
        let cases = [
            // Never minted.
            (
                "semi-2f8e2c4a-1b2c-4d3e-8f9a-0123456789ab",
                baton(A, "IN_PROGRESS", "acv-m2"),
                "not_a_semi_loop",
            ),
            // complete_slice must hand on IN_PROGRESS.
            (A, baton(A, "ITEM_COMPLETE", "acv-m2"), "bad_baton"),
            // The session line is the lease; it cannot be dropped or swapped.
            (A, baton(B, "IN_PROGRESS", "acv-m2"), "bad_baton"),
            // A loop holding an item hands on that same item.
            (A, baton(A, "IN_PROGRESS", "elsewhere"), "bad_baton"),
        ];
        for (stamp, next, want) in cases {
            let r = roll_at(rt, &q, stamp, op::GROWLIGHT_COMPLETE_SLICE, slice(&next));
            assert_eq!(code(&r).as_deref(), Some(want), "{stamp} {next}");
        }
        assert_eq!(
            std::fs::read_to_string(semi_loop::loop_baton(rt, A)).unwrap(),
            held
        );

        // B is blocked on `other`, so A may not take it even after closing out.
        let done = json!({ "args": { "outcome": "done", "summary": "s",
                                     "baton": baton(A, "ITEM_COMPLETE", "acv-m2") } });
        let r = roll_at(rt, &q, A, op::GROWLIGHT_COMPLETE_ENTRY, done);
        assert_eq!(code(&r), None, "{r:?}");
        let r = roll_at(
            rt,
            &q,
            A,
            op::GROWLIGHT_COMPLETE_SLICE,
            slice(&baton(A, "IN_PROGRESS", "other")),
        );
        assert_eq!(code(&r).as_deref(), Some("entry_claimed_by_semi"));
    }

    #[test]
    fn a_member_on_the_envelope_or_a_fleet_only_verb_is_bad_args() {
        let rt = tempfile::tempdir().unwrap();
        let rt = rt.path();
        let q = Rec::default();
        seed(rt, A, &baton(A, "QUEUE_EMPTY", "null"));
        let forged = json!({ "member": "oc", "args": { "summary": "s", "baton": "b" } });
        let r = roll_at(rt, &q, A, op::GROWLIGHT_COMPLETE_SLICE, forged);
        assert_eq!(r.unwrap_err().0, ErrorKind::BadArgs);
        let r = roll_at(rt, &q, A, op::GROWLIGHT_ADD_SUB_MILESTONE, json!({}));
        assert_eq!(r.unwrap_err().0, ErrorKind::BadArgs);
        assert!(!is_semi_roll_verb(op::GROWLIGHT_ADD_SUB_MILESTONE));
    }
}
