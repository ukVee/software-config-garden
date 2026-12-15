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
//! 4. no other open loop claims the baton's item (`entry_claimed_by_semi`);
//! 5. a loop that holds nothing takes only a `queued` entry, as a pick does
//!    (`bad_baton`): an `active` one may be a fleet member's.
//!
//! Then the queue effects run (slice 2b), through the daemon ops growlightd
//! uses for members (slice 2e-2): a semi-held entry is `active` (ruling 9),
//! and the human verbs would only record a pending change on it or refuse it
//! `running`. The unit a roll closes is the one the loop's **on-disk** baton
//! holds: the handed-on baton names what runs next, not what finished. An
//! entry still `queued` is first claimed `active` (`queue_v2_claim`), on
//! every roll, so the loop's entry never reads `queued` to the fleet.
//!
//! - `complete_slice`: `queue_v2_claim` with the held slice as `unit`, then
//!   `queue_v2_set_status` that slice `done`;
//! - `complete_entry`: `queue_v2_set_status` `done` (archives the row), or
//!   the `## Deferred verification` section from `deferred_tests` and then
//!   `deferred`;
//! - `block`: `queue_v2_set_status` `blocked`, then the reason posted to
//!   `@human` on the bus from the loop id (slice 2c, ruling 3): a `question`
//!   for `kind = human`, an `alert` for `stuck`;
//! - `add_follow_up_session`: none (a semi loop keeps no follow-up count).
//!
//! The effects are fail-closed: the first refusal ends the call with the loop
//! baton unchanged, so the session can fix the cause and retry. A retry is
//! safe: `done` on a `done` slice is a no-op, and the deferred section is
//! replaced whole. Then the baton is written, which is the commit point.
//! Last, `log_baton` records the roll, its summary prefixed with the loop id.
//! It is audit only, so a failure is a reply warning, never a refusal.
//!
//! The post is the last effect, so a refused post leaves the baton unchanged
//! and a retry re-runs the whole block; only a baton write that fails after a
//! landed post posts the question twice.
//!
//! **The owner's answer unblocks** (slice 2c, ruling 7). [`answer`] runs after
//! keeperd commits a bus message of kind `answer` from `@human` addressed to a
//! loop id (`softfig growlight answer`). Any other message to the loop, such as
//! a follow-up `say`, is only a message, so a "let me think" does not unblock
//! it. If that
//! loop is open and its baton is `BLOCKED_ON_HUMAN` or `STUCK`, the entry goes
//! `blocked` → `queued` (only from `blocked`, so a status the owner set by hand
//! stands), and then the baton goes to `IN_PROGRESS` with the answer appended
//! ([`semi_loop::answer_baton`]). `growlight start --loop <id>` resumes from
//! it. An answer to a loop that is not blocked is just a message.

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

use super::v2::load_queue_state;
use crate::daemon::Daemon;
use crate::handlers::{HandlerResult, require_unlocked};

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
    /// `queue_v2_claim`: the entry to `active` (ruling 9), and the slice
    /// `unit` with it when given. `entry` is the identity the baton names
    /// (`<entry>` or `<entry>/<sub>`). `from_blocked` is the answer hook's
    /// one-write `blocked → active` (ruling 11).
    Claim {
        entry: String,
        unit: Option<String>,
        from_blocked: bool,
    },
    /// `queue_v2_set_status`: the entry, or its slice `unit`, from `active`
    /// to `status` (`done`, `deferred`, `blocked`). The daemon op has no
    /// holder check, so it works on the `active` entry the loop holds, where
    /// the human `queue_update_entry` would only record a pending change.
    SetStatus {
        entry: String,
        unit: Option<String>,
        status: &'static str,
    },
    /// `queue_v2_deferred`: the entry doc's `## Deferred verification`.
    Deferred {
        entry: String,
        tests: Vec<DeferredTestSpec>,
    },
    /// `post_message` to `@human` from the loop id.
    AskHuman {
        from: String,
        kind: &'static str,
        body: String,
    },
}

impl SemiOp {
    fn name(&self) -> &'static str {
        match self {
            SemiOp::Claim { .. } => "queue_v2_claim",
            SemiOp::SetStatus { .. } => "queue_v2_set_status",
            SemiOp::Deferred { .. } => "queue_v2_deferred",
            SemiOp::AskHuman { .. } => "post_message",
        }
    }
}

/// keeperd's queue seam for a semi roll: the live impl calls the verb
/// handlers in-process; tests record the calls.
pub(crate) trait SemiQueue {
    fn apply(&self, op: &SemiOp) -> Result<(), (ErrorKind, String)>;
    /// `log_baton`, with its wire args.
    fn log(&self, args: serde_json::Value) -> Result<(), (ErrorKind, String)>;
    /// The live entry's status (`None`: no such live entry, or no v2 queue).
    fn entry_status(&self, entry: &str) -> Result<Option<String>, (ErrorKind, String)>;
}

struct DaemonQueue<'a>(&'a Daemon);

impl SemiQueue for DaemonQueue<'_> {
    fn apply(&self, op: &SemiOp) -> Result<(), (ErrorKind, String)> {
        let d = self.0;
        match op {
            SemiOp::Claim {
                entry,
                unit,
                from_blocked,
            } => super::queue_v2_claim(
                d,
                json!({ "entry": entry, "unit": unit, "from_blocked": from_blocked }),
            ),
            SemiOp::SetStatus {
                entry,
                unit,
                status,
            } => super::queue_v2_set_status(
                d,
                json!({ "entry": entry, "unit": unit, "new": status }),
            ),
            SemiOp::Deferred { entry, tests } => {
                super::queue_v2_deferred(d, json!({ "entry": entry, "tests": tests }))
            }
            SemiOp::AskHuman { from, kind, body } => super::post_message(
                d,
                json!({ "from": from, "to": "@human", "kind": kind, "body": body }),
            ),
        }
        .map(drop)
    }

    fn log(&self, args: serde_json::Value) -> Result<(), (ErrorKind, String)> {
        super::log_baton(self.0, args).map(drop)
    }

    fn entry_status(&self, entry: &str) -> Result<Option<String>, (ErrorKind, String)> {
        let inner = self.0.inner.lock().unwrap();
        require_unlocked(&inner)?;
        let wt = super::WorkTree::new(self.0, &inner);
        let state =
            load_queue_state(&wt, &inner).map_err(|e| (ErrorKind::Internal, e.to_string()))?;
        Ok(state.and_then(|qs| {
            qs.queue
                .model
                .entries
                .iter()
                .find(|e| e.id == entry)
                .map(|e| e.status.to_string())
        }))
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

/// The block's bus post: the reason, and how the owner's answer reaches the
/// loop.
fn ask_human(stamp: &str, item: &str, kind: BlockKind, reason: &str) -> SemiOp {
    let (kind, what) = match kind {
        BlockKind::Human => ("question", "is blocked on a question"),
        BlockKind::Stuck => ("alert", "is stuck"),
    };
    SemiOp::AskHuman {
        from: stamp.to_string(),
        kind,
        body: format!(
            "Semi loop {stamp} {what} on `{item}`:\n\n{}\n\nAnswer once, with your \
             final answer: `softfig growlight answer {stamp} \"<answer>\"`. That unblocks \
             the loop and goes into its baton; a `say` to the loop is only a message. \
             Then `softfig growlight start --loop {stamp}` resumes it.",
            reason.trim()
        ),
    }
}

/// Unblock loop `to` on the owner's bus answer (ruling 7). keeperd calls this
/// after it commits message `number`. `None` when the message is not an
/// answer to a blocked loop. The message already stands, so the result is a
/// note for the poster, never an error.
pub fn answer(
    daemon: &Daemon,
    number: u32,
    from: &str,
    to: &str,
    kind: &str,
    body: &str,
) -> Option<String> {
    if from != super::chat::HUMAN
        || kind != super::chat::MessageKind::Answer.as_wire()
        || !softfig_ipc::is_semi_loop_id(to)
    {
        return None;
    }
    let runtime = daemon.growlight_runtime_dir()?;
    answer_at(&runtime, &DaemonQueue(daemon), number, to, body)
}

/// [`answer`] against an explicit runtime dir and queue (the testable seam).
pub(crate) fn answer_at(
    runtime: &Path,
    queue: &dyn SemiQueue,
    number: u32,
    id: &str,
    body: &str,
) -> Option<String> {
    let current = semi_loop::read_loop(runtime, id)?;
    let path = semi_loop::loop_baton(runtime, id);
    let text = std::fs::read_to_string(&path).ok()?;
    let answered = semi_loop::answer_baton(&text, number, body)?;
    // Entry first, baton last (the commit point), as in a roll: if the entry
    // write fails, the loop stays blocked and another answer retries.
    let mut entry_note = String::new();
    if let Some(item) = current.item.as_deref() {
        let entry = item.split('/').next().unwrap_or(item).to_string();
        match queue.entry_status(&entry) {
            Ok(Some(s)) if s == "blocked" => {
                // Straight to `active`, one write (ruling 11): the loop still
                // holds the entry, and a `queued` step would let an armed
                // fleet take it.
                let op = SemiOp::Claim {
                    entry: entry.clone(),
                    unit: None,
                    from_blocked: true,
                };
                if let Err((_, msg)) = queue.apply(&op) {
                    return Some(format!(
                        "{id} stays blocked: queue_v2_claim `{entry}` refused: {msg}. \
                         Answer again to retry."
                    ));
                }
                entry_note = format!(", entry `{entry}` active");
            }
            Ok(Some(s)) => entry_note = format!(", entry `{entry}` left `{s}`"),
            Ok(None) => entry_note = format!(", no live entry `{entry}`"),
            Err((_, msg)) => {
                return Some(format!(
                    "{id} stays blocked: reading entry `{entry}` failed: {msg}. Answer again to retry."
                ));
            }
        }
    }
    let tmp = path.with_extension("md.tmp");
    if let Err(e) = std::fs::write(&tmp, &answered).and_then(|()| std::fs::rename(&tmp, &path)) {
        return Some(format!(
            "{id} stays blocked: writing {} failed: {e}. Answer again to retry.",
            path.display()
        ));
    }
    Some(format!(
        "unblocked {id}: baton IN_PROGRESS with the answer{entry_note}; \
         resume with `softfig growlight start --loop {id}`."
    ))
}

/// Whether a `queue_update_entry` call is a semi loop's pick (ruling 10):
/// `status = active`, which the human path refuses `daemon_owned`.
pub fn is_semi_pick(args: &serde_json::Value) -> bool {
    args.get("status").and_then(serde_json::Value::as_str) == Some("active")
}

/// Serve a semi loop's pick for the loop `stamp` (report 203, ruling 10): a
/// semi-stamped `queue_update_entry <entry> active [slice]`.
pub fn semi_pick(daemon: &Daemon, stamp: &str, args: serde_json::Value) -> HandlerResult {
    let runtime = daemon.growlight_runtime_dir().ok_or_else(|| {
        (
            ErrorKind::Io,
            "no growlight runtime dir: neither XDG_CONFIG_HOME nor HOME is set".to_string(),
        )
    })?;
    pick_at(&runtime, &DaemonQueue(daemon), stamp, args)
}

fn pick_refused(code: &str, message: impl Into<String>) -> (ErrorKind, String) {
    (
        ErrorKind::BadArgs,
        format!(
            "{code}: {} Nothing was written; this session keeps running.",
            message.into()
        ),
    )
}

/// The pick against an explicit runtime dir and queue (the testable seam).
///
/// A loop marks its entry `active` as soon as it picks it, so the entry never
/// reads `queued` to the fleet while the loop works it. The checks, in order:
/// the call carries only `id`, `status` and `slice`; the stamp names an open
/// loop (`not_a_semi_loop`); the loop claims no other item (`bad_baton`); no
/// other open loop claims the entry (`entry_claimed_by_semi`); and the entry
/// is `queued` (`not_queued`), since an `active` one may be a fleet member's.
/// A re-pick of the entry the loop already claims skips the last check: that
/// `active` is the loop's own.
///
/// Then `queue_v2_claim`, and then the loop baton's frontmatter takes `item:`,
/// `slice:` and `status: IN_PROGRESS` (tmp + rename, the commit point). Every
/// claim reader reads the claim from the baton, so a pick that only claimed
/// would leave an `active` entry nothing holds. If the baton write fails after
/// the claim, the entry is `active` with no claim, and the next boot
/// reconcile requeues it: the safe failure. The other order would leave a
/// claimed item `queued`.
pub(crate) fn pick_at(
    runtime: &Path,
    queue: &dyn SemiQueue,
    stamp: &str,
    args: serde_json::Value,
) -> HandlerResult {
    let a: softfig_ipc::verbs::QueueUpdateEntryArgs = serde_json::from_value(args)
        .map_err(|e| (ErrorKind::BadArgs, format!("queue_update_entry args: {e}")))?;
    let entry = a.id.trim().to_string();
    if entry.is_empty() || entry.contains('/') {
        return Err((
            ErrorKind::BadArgs,
            "a semi pick's `id` is a queue entry id (no `/`)".to_string(),
        ));
    }
    let extra = a.lane.is_some()
        || a.move_spec.is_some()
        || a.after.is_some()
        || a.fleet.is_some()
        || a.not_before.is_some()
        || a.auto_restack.is_some()
        || a.branch.is_some()
        || a.base.is_some()
        || a.project.is_some()
        || a.dry_run;
    if extra {
        return Err((
            ErrorKind::BadArgs,
            "a semi pick (`status = active`) takes only `id` and `slice`; edit the other \
             fields in a separate call"
                .to_string(),
        ));
    }
    let slice = match a.slice.as_deref().map(str::trim) {
        Some("") => {
            return Err((ErrorKind::BadArgs, "`slice` must be non-empty".to_string()));
        }
        s => s.map(str::to_string),
    };

    let current =
        semi_loop::authorize(runtime, stamp).map_err(|r| pick_refused(r.code(), r.to_string()))?;
    let own = match current.claim() {
        Some(held) if semi_loop::entry_of(held) == entry => true,
        Some(held) => {
            return Err(pick_refused(
                "bad_baton",
                format!(
                    "this loop still holds `{held}`; close it out with growlight_complete_entry \
                     or growlight_block before picking `{entry}`."
                ),
            ));
        }
        None => false,
    };
    if let Some((_, holder)) = semi_loop::claimed_entries(runtime)
        .into_iter()
        .find(|(e, id)| *e == entry && id != stamp)
    {
        return Err(pick_refused(
            "entry_claimed_by_semi",
            format!("semi loop {holder} claims `{entry}`; pick another entry."),
        ));
    }
    match queue.entry_status(&entry) {
        Ok(Some(s)) if s == "queued" || (own && s == "active") => {}
        Ok(Some(s)) => {
            return Err(pick_refused(
                "not_queued",
                format!(
                    "entry `{entry}` is `{s}`; a semi pick takes only a `queued` entry (an \
                     `active` one may be a fleet member's)."
                ),
            ));
        }
        Ok(None) => {
            return Err(pick_refused(
                "unknown_entry",
                format!("there is no live queue entry `{entry}`."),
            ));
        }
        Err((kind, msg)) => {
            return Err((
                kind,
                format!("reading entry `{entry}`'s status failed, so nothing was written: {msg}"),
            ));
        }
    }

    let path = semi_loop::loop_baton(runtime, stamp);
    let text = std::fs::read_to_string(&path)
        .map_err(|e| (ErrorKind::Io, format!("reading {}: {e}", path.display())))?;
    let Some(picked) = pick_baton(&text, &entry, slice.as_deref()) else {
        return Err(pick_refused(
            "bad_baton",
            format!("{} has no closed frontmatter.", path.display()),
        ));
    };
    let op = SemiOp::Claim {
        entry: entry.clone(),
        unit: slice.clone(),
        from_blocked: false,
    };
    queue.apply(&op).map_err(|(kind, msg)| {
        (
            kind,
            format!("queue_v2_claim `{entry}` refused: {msg}. The loop baton is unchanged."),
        )
    })?;
    let tmp = path.with_extension("md.tmp");
    std::fs::write(&tmp, &picked)
        .and_then(|()| std::fs::rename(&tmp, &path))
        .map_err(|e| {
            (
                ErrorKind::Io,
                format!(
                    "`{entry}` is claimed `active`, but writing {} failed: {e}. The next \
                     growlightd boot requeues it; call the pick again to retry.",
                    path.display()
                ),
            )
        })?;
    Ok(json!({
        "id": entry,
        "status": "active",
        "loop": stamp,
        "slice": slice,
        "note": format!("{stamp} picked `{entry}`: entry active, loop baton IN_PROGRESS"),
    }))
}

/// `baton` with its frontmatter's `status:`, `item:` and `slice:` replaced by
/// a pick of `item` (and `slice`, dropped when `None`). The other frontmatter
/// lines and the body stay. `None` without a closed frontmatter.
pub(crate) fn pick_baton(baton: &str, item: &str, slice: Option<&str>) -> Option<String> {
    let mut lines = baton.split_inclusive('\n');
    let first = lines.next()?;
    if first.trim() != "---" {
        return None;
    }
    let mut out = String::with_capacity(baton.len() + 64);
    out.push_str(first);
    let mut closed = false;
    for line in lines.by_ref() {
        let t = line.trim_start();
        if line.trim() == "---" {
            out.push_str("status: IN_PROGRESS\n");
            out.push_str(&format!("item: {item}\n"));
            if let Some(s) = slice {
                out.push_str(&format!("slice: {s}\n"));
            }
            out.push_str(line);
            closed = true;
            break;
        }
        if ["status:", "item:", "slice:"]
            .iter()
            .any(|k| t.starts_with(k))
        {
            continue;
        }
        out.push_str(line);
    }
    if !closed {
        return None;
    }
    out.extend(lines);
    Some(out)
}

/// What a roll closes, read from its args before any check.
enum Roll {
    FollowUp,
    Slice,
    Entry {
        outcome: EntryOutcome,
        tests: Vec<DeferredTestSpec>,
    },
    Block {
        kind: BlockKind,
        reason: String,
    },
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
                Roll::Block {
                    kind: a.kind,
                    reason: a.reason,
                },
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
    //
    // Every roll leaves the entry `active` while the loop holds it (ruling
    // 9), so one still `queued` is claimed first; the completions then run
    // through `queue_v2_set_status`, which needs `active`. A status read
    // that fails fails closed.
    let entry = item.split('/').next().unwrap_or(item).to_string();
    let held = current.claim().is_some();
    let status = match queue.entry_status(&entry) {
        Ok(s) => s,
        Err((kind, msg)) => {
            return Err((
                kind,
                format!(
                    "{verb}: reading entry `{entry}`'s status failed, so nothing was written: {msg}"
                ),
            ));
        }
    };
    let queued = status.as_deref() == Some("queued");
    // A loop that holds nothing takes an entry here under the pick's rule:
    // only a `queued` one. An `active` one may be a fleet member's, and
    // `queue_v2_set_status` has no holder check to stop a block on it.
    if !held && let Some(s) = status.as_deref().filter(|s| *s != "queued") {
        return refuse(
            verb,
            RefusalCode::BadBaton,
            format!(
                "this loop holds no entry, and `{entry}` is `{s}`; a loop takes only a \
                 `queued` entry. Pick one with queue_update_entry `status = active` first."
            ),
        );
    }
    let claim = || SemiOp::Claim {
        entry: entry.clone(),
        unit: None,
        from_blocked: false,
    };
    let set = |status| SemiOp::SetStatus {
        entry: entry.clone(),
        unit: None,
        status,
    };
    let roll_ops = match roll {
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
            // The claim with `unit` marks the slice `active` (idempotent when
            // it is), which `set_status` needs to take it to `done`.
            let unit = Some(slice.to_string());
            vec![
                SemiOp::Claim {
                    entry: item.to_string(),
                    unit: unit.clone(),
                    from_blocked: false,
                },
                SemiOp::SetStatus {
                    entry: item.to_string(),
                    unit,
                    status: "done",
                },
            ]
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
        } => vec![set("done")],
        Roll::Entry {
            outcome: EntryOutcome::Deferred,
            tests,
        } => vec![
            SemiOp::Deferred {
                entry: entry.clone(),
                tests,
            },
            set("deferred"),
        ],
        Roll::Block { kind, reason } => vec![set("blocked"), ask_human(stamp, item, kind, &reason)],
    };
    // A slice roll's own claim (with its `unit`) already takes the entry.
    let mut ops = Vec::new();
    if queued && !matches!(roll_ops.first(), Some(SemiOp::Claim { .. })) {
        ops.push(claim());
    }
    ops.extend(roll_ops);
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
        /// What `entry_status` answers for every entry.
        status: Option<&'static str>,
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
        fn entry_status(&self, _: &str) -> Result<Option<String>, (ErrorKind, String)> {
            if self.fail == Some("entry_status") {
                return Err((ErrorKind::Internal, "bad toml".into()));
            }
            Ok(self.status.map(str::to_string))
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
            vec![
                SemiOp::Claim {
                    entry: "acv-m2".into(),
                    unit: Some("002".into()),
                    from_blocked: false,
                },
                SemiOp::SetStatus {
                    entry: "acv-m2".into(),
                    unit: Some("002".into()),
                    status: "done",
                },
            ]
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
    fn a_roll_claims_a_queued_entry_before_its_writes_and_fails_closed_on_a_bad_read() {
        let rt = tempfile::tempdir().unwrap();
        let rt = rt.path();
        let claim = |unit: Option<&str>| SemiOp::Claim {
            entry: "acv-m2".into(),
            unit: unit.map(str::to_string),
            from_blocked: false,
        };
        let queued = || Rec {
            status: Some("queued"),
            ..Rec::default()
        };
        let held = baton(A, "IN_PROGRESS", "acv-m2");
        // A follow-up on a queued entry marks it `active` (ruling 9).
        seed(rt, A, &held);
        let q = queued();
        let r = roll_at(
            rt,
            &q,
            A,
            op::GROWLIGHT_ADD_FOLLOW_UP_SESSION,
            follow_up(&held),
        );
        assert_eq!(code(&r), None, "{r:?}");
        assert_eq!(*q.ops.borrow(), vec![claim(None)]);
        // A completion claims first, since set_status needs `active`.
        let q = queued();
        let done = json!({ "args": { "outcome": "done", "summary": "s",
            "baton": baton(A, "ITEM_COMPLETE", "acv-m2") } });
        let r = roll_at(rt, &q, A, op::GROWLIGHT_COMPLETE_ENTRY, done);
        assert_eq!(code(&r), None, "{r:?}");
        let ops = q.ops.borrow();
        assert_eq!(ops.len(), 2, "{ops:?}");
        assert_eq!(ops[0], claim(None));
        assert_eq!(ops[1].name(), "queue_v2_set_status");
        drop(ops);
        // A slice roll's own unit claim takes the entry; no second claim.
        seed(rt, A, &held);
        let q = queued();
        let r = roll_at(rt, &q, A, op::GROWLIGHT_COMPLETE_SLICE, slice(&held));
        assert_eq!(code(&r), None, "{r:?}");
        assert_eq!(q.ops.borrow()[0], claim(Some("002")));
        assert_eq!(q.ops.borrow().len(), 2);
        // An unreadable status writes nothing and leaves the baton.
        seed(rt, A, &held);
        let q = Rec {
            fail: Some("entry_status"),
            ..Rec::default()
        };
        let r = roll_at(
            rt,
            &q,
            A,
            op::GROWLIGHT_ADD_FOLLOW_UP_SESSION,
            follow_up(&held),
        );
        assert!(r.is_err(), "{r:?}");
        assert!(q.ops.borrow().is_empty());
        assert_eq!(
            std::fs::read_to_string(semi_loop::loop_baton(rt, A)).unwrap(),
            held
        );
    }

    #[test]
    fn a_loop_that_holds_nothing_cannot_roll_onto_an_entry_it_did_not_pick() {
        let rt = tempfile::tempdir().unwrap();
        let rt = rt.path();
        let fresh = baton(A, "QUEUE_EMPTY", "null");
        seed(rt, A, &fresh);
        let next = baton(A, "IN_PROGRESS", "acv-m2");
        let blocked = baton(A, "BLOCKED_ON_HUMAN", "acv-m2");
        let block = json!({ "args": { "kind": "human", "reason": "q?", "baton": blocked } });
        for status in ["active", "blocked", "deferred"] {
            for (verb, args) in [
                (op::GROWLIGHT_ADD_FOLLOW_UP_SESSION, follow_up(&next)),
                (op::GROWLIGHT_BLOCK, block.clone()),
            ] {
                let q = Rec {
                    status: Some(status),
                    ..Rec::default()
                };
                let r = roll_at(rt, &q, A, verb, args);
                assert_eq!(code(&r).as_deref(), Some("bad_baton"), "{status} {verb}");
                assert!(q.ops.borrow().is_empty());
                assert!(q.logs.borrow().is_empty());
                let on_disk = std::fs::read_to_string(semi_loop::loop_baton(rt, A)).unwrap();
                assert_eq!(on_disk, fresh);
            }
        }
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
        let status = |s| SemiOp::SetStatus {
            entry: "acv-m2".into(),
            unit: None,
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
            (
                op::GROWLIGHT_BLOCK,
                block,
                vec![
                    status("blocked"),
                    ask_human(A, "acv-m2/sub", BlockKind::Human, "which?"),
                ],
            ),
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
            fail: Some("queue_v2_set_status"),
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

    #[test]
    fn a_block_asks_human_from_the_loop_and_a_refused_post_leaves_the_baton() {
        let ask = ask_human(A, "acv-m2", BlockKind::Stuck, " build loops \n");
        let SemiOp::AskHuman { from, kind, body } = &ask else {
            panic!("{ask:?}")
        };
        assert_eq!((from.as_str(), *kind), (A, "alert"));
        assert!(
            body.contains("is stuck on `acv-m2`:\n\nbuild loops\n"),
            "{body}"
        );
        assert!(body.contains(&format!("growlight answer {A}")), "{body}");
        assert!(body.contains(&format!("start --loop {A}")), "{body}");

        let rt = tempfile::tempdir().unwrap();
        let rt = rt.path();
        let held = baton(A, "IN_PROGRESS", "acv-m2");
        seed(rt, A, &held);
        let q = Rec {
            fail: Some("post_message"),
            ..Rec::default()
        };
        let block = json!({ "args": { "kind": "human", "reason": "which?",
            "baton": baton(A, "BLOCKED_ON_HUMAN", "acv-m2") } });
        let (_, msg) = roll_at(rt, &q, A, op::GROWLIGHT_BLOCK, block).unwrap_err();
        assert!(
            msg.contains("landed before it: queue_v2_set_status"),
            "{msg}"
        );
        assert_eq!(
            std::fs::read_to_string(semi_loop::loop_baton(rt, A)).unwrap(),
            held
        );
    }

    #[test]
    fn an_owner_answer_reactivates_a_blocked_entry_in_one_write_then_lifts_the_baton() {
        let rt = tempfile::tempdir().unwrap();
        let rt = rt.path();
        let read = || std::fs::read_to_string(semi_loop::loop_baton(rt, A)).unwrap();
        seed(rt, A, &baton(A, "BLOCKED_ON_HUMAN", "acv-m2/sub"));
        let q = Rec {
            status: Some("blocked"),
            ..Rec::default()
        };
        let note = answer_at(rt, &q, 7, A, "take plan B").unwrap();
        assert!(note.starts_with(&format!("unblocked {A}")), "{note}");
        assert_eq!(
            *q.ops.borrow(),
            vec![SemiOp::Claim {
                entry: "acv-m2".into(),
                unit: None,
                from_blocked: true,
            }]
        );
        assert!(note.contains("entry `acv-m2` active"), "{note}");
        let now = read();
        assert!(now.contains("status: IN_PROGRESS\n"), "{now}");
        assert!(
            now.ends_with("## Owner answer (bus #7)\n\ntake plan B\n"),
            "{now}"
        );

        // Answered once, the loop is no longer blocked: a second message is
        // just a message.
        assert_eq!(answer_at(rt, &q, 8, A, "also"), None);
        assert_eq!(read(), now);
        // An unknown or closed loop is not an answer either.
        assert_eq!(answer_at(rt, &q, 9, B, "hi"), None);
    }

    #[test]
    fn an_answer_leaves_a_hand_set_entry_and_a_failed_entry_write_stays_blocked() {
        let rt = tempfile::tempdir().unwrap();
        let rt = rt.path();
        let blocked = baton(A, "STUCK", "acv-m2");
        seed(rt, A, &blocked);
        let read = || std::fs::read_to_string(semi_loop::loop_baton(rt, A)).unwrap();

        // The entry write fails: nothing moves, and the note says so.
        for fail in ["queue_v2_claim", "entry_status"] {
            let q = Rec {
                status: Some("blocked"),
                fail: Some(fail),
                ..Rec::default()
            };
            let note = answer_at(rt, &q, 3, A, "go").unwrap();
            assert!(note.starts_with(&format!("{A} stays blocked")), "{note}");
            assert_eq!(read(), blocked);
        }

        // The owner already set the entry by hand: it stays, the baton lifts.
        let q = Rec {
            status: Some("deferred"),
            ..Rec::default()
        };
        let note = answer_at(rt, &q, 4, A, "go").unwrap();
        assert!(note.contains("entry `acv-m2` left `deferred`"), "{note}");
        assert!(q.ops.borrow().is_empty());
        assert!(read().contains("status: IN_PROGRESS\n"));
    }

    fn pick(id: &str, slice: Option<&str>) -> serde_json::Value {
        let mut a = json!({ "id": id, "status": "active" });
        if let Some(s) = slice {
            a["slice"] = json!(s);
        }
        a
    }

    fn pick_code(r: &HandlerResult) -> String {
        let (_, msg) = r.as_ref().unwrap_err();
        msg.split(':').next().unwrap().to_string()
    }

    #[test]
    fn a_pick_claims_then_writes_the_baton_claim() {
        let rt = tempfile::tempdir().unwrap();
        let rt = rt.path();
        seed(rt, A, &baton(A, "ITEM_COMPLETE", "old-entry"));
        let q = Rec {
            status: Some("queued"),
            ..Rec::default()
        };
        assert!(is_semi_pick(&pick("acv-m2", None)));
        assert!(!is_semi_pick(
            &json!({ "id": "acv-m2", "status": "queued" })
        ));
        let r = pick_at(rt, &q, A, pick("acv-m2", Some("003"))).unwrap();
        assert_eq!(r["status"], "active");
        assert_eq!(
            *q.ops.borrow(),
            vec![SemiOp::Claim {
                entry: "acv-m2".into(),
                unit: Some("003".into()),
                from_blocked: false,
            }]
        );
        let l = semi_loop::read_loop(rt, A).unwrap();
        assert_eq!(l.claim(), Some("acv-m2"));
        assert_eq!(l.slice.as_deref(), Some("003"));
        assert_eq!(l.status.as_deref(), Some("IN_PROGRESS"));
        let text = std::fs::read_to_string(semi_loop::loop_baton(rt, A)).unwrap();
        assert!(text.contains("iteration: 1\n") && text.ends_with("# NEXT ACTION\ngo\n"));
        assert_eq!(
            semi_loop::claimed_entries(rt),
            vec![("acv-m2".into(), A.into())]
        );
        // Without a slice, a stale `slice:` is dropped, not carried over.
        let b = baton(A, "QUEUE_EMPTY", "null");
        assert_eq!(
            pick_baton(&b, "x", None).unwrap().matches("slice:").count(),
            0
        );
    }

    #[test]
    fn a_pick_refuses_before_any_write() {
        let rt = tempfile::tempdir().unwrap();
        let rt = rt.path();
        seed(rt, A, &baton(A, "QUEUE_EMPTY", "null"));
        seed(rt, B, &baton(B, "BLOCKED_ON_HUMAN", "held-by-b"));
        let queued = Rec {
            status: Some("queued"),
            ..Rec::default()
        };
        let before = std::fs::read_to_string(semi_loop::loop_baton(rt, A)).unwrap();
        // No open loop behind the stamp.
        let gone = "semi-2f8e2c4a-1b2c-4d3e-8f9a-0123456789ab";
        let r = pick_at(rt, &queued, gone, pick("e", None));
        assert_eq!(pick_code(&r), "not_a_semi_loop");
        // Another loop claims the entry.
        let r = pick_at(rt, &queued, A, pick("held-by-b", None));
        assert_eq!(pick_code(&r), "entry_claimed_by_semi");
        // An `active` entry may be a fleet member's; a blocked one is the owner's.
        for s in ["active", "blocked"] {
            let q = Rec {
                status: Some(s),
                ..Rec::default()
            };
            assert_eq!(
                pick_code(&pick_at(rt, &q, A, pick("e", None))),
                "not_queued"
            );
        }
        let none = Rec::default();
        assert_eq!(
            pick_code(&pick_at(rt, &none, A, pick("e", None))),
            "unknown_entry"
        );
        // A failed status read and a refused claim fail closed.
        let bad = Rec {
            fail: Some("entry_status"),
            ..Rec::default()
        };
        assert!(pick_at(rt, &bad, A, pick("e", None)).is_err());
        let refused = Rec {
            fail: Some("queue_v2_claim"),
            status: Some("queued"),
            ..Rec::default()
        };
        assert!(pick_at(rt, &refused, A, pick("e", None)).is_err());
        // Other fields ride a separate call; a sub id is not an entry.
        let mut extra = pick("e", None);
        extra["fleet"] = json!(false);
        assert!(pick_at(rt, &queued, A, extra).is_err());
        assert!(pick_at(rt, &queued, A, pick("e/sub", None)).is_err());
        assert!(queued.ops.borrow().is_empty() && none.ops.borrow().is_empty());
        let after = std::fs::read_to_string(semi_loop::loop_baton(rt, A)).unwrap();
        assert_eq!(before, after);
    }

    #[test]
    fn a_loop_holding_an_item_picks_only_that_item_again() {
        let rt = tempfile::tempdir().unwrap();
        let rt = rt.path();
        seed(rt, A, &baton(A, "IN_PROGRESS", "mine"));
        let active = Rec {
            status: Some("active"),
            ..Rec::default()
        };
        let r = pick_at(rt, &active, A, pick("other", None));
        assert_eq!(pick_code(&r), "bad_baton");
        // Its own `active` entry: a re-pick claims idempotently and keeps the claim.
        pick_at(rt, &active, A, pick("mine", Some("004"))).unwrap();
        assert_eq!(active.ops.borrow().len(), 1);
        let l = semi_loop::read_loop(rt, A).unwrap();
        assert_eq!((l.claim(), l.slice.as_deref()), (Some("mine"), Some("004")));
    }
}
