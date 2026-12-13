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
//! Then the baton is written, which is the commit point. Slice 2a stops there.
//! The queue effects (`slice_update`, `queue_update_entry`, deferred tests,
//! `log_baton`) are slice 2b and go before the write. The block's @human post
//! and the bus-answer unblock are slice 2c.

use std::path::Path;

use serde::de::DeserializeOwned;
use softfig_ipc::baton::validate_head;
use softfig_ipc::growlightd::{
    AddFollowUpSessionArgs, BlockArgs, CompleteEntryArgs, CompleteSliceArgs, EntryOutcome,
    MemberCall, MemberVerbReply, RefusalCode,
};
use softfig_ipc::semi_loop::{self, SemiRollRefusal};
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
    roll_at(&runtime, stamp, verb, args)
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

/// [`semi_roll`] against an explicit runtime dir (the testable seam).
pub(crate) fn roll_at(
    runtime: &Path,
    stamp: &str,
    verb: &str,
    args: serde_json::Value,
) -> HandlerResult {
    let (baton, statuses): (String, &[&str]) = match verb {
        op::GROWLIGHT_ADD_FOLLOW_UP_SESSION => (
            unwrap_args::<AddFollowUpSessionArgs>(verb, args)?.baton,
            &["IN_PROGRESS"],
        ),
        op::GROWLIGHT_COMPLETE_SLICE => (
            unwrap_args::<CompleteSliceArgs>(verb, args)?.baton,
            &["IN_PROGRESS"],
        ),
        op::GROWLIGHT_COMPLETE_ENTRY => {
            let a = unwrap_args::<CompleteEntryArgs>(verb, args)?;
            let status: &[&str] = match a.outcome {
                EntryOutcome::Done => &["ITEM_COMPLETE"],
                EntryOutcome::Deferred => &["ITEM_DEFERRED"],
            };
            (a.baton, status)
        }
        op::GROWLIGHT_BLOCK => (
            unwrap_args::<BlockArgs>(verb, args)?.baton,
            &["BLOCKED_ON_HUMAN", "STUCK"],
        ),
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

    let path = semi_loop::loop_baton(runtime, stamp);
    let tmp = path.with_extension("md.tmp");
    std::fs::write(&tmp, &baton)
        .and_then(|()| std::fs::rename(&tmp, &path))
        .map_err(|e| (ErrorKind::Io, format!("writing {}: {e}", path.display())))?;
    reply(MemberVerbReply::ok(
        verb,
        item,
        view.slice.as_deref().unwrap_or(item),
        None,
        Vec::new(),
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

    #[test]
    fn an_open_loop_hands_on_and_its_baton_is_written() {
        let rt = tempfile::tempdir().unwrap();
        let rt = rt.path();
        seed(rt, A, &baton(A, "QUEUE_EMPTY", "null"));
        let next = baton(A, "IN_PROGRESS", "acv-m2");
        let r = roll_at(rt, A, op::GROWLIGHT_COMPLETE_SLICE, slice(&next));
        assert_eq!(code(&r), None, "{r:?}");
        assert_eq!(r.unwrap()["entry"], "acv-m2");
        let on_disk = std::fs::read_to_string(semi_loop::loop_baton(rt, A)).unwrap();
        assert_eq!(on_disk, next);
    }

    #[test]
    fn refusals_leave_the_loop_baton_untouched() {
        let rt = tempfile::tempdir().unwrap();
        let rt = rt.path();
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
            let r = roll_at(rt, stamp, op::GROWLIGHT_COMPLETE_SLICE, slice(&next));
            assert_eq!(code(&r).as_deref(), Some(want), "{stamp} {next}");
        }
        assert_eq!(
            std::fs::read_to_string(semi_loop::loop_baton(rt, A)).unwrap(),
            held
        );

        // B is blocked on `other`, so A may not take it even after closing out.
        let done = json!({ "args": { "outcome": "done", "summary": "s",
                                     "baton": baton(A, "ITEM_COMPLETE", "acv-m2") } });
        let r = roll_at(rt, A, op::GROWLIGHT_COMPLETE_ENTRY, done);
        assert_eq!(code(&r), None, "{r:?}");
        let r = roll_at(
            rt,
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
        seed(rt, A, &baton(A, "QUEUE_EMPTY", "null"));
        let forged = json!({ "member": "oc", "args": { "summary": "s", "baton": "b" } });
        let r = roll_at(rt, A, op::GROWLIGHT_COMPLETE_SLICE, forged);
        assert_eq!(r.unwrap_err().0, ErrorKind::BadArgs);
        let r = roll_at(rt, A, op::GROWLIGHT_ADD_SUB_MILESTONE, json!({}));
        assert_eq!(r.unwrap_err().0, ErrorKind::BadArgs);
        assert!(!is_semi_roll_verb(op::GROWLIGHT_ADD_SUB_MILESTONE));
    }
}
