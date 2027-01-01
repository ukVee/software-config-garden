//! `add_handoff` / `revise_handoff` / `promote_handoff` — the handoff genre
//! (`meta/spec-handoff.md`).
//!
//! A handoff is the accretive note genre in a `handoffs/` folder: numbered
//! `NNN-slug.md`, a folder-owned `.seq` high-water counter, an immutable
//! `NNN-slug` address, a per-folder index table in the parent `CLAUDE.md`, and
//! `[[…]]` backlink participation (unlike `growlight/baton-log/`, which stays
//! excluded). What makes it a genre of its own is the *time-to-live*: the
//! `> Last reviewed:` stamp `add_handoff` / `revise_handoff` write on every
//! call is its last-activity timestamp, and a keeperd sweep (a later slice)
//! archives expired handoffs rather than leaving them as noise.
//!
//! `promote_handoff` is the escape hatch: a handoff still relevant at expiry
//! becomes a durable `notes/` entry in the same category (the sibling
//! `notes/` folder; the slug travels, the number comes from that folder's own
//! `.seq`), and the handoff is archived to `journal/archive/<NNN-slug>/` in
//! the same commit — numbers never renumber, the gap stays, nothing is
//! deleted.

use std::path::Path;

use softfig_ipc::ErrorKind;
use softfig_ipc::verbs::{
    AddHandoffArgs, AddHandoffReply, PromoteHandoffArgs, PromoteHandoffReply, ReviseHandoffArgs,
    ReviseHandoffReply,
};
use softfig_vcs::Intent;

use super::add_note::{HANDOFF_GENRE, add_numbered_doc, revise_numbered_doc};
use super::{WorkTree, commit_now, conventions, numbering};
use crate::daemon::Daemon;
use crate::handlers::{
    HandlerResult, path_to_repo_rel_string, require_unlocked, validate_repo_path,
};

pub fn add_handoff(daemon: &Daemon, args: serde_json::Value) -> HandlerResult {
    let args: AddHandoffArgs = serde_json::from_value(args)
        .map_err(|e| (ErrorKind::BadArgs, format!("add_handoff args: {e}")))?;
    let (path, hash) = add_numbered_doc(
        daemon,
        &args.dir,
        &args.slug,
        args.title.as_deref(),
        &args.body,
        &HANDOFF_GENRE,
    )?;
    Ok(serde_json::to_value(AddHandoffReply { path, hash }).unwrap())
}

pub fn revise_handoff(daemon: &Daemon, args: serde_json::Value) -> HandlerResult {
    let args: ReviseHandoffArgs = serde_json::from_value(args)
        .map_err(|e| (ErrorKind::BadArgs, format!("revise_handoff args: {e}")))?;
    let (path, hash) = revise_numbered_doc(daemon, &args.dir, args.id, &args.body, &HANDOFF_GENRE)?;
    Ok(serde_json::to_value(ReviseHandoffReply { path, hash }).unwrap())
}

pub fn promote_handoff(daemon: &Daemon, args: serde_json::Value) -> HandlerResult {
    let args: PromoteHandoffArgs = serde_json::from_value(args)
        .map_err(|e| (ErrorKind::BadArgs, format!("promote_handoff args: {e}")))?;

    let mut inner = daemon.inner.lock().unwrap();
    require_unlocked(&inner)?;
    let garden_root = inner.config.garden_root.clone();

    let dir_abs =
        validate_repo_path(&garden_root, &args.dir).map_err(|m| (ErrorKind::BadArgs, m))?;
    let dir_rel = path_to_repo_rel_string(&garden_root, &dir_abs)
        .ok_or((ErrorKind::BadArgs, "dir outside garden root".into()))?;
    if !conventions::dir_basename_in(&dir_rel, &conventions::HANDOFF_FOLDERS) {
        return Err((
            ErrorKind::NotAccretiveDir,
            format!(
                "{dir_rel}: handoffs live only in an accretive handoffs/ folder ({})",
                conventions::HANDOFF_FOLDERS.join(" / ")
            ),
        ));
    }

    // The durable home is the *same category's* `notes/` (own each concept
    // once) — the sibling of this `handoffs/` folder.
    let category_rel = Path::new(&dir_rel)
        .parent()
        .and_then(|p| p.to_str())
        .unwrap_or("");
    let notes_rel = if category_rel.is_empty() {
        "notes".to_string()
    } else {
        format!("{category_rel}/notes")
    };

    let (note_rel, archived_from, archived_to) = {
        let wt = WorkTree::new(daemon, &inner);
        let from_rel = numbering::find_by_id(&wt, &dir_rel, args.id).ok_or((
            ErrorKind::NotFound,
            format!("{dir_rel}: no handoff numbered {:03}", args.id),
        ))?;

        // Both a whole-file-sealed handoff and one carrying inline `<vault>`
        // regions are refused: the copy lands at a *different* path, so a
        // plaintext read would publish sealed bytes in a notes/ entry that
        // the seal globs never cover. Unseal (or edit through the vault
        // path) first, then promote.
        let existing = super::sections::load_unprotected(&wt, &inner, &from_rel)?;

        let basename = Path::new(&from_rel)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("handoff.md")
            .to_string();
        let slug = conventions::slug_from_note_name(&basename);
        let title = conventions::note_title(&existing).unwrap_or_else(|| slug.clone());
        let body = conventions::note_body(&existing);

        // The handoff's own bare sibling refs (`[[002-other]]`) resolved in
        // `handoffs/`; after the body moves to `notes/` they would re-resolve
        // there, so freeze the ones that resolve into garden-relative paths.
        let body = {
            let exists = |rel: &str| wt.exists(rel) && !wt.is_dir(rel);
            super::backlinks::refs::absolutize_sibling_refs(&body, &dir_rel, &exists)
                .unwrap_or(body)
        };

        // The durable note: same slug, next number in the category's notes/.
        let number = numbering::next_number(&wt, &notes_rel);
        let note_rel = format!("{notes_rel}/{}", conventions::note_filename(number, &slug));
        let note_content = conventions::note_doc(&title, &conventions::today_hyphen(), &body);
        if wt.exists(&note_rel) {
            return Err((
                ErrorKind::PathAlreadyExists,
                format!("{note_rel}: already exists"),
            ));
        }

        // Archive the handoff the way the generic `archive` verb would
        // (bucket = the file's basename), checked before anything is written
        // so a refused promote leaves the tree untouched.
        let archived_to = format!("journal/archive/{basename}/{basename}");
        if wt.exists(&archived_to) {
            return Err((
                ErrorKind::PathAlreadyExists,
                format!("{archived_to}: already exists"),
            ));
        }

        numbering::write_numbered(&wt, &notes_rel, number, &note_rel, &note_content)?;
        wt.rename(&from_rel, &archived_to)?;

        // Both tables move a row: handoffs/ lost one (dropped when empty),
        // notes/ gained one.
        super::index::refresh_folder_index(&wt, &inner, &dir_rel);
        super::index::refresh_folder_index(&wt, &inner, &notes_rel);
        // Inbound refs to the handoff now name the archived copy; recompute the
        // rest of the graph (the new note may carry `[[…]]` refs of its own).
        super::backlinks::rewrite_refs_to_archived(&wt, &inner, &from_rel, &archived_to);
        super::backlinks::refresh_all(&wt, &inner);
        (note_rel, from_rel, archived_to)
    };

    let payload = serde_json::json!({
        "dir": dir_rel,
        "id": args.id,
        "note_path": note_rel,
        "archived_from": archived_from,
        "archived_to": archived_to,
    });
    let intent = Intent::new("handoff_promoted", payload)
        .map_err(|e| (ErrorKind::Internal, e.to_string()))?;
    let inner = &mut *inner;
    let hash = commit_now(inner, intent)?;

    Ok(serde_json::to_value(PromoteHandoffReply {
        note_path: note_rel,
        archived_from,
        archived_to,
        hash: hash.to_string(),
    })
    .unwrap())
}
