//! `add_handoff` / `revise_handoff` / `promote_handoff` — the handoff genre
//! (`meta/spec-handoff.md`) — and the TTL sweep that retires them.
//!
//! A handoff is the accretive note genre in a `handoffs/` folder: numbered
//! `NNN-slug.md`, a folder-owned `.seq` high-water counter, an immutable
//! `NNN-slug` address, a per-folder index table in the parent `CLAUDE.md`, and
//! `[[…]]` backlink participation (unlike `growlight/baton-log/`, which stays
//! excluded). What makes it a genre of its own is the *time-to-live*: the
//! `> Last reviewed:` stamp `add_handoff` / `revise_handoff` write on every
//! call is its last-activity timestamp, and [`sweep_expired_handoffs`] — the
//! keeperd job in `crate::handoff_sweep` — archives expired handoffs rather
//! than leaving them as noise: a handoff whose stamp is more than
//! `handoff_ttl_days` (daemon config, default 30) older than today is moved to
//! `journal/archive/<NNN-slug>/`, preserving number + slug.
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

// ---- TTL sweep -----------------------------------------------------------

/// Outcome of one [`sweep_expired_handoffs`] pass.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HandoffSweepReport {
    /// `(from, to)` garden-relative paths: the handoffs this pass archived.
    pub archived: Vec<(String, String)>,
    /// Expired handoffs left in place because the archive destination
    /// already exists (never clobbered).
    pub skipped: Vec<String>,
    /// Hash of the `handoff_swept` commit, `None` when nothing was archived.
    pub hash: Option<String>,
}

/// The keeperd TTL sweep (`meta/spec-handoff.md`): archive every handoff in
/// every `handoffs/` folder whose `> Last reviewed:` stamp is more than
/// `handoff_ttl_days` (daemon config, default 30) days older than today.
///
/// The archive path is the generic `archive` verb's —
/// `journal/archive/<NNN-slug>.md/<NNN-slug>.md` — so number + slug travel with
/// the file. The folder's `.seq` high-water mark is untouched: numbers never
/// renumber, the gap stays. It archives, never deletes: a doc it can't date
/// (no parseable `Last reviewed:` line, or whole-file sealed / unreadable) is
/// left alone, and a destination that already exists is skipped, not
/// overwritten. An expired handoff's row drops out of the parent index (the
/// table itself goes with its last row), inbound `[[…]]` refs repoint at the
/// archived copy, and the backlink graph is recomputed — all folded into one
/// `handoff_swept` commit (one per pass, however many handoffs it retired).
///
/// Idempotent: a second pass over the same tree finds nothing expired and
/// commits nothing.
pub fn sweep_expired_handoffs(daemon: &Daemon) -> Result<HandoffSweepReport, (ErrorKind, String)> {
    let mut inner = daemon.inner.lock().unwrap();
    require_unlocked(&inner)?;
    let ttl_days = inner.config.handoff_ttl_days;
    let today = conventions::today_days();

    // Plan read-only first: which handoffs are expired, and which have a free
    // archive slot. A collision is skipped (never clobbered) and reported.
    let mut planned: Vec<(String, String)> = Vec::new(); // (handoff_rel, folder_rel)
    let mut skipped: Vec<String> = Vec::new();
    {
        let wt = WorkTree::new(daemon, &inner);
        for (src_rel, dir_rel) in expired_handoffs(&wt, today, ttl_days) {
            let Some(basename) = Path::new(&src_rel).file_name().and_then(|s| s.to_str()) else {
                continue;
            };
            if wt.exists(&format!("journal/archive/{basename}/{basename}")) {
                skipped.push(src_rel);
                continue;
            }
            planned.push((src_rel, dir_rel));
        }
    }
    if planned.is_empty() {
        return Ok(HandoffSweepReport {
            archived: Vec::new(),
            skipped,
            hash: None,
        });
    }

    let mut archived: Vec<(String, String)> = Vec::with_capacity(planned.len());
    let mut touched_folders: Vec<String> = Vec::new();
    {
        let wt = WorkTree::new(daemon, &inner);
        for (src_rel, dir_rel) in &planned {
            let basename = Path::new(src_rel)
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or_default();
            let dst_rel = format!("journal/archive/{basename}/{basename}");
            if let Err(e) = wt.rename(src_rel, &dst_rel) {
                // Put back what this pass already moved, so a refused move
                // leaves the tree as it was (the reindex sweep's same
                // all-or-nothing posture).
                for (from, to) in archived.iter().rev() {
                    let _ = wt.rename(to, from);
                }
                return Err(e);
            }
            archived.push((src_rel.clone(), dst_rel));
            if !touched_folders.contains(dir_rel) {
                touched_folders.push(dir_rel.clone());
            }
        }
        // Exactly what the generic `archive` verb does for a numbered note:
        // repoint inbound refs at the archived copy, drop the folder's index
        // row (table too when it was the last), recompute the graph.
        for (from, to) in &archived {
            super::backlinks::rewrite_refs_to_archived(&wt, &inner, from, to);
        }
        for folder in &touched_folders {
            super::index::refresh_folder_index(&wt, &inner, folder);
        }
        super::backlinks::refresh_all(&wt, &inner);
    }

    let payload = serde_json::json!({
        "ttl_days": ttl_days,
        "archived": archived
            .iter()
            .map(|(from, to)| serde_json::json!({ "from": from, "to": to }))
            .collect::<Vec<_>>(),
    });
    let intent =
        Intent::new("handoff_swept", payload).map_err(|e| (ErrorKind::Internal, e.to_string()))?;
    let inner = &mut *inner;
    let hash = commit_now(inner, intent)?.to_string();
    Ok(HandoffSweepReport {
        archived,
        skipped,
        hash: Some(hash),
    })
}

/// Every expired handoff: `(file_rel, folder_rel)` pairs. Only numbered
/// `NNN-slug.md` docs directly inside a `handoffs/` folder count, and a doc
/// whose `> Last reviewed:` stamp is missing or unparseable is skipped (never
/// archived blind).
fn expired_handoffs(wt: &WorkTree, today_days: i64, ttl_days: u32) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for dir in handoff_folders(wt) {
        for entry in wt.read_dir(&dir) {
            if entry.is_dir || conventions::parse_note_number(&entry.name).is_none() {
                continue;
            }
            let rel = format!("{dir}/{}", entry.name);
            let Some(content) = wt.read_to_string(&rel) else {
                continue;
            };
            let Some(reviewed) = conventions::note_reviewed(&content) else {
                continue;
            };
            let Some(reviewed_days) = conventions::parse_hyphen_date_days(&reviewed) else {
                continue;
            };
            if today_days - reviewed_days > i64::from(ttl_days) {
                out.push((rel, dir.clone()));
            }
        }
    }
    out
}

/// Every live `handoffs/` folder in the garden, sorted. A whole-tree walk (the
/// mount-safe [`WorkTree`]) that skips dot-prefixed entries and the frozen
/// history trees (`journal/archive`, `growlight/baton-log`, `growlight/chat`)
/// — the same skips the backlink walk makes.
fn handoff_folders(wt: &WorkTree) -> Vec<String> {
    let mut out = Vec::new();
    collect_handoff_folders(wt, "", &mut out);
    out.sort();
    out
}

fn collect_handoff_folders(wt: &WorkTree, dir_rel: &str, out: &mut Vec<String>) {
    for entry in wt.read_dir(dir_rel) {
        if entry.name.starts_with('.') || !entry.is_dir {
            continue;
        }
        let rel = if dir_rel.is_empty() {
            entry.name.clone()
        } else {
            format!("{dir_rel}/{}", entry.name)
        };
        if rel == "journal/archive" || rel == "growlight/baton-log" || rel == "growlight/chat" {
            continue;
        }
        if conventions::dir_basename_in(&rel, &conventions::HANDOFF_FOLDERS) {
            out.push(rel);
            continue;
        }
        collect_handoff_folders(wt, &rel, out);
    }
}
