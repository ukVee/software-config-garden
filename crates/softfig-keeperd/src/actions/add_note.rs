//! `add_note` / `revise_note` — Slice 1 of the small-files redesign — plus
//! the shared accretive-write core (`add_numbered_doc`) that `add_code_review`
//! (task 020) reuses with its own [`DocGenre`].
//!
//! Accretive docs live as numbered single-docs `NNN-slug.md` inside a
//! reserved accretive folder (`notes/`, `troubleshooting/`, `code-reviews/`).
//! The daemon owns every mechanical field: it assigns `NNN` from the folder's
//! `.seq` high-water mark, stamps the `# <title>` header + `> Last reviewed:`
//! line, and names the file — the caller emits only irreducible new content
//! (slug + body, optional title). See `meta/spec-small-files.md`.
//!
//! Numbering is per-folder, monotonic `+1`, never reused. The `.seq` file
//! is the source of truth so archiving the newest note can't hand its
//! number to the next one; we still take `max(.seq, highest live file)` as
//! a belt-and-braces guard against a missing/stale `.seq` (e.g. a folder
//! created before this feature), which can only ever raise the next id.

use std::path::Path;

use softfig_ipc::ErrorKind;
use softfig_ipc::verbs::{AddNoteArgs, AddNoteReply, ReviseNoteArgs, ReviseNoteReply};
use softfig_vcs::Intent;

use super::{WorkTree, commit_now, conventions, numbering};
use crate::daemon::Daemon;
use crate::handlers::{
    HandlerResult, path_to_repo_rel_string, require_unlocked, validate_repo_path,
};

/// The genre-specific knobs of the shared accretive-write core: which
/// reserved folder basenames the verb may write into (and the label its
/// gate error uses), the VCS intents it mints on add *and* revise, and the
/// header stamper. `add_note` and `add_code_review` (task 020) differ only in
/// these. Carrying `revise_intent` alongside `add_intent` keeps the two paths
/// symmetric: `revise_note` derives the genre from the doc's folder and mints
/// that genre's revise intent, so a code-review revision commits
/// `code_review_revised` (not a hardcoded `note_revised`), and every future
/// genre gets correct revise provenance for free.
pub(super) struct DocGenre {
    pub allowed: &'static [&'static str],
    pub label: &'static str,
    pub add_intent: &'static str,
    pub revise_intent: &'static str,
    pub doc: fn(title: &str, date_hyphen: &str, body: &str) -> String,
}

/// The registered accretive genres. `add_note`/`add_code_review` bind one each
/// on the write path; `revise_note` walks this list to find the genre that owns
/// a folder (via [`conventions::dir_basename_in`]) so it mints that genre's
/// revise intent. Add a new genre here and both paths pick it up.
pub(super) const NOTE_GENRE: DocGenre = DocGenre {
    allowed: &conventions::NOTE_FOLDERS,
    label: "notes",
    add_intent: "note_added",
    revise_intent: "note_revised",
    doc: conventions::note_doc,
};

pub(super) const CODE_REVIEW_GENRE: DocGenre = DocGenre {
    allowed: &conventions::CODE_REVIEW_FOLDERS,
    label: "code reviews",
    add_intent: "code_review_added",
    revise_intent: "code_review_revised",
    doc: conventions::note_doc,
};

/// The command-doc genre (`add_command` / `update_command`): short,
/// copy-pasteable how-to records `NNN-slug.md` in a `commands/` folder
/// (primary home `os/commands/`, hub `os/instructions.md`). Same machinery as
/// a note — the daemon assigns the number, stamps the `# <title>` + `> Last
/// reviewed:` header, refreshes the parent index + backlinks — but mints
/// `command_added` / `command_updated` provenance so a command doc is
/// distinguishable from a note in the history.
pub(super) const COMMAND_GENRE: DocGenre = DocGenre {
    allowed: &conventions::COMMAND_FOLDERS,
    label: "commands",
    add_intent: "command_added",
    revise_intent: "command_updated",
    doc: conventions::note_doc,
};

/// The handoff genre (`add_handoff` / `revise_handoff` / `promote_handoff`):
/// numbered notes `NNN-slug.md` in a `handoffs/` folder — the notes
/// machinery wholesale, plus a time-to-live (`meta/spec-handoff.md`). The doc
/// shape is the note shape: `add_handoff` / `revise_handoff` stamp the
/// `> Last reviewed:` line on every write (the last-activity timestamp the
/// TTL sweep counts from), and the `[[…]]` backlink graph includes handoffs
/// (unlike `growlight/baton-log/`).
pub(super) const HANDOFF_GENRE: DocGenre = DocGenre {
    allowed: &conventions::HANDOFF_FOLDERS,
    label: "handoffs",
    add_intent: "handoff_added",
    revise_intent: "handoff_revised",
    doc: conventions::note_doc,
};

const GENRES: &[&DocGenre] = &[
    &NOTE_GENRE,
    &CODE_REVIEW_GENRE,
    &COMMAND_GENRE,
    &HANDOFF_GENRE,
];

/// Find the registered genre whose allowed folders own `dir_rel`'s basename —
/// the revise path's counterpart to the add verbs' explicit genre binding.
fn genre_for_dir(dir_rel: &str) -> Option<&'static DocGenre> {
    GENRES
        .iter()
        .copied()
        .find(|g| conventions::dir_basename_in(dir_rel, g.allowed))
}

/// The shared accretive-write core: validate, gate `dir` on the genre's
/// allowed basenames, assign the next `.seq` number, stamp + write the doc,
/// refresh the parent index + backlinks, and mint one genre-intent commit.
/// Returns the garden-relative path written + the commit hash.
pub(super) fn add_numbered_doc(
    daemon: &Daemon,
    dir: &str,
    slug: &str,
    title: Option<&str>,
    body: &str,
    genre: &DocGenre,
) -> Result<(String, String), (ErrorKind, String)> {
    conventions::validate_slug(slug)?;
    if body.trim().is_empty() {
        return Err((ErrorKind::BadArgs, "body must be non-empty".into()));
    }
    conventions::validate_title(title)?;

    let mut inner = daemon.inner.lock().unwrap();
    require_unlocked(&inner)?;
    let garden_root = inner.config.garden_root.clone();

    let dir_abs = validate_repo_path(&garden_root, dir).map_err(|m| (ErrorKind::BadArgs, m))?;
    let dir_rel = path_to_repo_rel_string(&garden_root, &dir_abs)
        .ok_or((ErrorKind::BadArgs, "dir outside garden root".into()))?;
    if !conventions::dir_basename_in(&dir_rel, genre.allowed) {
        return Err((
            ErrorKind::NotAccretiveDir,
            format!(
                "{dir_rel}: {} live only in an accretive folder ({})",
                genre.label,
                genre.allowed.join(" / ")
            ),
        ));
    }

    let (note_rel, number) = {
        let wt = WorkTree::new(daemon, &inner);
        // The concept dir must already exist — the add verbs materialize the
        // accretive folder on demand, but won't fabricate an arbitrary tree.
        let parent_rel = Path::new(&dir_rel)
            .parent()
            .and_then(|p| p.to_str())
            .unwrap_or("");
        if !wt.is_dir(parent_rel) {
            return Err((
                ErrorKind::NotFound,
                format!("{dir_rel}: parent concept dir does not exist"),
            ));
        }

        let number = numbering::next_number(&wt, &dir_rel);
        let filename = conventions::note_filename(number, slug);
        let note_rel = format!("{dir_rel}/{filename}");

        let content = (genre.doc)(title.unwrap_or(slug), &conventions::today_hyphen(), body);

        // Bump the high-water mark in the same commit as the new doc.
        numbering::write_numbered(&wt, &dir_rel, number, &note_rel, &content)?;

        // Slice 4: refresh this folder's index table in the parent CLAUDE.md,
        // folded into the same commit (best-effort — never blocks the doc).
        super::index::refresh_folder_index(&wt, &inner, &dir_rel);
        // Slice 5: a new doc may carry `[[…]]` refs and may itself satisfy a
        // previously-dangling ref, so recompute the backlink graph.
        super::backlinks::refresh_all(&wt, &inner);
        (note_rel, number)
    };

    let payload = serde_json::json!({ "dir": dir_rel, "slug": slug, "number": number });
    let intent =
        Intent::new(genre.add_intent, payload).map_err(|e| (ErrorKind::Internal, e.to_string()))?;
    let inner = &mut *inner;
    let hash = commit_now(inner, intent)?;

    Ok((note_rel, hash.to_string()))
}

pub fn add_note(daemon: &Daemon, args: serde_json::Value) -> HandlerResult {
    let args: AddNoteArgs = serde_json::from_value(args)
        .map_err(|e| (ErrorKind::BadArgs, format!("add_note args: {e}")))?;
    let (path, hash) = add_numbered_doc(
        daemon,
        &args.dir,
        &args.slug,
        args.title.as_deref(),
        &args.body,
        &NOTE_GENRE,
    )?;
    Ok(serde_json::to_value(AddNoteReply { path, hash }).unwrap())
}

/// The shared revise core: validate, gate `dir` on the genre's allowed
/// basenames, find the numbered doc, swap its body wholesale (re-stamping the
/// reviewed date), refresh the parent index + backlinks, and mint the genre's
/// revise intent. `revise_note` derives the genre from the folder; the
/// command genre's `update_command` pins [`COMMAND_GENRE`]. Kept shared so a
/// future genre gets correct revise provenance for free.
pub(super) fn revise_numbered_doc(
    daemon: &Daemon,
    dir: &str,
    id: u32,
    body: &str,
    genre: &DocGenre,
) -> Result<(String, String), (ErrorKind, String)> {
    if body.trim().is_empty() {
        return Err((ErrorKind::BadArgs, "body must be non-empty".into()));
    }

    let mut inner = daemon.inner.lock().unwrap();
    require_unlocked(&inner)?;
    let garden_root = inner.config.garden_root.clone();

    let dir_abs = validate_repo_path(&garden_root, dir).map_err(|m| (ErrorKind::BadArgs, m))?;
    let dir_rel = path_to_repo_rel_string(&garden_root, &dir_abs)
        .ok_or((ErrorKind::BadArgs, "dir outside garden root".into()))?;
    // Gate on the passed genre's folders. `revise_note` already picked the
    // genre from `dir_rel`; a pinned-genre caller (`update_command`) is held
    // to its own folder here.
    if !conventions::dir_basename_in(&dir_rel, genre.allowed) {
        return Err((
            ErrorKind::NotAccretiveDir,
            format!(
                "{dir_rel}: {} live only in an accretive folder ({})",
                genre.label,
                genre.allowed.join(" / ")
            ),
        ));
    }

    let note_rel = {
        let wt = WorkTree::new(daemon, &inner);
        let note_rel = numbering::find_by_id(&wt, &dir_rel, id).ok_or((
            ErrorKind::NotFound,
            format!("{dir_rel}: no doc numbered {id:03}"),
        ))?;

        // Preserve the title (immutable). Re-stamp the reviewed date and swap
        // the body wholesale — header/slug/number are left untouched. A doc
        // with inline `<vault>` regions is refused: the caller only ever read
        // them as `[encrypted]`, so a wholesale body swap can only destroy
        // them.
        let existing = super::sections::load_for_body_swap(&wt, &inner, &note_rel)?;
        let filename = Path::new(&note_rel)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("note.md");
        let title = conventions::note_title(&existing)
            .unwrap_or_else(|| conventions::slug_from_note_name(filename));
        let content = (genre.doc)(&title, &conventions::today_hyphen(), body);

        wt.write(&note_rel, content.as_bytes())?;

        // Slice 4: re-stamping the reviewed date changes the index's Reviewed
        // column, so refresh the folder's table in the parent CLAUDE.md too.
        super::index::refresh_folder_index(&wt, &inner, &dir_rel);
        // Slice 5: revising the body rewrites it from the note template (dropping
        // any prior backlinks region) and may add/remove `[[…]]` refs — recompute
        // so the region is restored and edges stay accurate.
        super::backlinks::refresh_all(&wt, &inner);
        note_rel
    };

    let payload = serde_json::json!({ "dir": dir_rel, "id": id });
    let intent = Intent::new(genre.revise_intent, payload)
        .map_err(|e| (ErrorKind::Internal, e.to_string()))?;
    let inner = &mut *inner;
    let hash = commit_now(inner, intent)?;

    Ok((note_rel, hash.to_string()))
}

pub fn revise_note(daemon: &Daemon, args: serde_json::Value) -> HandlerResult {
    let args: ReviseNoteArgs = serde_json::from_value(args)
        .map_err(|e| (ErrorKind::BadArgs, format!("revise_note args: {e}")))?;

    // Derive the genre from the folder (same allowed-folders logic the add
    // path gates on) so the revise commit mints this genre's revise intent —
    // not a hardcoded `note_revised` for every accretive folder.
    let dir_abs =
        validate_repo_path(&daemon.garden_root, &args.dir).map_err(|m| (ErrorKind::BadArgs, m))?;
    let dir_rel = path_to_repo_rel_string(&daemon.garden_root, &dir_abs)
        .ok_or((ErrorKind::BadArgs, "dir outside garden root".into()))?;
    let genre = genre_for_dir(&dir_rel).ok_or((
        ErrorKind::NotAccretiveDir,
        format!("{dir_rel}: not an accretive note folder"),
    ))?;

    let (path, hash) = revise_numbered_doc(daemon, &args.dir, args.id, &args.body, genre)?;
    Ok(serde_json::to_value(ReviseNoteReply { path, hash }).unwrap())
}
