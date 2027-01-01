//! `add_project` — atomically stamp the four reserved-name stubs under
//! `projects/<name>/` and commit a single `project_added` (Pick G).

use softfig_ipc::ErrorKind;
use softfig_ipc::verbs::{AddProjectArgs, AddProjectReply};
use softfig_vcs::Intent;

use super::{WorkTree, commit_now, conventions};
use crate::daemon::Daemon;
use crate::handlers::{HandlerResult, require_unlocked};

pub fn add_project(daemon: &Daemon, args: serde_json::Value) -> HandlerResult {
    let args: AddProjectArgs = serde_json::from_value(args)
        .map_err(|e| (ErrorKind::BadArgs, format!("add_project args: {e}")))?;
    conventions::validate_project_name(&args.name)?;

    let mut inner = daemon.inner.lock().unwrap();
    require_unlocked(&inner)?;
    let keyfile = inner.keyfile().to_string();

    let dir_rel = conventions::project_dir(&args.name);

    let date = conventions::today_hyphen();
    let repo_path = args.repo_path.as_deref();
    let summary = args.summary.as_deref();

    // Render the monolithic stubs + seed the accretive `notes/` folder.
    // Slice 1: `notes` is a numbered-note folder, not a `notes.md`
    // monolith — we seed an empty `notes/.seq` high-water mark (the only
    // tracked file in an otherwise-empty folder) so the first `add_note`
    // counts from 001. CLAUDE.md/instructions.md/refs.md stay monolithic.
    let files: Vec<(String, String)> = vec![
        (
            format!("{dir_rel}/{keyfile}"),
            conventions::project_claude_md(&args.name, repo_path, summary),
        ),
        (
            format!("{dir_rel}/instructions.md"),
            conventions::project_instructions_md(&args.name, &date),
        ),
        (
            format!("{dir_rel}/notes/{}", conventions::SEQ_FILE),
            "0\n".to_string(),
        ),
        (
            format!("{dir_rel}/refs.md"),
            conventions::project_refs_md(&args.name, &date, repo_path),
        ),
    ];

    // Reject an existing project, then write all four stubs through the
    // worktree (self-write-suppressed in disk mode, staged into the overlay in
    // FUSE mode). The single commit below makes the four-file write atomic.
    let written = {
        let wt = WorkTree::new(daemon, &inner);
        if wt.exists(&dir_rel) {
            return Err((
                ErrorKind::PathAlreadyExists,
                format!("{dir_rel}: already exists"),
            ));
        }
        let mut written = Vec::with_capacity(files.len());
        for (rel, content) in &files {
            wt.write(rel, content.as_bytes())?;
            written.push(rel.clone());
        }
        written
    };

    let payload = serde_json::json!({
        "name": args.name,
        "repo_path": args.repo_path.unwrap_or_default(),
    });
    let intent =
        Intent::new("project_added", payload).map_err(|e| (ErrorKind::Internal, e.to_string()))?;
    let inner = &mut *inner;
    let hash = commit_now(inner, intent)?;

    Ok(serde_json::to_value(AddProjectReply {
        path: dir_rel,
        hash: hash.to_string(),
        files: written,
    })
    .unwrap())
}
