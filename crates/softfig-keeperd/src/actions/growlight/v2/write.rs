//! The **only** writer path for the v2 TOML files and their derived views.
//!
//! A verb's write half is: load ([`super::state`]), mutate the in-memory
//! models, validate (its own refusal vocabulary), then call [`apply`] once
//! with every file it changed, every view that must re-render, and — as
//! `extras` — every companion doc it creates (the entry doc, its `.seq`
//! bump, slice docs). `apply` does the whole-file CAS checks on `files` and
//! `extras` alike, stages everything through the worktree, upserts/removes
//! the managed regions, refreshes backlinks when asked, and commits
//! **exactly once** with an intent naming the verb — all files a verb
//! touches land in one commit, no partial writes; the verb must never stage
//! or commit itself.
//!
//! The CAS token is the load's [`LoadedFile::version`]: `Some(hash)` means
//! the file must still read those bytes; `None` means this is the first
//! creation and the file must not exist. Either drift refuses the write with
//! `Conflict` before anything is staged, so a stale or hand-edited file is
//! never clobbered, a refused verb strands no orphan docs and burns no `.seq`
//! number. First creation writes `schema = 1` + the mutated rows — the model
//! constructors stamp the schema and the serializer refuses to emit anything
//! else.

use softfig_ipc::ErrorKind;
use softfig_store::Hash;
use softfig_vcs::Intent;

use crate::actions::growlight::v2::views;
use crate::actions::{WorkTree, backlinks, managed, sections};
use crate::daemon::{Daemon, DaemonInner};

/// One v2 file to write: the path, the CAS token from the load, and the
/// serialized bytes.
#[derive(Clone)]
pub struct FileWrite {
    pub rel: String,
    /// [`LoadedFile::version`](super::state::LoadedFile::version) from the
    /// verb's load: `Some(hash)` = the file must still read those bytes;
    /// `None` = first creation, the file must not exist.
    pub expected: Option<String>,
    pub bytes: Vec<u8>,
}

/// One derived view to re-render (§3.4): the host doc, the managed-region
/// tag, and the rendered body — or `None` to remove the region, which the
/// verb passes when its load found the TOML file absent (no file, no view).
pub struct ViewWrite {
    pub host: String,
    pub tag: &'static str,
    pub body: Option<String>,
}

/// The verb's companion doc writes — the entry doc, the `.seq` bump, the
/// slice docs — carried inside [`apply`]'s single commit. `refresh_backlinks`
/// is true exactly when those writes are new numbered docs whose `[[…]]`
/// refs the whole-garden backlink refresh must resolve.
pub struct ExtraWrites<'a> {
    pub writes: &'a [FileWrite],
    pub refresh_backlinks: bool,
}

impl ExtraWrites<'static> {
    /// No companion docs (the entry/slice-update verbs): nothing extra to
    /// stage and no backlink refresh.
    pub const NONE: ExtraWrites<'static> = ExtraWrites {
        writes: &[],
        refresh_backlinks: false,
    };
}

/// Stage every [`FileWrite`] (CAS-checked), every companion
/// [`ExtraWrites`] doc, and every [`ViewWrite`] through the worktree, then
/// commit once with `intent_name` naming the verb. Returns the commit hash
/// (the untouched tip when nothing changed on disk — same-tree writes mint no
/// commit).
///
/// The `extras` bundle carries the verb's own doc writes — the entry doc, the
/// `.seq` bump, the slice docs — inside the same envelope: pass 1 runs their
/// checks (`check_write` + the same CAS/absent rule as `files`), pass 2
/// stages them after `files` and before the views, so a view host that is one
/// of the extras (the milestone doc hosting the slices view) reads its staged
/// bytes. `extras.refresh_backlinks` runs the whole-garden backlink refresh
/// after everything is staged, so the new docs' `[[…]]` refs resolve; set it
/// exactly when the extras stage new numbered docs.
///
/// All-or-nothing: every check runs before the first write, so a refusal
/// (a stale CAS token, a file that appeared, an unreadable view host) stages
/// nothing — no partial writes, no orphaned docs, no burned `.seq` number —
/// and the single commit only ever fires with the whole verb's state ready.
pub fn apply(
    daemon: &Daemon,
    inner: &mut DaemonInner,
    intent_name: &str,
    payload: serde_json::Value,
    files: &[FileWrite],
    views: &[ViewWrite],
    extras: &ExtraWrites,
) -> Result<Hash, (ErrorKind, String)> {
    crate::handlers::require_unlocked(inner)?;
    let (prior, intent) = {
        let wt = WorkTree::new(daemon, inner);
        // Pass 1 — refuse everything that could fail, before anything lands.
        for f in files.iter().chain(extras.writes) {
            wt.check_structured(&f.rel)?;
            match &f.expected {
                Some(_) => crate::handlers::cas_check_whole_file(&wt, &f.rel, &f.expected)?,
                None => {
                    // First creation: the verb loaded no file, so the file must
                    // still be absent.
                    if wt.exists(&f.rel) {
                        return Err((
                            ErrorKind::Conflict,
                            format!(
                                "{}: expected absent (first creation) but the file now exists",
                                f.rel
                            ),
                        ));
                    }
                }
            }
        }
        let hosts: Result<Vec<Option<String>>, (ErrorKind, String)> = views
            .iter()
            .map(|v| read_view_host(&wt, inner, v, extras.writes))
            .collect();
        let hosts = hosts?;
        // What every path pass 2 may stage held before it, first touch wins:
        // a failure from here on puts these back, so a failed verb leaves the
        // tree as it found it and a retry is clean (queue-v2-migrate-fixes
        // F12). Without it the staged files outlive the error, a retry
        // refuses on its own leftovers, and "failed" reads like "landed".
        let mut prior: Vec<(String, Option<Vec<u8>>)> = Vec::new();
        let mut touch = |rel: &str, bytes: Option<Vec<u8>>| {
            if !prior.iter().any(|(r, _)| r == rel) {
                prior.push((rel.to_string(), bytes));
            }
        };
        for rel in files
            .iter()
            .chain(extras.writes)
            .map(|f| f.rel.as_str())
            .chain(views.iter().map(|v| v.host.as_str()))
        {
            touch(rel, wt.read(rel));
        }
        if let Err(e) = stage(&wt, inner, files, views, hosts, extras, &mut touch) {
            return Err(rolled_back(&wt, &prior, e));
        }
        let intent = Intent::new(intent_name, payload)
            .map_err(|e| rolled_back(&wt, &prior, (ErrorKind::Internal, e.to_string())))?;
        (prior, intent)
    };
    let tip = |inner: &DaemonInner| inner.repo.as_ref().and_then(|r| r.tip().ok().flatten());
    let before = tip(inner);
    match crate::actions::commit_now(inner, intent) {
        Ok(hash) => Ok(hash),
        // The tip moved, so the commit landed and absorbed the staged files:
        // there is nothing left to put back.
        Err(e) if tip(inner) != before => Err(e),
        Err(e) => Err(rolled_back(&WorkTree::new(daemon, inner), &prior, e)),
    }
}

/// Pass 2 of [`apply`]: stage every write. Extras land before the views so a
/// view host that is itself an extra gets the region upserted on top of its
/// staged doc, and before the backlink refresh so the new docs' refs resolve.
/// `touch` records each backlink rewrite's prior text for the rollback.
fn stage(
    wt: &WorkTree,
    inner: &DaemonInner,
    files: &[FileWrite],
    views: &[ViewWrite],
    hosts: Vec<Option<String>>,
    extras: &ExtraWrites,
    touch: &mut impl FnMut(&str, Option<Vec<u8>>),
) -> Result<(), (ErrorKind, String)> {
    // Structured writes: every byte here is keeperd's own rendering of a
    // verb's typed fields (`write_structured`, outside §6.7's member
    // `> Model:` guard — the one member-callable verb that reaches here,
    // `queue_add_entry`, holds the member's text fields to §6.7 itself, and
    // vouches for its state writes, which pass 1 refused otherwise).
    for f in files.iter().chain(extras.writes) {
        wt.write_structured(&f.rel, &f.bytes)?;
    }
    for (v, host) in views.iter().zip(hosts) {
        let Some(content) = host else {
            continue; // removing a region from a doc that doesn't exist: done
        };
        let new = match &v.body {
            Some(body) => managed::upsert(&content, v.tag, body),
            None => managed::remove(&content, v.tag),
        };
        if new != content {
            wt.check_write(&v.host)?;
            wt.write_structured(&v.host, new.as_bytes())?;
        }
    }
    if extras.refresh_backlinks {
        for (rel, text) in backlinks::refresh_all(wt, inner) {
            touch(&rel, Some(text.into_bytes()));
        }
    }
    Ok(())
}

/// Put every path back to `prior` after a failed [`apply`], and say so in
/// the error: the caller can retry, because nothing was committed and
/// nothing is left staged. A path that can't be put back is named instead —
/// that is the one case a retry may trip over.
fn rolled_back(
    wt: &WorkTree,
    prior: &[(String, Option<Vec<u8>>)],
    (kind, msg): (ErrorKind, String),
) -> (ErrorKind, String) {
    let stuck: Vec<String> = prior
        .iter()
        .filter_map(|(rel, bytes)| wt.unstage(rel, bytes.as_deref()).err().map(|(_, e)| e))
        .collect();
    match stuck.is_empty() {
        true => (
            kind,
            format!("{msg}; nothing was committed and the staged files were put back"),
        ),
        false => (
            kind,
            format!(
                "{msg}; nothing was committed, and these stay staged: {}",
                stuck.join("; ")
            ),
        ),
    }
}

/// Read a view's host doc through the same guard the legacy verbs use. A
/// view host is a generated doc of its own (`queue.md`, a milestone's
/// `slices.md`; task 104), so the first upsert creates a missing one from
/// [`views::view_host_stub`] — or, when the verb itself stages it this commit
/// (`extras`), takes those bytes in place of the disk read. A slices view
/// still needs its milestone: the milestone doc must exist or be staged, so a
/// verb's bad name never fabricates a milestone directory.
fn read_view_host(
    wt: &WorkTree,
    inner: &DaemonInner,
    view: &ViewWrite,
    extras: &[FileWrite],
) -> Result<Option<String>, (ErrorKind, String)> {
    let host = view.host.as_str();
    if let Some(content) = sections::read_if_unprotected(wt, inner, host) {
        return Ok(Some(content));
    }
    let staged = |rel: &str| extras.iter().find(|f| f.rel == rel);
    if let Some(extra) = staged(host) {
        return String::from_utf8(extra.bytes.clone())
            .map(Some)
            .map_err(|_| {
                (
                    ErrorKind::Internal,
                    format!("{host}: staged bytes are not UTF-8"),
                )
            });
    }
    if wt.exists(host) {
        return Err((
            ErrorKind::VaultProtected,
            format!("{host}: unreadable or vault-protected"),
        ));
    }
    if view.body.is_none() {
        return Ok(None);
    }
    if view.tag == views::SLICES_V2_TAG {
        let dir = host.rsplit_once('/').map_or("", |(dir, _)| dir);
        let doc = format!("{dir}/CLAUDE.md");
        if !wt.exists(&doc) && staged(&doc).is_none() {
            return Err((
                ErrorKind::NotFound,
                format!(
                    "{host}: no milestone doc {doc} — the verb must create the milestone first"
                ),
            ));
        }
    }
    Ok(Some(views::view_host_stub(view.tag)))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::actions::WorkTree;
    use crate::actions::growlight::paths;
    use crate::actions::growlight::v2::{state, views};
    use crate::config::KeeperConfig;
    use crate::handlers;
    use softfig_ipc::queue_v2::{
        Entry, EntryKind, EntryStatus, Lane, Project, QUEUE_FILE, QueueArchiveToml, QueueToml,
        SliceItem, SliceKind, SliceStatus, SlicesToml,
    };
    use softfig_vault::{Vault, params::VaultParams};
    use softfig_vcs::TIP_REF;

    const PASS: &[u8] = b"pw-test-12345";

    /// An unlocked Disk-mode daemon over a fresh tempdir garden: no FUSE, so
    /// the worktree reads/writes go to disk and `commit_now` walks the
    /// working tree. Built through the real unlock path, like the ceremony
    /// tests. Shared by the slice-004 verb tests (`queue_verbs`).
    pub(crate) fn unlocked(garden: &std::path::Path) -> Daemon {
        let mut params = VaultParams::default();
        params.argon2.m_cost = 8;
        params.argon2.t_cost = 1;
        params.argon2.p_cost = 1;
        let (_v, session, _r) = Vault::init_with_params(garden, PASS, params).unwrap();
        softfig_vcs::Repo::init(garden, &session).unwrap();
        drop(session);
        let daemon = Daemon::new(
            KeeperConfig::new(garden)
                .without_watcher()
                .without_net()
                .without_fuse()
                // Never a live growlightd: an unreachable one reads as "cannot
                // say" (the `running` refusals fail closed on it).
                .with_growlightd_socket(garden.join(".no-growlightd.sock")),
        );
        let reply = handlers::unlock(
            &daemon,
            serde_json::json!({ "passphrase": String::from_utf8_lossy(PASS) }),
        );
        assert!(reply.is_ok(), "unlock: {reply:?}");
        daemon
    }

    fn project() -> Project {
        Project {
            name: "softfig".to_string(),
            repo: "~/p".to_string(),
            main: "main".to_string(),
        }
    }

    fn entry(id: &str, lane: Lane) -> Entry {
        Entry {
            id: id.to_string(),
            kind: EntryKind::Milestone,
            title: format!("{id} title"),
            project: "softfig".to_string(),
            lane,
            status: EntryStatus::Queued,
            after: vec![],
            added: "2026-10-11T15:04:00Z".to_string(),
            branch: format!("feat/{id}"),
            parent: String::new(),
            base: String::new(),
            claimed: String::new(),
            follow_ups: 0,
            pending_status: None,
            auto_restack: true,
            fleet: true,
            not_before: None,
        }
    }

    /// Serialize + write a fresh queue via `apply` and hand back the model +
    /// its CAS token for later writes.
    fn create_queue(daemon: &Daemon, queue: &QueueToml, archive: Option<&QueueArchiveToml>) {
        let mut inner = daemon.inner.lock().unwrap();
        let mut files = vec![FileWrite {
            rel: state::QUEUE_FILE.to_string(),
            expected: None,
            bytes: queue.to_toml().expect("serialize").into_bytes(),
        }];
        if let Some(a) = archive {
            files.push(FileWrite {
                rel: state::QUEUE_ARCHIVE_FILE.to_string(),
                expected: None,
                bytes: a.to_toml().expect("serialize").into_bytes(),
            });
        }
        apply(
            daemon,
            &mut inner,
            "queue_v2_updated",
            serde_json::json!({ "test": true }),
            &files,
            &[ViewWrite {
                host: views::queue_view_host(),
                tag: views::QUEUE_V2_TAG,
                body: Some(views::queue_view(queue)),
            }],
            &ExtraWrites::NONE,
        )
        .expect("apply");
    }

    fn commit_count(daemon: &Daemon) -> usize {
        let inner = daemon.inner.lock().unwrap();
        let repo = inner.repo.as_ref().unwrap();
        let tip = repo.tip_of(TIP_REF).unwrap().expect("genesis tip");
        softfig_vcs::log::collect(repo.db(), tip).unwrap().len()
    }

    /// Write a file straight into the garden behind the worktree — the
    /// hand-edit shape a FUSE mount would stage (creating parents like a
    /// real editor would).
    fn hand_write(garden: &std::path::Path, rel: &str, content: &str) {
        let abs = garden.join(rel);
        std::fs::create_dir_all(abs.parent().expect("nested path")).unwrap();
        std::fs::write(abs, content).unwrap();
    }

    #[test]
    fn create_then_read_back_round_trips_and_renders_the_view() {
        let garden = tempfile::tempdir().unwrap();
        let daemon = unlocked(garden.path());
        let q = QueueToml::new(vec![project()], vec![entry("a", Lane::Normal)]);
        create_queue(&daemon, &q, None);

        {
            let inner = daemon.inner.lock().unwrap();
            let wt = WorkTree::new(&daemon, &inner);
            let loaded = state::load_queue_state(&wt, &inner)
                .expect("load")
                .expect("queue exists");
            assert_eq!(loaded.queue.model, q, "read-back is exact");
            assert!(loaded.queue.version.is_some());
            assert!(
                loaded.archive.version.is_none(),
                "archive was never created"
            );
            assert!(loaded.archive.model.entries.is_empty());

            // The view rendered into the backlog doc, inside the managed region.
            let backlog = wt
                .read_to_string(&views::queue_view_host())
                .expect("backlog doc exists");
            let body = managed::region_body(&backlog, views::QUEUE_V2_TAG)
                .expect("queue-v2 region present");
            assert!(body.contains("a"), "{body}");
            assert!(body.contains("### Urgent"));
            assert!(body.contains("### Normal"));
        }

        // And the TOML is a real file on disk in the garden.
        assert!(garden.path().join(QUEUE_FILE).is_file());
    }

    #[test]
    fn load_refuses_invalid_toml_schema_2_and_invariant_violations() {
        let garden = tempfile::tempdir().unwrap();
        let daemon = unlocked(garden.path());

        // A garden with no v2 files loads as None (not an error).
        {
            let inner = daemon.inner.lock().unwrap();
            let wt = WorkTree::new(&daemon, &inner);
            assert!(state::load_queue_state(&wt, &inner).unwrap().is_none());
        }

        let rel = QUEUE_FILE;
        // 1. Garbage TOML.
        hand_write(garden.path(), rel, "not toml {{{");
        {
            let inner = daemon.inner.lock().unwrap();
            let wt = WorkTree::new(&daemon, &inner);
            assert!(matches!(
                state::load_queue_state(&wt, &inner),
                Err(state::V2FileError::InvalidToml { .. })
            ));
        }
        // 2. A schema this build does not write.
        let q = QueueToml::new(vec![project()], vec![entry("a", Lane::Normal)]);
        let future = q.to_toml().unwrap().replace("schema = 1", "schema = 2");
        hand_write(garden.path(), rel, &future);
        {
            let inner = daemon.inner.lock().unwrap();
            let wt = WorkTree::new(&daemon, &inner);
            assert!(matches!(
                state::load_queue_state(&wt, &inner),
                Err(state::V2FileError::InvalidToml {
                    source: softfig_ipc::queue_v2::QueueV2Error::UnsupportedSchema { found: 2 },
                    ..
                })
            ));
        }
        // 3. Parses but violates a §3.1 invariant (duplicate id).
        let mut dup = QueueToml::new(vec![project()], vec![entry("a", Lane::Normal)]);
        dup.entries.push(entry("a", Lane::Normal));
        hand_write(garden.path(), rel, &dup.to_toml().unwrap());
        {
            let inner = daemon.inner.lock().unwrap();
            let wt = WorkTree::new(&daemon, &inner);
            assert!(matches!(
                state::load_queue_state(&wt, &inner),
                Err(state::V2FileError::InvalidState {
                    refusal: softfig_ipc::queue_v2::QueueRefusal::Exists { .. },
                    ..
                })
            ));
        }
    }

    #[test]
    fn a_write_mints_exactly_one_commit_and_an_identical_write_mints_none() {
        let garden = tempfile::tempdir().unwrap();
        let daemon = unlocked(garden.path());
        let q = QueueToml::new(vec![project()], vec![entry("a", Lane::Normal)]);
        let before = commit_count(&daemon);
        create_queue(&daemon, &q, None);
        assert_eq!(
            commit_count(&daemon),
            before + 1,
            "exactly one commit per write"
        );

        // Re-apply identical bytes under the real CAS token: same tree, no
        // commit minted (no churn).
        let mut inner = daemon.inner.lock().unwrap();
        let version = {
            let wt = WorkTree::new(&daemon, &inner);
            state::load_queue_state(&wt, &inner)
                .unwrap()
                .unwrap()
                .queue
                .version
                .unwrap()
        };
        apply(
            &daemon,
            &mut inner,
            "queue_v2_updated",
            serde_json::json!({}),
            &[FileWrite {
                rel: state::QUEUE_FILE.to_string(),
                expected: Some(version),
                bytes: q.to_toml().unwrap().into_bytes(),
            }],
            &[ViewWrite {
                host: views::queue_view_host(),
                tag: views::QUEUE_V2_TAG,
                body: Some(views::queue_view(&q)),
            }],
            &ExtraWrites::NONE,
        )
        .expect("identical re-apply");
        drop(inner);
        assert_eq!(
            commit_count(&daemon),
            before + 1,
            "an identical write mints no commit (no churn)"
        );
    }

    /// Review 054 F8: a member's request that reaches `apply` through a verb
    /// that never vouched for it writes no state file — none of the three, nor
    /// the doc riding the same envelope — and commits nothing. The vouch is
    /// what `queue_add_entry` gives after its own §6.7 checks.
    #[test]
    fn a_member_route_into_apply_writes_no_state_file_unless_vouched() {
        let garden = tempfile::tempdir().unwrap();
        let daemon = unlocked(garden.path());
        let q = QueueToml::new(vec![project()], vec![entry("a", Lane::Normal)]);
        create_queue(&daemon, &q, None);
        let doc = "growlight/backlog/milestones/b/CLAUDE.md";
        // `expected: None` (first creation) even for the live queue.toml: the
        // member refusal runs before the CAS check, so it is what answers.
        let write_one = |daemon: &Daemon, rel: String, doc: &str| {
            let mut inner = daemon.inner.lock().unwrap();
            apply(
                daemon,
                &mut inner,
                "queue_v2_updated",
                serde_json::json!({ "test": true }),
                &[FileWrite {
                    rel,
                    expected: None,
                    bytes: b"schema = 1\n".to_vec(),
                }],
                &[],
                &ExtraWrites {
                    writes: &[FileWrite {
                        rel: doc.into(),
                        expected: None,
                        bytes: b"# b\n".to_vec(),
                    }],
                    refresh_backlinks: false,
                },
            )
        };
        let before = commit_count(&daemon);
        let state_files = [
            QUEUE_FILE.to_string(),
            state::QUEUE_ARCHIVE_FILE.to_string(),
            softfig_ipc::queue_v2::slices_file("b"),
        ];
        {
            let _member = crate::caller::enter(Some("c".into()), false);
            for rel in state_files.clone() {
                let err = write_one(&daemon, rel.clone(), doc).unwrap_err();
                assert_eq!(err.0, ErrorKind::BadArgs, "{rel}: {err:?}");
                assert!(
                    err.1.starts_with("member_not_allowed:") && err.1.contains(&rel),
                    "{err:?}"
                );
            }
            assert!(
                !garden.path().join(doc).exists(),
                "nothing staged beside the refusal"
            );
            assert_eq!(commit_count(&daemon), before, "a refusal commits nothing");

            let _vouch = crate::caller::vouch_for_state("queue_add_entry");
            write_one(&daemon, softfig_ipc::queue_v2::slices_file("b"), doc)
                .expect("a vouched verb's write");
        }
        assert!(garden.path().join(doc).exists());
        assert_eq!(commit_count(&daemon), before + 1);
        // A human's request needs no vouch.
        write_one(
            &daemon,
            state::QUEUE_ARCHIVE_FILE.to_string(),
            "growlight/backlog/milestones/c/CLAUDE.md",
        )
        .expect("a human's verb");
    }

    #[test]
    fn cas_refuses_a_stale_write_and_leaves_the_file_untouched() {
        let garden = tempfile::tempdir().unwrap();
        let daemon = unlocked(garden.path());
        let q = QueueToml::new(vec![project()], vec![entry("a", Lane::Normal)]);
        create_queue(&daemon, &q, None);

        // Load, then a hand-edit lands (the FUSE-mount hand-edit shape — here
        // simulated with a plain disk write between load and apply).
        let mut inner = daemon.inner.lock().unwrap();
        let (version, mutated) = {
            let wt = WorkTree::new(&daemon, &inner);
            let loaded = state::load_queue_state(&wt, &inner).unwrap().unwrap();
            (
                loaded.queue.version.unwrap(),
                entry("stale-wins", Lane::Urgent),
            )
        };
        hand_write(garden.path(), QUEUE_FILE, "schema = 1\n[[entry]]\n");

        let err = apply(
            &daemon,
            &mut inner,
            "queue_v2_updated",
            serde_json::json!({}),
            &[FileWrite {
                rel: state::QUEUE_FILE.to_string(),
                expected: Some(version),
                bytes: QueueToml::new(vec![project()], vec![mutated.clone()])
                    .to_toml()
                    .unwrap()
                    .into_bytes(),
            }],
            &[],
            &ExtraWrites::NONE,
        )
        .unwrap_err();
        assert_eq!(err.0, ErrorKind::Conflict, "{err:?}");

        // The hand-edited bytes are untouched by the refused write.
        let on_disk = std::fs::read_to_string(garden.path().join(QUEUE_FILE)).unwrap();
        assert!(on_disk.starts_with("schema = 1\n[[entry]]\n"), "{on_disk}");
    }

    #[test]
    fn cas_refuses_first_creation_when_the_file_appeared() {
        let garden = tempfile::tempdir().unwrap();
        let daemon = unlocked(garden.path());
        // The file appears between the verb's (absent) load and its apply.
        hand_write(garden.path(), QUEUE_FILE, "schema = 1\n");
        let mut inner = daemon.inner.lock().unwrap();
        let err = apply(
            &daemon,
            &mut inner,
            "queue_v2_updated",
            serde_json::json!({}),
            &[FileWrite {
                rel: state::QUEUE_FILE.to_string(),
                expected: None,
                bytes: QueueToml::new(vec![], vec![])
                    .to_toml()
                    .unwrap()
                    .into_bytes(),
            }],
            &[],
            &ExtraWrites::NONE,
        )
        .unwrap_err();
        assert_eq!(err.0, ErrorKind::Conflict, "{err:?}");
        // Untouched.
        let on_disk = std::fs::read_to_string(garden.path().join(QUEUE_FILE)).unwrap();
        assert_eq!(on_disk, "schema = 1\n");
    }

    #[test]
    fn one_verb_two_files_one_commit_and_both_views_render() {
        let garden = tempfile::tempdir().unwrap();
        let daemon = unlocked(garden.path());
        // The milestone doc the slices view needs beside it (queue_add_entry
        // creates it in slice 004; here the harness seeds it like the verb
        // would).
        let milestone_doc_rel = "growlight/backlog/milestones/m/CLAUDE.md";
        {
            let mut inner = daemon.inner.lock().unwrap();
            {
                let wt = WorkTree::new(&daemon, &inner);
                wt.write(milestone_doc_rel, b"# backlog: m\n\n## Mission\n\nwhy\n")
                    .unwrap();
            }
            crate::actions::commit_now(&mut inner, Intent::init("seed milestone doc")).unwrap();
        }

        let q = QueueToml::new(vec![project()], vec![entry("m", Lane::Normal)]);
        let s = SlicesToml::new(
            "m".to_string(),
            vec![SliceItem {
                kind: SliceKind::Slice,
                id: "001".to_string(),
                status: SliceStatus::Queued,
                follow_ups: Some(0),
            }],
        );
        let before = commit_count(&daemon);
        {
            let mut inner = daemon.inner.lock().unwrap();
            apply(
                &daemon,
                &mut inner,
                "queue_v2_updated",
                serde_json::json!({}),
                &[
                    FileWrite {
                        rel: state::QUEUE_FILE.to_string(),
                        expected: None,
                        bytes: q.to_toml().unwrap().into_bytes(),
                    },
                    FileWrite {
                        rel: state::slices_file("m"),
                        expected: None,
                        bytes: s.to_toml().unwrap().into_bytes(),
                    },
                ],
                &[
                    ViewWrite {
                        host: views::queue_view_host(),
                        tag: views::QUEUE_V2_TAG,
                        body: Some(views::queue_view(&q)),
                    },
                    ViewWrite {
                        host: views::slices_view_host("m"),
                        tag: views::SLICES_V2_TAG,
                        body: Some(views::slices_view(&s)),
                    },
                ],
                &ExtraWrites::NONE,
            )
            .expect("apply");
        }
        assert_eq!(
            commit_count(&daemon),
            before + 1,
            "both files in one commit"
        );

        let inner = daemon.inner.lock().unwrap();
        let wt = WorkTree::new(&daemon, &inner);
        assert!(wt.exists(state::QUEUE_FILE));
        assert!(wt.exists(&state::slices_file("m")));
        assert!(managed::has_region(
            &wt.read_to_string(&views::queue_view_host()).unwrap(),
            views::QUEUE_V2_TAG
        ));
        assert!(managed::has_region(
            &wt.read_to_string(&views::slices_view_host("m")).unwrap(),
            views::SLICES_V2_TAG
        ));
        // The milestone doc only lets the view in beside it; it gains nothing.
        assert!(!managed::has_region(
            &wt.read_to_string(milestone_doc_rel).unwrap(),
            views::SLICES_V2_TAG
        ));
        assert!(
            state::load_slices(&wt, &inner, "m")
                .expect("load slices")
                .is_some()
        );
    }

    #[test]
    fn a_removal_view_drops_the_region_and_a_missing_milestone_host_refuses() {
        let garden = tempfile::tempdir().unwrap();
        let daemon = unlocked(garden.path());
        let q = QueueToml::new(vec![project()], vec![entry("a", Lane::Normal)]);
        create_queue(&daemon, &q, None);

        // Remove: body None + no files — the region vanishes from the doc.
        {
            let mut inner = daemon.inner.lock().unwrap();
            apply(
                &daemon,
                &mut inner,
                "queue_v2_updated",
                serde_json::json!({}),
                &[],
                &[ViewWrite {
                    host: views::queue_view_host(),
                    tag: views::QUEUE_V2_TAG,
                    body: None,
                }],
                &ExtraWrites::NONE,
            )
            .expect("apply removal");
        }
        {
            let inner = daemon.inner.lock().unwrap();
            let wt = WorkTree::new(&daemon, &inner);
            let backlog = wt.read_to_string(&views::queue_view_host()).unwrap();
            assert!(
                !managed::has_region(&backlog, views::QUEUE_V2_TAG),
                "region removed: {backlog}"
            );
            // The doc still exists and kept its stub prose.
            assert!(
                backlog.starts_with(&views::view_host_stub(views::QUEUE_V2_TAG)),
                "{backlog}"
            );
        }

        // A missing milestone host with an upsert is refused, not fabricated.
        let mut inner = daemon.inner.lock().unwrap();
        let err = apply(
            &daemon,
            &mut inner,
            "queue_v2_updated",
            serde_json::json!({}),
            &[],
            &[ViewWrite {
                host: views::slices_view_host("ghost"),
                tag: views::SLICES_V2_TAG,
                body: Some("x".to_string()),
            }],
            &ExtraWrites::NONE,
        )
        .unwrap_err();
        assert_eq!(err.0, ErrorKind::NotFound, "{err:?}");
    }

    #[test]
    fn a_late_cas_failure_stages_nothing() {
        let garden = tempfile::tempdir().unwrap();
        let daemon = unlocked(garden.path());
        let q = QueueToml::new(vec![project()], vec![entry("a", Lane::Normal)]);
        create_queue(&daemon, &q, None);

        // Load the queue, then a hand-edit lands. Apply two files where only
        // the second CAS fails — the first file must not be written either
        // (all-or-nothing: every check runs before the first write).
        let version = {
            let inner = daemon.inner.lock().unwrap();
            let wt = WorkTree::new(&daemon, &inner);
            state::load_queue_state(&wt, &inner)
                .unwrap()
                .unwrap()
                .queue
                .version
                .unwrap()
        };
        hand_write(garden.path(), QUEUE_FILE, "schema = 1\n[[entry]]\n");
        let commits_before = commit_count(&daemon);

        let mut inner = daemon.inner.lock().unwrap();
        let err = apply(
            &daemon,
            &mut inner,
            "queue_v2_updated",
            serde_json::json!({}),
            &[
                FileWrite {
                    rel: state::slices_file("m"),
                    expected: None,
                    bytes: b"schema = 1\n".to_vec(),
                },
                FileWrite {
                    rel: state::QUEUE_FILE.to_string(),
                    expected: Some(version),
                    bytes: q.to_toml().unwrap().into_bytes(),
                },
            ],
            &[],
            &ExtraWrites::NONE,
        )
        .unwrap_err();
        assert_eq!(err.0, ErrorKind::Conflict, "{err:?}");
        // Nothing was staged: the first file does not exist and the
        // hand-edited queue bytes stand.
        assert!(
            !garden.path().join(state::slices_file("m")).exists(),
            "the first file must not be written when a later CAS fails"
        );
        assert_eq!(
            std::fs::read_to_string(garden.path().join(QUEUE_FILE)).unwrap(),
            "schema = 1\n[[entry]]\n",
            "hand-edited bytes untouched"
        );
        drop(inner);
        assert_eq!(
            commit_count(&daemon),
            commits_before,
            "a refused apply mints no commit"
        );
    }

    #[test]
    fn extras_never_land_when_a_file_cas_refuses() {
        let garden = tempfile::tempdir().unwrap();
        let daemon = unlocked(garden.path());
        let q = QueueToml::new(vec![project()], vec![entry("a", Lane::Normal)]);
        create_queue(&daemon, &q, None);

        // Load, then a hand-edit lands; apply carries a stale CAS token plus
        // extras (a numbered doc + its .seq bump). The refusal must strand
        // neither the doc nor the bumped .seq — no orphan docs, no burned
        // number.
        let version = {
            let inner = daemon.inner.lock().unwrap();
            let wt = WorkTree::new(&daemon, &inner);
            state::load_queue_state(&wt, &inner)
                .unwrap()
                .unwrap()
                .queue
                .version
                .unwrap()
        };
        hand_write(garden.path(), QUEUE_FILE, "schema = 1\n[[entry]]\n");
        let doc_rel = "growlight/backlog/tasks/001-x.md";
        let seq_rel = "growlight/backlog/tasks/.seq";
        hand_write(garden.path(), seq_rel, "0\n");

        let mut inner = daemon.inner.lock().unwrap();
        let seq_expected = {
            let wt = WorkTree::new(&daemon, &inner);
            crate::actions::numbering::seq_version(&wt, "growlight/backlog/tasks")
        };
        let err = apply(
            &daemon,
            &mut inner,
            "queue_v2_updated",
            serde_json::json!({}),
            &[FileWrite {
                rel: state::QUEUE_FILE.to_string(),
                expected: Some(version),
                bytes: QueueToml::new(vec![project()], vec![entry("stale-wins", Lane::Urgent)])
                    .to_toml()
                    .unwrap()
                    .into_bytes(),
            }],
            &[],
            &ExtraWrites {
                writes: &[
                    FileWrite {
                        rel: doc_rel.to_string(),
                        expected: None,
                        bytes: b"# X\n".to_vec(),
                    },
                    FileWrite {
                        rel: seq_rel.to_string(),
                        expected: seq_expected,
                        bytes: b"1\n".to_vec(),
                    },
                ],
                refresh_backlinks: true,
            },
        )
        .unwrap_err();
        assert_eq!(err.0, ErrorKind::Conflict, "{err:?}");
        drop(inner);

        assert!(
            !garden.path().join(doc_rel).exists(),
            "no orphan doc on refusal"
        );
        assert_eq!(
            std::fs::read_to_string(garden.path().join(seq_rel)).unwrap(),
            "0\n",
            "no burned .seq number on refusal"
        );
    }

    #[test]
    fn extras_are_checked_before_any_file_write_lands() {
        let garden = tempfile::tempdir().unwrap();
        let daemon = unlocked(garden.path());
        let q = QueueToml::new(vec![project()], vec![entry("a", Lane::Normal)]);
        create_queue(&daemon, &q, None);

        // The extra doc already exists (a .seq burned by an earlier crash —
        // the refuse-don't-clobber case). The file's CAS passes, so only the
        // extra's own absent-check can refuse — and it must do so before the
        // file bytes land.
        let doc_rel = "growlight/backlog/tasks/001-x.md";
        hand_write(garden.path(), doc_rel, "# occupied\n");
        let before = commit_count(&daemon);

        let mut inner = daemon.inner.lock().unwrap();
        let version = {
            let wt = WorkTree::new(&daemon, &inner);
            state::load_queue_state(&wt, &inner)
                .unwrap()
                .unwrap()
                .queue
                .version
                .unwrap()
        };
        let err = apply(
            &daemon,
            &mut inner,
            "queue_v2_updated",
            serde_json::json!({}),
            &[FileWrite {
                rel: state::QUEUE_FILE.to_string(),
                expected: Some(version),
                bytes: QueueToml::new(
                    vec![project()],
                    vec![entry("a", Lane::Normal), entry("b", Lane::Urgent)],
                )
                .to_toml()
                .unwrap()
                .into_bytes(),
            }],
            &[],
            &ExtraWrites {
                writes: &[FileWrite {
                    rel: doc_rel.to_string(),
                    expected: None,
                    bytes: b"# X\n".to_vec(),
                }],
                refresh_backlinks: true,
            },
        )
        .unwrap_err();
        assert_eq!(err.0, ErrorKind::Conflict, "{err:?}");
        drop(inner);

        assert_eq!(commit_count(&daemon), before, "refused: no commit");
        assert_eq!(
            std::fs::read_to_string(garden.path().join(doc_rel)).unwrap(),
            "# occupied\n",
            "the occupied doc stands"
        );
        let on_disk = std::fs::read_to_string(garden.path().join(QUEUE_FILE)).unwrap();
        assert!(
            !on_disk.contains("id = \"b\"") && on_disk.contains("id = \"a\""),
            "the file's bytes never landed: {on_disk}"
        );
    }

    #[test]
    fn extras_stage_in_applys_single_commit() {
        let garden = tempfile::tempdir().unwrap();
        let daemon = unlocked(garden.path());
        let q = QueueToml::new(vec![project()], vec![entry("a", Lane::Normal)]);
        create_queue(&daemon, &q, None);
        hand_write(garden.path(), "growlight/backlog/tasks/.seq", "0\n");
        let before = commit_count(&daemon);

        let mut inner = daemon.inner.lock().unwrap();
        let seq_expected = {
            let wt = WorkTree::new(&daemon, &inner);
            crate::actions::numbering::seq_version(&wt, "growlight/backlog/tasks")
        };
        apply(
            &daemon,
            &mut inner,
            "queue_v2_updated",
            serde_json::json!({}),
            &[],
            &[],
            &ExtraWrites {
                writes: &[
                    FileWrite {
                        rel: "growlight/backlog/tasks/001-x.md".to_string(),
                        expected: None,
                        bytes: b"# X\n".to_vec(),
                    },
                    FileWrite {
                        rel: "growlight/backlog/tasks/.seq".to_string(),
                        expected: seq_expected,
                        bytes: b"1\n".to_vec(),
                    },
                ],
                refresh_backlinks: true,
            },
        )
        .expect("extras apply");
        drop(inner);

        assert_eq!(
            commit_count(&daemon),
            before + 1,
            "one commit carries files, extras and the backlink refresh"
        );
        assert!(
            garden
                .path()
                .join("growlight/backlog/tasks/001-x.md")
                .is_file()
        );
        assert_eq!(
            std::fs::read_to_string(garden.path().join("growlight/backlog/tasks/.seq")).unwrap(),
            "1\n"
        );
    }

    #[test]
    fn queue_view_host_self_materializes_on_a_fresh_garden() {
        let garden = tempfile::tempdir().unwrap();
        let daemon = unlocked(garden.path());
        let q = QueueToml::new(vec![project()], vec![entry("a", Lane::Normal)]);
        // No `queue.md` exists; apply creates it from the stub and renders
        // into it — and creates no backlog `CLAUDE.md` (task 104).
        create_queue(&daemon, &q, None);
        let inner = daemon.inner.lock().unwrap();
        let wt = WorkTree::new(&daemon, &inner);
        let view = wt.read_to_string(&views::queue_view_host()).unwrap();
        assert!(
            view.starts_with(&views::view_host_stub(views::QUEUE_V2_TAG)),
            "{view}"
        );
        assert!(managed::has_region(&view, views::QUEUE_V2_TAG));
        assert!(!wt.exists(&paths::backlog_claude("CLAUDE.md")));
    }
}
