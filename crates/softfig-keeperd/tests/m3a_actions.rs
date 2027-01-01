//! M3a integration: the typed, daemon-mediated garden-write verbs end to
//! end (happy path + rejection cases per action). Covers the original five
//! M3a verbs plus the Slice 1 small-files note verbs (`add_note` /
//! `revise_note`), which share the same harness and contract.
//!
//! All gardens are M1c-compat (no `state_root` → no FUSE), so the suite
//! runs without `/dev/fuse`. The watcher is disabled for predictable
//! runtime; each action registers its own paths in the suppression map
//! regardless.

use std::path::{Path, PathBuf};

use softfig_ipc::verbs::{
    AddCodeReviewArgs, AddCodeReviewReply, AddHandoffArgs, AddHandoffReply, AddNoteArgs,
    AddNoteReply, AddProjectArgs, AddProjectReply, AddSectionArgs, AppendToSectionArgs,
    ArchiveArgs, ArchiveReply, DocEditReply, EditSectionArgs, LogDecisionArgs, LogDecisionReply,
    LogIncidentArgs, LogIncidentReply, MigrateConfigReply, MigrateReindexReply, MigrateSplitReply,
    PromoteHandoffArgs, PromoteHandoffReply, RefreshSnapshotArgs, RefreshSnapshotReply,
    ReviseHandoffReply, ReviseNoteArgs, ReviseNoteReply, SetReviewedArgs, op,
};
use softfig_ipc::{ErrorKind, Request, Response};
use softfig_keeperd::actions::conventions;
use softfig_keeperd::actions::sweep_expired_handoffs;
use softfig_keeperd::{Daemon, DaemonHandle, KeeperConfig};
use softfig_vault::Vault;
use softfig_vcs::Repo;

mod common;
use common::{err_kind, fast_params, ok_data, send, wait_for_socket};

const PASS: &[u8] = b"pw-test-12345";
const PASS_STR: &str = "pw-test-12345";

fn init_garden(garden: &Path) {
    let (_vault, session, _recovery) =
        Vault::init_with_params(garden, PASS, fast_params()).unwrap();
    Repo::init(garden, &session).unwrap();
}

struct Fixture {
    socket: PathBuf,
    garden: PathBuf,
    handle: Option<DaemonHandle>,
    _tmp: tempfile::TempDir,
}

impl Fixture {
    fn start() -> Self {
        Self::start_with(|c| c)
    }

    /// Like [`start`](Self::start), with a hook to tweak the daemon config
    /// before it starts (e.g. a non-default `handoff_ttl_days`).
    fn start_with(tweak: impl FnOnce(KeeperConfig) -> KeeperConfig) -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let garden = tmp.path().to_path_buf();
        init_garden(&garden);
        let socket = garden.join("sock");
        let config = tweak(
            KeeperConfig::new(&garden)
                .without_watcher()
                .without_net()
                .without_handoff_sweep()
                .with_socket(&socket),
        );
        let handle = Daemon::new(config).start().unwrap();
        wait_for_socket(&socket);
        let resp = send(
            &socket,
            &Request::new(op::UNLOCK, serde_json::json!({ "passphrase": PASS_STR })),
        );
        assert!(matches!(resp, Response::Ok { .. }), "unlock: {resp:?}");
        Fixture {
            socket,
            garden,
            handle: Some(handle),
            _tmp: tmp,
        }
    }

    fn call(&self, op_name: &str, args: serde_json::Value) -> Response {
        send(&self.socket, &Request::new(op_name, args))
    }

    /// The in-process daemon (for direct calls like the TTL sweep).
    fn daemon(&self) -> Daemon {
        self.handle.as_ref().unwrap().daemon.clone()
    }

    /// The device chain's current tip.
    fn tip(&self) -> softfig_store::Hash {
        Repo::open(&self.garden).unwrap().tip().unwrap().unwrap()
    }

    /// How many commits the store holds — the direct way to assert that a verb
    /// minted one, or (task 028) that it deliberately minted none.
    fn commit_count(&self) -> usize {
        Repo::open(&self.garden)
            .unwrap()
            .db()
            .list_commits()
            .unwrap()
            .len()
    }

    /// Intent + payload of the current tip commit (read via a fresh repo
    /// handle; WAL lets it coexist with the daemon's connection).
    fn tip_intent(&self) -> (String, serde_json::Value) {
        let repo = Repo::open(&self.garden).unwrap();
        let tip = repo.tip().unwrap().unwrap();
        let row = repo.db().get_commit(&tip).unwrap();
        let payload: serde_json::Value = serde_json::from_str(&row.payload).unwrap();
        (row.intent, payload)
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        if let Some(handle) = self.handle.take() {
            handle.shutdown();
            let _ = handle.join();
        }
    }
}

// ---- log_decision -----------------------------------------------------

#[test]
fn log_decision_happy() {
    let fx = Fixture::start();
    let resp = fx.call(
        op::LOG_DECISION,
        serde_json::to_value(LogDecisionArgs {
            slug: "use-foo".into(),
            summary: None,
            body: "We chose foo over bar.".into(),
        })
        .unwrap(),
    );
    let reply: LogDecisionReply = serde_json::from_value(ok_data(resp)).unwrap();
    assert_eq!(reply.path, "journal/decisions/decision-use-foo.md");

    let content = std::fs::read_to_string(fx.garden.join(&reply.path)).unwrap();
    assert!(
        content.starts_with("# decision: use-foo\n"),
        "header: {content:?}"
    );
    assert!(content.contains(&format!("\n\nDate: {}\n", conventions::today_hyphen())));
    assert!(content.contains("We chose foo over bar."));

    let (intent, payload) = fx.tip_intent();
    assert_eq!(intent, "decision_logged");
    assert_eq!(payload["slug"], "use-foo");
}

#[test]
fn log_decision_uses_summary_as_title() {
    let fx = Fixture::start();
    let resp = fx.call(
        op::LOG_DECISION,
        serde_json::to_value(LogDecisionArgs {
            slug: "pick-iced".into(),
            summary: Some("adopt Iced for the GUI".into()),
            body: "Rationale...".into(),
        })
        .unwrap(),
    );
    let reply: LogDecisionReply = serde_json::from_value(ok_data(resp)).unwrap();
    let content = std::fs::read_to_string(fx.garden.join(&reply.path)).unwrap();
    assert!(content.starts_with("# decision: adopt Iced for the GUI\n"));
}

#[test]
fn log_decision_rejects_bad_slug() {
    let fx = Fixture::start();
    let resp = fx.call(
        op::LOG_DECISION,
        serde_json::json!({ "slug": "Bad_Slug", "body": "x" }),
    );
    assert_eq!(err_kind(resp), ErrorKind::InvalidSlug);
}

#[test]
fn log_decision_rejects_on_exists() {
    let fx = Fixture::start();
    let args = serde_json::json!({ "slug": "dup", "body": "first" });
    assert!(matches!(
        fx.call(op::LOG_DECISION, args.clone()),
        Response::Ok { .. }
    ));
    assert_eq!(
        err_kind(fx.call(op::LOG_DECISION, args)),
        ErrorKind::PathAlreadyExists
    );
}

// ---- log_incident -----------------------------------------------------

#[test]
fn log_incident_happy_with_explicit_date() {
    let fx = Fixture::start();
    let resp = fx.call(
        op::LOG_INCIDENT,
        serde_json::to_value(LogIncidentArgs {
            slug: "tty-loop".into(),
            summary: "tty1 boot loop".into(),
            body: "It looped; fixed by X.".into(),
            date: Some("20260426".into()),
        })
        .unwrap(),
    );
    let reply: LogIncidentReply = serde_json::from_value(ok_data(resp)).unwrap();
    assert_eq!(
        reply.path,
        "journal/incidents/incident-20260426-tty-loop.md"
    );

    let content = std::fs::read_to_string(fx.garden.join(&reply.path)).unwrap();
    assert!(
        content.starts_with("# 2026-04-26 — tty1 boot loop\n"),
        "header: {content:?}"
    );

    let (intent, payload) = fx.tip_intent();
    assert_eq!(intent, "incident_logged");
    assert_eq!(payload["slug"], "incident-20260426-tty-loop");
}

#[test]
fn log_incident_defaults_date_to_today() {
    let fx = Fixture::start();
    let resp = fx.call(
        op::LOG_INCIDENT,
        serde_json::json!({ "slug": "x", "summary": "s", "body": "b" }),
    );
    let reply: LogIncidentReply = serde_json::from_value(ok_data(resp)).unwrap();
    let expected = format!(
        "journal/incidents/incident-{}-x.md",
        conventions::today_compact()
    );
    assert_eq!(reply.path, expected);
    assert_eq!(fx.tip_intent().0, "incident_logged");
}

#[test]
fn log_incident_rejects_bad_date() {
    let fx = Fixture::start();
    let resp = fx.call(
        op::LOG_INCIDENT,
        serde_json::json!({ "slug": "x", "summary": "s", "body": "b", "date": "2026-04-26" }),
    );
    assert_eq!(err_kind(resp), ErrorKind::BadArgs);
}

// ---- archive ----------------------------------------------------------

#[test]
fn archive_happy_with_explicit_name() {
    let fx = Fixture::start();
    std::fs::create_dir_all(fx.garden.join("inbox")).unwrap();
    std::fs::write(fx.garden.join("inbox/note.md"), "stale note").unwrap();

    let resp = fx.call(
        op::ARCHIVE,
        serde_json::to_value(ArchiveArgs {
            src: "inbox/note.md".into(),
            archive_name: Some("old-notes".into()),
        })
        .unwrap(),
    );
    let reply: ArchiveReply = serde_json::from_value(ok_data(resp)).unwrap();
    assert_eq!(reply.from, "inbox/note.md");
    assert_eq!(reply.to, "journal/archive/old-notes/note.md");
    assert!(!fx.garden.join("inbox/note.md").exists());
    assert!(fx.garden.join(&reply.to).exists());

    let (intent, payload) = fx.tip_intent();
    assert_eq!(intent, "archive_move");
    assert_eq!(payload["from"], "inbox/note.md");
    assert_eq!(payload["to"], "journal/archive/old-notes/note.md");
}

#[test]
fn archive_defaults_name_to_basename() {
    let fx = Fixture::start();
    std::fs::create_dir_all(fx.garden.join("inbox")).unwrap();
    std::fs::write(fx.garden.join("inbox/widget.md"), "x").unwrap();

    let resp = fx.call(op::ARCHIVE, serde_json::json!({ "src": "inbox/widget.md" }));
    let reply: ArchiveReply = serde_json::from_value(ok_data(resp)).unwrap();
    assert_eq!(reply.to, "journal/archive/widget.md/widget.md");
}

#[test]
fn archive_rejects_missing_source() {
    let fx = Fixture::start();
    let resp = fx.call(op::ARCHIVE, serde_json::json!({ "src": "nope/gone.md" }));
    assert_eq!(err_kind(resp), ErrorKind::SourceNotFound);
}

#[test]
fn archive_rejects_existing_destination() {
    let fx = Fixture::start();
    std::fs::write(fx.garden.join("a.md"), "x").unwrap();
    std::fs::create_dir_all(fx.garden.join("journal/archive/bucket")).unwrap();
    std::fs::write(fx.garden.join("journal/archive/bucket/a.md"), "occupied").unwrap();

    let resp = fx.call(
        op::ARCHIVE,
        serde_json::json!({ "src": "a.md", "archive_name": "bucket" }),
    );
    assert_eq!(err_kind(resp), ErrorKind::PathAlreadyExists);
}

/// Review 064 D20: a rename is held to the budget of the path it lands on. A
/// `rules`-named archive chapter makes the archived doc a *rule file* the depth
/// engine injects, so a doc over the 1 KB rule budget is refused there even
/// though its old home was not budgeted.
#[test]
fn archive_rejects_an_oversized_rule_landing() {
    let fx = Fixture::start();
    std::fs::create_dir_all(fx.garden.join("inbox")).unwrap();
    std::fs::write(fx.garden.join("inbox/big.md"), "x".repeat(4096)).unwrap();

    let resp = fx.call(
        op::ARCHIVE,
        serde_json::json!({ "src": "inbox/big.md", "archive_name": "rules" }),
    );
    let Response::Err { kind, error, .. } = resp else {
        panic!("expected the rule-budget refusal, got {resp:?}");
    };
    assert_eq!(kind, ErrorKind::BadArgs);
    assert!(error.contains("A rule file holds one rule"), "{error}");
    assert!(fx.garden.join("inbox/big.md").exists(), "nothing moved");
    assert!(!fx.garden.join("journal/archive/rules/big.md").exists());

    // A short doc archives into the same chapter.
    std::fs::write(fx.garden.join("inbox/small.md"), "# one rule\n").unwrap();
    let resp = fx.call(
        op::ARCHIVE,
        serde_json::json!({ "src": "inbox/small.md", "archive_name": "rules" }),
    );
    assert_eq!(
        ok_data(resp)["to"],
        "journal/archive/rules/small.md",
        "a short rule lands"
    );
}

// ---- add_project ------------------------------------------------------

#[test]
fn add_project_happy_creates_four_stubs() {
    let fx = Fixture::start();
    let resp = fx.call(
        op::ADD_PROJECT,
        serde_json::to_value(AddProjectArgs {
            name: "cool-proj".into(),
            repo_path: Some("/home/ukv/projects/cool-proj".into()),
            summary: Some("a cool project".into()),
        })
        .unwrap(),
    );
    let reply: AddProjectReply = serde_json::from_value(ok_data(resp)).unwrap();
    assert_eq!(reply.path, "projects/cool-proj");
    assert_eq!(reply.files.len(), 4);
    // Slice 1: `notes` is now a numbered-note folder seeded with `.seq`,
    // not a `notes.md` monolith.
    for stub in ["CLAUDE.md", "instructions.md", "notes/.seq", "refs.md"] {
        assert!(
            fx.garden
                .join(format!("projects/cool-proj/{stub}"))
                .exists(),
            "missing {stub}"
        );
    }
    assert!(!fx.garden.join("projects/cool-proj/notes.md").exists());
    assert_eq!(
        std::fs::read_to_string(fx.garden.join("projects/cool-proj/notes/.seq")).unwrap(),
        "0\n"
    );
    let claude = std::fs::read_to_string(fx.garden.join("projects/cool-proj/CLAUDE.md")).unwrap();
    assert!(claude.contains("/home/ukv/projects/cool-proj"));
    let instructions =
        std::fs::read_to_string(fx.garden.join("projects/cool-proj/instructions.md")).unwrap();
    assert!(instructions.contains("Last reviewed:"));

    let (intent, payload) = fx.tip_intent();
    assert_eq!(intent, "project_added");
    assert_eq!(payload["name"], "cool-proj");
    assert_eq!(payload["repo_path"], "/home/ukv/projects/cool-proj");
}

#[test]
fn add_project_omits_repo_sentence_when_absent() {
    let fx = Fixture::start();
    fx.call(op::ADD_PROJECT, serde_json::json!({ "name": "bare" }));
    let claude = std::fs::read_to_string(fx.garden.join("projects/bare/CLAUDE.md")).unwrap();
    assert!(!claude.contains("The actual code lives at"));
    assert_eq!(fx.tip_intent().1["repo_path"], "");
}

#[test]
fn add_project_rejects_existing() {
    let fx = Fixture::start();
    let args = serde_json::json!({ "name": "dup-proj" });
    assert!(matches!(
        fx.call(op::ADD_PROJECT, args.clone()),
        Response::Ok { .. }
    ));
    assert_eq!(
        err_kind(fx.call(op::ADD_PROJECT, args)),
        ErrorKind::PathAlreadyExists
    );
}

#[test]
fn add_project_rejects_bad_name() {
    let fx = Fixture::start();
    let resp = fx.call(op::ADD_PROJECT, serde_json::json!({ "name": "-bad" }));
    assert_eq!(err_kind(resp), ErrorKind::InvalidProjectName);
}

// ---- refresh_snapshot -------------------------------------------------

#[test]
fn refresh_snapshot_happy() {
    let fx = Fixture::start();
    std::fs::create_dir_all(fx.garden.join("snapshots/packages")).unwrap();
    let resp = fx.call(
        op::REFRESH_SNAPSHOT,
        serde_json::to_value(RefreshSnapshotArgs {
            path: "snapshots/packages/pacman.md".into(),
            content: "# pacman packages\n\nfoo 1.0\n".into(),
        })
        .unwrap(),
    );
    let reply: RefreshSnapshotReply = serde_json::from_value(ok_data(resp)).unwrap();
    assert_eq!(reply.path, "snapshots/packages/pacman.md");
    let content = std::fs::read_to_string(fx.garden.join(&reply.path)).unwrap();
    assert!(content.contains("foo 1.0"));

    let (intent, payload) = fx.tip_intent();
    assert_eq!(intent, "snapshot_refresh");
    assert_eq!(payload["path"], "snapshots/packages/pacman.md");
}

#[test]
fn refresh_snapshot_overwrites() {
    let fx = Fixture::start();
    std::fs::create_dir_all(fx.garden.join("snapshots")).unwrap();
    let args = serde_json::json!({ "path": "snapshots/x.md", "content": "v1" });
    assert!(matches!(
        fx.call(op::REFRESH_SNAPSHOT, args),
        Response::Ok { .. }
    ));
    let args2 = serde_json::json!({ "path": "snapshots/x.md", "content": "v2" });
    assert!(matches!(
        fx.call(op::REFRESH_SNAPSHOT, args2),
        Response::Ok { .. }
    ));
    let content = std::fs::read_to_string(fx.garden.join("snapshots/x.md")).unwrap();
    assert_eq!(content, "v2");
}

#[test]
fn refresh_snapshot_rejects_outside_snapshots() {
    let fx = Fixture::start();
    let resp = fx.call(
        op::REFRESH_SNAPSHOT,
        serde_json::json!({ "path": "inbox/x.md", "content": "c" }),
    );
    assert_eq!(err_kind(resp), ErrorKind::InvalidSnapshotPath);
}

#[test]
fn refresh_snapshot_rejects_missing_parent() {
    let fx = Fixture::start();
    std::fs::create_dir_all(fx.garden.join("snapshots")).unwrap();
    let resp = fx.call(
        op::REFRESH_SNAPSHOT,
        serde_json::json!({ "path": "snapshots/nope/x.md", "content": "c" }),
    );
    assert_eq!(err_kind(resp), ErrorKind::InvalidSnapshotPath);
}

// ---- add_note / revise_note (Slice 1) ---------------------------------

/// Create a concept dir so its accretive `notes/` folder has a parent to
/// be materialized under.
fn make_concept_dir(fx: &Fixture, rel: &str) {
    std::fs::create_dir_all(fx.garden.join(rel)).unwrap();
}

#[test]
fn add_note_happy_assigns_001_and_seq() {
    let fx = Fixture::start();
    make_concept_dir(&fx, "services/waydroid");
    let resp = fx.call(
        op::ADD_NOTE,
        serde_json::to_value(AddNoteArgs {
            dir: "services/waydroid/notes".into(),
            slug: "container-networking".into(),
            title: Some("Container networking".into()),
            body: "Waydroid uses an internal bridge.".into(),
        })
        .unwrap(),
    );
    let reply: AddNoteReply = serde_json::from_value(ok_data(resp)).unwrap();
    assert_eq!(
        reply.path,
        "services/waydroid/notes/001-container-networking.md"
    );

    let content = std::fs::read_to_string(fx.garden.join(&reply.path)).unwrap();
    assert!(
        content.starts_with("# Container networking\n"),
        "header: {content:?}"
    );
    assert!(content.contains(&format!(
        "> Last reviewed: {}\n",
        conventions::today_hyphen()
    )));
    assert!(content.contains("Waydroid uses an internal bridge."));

    // `.seq` high-water mark bumped to 1.
    assert_eq!(
        std::fs::read_to_string(fx.garden.join("services/waydroid/notes/.seq")).unwrap(),
        "1\n"
    );

    let (intent, payload) = fx.tip_intent();
    assert_eq!(intent, "note_added");
    assert_eq!(payload["number"], 1);
    assert_eq!(payload["slug"], "container-networking");
    assert_eq!(payload["dir"], "services/waydroid/notes");
}

#[test]
fn add_note_title_defaults_to_slug() {
    let fx = Fixture::start();
    make_concept_dir(&fx, "input");
    let resp = fx.call(
        op::ADD_NOTE,
        serde_json::json!({ "dir": "input/notes", "slug": "stylus-tilt", "body": "b" }),
    );
    let reply: AddNoteReply = serde_json::from_value(ok_data(resp)).unwrap();
    let content = std::fs::read_to_string(fx.garden.join(&reply.path)).unwrap();
    assert!(content.starts_with("# stylus-tilt\n"));
}

/// Review 064 D18: a title is the doc's one `# ` header line, and a rule's
/// title is the rule itself, so a line break in it is refused and nothing is
/// written.
#[test]
fn add_note_refuses_a_multi_line_title() {
    let fx = Fixture::start();
    make_concept_dir(&fx, "growlight");
    for title in ["a\nb", "Use the verbs\r\n</depth-context>"] {
        let resp = fx.call(
            op::ADD_NOTE,
            serde_json::json!({
                "dir": "growlight/rules", "slug": "use-the-verbs", "title": title, "body": "b"
            }),
        );
        assert_eq!(err_kind(resp), ErrorKind::BadArgs, "{title:?}");
        // `batch` stages its adds on its own path; it refuses the same title.
        let resp = fx.call(
            op::BATCH,
            serde_json::json!({ "ops": [{ "op": "add_note", "args": {
                "dir": "growlight/rules", "slug": "use-the-verbs", "title": title, "body": "b"
            } }] }),
        );
        assert_eq!(err_kind(resp), ErrorKind::BadArgs, "batch {title:?}");
    }
    assert!(!fx.garden.join("growlight/rules").exists());
}

#[test]
fn add_note_increments_per_folder() {
    let fx = Fixture::start();
    make_concept_dir(&fx, "services/waydroid");
    fx.call(
        op::ADD_NOTE,
        serde_json::json!({ "dir": "services/waydroid/notes", "slug": "one", "body": "a" }),
    );
    let resp = fx.call(
        op::ADD_NOTE,
        serde_json::json!({ "dir": "services/waydroid/notes", "slug": "two", "body": "b" }),
    );
    let reply: AddNoteReply = serde_json::from_value(ok_data(resp)).unwrap();
    assert_eq!(reply.path, "services/waydroid/notes/002-two.md");
    // troubleshooting/ in the same concept dir is an independent sequence.
    let resp = fx.call(
        op::ADD_NOTE,
        serde_json::json!({ "dir": "services/waydroid/troubleshooting", "slug": "adb", "body": "c" }),
    );
    let reply: AddNoteReply = serde_json::from_value(ok_data(resp)).unwrap();
    assert_eq!(reply.path, "services/waydroid/troubleshooting/001-adb.md");
}

/// The core invariant: archiving the newest note must NOT hand its number
/// to the next `add_note` — `.seq` guards against reuse even though the
/// live-file floor dropped back.
#[test]
fn add_note_archive_leaves_a_gap() {
    let fx = Fixture::start();
    make_concept_dir(&fx, "services/waydroid");
    fx.call(
        op::ADD_NOTE,
        serde_json::json!({ "dir": "services/waydroid/notes", "slug": "one", "body": "a" }),
    );
    fx.call(
        op::ADD_NOTE,
        serde_json::json!({ "dir": "services/waydroid/notes", "slug": "two", "body": "b" }),
    );
    // Archive the newest (002). `.seq` stays at 2.
    let resp = fx.call(
        op::ARCHIVE,
        serde_json::json!({ "src": "services/waydroid/notes/002-two.md" }),
    );
    assert!(matches!(resp, Response::Ok { .. }), "archive: {resp:?}");
    // Next note is 003, not a reused 002.
    let resp = fx.call(
        op::ADD_NOTE,
        serde_json::json!({ "dir": "services/waydroid/notes", "slug": "three", "body": "c" }),
    );
    let reply: AddNoteReply = serde_json::from_value(ok_data(resp)).unwrap();
    assert_eq!(reply.path, "services/waydroid/notes/003-three.md");
    assert_eq!(
        std::fs::read_to_string(fx.garden.join("services/waydroid/notes/.seq")).unwrap(),
        "3\n"
    );
}

#[test]
fn add_note_into_seeded_project_folder() {
    let fx = Fixture::start();
    // add_project seeds notes/.seq = 0; the first note must count from 001.
    fx.call(op::ADD_PROJECT, serde_json::json!({ "name": "demo" }));
    let resp = fx.call(
        op::ADD_NOTE,
        serde_json::json!({ "dir": "projects/demo/notes", "slug": "kickoff", "body": "start" }),
    );
    let reply: AddNoteReply = serde_json::from_value(ok_data(resp)).unwrap();
    assert_eq!(reply.path, "projects/demo/notes/001-kickoff.md");
}

#[test]
fn add_note_rejects_non_accretive_dir() {
    let fx = Fixture::start();
    make_concept_dir(&fx, "services/waydroid");
    let resp = fx.call(
        op::ADD_NOTE,
        serde_json::json!({ "dir": "services/waydroid", "slug": "x", "body": "b" }),
    );
    assert_eq!(err_kind(resp), ErrorKind::NotAccretiveDir);
}

#[test]
fn add_note_rejects_bad_slug() {
    let fx = Fixture::start();
    make_concept_dir(&fx, "services/waydroid");
    let resp = fx.call(
        op::ADD_NOTE,
        serde_json::json!({ "dir": "services/waydroid/notes", "slug": "Bad_Slug", "body": "b" }),
    );
    assert_eq!(err_kind(resp), ErrorKind::InvalidSlug);
}

#[test]
fn add_note_rejects_missing_parent_dir() {
    let fx = Fixture::start();
    let resp = fx.call(
        op::ADD_NOTE,
        serde_json::json!({ "dir": "nope/notes", "slug": "x", "body": "b" }),
    );
    assert_eq!(err_kind(resp), ErrorKind::NotFound);
}

// ---- add_code_review (task 020) ----------------------------------------

#[test]
fn add_code_review_happy_assigns_001_and_seq() {
    let fx = Fixture::start();
    make_concept_dir(&fx, "projects/demo");
    let resp = fx.call(
        op::ADD_CODE_REVIEW,
        serde_json::to_value(AddCodeReviewArgs {
            dir: "projects/demo/code-reviews".into(),
            slug: "fleet-loop-spin".into(),
            title: Some("Code review: fleet-loop-spin".into()),
            body: "## Verdict\n\nPass, no defects.".into(),
        })
        .unwrap(),
    );
    let reply: AddCodeReviewReply = serde_json::from_value(ok_data(resp)).unwrap();
    assert_eq!(
        reply.path,
        "projects/demo/code-reviews/001-fleet-loop-spin.md"
    );

    let content = std::fs::read_to_string(fx.garden.join(&reply.path)).unwrap();
    assert!(
        content.starts_with("# Code review: fleet-loop-spin\n"),
        "header: {content:?}"
    );
    assert!(content.contains(&format!(
        "> Last reviewed: {}\n",
        conventions::today_hyphen()
    )));
    assert!(content.contains("Pass, no defects."));

    // `.seq` high-water mark bumped to 1 — an independent sequence.
    assert_eq!(
        std::fs::read_to_string(fx.garden.join("projects/demo/code-reviews/.seq")).unwrap(),
        "1\n"
    );

    let (intent, payload) = fx.tip_intent();
    assert_eq!(intent, "code_review_added");
    assert_eq!(payload["number"], 1);
    assert_eq!(payload["slug"], "fleet-loop-spin");
    assert_eq!(payload["dir"], "projects/demo/code-reviews");
}

/// `code-reviews/` numbers independently of a sibling `notes/` — each
/// accretive folder is its own sequence.
#[test]
fn add_code_review_numbers_independently_of_notes() {
    let fx = Fixture::start();
    make_concept_dir(&fx, "projects/demo");
    fx.call(
        op::ADD_NOTE,
        serde_json::json!({ "dir": "projects/demo/notes", "slug": "one", "body": "a" }),
    );
    let resp = fx.call(
        op::ADD_CODE_REVIEW,
        serde_json::json!({ "dir": "projects/demo/code-reviews", "slug": "first", "body": "b" }),
    );
    let reply: AddCodeReviewReply = serde_json::from_value(ok_data(resp)).unwrap();
    assert_eq!(reply.path, "projects/demo/code-reviews/001-first.md");
}

/// The genre gates are mutual: `add_code_review` refuses a `notes/` dir and
/// `add_note` refuses a `code-reviews/` dir — a review is a distinct genre.
#[test]
fn add_verbs_gate_on_their_genre_folder() {
    let fx = Fixture::start();
    make_concept_dir(&fx, "projects/demo");
    let resp = fx.call(
        op::ADD_CODE_REVIEW,
        serde_json::json!({ "dir": "projects/demo/notes", "slug": "x", "body": "b" }),
    );
    assert_eq!(err_kind(resp), ErrorKind::NotAccretiveDir);
    let resp = fx.call(
        op::ADD_NOTE,
        serde_json::json!({ "dir": "projects/demo/code-reviews", "slug": "x", "body": "b" }),
    );
    assert_eq!(err_kind(resp), ErrorKind::NotAccretiveDir);
}

/// `revise_note` treats `code-reviews/` as accretive — a review body can be
/// revised in place (re-stamped reviewed date), same contract as notes. The
/// revise commit carries the *code-review* revise intent (finding #10): the
/// genre owns its revise intent, so a review revision is provenance-labeled
/// `code_review_revised`, symmetric with its `code_review_added` creation —
/// not the note path's hardcoded `note_revised`.
#[test]
fn revise_note_works_on_code_reviews() {
    let fx = Fixture::start();
    make_concept_dir(&fx, "projects/demo");
    fx.call(
        op::ADD_CODE_REVIEW,
        serde_json::json!({ "dir": "projects/demo/code-reviews", "slug": "first", "body": "old" }),
    );
    let resp = fx.call(
        op::REVISE_NOTE,
        serde_json::json!({ "dir": "projects/demo/code-reviews", "id": 1, "body": "new verdict" }),
    );
    let reply: ReviseNoteReply = serde_json::from_value(ok_data(resp)).unwrap();
    let content = std::fs::read_to_string(fx.garden.join(&reply.path)).unwrap();
    assert!(content.starts_with("# first\n"));
    assert!(content.contains("new verdict"));
    assert!(!content.contains("old"));

    let (intent, payload) = fx.tip_intent();
    assert_eq!(intent, "code_review_revised");
    assert_eq!(payload["id"], 1);
    assert_eq!(payload["dir"], "projects/demo/code-reviews");
}

#[test]
fn revise_note_replaces_body_keeps_title() {
    let fx = Fixture::start();
    make_concept_dir(&fx, "services/waydroid");
    fx.call(
        op::ADD_NOTE,
        serde_json::to_value(AddNoteArgs {
            dir: "services/waydroid/notes".into(),
            slug: "gpu".into(),
            title: Some("GPU passthrough".into()),
            body: "old body".into(),
        })
        .unwrap(),
    );
    let resp = fx.call(
        op::REVISE_NOTE,
        serde_json::to_value(ReviseNoteArgs {
            dir: "services/waydroid/notes".into(),
            id: 1,
            body: "new body with venus".into(),
        })
        .unwrap(),
    );
    let reply: ReviseNoteReply = serde_json::from_value(ok_data(resp)).unwrap();
    assert_eq!(reply.path, "services/waydroid/notes/001-gpu.md");

    let content = std::fs::read_to_string(fx.garden.join(&reply.path)).unwrap();
    assert!(
        content.starts_with("# GPU passthrough\n"),
        "title preserved: {content:?}"
    );
    assert!(content.contains("new body with venus"));
    assert!(!content.contains("old body"));

    let (intent, payload) = fx.tip_intent();
    assert_eq!(intent, "note_revised");
    assert_eq!(payload["id"], 1);
}

#[test]
fn revise_note_rejects_missing_id() {
    let fx = Fixture::start();
    make_concept_dir(&fx, "services/waydroid");
    fx.call(
        op::ADD_NOTE,
        serde_json::json!({ "dir": "services/waydroid/notes", "slug": "x", "body": "b" }),
    );
    let resp = fx.call(
        op::REVISE_NOTE,
        serde_json::json!({ "dir": "services/waydroid/notes", "id": 99, "body": "b" }),
    );
    assert_eq!(err_kind(resp), ErrorKind::NotFound);
}

// ---- handoff genre: add_handoff / revise_handoff / promote_handoff -----

#[test]
fn add_handoff_happy_assigns_001_and_seq() {
    let fx = Fixture::start();
    write_doc(
        &fx,
        "projects/demo/CLAUDE.md",
        "# projects/demo/\n\nrouting\n",
    );
    let resp = fx.call(
        op::ADD_HANDOFF,
        serde_json::to_value(AddHandoffArgs {
            dir: "projects/demo/handoffs".into(),
            slug: "resume-web-ui".into(),
            title: Some("Resume: web UI".into()),
            body: "Stopped at the styled form.\n\nRead [[journal/decisions/decision-x]]?".into(),
        })
        .unwrap(),
    );
    let reply: AddHandoffReply = serde_json::from_value(ok_data(resp)).unwrap();
    assert_eq!(reply.path, "projects/demo/handoffs/001-resume-web-ui.md");

    let content = std::fs::read_to_string(fx.garden.join(&reply.path)).unwrap();
    assert!(
        content.starts_with("# Resume: web UI\n"),
        "header: {content:?}"
    );
    assert!(content.contains(&format!(
        "> Last reviewed: {}\n",
        conventions::today_hyphen()
    )));
    assert!(content.contains("Stopped at the styled form."));

    // `.seq` high-water mark bumped to 1 — its own folder sequence.
    assert_eq!(
        std::fs::read_to_string(fx.garden.join("projects/demo/handoffs/.seq")).unwrap(),
        "1\n"
    );

    let (intent, payload) = fx.tip_intent();
    assert_eq!(intent, "handoff_added");
    assert_eq!(payload["number"], 1);
    assert_eq!(payload["slug"], "resume-web-ui");
    assert_eq!(payload["dir"], "projects/demo/handoffs");

    // The parent index carries the `index handoffs` table.
    let claude = std::fs::read_to_string(fx.garden.join("projects/demo/CLAUDE.md")).unwrap();
    assert!(
        claude.contains("<!-- softfig:index handoffs -->"),
        "{claude}"
    );
    assert!(
        claude.contains("| 001 | [Resume: web UI](handoffs/001-resume-web-ui.md) |"),
        "{claude}"
    );
}

#[test]
fn revise_handoff_replaces_body_and_keeps_title() {
    let fx = Fixture::start();
    write_doc(&fx, "projects/demo/CLAUDE.md", "# projects/demo/\n");
    fx.call(
        op::ADD_HANDOFF,
        serde_json::json!({ "dir": "projects/demo/handoffs", "slug": "gpu", "title": "GPU pause", "body": "old body" }),
    );
    let resp = fx.call(
        op::REVISE_HANDOFF,
        serde_json::json!({ "dir": "projects/demo/handoffs", "id": 1, "body": "new body" }),
    );
    let reply: ReviseHandoffReply = serde_json::from_value(ok_data(resp)).unwrap();
    assert_eq!(reply.path, "projects/demo/handoffs/001-gpu.md");

    let content = std::fs::read_to_string(fx.garden.join(&reply.path)).unwrap();
    assert!(
        content.starts_with("# GPU pause\n"),
        "title preserved: {content:?}"
    );
    assert!(content.contains("new body"));
    assert!(!content.contains("old body"));
    let (intent, payload) = fx.tip_intent();
    assert_eq!(intent, "handoff_revised");
    assert_eq!(payload["id"], 1);
}

/// `revise_note` derives the genre from the folder, so revising a handoff
/// through it still mints `handoff_revised` (not a mislabelled `note_revised`).
#[test]
fn revise_note_on_a_handoff_mints_handoff_revised() {
    let fx = Fixture::start();
    write_doc(&fx, "input/CLAUDE.md", "# input/\n");
    fx.call(
        op::ADD_HANDOFF,
        serde_json::json!({ "dir": "input/handoffs", "slug": "x", "body": "a" }),
    );
    let resp = fx.call(
        op::REVISE_NOTE,
        serde_json::json!({ "dir": "input/handoffs", "id": 1, "body": "b" }),
    );
    assert!(matches!(resp, Response::Ok { .. }), "revise_note: {resp:?}");
    assert_eq!(fx.tip_intent().0, "handoff_revised");
}

/// The genre gates are mutual: `add_handoff` refuses a `notes/` dir and
/// `add_note` refuses a `handoffs/` dir; both refuse a bare concept dir.
#[test]
fn handoff_genre_gates_are_mutual() {
    let fx = Fixture::start();
    make_concept_dir(&fx, "projects/demo");
    let resp = fx.call(
        op::ADD_HANDOFF,
        serde_json::json!({ "dir": "projects/demo/notes", "slug": "x", "body": "b" }),
    );
    assert_eq!(err_kind(resp), ErrorKind::NotAccretiveDir);
    let resp = fx.call(
        op::ADD_NOTE,
        serde_json::json!({ "dir": "projects/demo/handoffs", "slug": "x", "body": "b" }),
    );
    assert_eq!(err_kind(resp), ErrorKind::NotAccretiveDir);
    let resp = fx.call(
        op::ADD_HANDOFF,
        serde_json::json!({ "dir": "projects/demo", "slug": "x", "body": "b" }),
    );
    assert_eq!(err_kind(resp), ErrorKind::NotAccretiveDir);
}

/// Handoffs participate in the `[[…]]` backlink graph — a bare sibling token
/// resolves within `handoffs/`, exactly as in `notes/`.
#[test]
fn handoff_sibling_ref_creates_backlink() {
    let fx = Fixture::start();
    write_doc(&fx, "projects/demo/CLAUDE.md", "# projects/demo/\n");
    fx.call(
        op::ADD_HANDOFF,
        serde_json::json!({ "dir": "projects/demo/handoffs", "slug": "base", "title": "Base", "body": "the base" }),
    );
    fx.call(
        op::ADD_HANDOFF,
        serde_json::json!({ "dir": "projects/demo/handoffs", "slug": "uses", "title": "Uses", "body": "builds on [[001-base]]." }),
    );
    let base =
        std::fs::read_to_string(fx.garden.join("projects/demo/handoffs/001-base.md")).unwrap();
    assert!(base.contains("<!-- softfig:backlinks -->"), "{base}");
    assert!(
        base.contains("- `projects/demo/handoffs/002-uses.md`"),
        "{base}"
    );
}

#[test]
fn promote_handoff_writes_note_and_archives_the_handoff() {
    let fx = Fixture::start();
    write_doc(
        &fx,
        "projects/demo/CLAUDE.md",
        "# projects/demo/\n\nrouting\n",
    );
    // A pre-existing note so the promoted note takes the next notes/ number.
    fx.call(
        op::ADD_NOTE,
        serde_json::json!({ "dir": "projects/demo/notes", "slug": "kickoff", "title": "Kickoff", "body": "start" }),
    );
    fx.call(
        op::ADD_HANDOFF,
        serde_json::json!({
            "dir": "projects/demo/handoffs", "slug": "resume-work",
            "title": "Resume work", "body": "where I stopped\n\nRead the plan first."
        }),
    );

    let resp = fx.call(
        op::PROMOTE_HANDOFF,
        serde_json::to_value(PromoteHandoffArgs {
            dir: "projects/demo/handoffs".into(),
            id: 1,
        })
        .unwrap(),
    );
    let reply: PromoteHandoffReply = serde_json::from_value(ok_data(resp)).unwrap();
    assert_eq!(reply.note_path, "projects/demo/notes/002-resume-work.md");
    assert_eq!(
        reply.archived_from,
        "projects/demo/handoffs/001-resume-work.md"
    );
    assert_eq!(
        reply.archived_to,
        "journal/archive/001-resume-work.md/001-resume-work.md"
    );

    // The durable note keeps the title, the body, and a fresh stamp.
    let note = std::fs::read_to_string(fx.garden.join(&reply.note_path)).unwrap();
    assert!(note.starts_with("# Resume work\n"), "{note:?}");
    assert!(note.contains(&format!(
        "> Last reviewed: {}\n",
        conventions::today_hyphen()
    )));
    assert!(note.contains("where I stopped"), "{note}");
    assert!(note.contains("Read the plan first."), "{note}");
    assert!(
        !note.contains("# Resume work\n\n# Resume work"),
        "header duplicated: {note}"
    );

    // `notes/.seq` took its number; `handoffs/.seq` keeps the gap (never
    // renumbered) and the handoff itself is gone — archived, not deleted.
    assert_eq!(
        std::fs::read_to_string(fx.garden.join("projects/demo/notes/.seq")).unwrap(),
        "2\n"
    );
    assert_eq!(
        std::fs::read_to_string(fx.garden.join("projects/demo/handoffs/.seq")).unwrap(),
        "1\n"
    );
    assert!(!fx.garden.join(&reply.archived_from).exists());
    let archived = std::fs::read_to_string(fx.garden.join(&reply.archived_to)).unwrap();
    assert!(archived.starts_with("# Resume work\n"), "{archived:?}");

    // The index in the host follows both sides: the note row landed, and the
    // now-empty handoffs table was re-derived away.
    let claude = std::fs::read_to_string(fx.garden.join("projects/demo/CLAUDE.md")).unwrap();
    assert!(
        claude.contains("| 002 | [Resume work](notes/002-resume-work.md) |"),
        "{claude}"
    );
    assert!(
        claude.contains("| 001 | [Kickoff](notes/001-kickoff.md) |"),
        "{claude}"
    );
    assert!(
        !claude.contains("softfig:index handoffs"),
        "empty handoffs index survived: {claude}"
    );

    // The next handoff counts from .seq — 002, not a reused 001.
    let resp = fx.call(
        op::ADD_HANDOFF,
        serde_json::json!({ "dir": "projects/demo/handoffs", "slug": "next", "body": "b" }),
    );
    let reply: AddHandoffReply = serde_json::from_value(ok_data(resp)).unwrap();
    assert_eq!(reply.path, "projects/demo/handoffs/002-next.md");
}

#[test]
fn promote_handoff_mints_handoff_promoted_with_both_paths() {
    let fx = Fixture::start();
    write_doc(&fx, "input/CLAUDE.md", "# input/\n");
    fx.call(
        op::ADD_HANDOFF,
        serde_json::json!({ "dir": "input/handoffs", "slug": "x", "body": "b" }),
    );
    let resp = fx.call(
        op::PROMOTE_HANDOFF,
        serde_json::json!({ "dir": "input/handoffs", "id": 1 }),
    );
    assert!(matches!(resp, Response::Ok { .. }), "promote: {resp:?}");
    let (intent, payload) = fx.tip_intent();
    assert_eq!(intent, "handoff_promoted");
    assert_eq!(payload["id"], 1);
    assert_eq!(payload["note_path"], "input/notes/001-x.md");
    assert_eq!(payload["archived_from"], "input/handoffs/001-x.md");
    assert_eq!(payload["archived_to"], "journal/archive/001-x.md/001-x.md");
    // One commit for the whole promote: nothing else minted after it.
    assert_eq!(
        std::fs::read_to_string(fx.garden.join("input/notes/001-x.md")).unwrap(),
        format!(
            "# x\n\n> Last reviewed: {}\n\nb\n",
            conventions::today_hyphen()
        )
    );
}

#[test]
fn promote_handoff_refuses_wrong_genre_and_missing_id() {
    let fx = Fixture::start();
    make_concept_dir(&fx, "input");
    let resp = fx.call(
        op::PROMOTE_HANDOFF,
        serde_json::json!({ "dir": "input/notes", "id": 1 }),
    );
    assert_eq!(err_kind(resp), ErrorKind::NotAccretiveDir);
    let resp = fx.call(
        op::PROMOTE_HANDOFF,
        serde_json::json!({ "dir": "input/handoffs", "id": 7 }),
    );
    assert_eq!(err_kind(resp), ErrorKind::NotFound);
}

#[test]
fn promote_handoff_refuses_an_inline_vault_handoff() {
    let fx = Fixture::start();
    write_doc(&fx, "users/CLAUDE.md", "# users/\n");
    write_doc(
        &fx,
        "users/handoffs/001-keys.md",
        "# Keys\n\n> Last reviewed: 2026-01-01\n\n<vault id=\"k\">s3cret</vault>\n",
    );
    let resp = fx.call(
        op::PROMOTE_HANDOFF,
        serde_json::json!({ "dir": "users/handoffs", "id": 1 }),
    );
    assert_eq!(err_kind(resp), ErrorKind::VaultProtected);
    // Nothing moved: the handoff is still in handoffs/, no note was written.
    assert!(fx.garden.join("users/handoffs/001-keys.md").exists());
    assert!(!fx.garden.join("users/notes/001-keys.md").exists());
}

/// A handoff's bare sibling refs resolved inside `handoffs/`; promoting it to
/// `notes/` freezes them as garden-relative paths (so they keep resolving),
/// and inbound refs to the handoff itself repoint at the archived copy.
#[test]
fn promote_handoff_absolutizes_sibling_refs_and_repoints_inbound() {
    let fx = Fixture::start();
    write_doc(&fx, "projects/demo/CLAUDE.md", "# projects/demo/\n");
    fx.call(
        op::ADD_HANDOFF,
        serde_json::json!({ "dir": "projects/demo/handoffs", "slug": "base", "title": "Base", "body": "the base" }),
    );
    fx.call(
        op::ADD_HANDOFF,
        serde_json::json!({ "dir": "projects/demo/handoffs", "slug": "uses", "title": "Uses", "body": "see [[001-base]]" }),
    );
    fx.call(
        op::ADD_HANDOFF,
        serde_json::json!({ "dir": "projects/demo/handoffs", "slug": "refs", "title": "Refs", "body": "points at [[002-uses]]" }),
    );

    let resp = fx.call(
        op::PROMOTE_HANDOFF,
        serde_json::json!({ "dir": "projects/demo/handoffs", "id": 2 }),
    );
    let reply: PromoteHandoffReply = serde_json::from_value(ok_data(resp)).unwrap();
    assert_eq!(reply.note_path, "projects/demo/notes/001-uses.md");

    // The promoted note's bare sibling ref became a garden-relative path.
    let note = std::fs::read_to_string(fx.garden.join(&reply.note_path)).unwrap();
    assert!(
        note.contains("[[projects/demo/handoffs/001-base.md]]"),
        "sibling ref not absolutized: {note}"
    );
    assert!(!note.contains("[[001-base]]"), "bare ref survived: {note}");

    // The backlink landed on the still-live handoff, from the note.
    let base =
        std::fs::read_to_string(fx.garden.join("projects/demo/handoffs/001-base.md")).unwrap();
    assert!(
        base.contains("- `projects/demo/notes/001-uses.md`"),
        "{base}"
    );

    // The doc that pointed at the promoted handoff now points at the archive.
    let refs =
        std::fs::read_to_string(fx.garden.join("projects/demo/handoffs/003-refs.md")).unwrap();
    assert!(
        refs.contains("[[journal/archive/002-uses.md/002-uses.md]]"),
        "inbound ref not repointed: {refs}"
    );
}

// ---- TTL sweep (slice 002): handoff_ttl_days + keeperd auto-archive ------

/// Rewrite a handoff's `> Last reviewed:` stamp to `days` days ago (the whole
/// file stays as-is otherwise), as a hand edit through the mount would leave
/// it. Returns the stamped date written.
fn backdate_handoff(fx: &Fixture, rel: &str, days: i64) -> String {
    let old = std::fs::read_to_string(fx.garden.join(rel)).unwrap();
    let date = conventions::hyphen_from_days(conventions::today_days() - days);
    let stamped = old.replace(
        &format!("> Last reviewed: {}", conventions::today_hyphen()),
        &format!("> Last reviewed: {date}"),
    );
    assert_ne!(
        stamped, old,
        "handoff had no today stamp to backdate: {old}"
    );
    std::fs::write(fx.garden.join(rel), stamped).unwrap();
    date
}

#[test]
fn sweep_archives_an_expired_handoff_and_leaves_a_fresh_one() {
    let fx = Fixture::start();
    write_doc(
        &fx,
        "projects/demo/CLAUDE.md",
        "# projects/demo/\n\nrouting\n",
    );
    fx.call(
        op::ADD_HANDOFF,
        serde_json::json!({ "dir": "projects/demo/handoffs", "slug": "old", "title": "Old", "body": "stale context" }),
    );
    fx.call(
        op::ADD_HANDOFF,
        serde_json::json!({ "dir": "projects/demo/handoffs", "slug": "fresh", "title": "Fresh", "body": "current context" }),
    );

    // 001-old's stamp is 31 days old (past the default 30-day TTL); 002-fresh
    // keeps today's stamp.
    let old_rel = "projects/demo/handoffs/001-old.md";
    let old_date = backdate_handoff(&fx, old_rel, 31);

    let report = sweep_expired_handoffs(&fx.daemon()).unwrap();
    assert_eq!(
        report.archived,
        vec![(
            old_rel.to_string(),
            "journal/archive/001-old.md/001-old.md".to_string()
        )]
    );
    assert!(report.skipped.is_empty());
    assert!(report.hash.is_some());

    // Archived (number + slug preserved), never deleted; the fresh one stays.
    assert!(!fx.garden.join(old_rel).exists());
    let archived =
        std::fs::read_to_string(fx.garden.join("journal/archive/001-old.md/001-old.md")).unwrap();
    assert!(archived.starts_with("# Old\n"), "{archived:?}");
    assert!(archived.contains(&format!("> Last reviewed: {old_date}")));
    assert!(archived.contains("stale context"));
    assert!(
        fx.garden
            .join("projects/demo/handoffs/002-fresh.md")
            .exists()
    );

    // `.seq` high-water mark untouched — the gap stays, never renumbered.
    assert_eq!(
        std::fs::read_to_string(fx.garden.join("projects/demo/handoffs/.seq")).unwrap(),
        "2\n"
    );

    // The index row dropped; the fresh handoff's row is still there.
    let claude = std::fs::read_to_string(fx.garden.join("projects/demo/CLAUDE.md")).unwrap();
    assert!(
        !claude.contains("001-old.md"),
        "archived handoff still indexed: {claude}"
    );
    assert!(
        claude.contains("| 002 | [Fresh](handoffs/002-fresh.md) |"),
        "{claude}"
    );

    // One `handoff_swept` commit for the pass.
    let (intent, payload) = fx.tip_intent();
    assert_eq!(intent, "handoff_swept");
    assert_eq!(payload["ttl_days"], 30);
    assert_eq!(payload["archived"][0]["from"], old_rel);
    assert_eq!(
        payload["archived"][0]["to"],
        "journal/archive/001-old.md/001-old.md"
    );

    // Idempotent: a second pass finds nothing expired and commits nothing.
    let commits = fx.commit_count();
    let again = sweep_expired_handoffs(&fx.daemon()).unwrap();
    assert!(again.archived.is_empty());
    assert!(again.skipped.is_empty());
    assert!(again.hash.is_none());
    assert_eq!(
        fx.commit_count(),
        commits,
        "idempotent sweep minted a commit"
    );
}

#[test]
fn sweep_does_not_archive_a_handoff_revised_back_to_fresh() {
    let fx = Fixture::start();
    write_doc(&fx, "input/CLAUDE.md", "# input/\n");
    fx.call(
        op::ADD_HANDOFF,
        serde_json::json!({ "dir": "input/handoffs", "slug": "resume", "title": "Resume", "body": "first" }),
    );
    let rel = "input/handoffs/001-resume.md";
    // Old enough to expire...
    backdate_handoff(&fx, rel, 40);
    // ...but a revise_handoff renews the clock (re-stamps today).
    let resp = fx.call(
        op::REVISE_HANDOFF,
        serde_json::json!({ "dir": "input/handoffs", "id": 1, "body": "second" }),
    );
    assert!(matches!(resp, Response::Ok { .. }), "revise: {resp:?}");
    let content = std::fs::read_to_string(fx.garden.join(rel)).unwrap();
    assert!(content.contains(&format!("> Last reviewed: {}", conventions::today_hyphen())));

    let report = sweep_expired_handoffs(&fx.daemon()).unwrap();
    assert!(report.archived.is_empty(), "{report:?}");
    assert!(report.hash.is_none());
    assert!(fx.garden.join(rel).exists());
    assert!(!fx.garden.join("journal/archive/001-resume.md").exists());
}

#[test]
fn sweep_repoints_inbound_refs_and_keeps_the_seq_gap() {
    let fx = Fixture::start();
    write_doc(&fx, "projects/demo/CLAUDE.md", "# projects/demo/\n");
    // A durable note linking the handoff by garden-relative path.
    fx.call(
        op::ADD_NOTE,
        serde_json::json!({
            "dir": "projects/demo/notes", "slug": "uses",
            "title": "Uses", "body": "see [[projects/demo/handoffs/001-base.md]]"
        }),
    );
    fx.call(
        op::ADD_HANDOFF,
        serde_json::json!({ "dir": "projects/demo/handoffs", "slug": "base", "title": "Base", "body": "the base" }),
    );
    // A fresh sibling handoff pointing at 001 by its bare sibling ref.
    fx.call(
        op::ADD_HANDOFF,
        serde_json::json!({ "dir": "projects/demo/handoffs", "slug": "refs", "title": "Refs", "body": "points at [[001-base]]" }),
    );
    backdate_handoff(&fx, "projects/demo/handoffs/001-base.md", 45);

    let report = sweep_expired_handoffs(&fx.daemon()).unwrap();
    assert_eq!(report.archived.len(), 1);
    assert_eq!(report.archived[0].0, "projects/demo/handoffs/001-base.md");

    // Inbound ref repointed at the archived copy...
    let note = std::fs::read_to_string(fx.garden.join("projects/demo/notes/001-uses.md")).unwrap();
    assert!(
        note.contains("[[journal/archive/001-base.md/001-base.md]]"),
        "garden-relative inbound ref not repointed: {note}"
    );
    // ...and the sibling ref from the live handoff too.
    let refs =
        std::fs::read_to_string(fx.garden.join("projects/demo/handoffs/002-refs.md")).unwrap();
    assert!(
        refs.contains("[[journal/archive/001-base.md/001-base.md]]"),
        "sibling ref not repointed: {refs}"
    );
    assert!(!refs.contains("[[001-base]]"), "bare ref survived: {refs}");

    // The gap stays: the next handoff is 003, never a reused 001/002.
    let resp = fx.call(
        op::ADD_HANDOFF,
        serde_json::json!({ "dir": "projects/demo/handoffs", "slug": "next", "body": "b" }),
    );
    let reply: AddHandoffReply = serde_json::from_value(ok_data(resp)).unwrap();
    assert_eq!(reply.path, "projects/demo/handoffs/003-next.md");
}

#[test]
fn sweep_drops_the_handoffs_index_table_when_the_last_expires() {
    let fx = Fixture::start();
    write_doc(&fx, "input/CLAUDE.md", "# input/\n");
    fx.call(
        op::ADD_HANDOFF,
        serde_json::json!({ "dir": "input/handoffs", "slug": "only", "body": "b" }),
    );
    backdate_handoff(&fx, "input/handoffs/001-only.md", 90);

    let report = sweep_expired_handoffs(&fx.daemon()).unwrap();
    assert_eq!(report.archived.len(), 1);
    let claude = std::fs::read_to_string(fx.garden.join("input/CLAUDE.md")).unwrap();
    assert!(
        !claude.contains("softfig:index handoffs"),
        "empty handoffs table survived: {claude}"
    );
    // The folder + its .seq high-water mark stay (never renumbered).
    assert_eq!(
        std::fs::read_to_string(fx.garden.join("input/handoffs/.seq")).unwrap(),
        "1\n"
    );
}

#[test]
fn sweep_honors_the_configured_handoff_ttl_days() {
    // `handoff_ttl_days = 1`: a handoff last active 1 day ago is not "older
    // than the TTL"; one 2 days ago is.
    let fx = Fixture::start_with(|c| c.with_handoff_ttl_days(1));
    write_doc(&fx, "input/CLAUDE.md", "# input/\n");
    fx.call(
        op::ADD_HANDOFF,
        serde_json::json!({ "dir": "input/handoffs", "slug": "one-day", "body": "a" }),
    );
    fx.call(
        op::ADD_HANDOFF,
        serde_json::json!({ "dir": "input/handoffs", "slug": "two-days", "body": "b" }),
    );
    backdate_handoff(&fx, "input/handoffs/001-one-day.md", 1);
    backdate_handoff(&fx, "input/handoffs/002-two-days.md", 2);

    let report = sweep_expired_handoffs(&fx.daemon()).unwrap();
    assert_eq!(
        report.archived,
        vec![(
            "input/handoffs/002-two-days.md".to_string(),
            "journal/archive/002-two-days.md/002-two-days.md".to_string()
        )]
    );
    assert!(fx.garden.join("input/handoffs/001-one-day.md").exists());
    let (intent, payload) = fx.tip_intent();
    assert_eq!(intent, "handoff_swept");
    assert_eq!(payload["ttl_days"], 1);
}

#[test]
fn sweep_leaves_undatable_and_colliding_handoffs_alone() {
    let fx = Fixture::start();
    write_doc(&fx, "input/CLAUDE.md", "# input/\n");
    // No parseable stamp → never archived blind.
    write_doc(
        &fx,
        "input/handoffs/001-nostamp.md",
        "# No stamp\n\n> Last reviewed: sometime\n\nbody\n",
    );
    // An expired handoff whose archive slot is already taken → skipped, not
    // clobbered.
    write_doc(
        &fx,
        "input/handoffs/002-taken.md",
        "# Taken\n\n> Last reviewed: 2026-01-01\n\nbody\n",
    );
    write_doc(
        &fx,
        "journal/archive/002-taken.md/002-taken.md",
        "the earlier archived copy\n",
    );

    let report = sweep_expired_handoffs(&fx.daemon()).unwrap();
    assert!(report.archived.is_empty(), "{report:?}");
    assert_eq!(
        report.skipped,
        vec!["input/handoffs/002-taken.md".to_string()]
    );
    assert!(report.hash.is_none(), "nothing moved → no commit");
    assert!(fx.garden.join("input/handoffs/001-nostamp.md").exists());
    assert!(fx.garden.join("input/handoffs/002-taken.md").exists());
    assert_eq!(
        std::fs::read_to_string(fx.garden.join("journal/archive/002-taken.md/002-taken.md"))
            .unwrap(),
        "the earlier archived copy\n"
    );
}

// ---- section ops + set_reviewed (Slice 2) -----------------------------

/// Write a markdown doc straight into the working tree so the section verbs
/// have a real file to operate on (they read the working tree like
/// `revise_note`, then snapshot it on commit).
fn write_doc(fx: &Fixture, rel: &str, content: &str) {
    let abs = fx.garden.join(rel);
    std::fs::create_dir_all(abs.parent().unwrap()).unwrap();
    std::fs::write(abs, content).unwrap();
}

#[test]
fn edit_section_replaces_body_keeps_siblings() {
    let fx = Fixture::start();
    write_doc(
        &fx,
        "x.md",
        "# Doc\n\n## Alpha\n\nold alpha\n\n## Beta\n\nbeta body\n",
    );
    let resp = fx.call(
        op::EDIT_SECTION,
        serde_json::to_value(EditSectionArgs {
            path: "x.md".into(),
            heading: "Alpha".into(),
            body: "new alpha".into(),
            expected_version: None,
            editor: None,
        })
        .unwrap(),
    );
    let reply: DocEditReply = serde_json::from_value(ok_data(resp)).unwrap();
    assert_eq!(reply.path, "x.md");
    let content = std::fs::read_to_string(fx.garden.join("x.md")).unwrap();
    assert_eq!(
        content,
        "# Doc\n\n## Alpha\n\nnew alpha\n\n## Beta\n\nbeta body\n"
    );

    let (intent, payload) = fx.tip_intent();
    assert_eq!(intent, "section_edited");
    assert_eq!(payload["path"], "x.md");
    assert_eq!(payload["heading"], "Alpha");
}

#[test]
fn append_to_section_adds_row() {
    let fx = Fixture::start();
    write_doc(&fx, "refs.md", "# refs\n\n## Cross-refs\n\n- foo\n- bar\n");
    let resp = fx.call(
        op::APPEND_TO_SECTION,
        serde_json::to_value(AppendToSectionArgs {
            path: "refs.md".into(),
            heading: "## Cross-refs".into(),
            text: "- baz".into(),
            expected_version: None,
            editor: None,
        })
        .unwrap(),
    );
    assert!(matches!(resp, Response::Ok { .. }), "append: {resp:?}");
    let content = std::fs::read_to_string(fx.garden.join("refs.md")).unwrap();
    assert_eq!(content, "# refs\n\n## Cross-refs\n\n- foo\n- bar\n- baz\n");
    assert_eq!(fx.tip_intent().0, "section_appended");
}

#[test]
fn add_section_appends_new_section() {
    let fx = Fixture::start();
    write_doc(&fx, "x.md", "# Doc\n\n## Alpha\n\na\n");
    let resp = fx.call(
        op::ADD_SECTION,
        serde_json::to_value(AddSectionArgs {
            path: "x.md".into(),
            heading: "Gamma".into(),
            body: "g body".into(),
        })
        .unwrap(),
    );
    assert!(matches!(resp, Response::Ok { .. }), "add: {resp:?}");
    let content = std::fs::read_to_string(fx.garden.join("x.md")).unwrap();
    assert_eq!(content, "# Doc\n\n## Alpha\n\na\n\n## Gamma\n\ng body\n");
    assert_eq!(fx.tip_intent().0, "section_added");
}

#[test]
fn edit_section_rejects_missing_and_ambiguous() {
    let fx = Fixture::start();
    write_doc(&fx, "x.md", "## A\n\nx\n\n## A\n\ny\n");
    assert_eq!(
        err_kind(fx.call(
            op::EDIT_SECTION,
            serde_json::json!({ "path": "x.md", "heading": "Nope", "body": "z" }),
        )),
        ErrorKind::NotFound
    );
    assert_eq!(
        err_kind(fx.call(
            op::EDIT_SECTION,
            serde_json::json!({ "path": "x.md", "heading": "A", "body": "z" }),
        )),
        ErrorKind::BadArgs
    );
}

#[test]
fn add_section_rejects_existing_heading() {
    let fx = Fixture::start();
    write_doc(&fx, "x.md", "## Alpha\n\na\n");
    let resp = fx.call(
        op::ADD_SECTION,
        serde_json::json!({ "path": "x.md", "heading": "Alpha", "body": "b" }),
    );
    assert_eq!(err_kind(resp), ErrorKind::PathAlreadyExists);
}

#[test]
fn section_op_refuses_inline_vault_region() {
    let fx = Fixture::start();
    // A doc carrying a real inline region: editing any of its sections
    // would risk clobbering ciphertext, so the daemon refuses outright.
    write_doc(
        &fx,
        "x.md",
        "# Doc\n\n## Secrets\n\nkey: <vault id=\"api\">SECRET</vault>\n",
    );
    let resp = fx.call(
        op::EDIT_SECTION,
        serde_json::json!({ "path": "x.md", "heading": "Secrets", "body": "z" }),
    );
    assert_eq!(err_kind(resp), ErrorKind::VaultProtected);
    // The file is untouched (no clobber, no commit of a redacted body).
    let content = std::fs::read_to_string(fx.garden.join("x.md")).unwrap();
    assert!(content.contains("<vault id=\"api\">SECRET</vault>"));
}

#[test]
fn set_reviewed_bumps_date() {
    let fx = Fixture::start();
    write_doc(
        &fx,
        "n.md",
        "# Note\n\n> Last reviewed: 2020-01-01\n\nbody\n",
    );
    let resp = fx.call(
        op::SET_REVIEWED,
        serde_json::to_value(SetReviewedArgs {
            path: "n.md".into(),
        })
        .unwrap(),
    );
    assert!(
        matches!(resp, Response::Ok { .. }),
        "set_reviewed: {resp:?}"
    );
    let content = std::fs::read_to_string(fx.garden.join("n.md")).unwrap();
    assert_eq!(
        content,
        format!(
            "# Note\n\n> Last reviewed: {}\n\nbody\n",
            conventions::today_hyphen()
        )
    );
    assert_eq!(fx.tip_intent().0, "reviewed_stamped");
}

/// Task 028 — a same-day re-stamp rewrites the file with the bytes it already
/// had. The verb still succeeds (it is idempotent by design), but the commit
/// path must recognise the unchanged tree and mint nothing: an empty commit
/// here is peer-synced churn for a date that did not move.
#[test]
fn set_reviewed_restamp_same_day_mints_no_commit() {
    let fx = Fixture::start();
    let today = conventions::today_hyphen();
    write_doc(
        &fx,
        "n.md",
        &format!("# Note\n\n> Last reviewed: {today}\n\nbody\n"),
    );
    // First stamp: the file is new to the tip, so this one really does commit.
    let resp = fx.call(op::SET_REVIEWED, serde_json::json!({ "path": "n.md" }));
    assert!(matches!(resp, Response::Ok { .. }), "first stamp: {resp:?}");
    let tip = fx.tip();
    let count = fx.commit_count();

    // Second stamp, same day, same bytes.
    let resp = fx.call(op::SET_REVIEWED, serde_json::json!({ "path": "n.md" }));
    assert!(matches!(resp, Response::Ok { .. }), "re-stamp: {resp:?}");

    assert_eq!(
        fx.commit_count(),
        count,
        "the re-stamp minted an empty commit"
    );
    assert_eq!(fx.tip(), tip, "the tip must not move on a no-op");
    // The reply still carries a usable hash: the untouched tip.
    let reply = ok_data(fx.call(op::SET_REVIEWED, serde_json::json!({ "path": "n.md" })));
    assert_eq!(reply["hash"].as_str().unwrap(), tip.to_string());
}

#[test]
fn set_reviewed_rejects_missing_line() {
    let fx = Fixture::start();
    write_doc(&fx, "n.md", "# Note\n\nno stamp here\n");
    let resp = fx.call(op::SET_REVIEWED, serde_json::json!({ "path": "n.md" }));
    assert_eq!(err_kind(resp), ErrorKind::NotFound);
}

// ---- auto index tables (Slice 4) --------------------------------------

/// `add_note` into a folder whose parent concept dir has a `CLAUDE.md`
/// injects + grows a daemon-owned index region in that routing doc.
#[test]
fn add_note_builds_index_in_parent_claude_md() {
    let fx = Fixture::start();
    write_doc(
        &fx,
        "services/waydroid/CLAUDE.md",
        "# services/waydroid/\n\nrouting prose\n",
    );

    fx.call(
        op::ADD_NOTE,
        serde_json::to_value(AddNoteArgs {
            dir: "services/waydroid/notes".into(),
            slug: "container-networking".into(),
            title: Some("Container networking".into()),
            body: "uses a bridge".into(),
        })
        .unwrap(),
    );
    fx.call(
        op::ADD_NOTE,
        serde_json::json!({
            "dir": "services/waydroid/notes",
            "slug": "gpu-passthrough",
            "title": "GPU passthrough",
            "body": "venus driver",
        }),
    );

    let claude = std::fs::read_to_string(fx.garden.join("services/waydroid/CLAUDE.md")).unwrap();
    // Hand-authored prose preserved.
    assert!(claude.starts_with("# services/waydroid/\n\nrouting prose\n"));
    // Managed region present with both rows, linked relative to the host.
    assert!(claude.contains("<!-- softfig:index notes -->"), "{claude}");
    assert!(claude.contains("<!-- /softfig:index notes -->"), "{claude}");
    assert!(claude.contains("| 001 | [Container networking](notes/001-container-networking.md) |"));
    assert!(claude.contains("| 002 | [GPU passthrough](notes/002-gpu-passthrough.md) |"));

    // The index write rides along inside the `note_added` commit.
    assert_eq!(fx.tip_intent().0, "note_added");
}

/// spec-depth §3: `rules/` is a note-genre accretive folder. `add_note` writes
/// a rule file, the parent `CLAUDE.md` gets its own `rules` index, the stamped
/// file parses with the depth engine's parser (one format, two crates), and a
/// rule over the per-file budget is refused.
#[test]
fn add_note_writes_a_rule_file_with_its_own_index_and_budget() {
    let fx = Fixture::start();
    write_doc(
        &fx,
        "growlight/CLAUDE.md",
        "# growlight/\n\nrouting prose\n",
    );

    let resp = fx.call(
        op::ADD_NOTE,
        serde_json::json!({
            "dir": "growlight/rules",
            "slug": "never-hand-edit-the-queue",
            "title": "Never hand-edit queue.toml",
            "body": "> Verbs: queue_update_entry, `queue_add_entry`\n\nWhy: notes/007.",
        }),
    );
    let reply: AddNoteReply = serde_json::from_value(ok_data(resp)).unwrap();
    assert_eq!(
        reply.path,
        "growlight/rules/001-never-hand-edit-the-queue.md"
    );
    assert_eq!(fx.tip_intent().0, "note_added");

    let content = std::fs::read_to_string(fx.garden.join(&reply.path)).unwrap();
    let rule = softfig_ipc::depth::parse_rule("001-never-hand-edit-the-queue.md", &content)
        .expect("a stamped rule file parses as a rule");
    assert_eq!(rule.title, "Never hand-edit queue.toml");
    assert_eq!(rule.verbs, vec!["queue_update_entry", "queue_add_entry"]);
    assert_eq!(rule.body, "Why: notes/007.");

    let claude = std::fs::read_to_string(fx.garden.join("growlight/CLAUDE.md")).unwrap();
    assert!(claude.contains("<!-- softfig:index rules -->"), "{claude}");
    assert!(
        claude.contains(
            "| 001 | [Never hand-edit queue.toml](rules/001-never-hand-edit-the-queue.md) |"
        ),
        "{claude}"
    );

    let resp = fx.call(
        op::ADD_NOTE,
        serde_json::json!({
            "dir": "growlight/rules",
            "slug": "too-long",
            "title": "Too long",
            "body": "x".repeat(1100),
        }),
    );
    assert_eq!(err_kind(resp), ErrorKind::BadArgs);
    assert!(!fx.garden.join("growlight/rules/002-too-long.md").exists());
}

/// `revise_note` re-stamps the reviewed date, so the index's Reviewed
/// column must follow.
#[test]
fn revise_note_updates_index_reviewed_column() {
    let fx = Fixture::start();
    write_doc(&fx, "input/CLAUDE.md", "# input/\n");
    fx.call(
        op::ADD_NOTE,
        serde_json::json!({ "dir": "input/notes", "slug": "tilt", "title": "Stylus tilt", "body": "old" }),
    );
    // Backdate the note's reviewed line, then revise it.
    let note = fx.garden.join("input/notes/001-tilt.md");
    let stale = std::fs::read_to_string(&note)
        .unwrap()
        .replace(&conventions::today_hyphen(), "2020-01-01");
    std::fs::write(&note, stale).unwrap();

    fx.call(
        op::REVISE_NOTE,
        serde_json::json!({ "dir": "input/notes", "id": 1, "body": "new" }),
    );
    let claude = std::fs::read_to_string(fx.garden.join("input/CLAUDE.md")).unwrap();
    assert!(
        claude.contains(&format!(
            "| 001 | [Stylus tilt](notes/001-tilt.md) | {} |",
            conventions::today_hyphen()
        )),
        "{claude}"
    );
}

/// Task 060: `set_reviewed` bumps the note's `> Last reviewed:` header, and
/// the index's `Reviewed` cell is *derived* from that header — so the cell must
/// follow in the same commit, with no second call. The observed bug: only
/// `add_note` stamped the cell, so `storage/CLAUDE.md` claimed 2026-09-06 while
/// the note itself said 2026-09-25, and calling `set_reviewed` left the gap.
#[test]
fn set_reviewed_updates_index_reviewed_column() {
    let fx = Fixture::start();
    write_doc(&fx, "input/CLAUDE.md", "# input/\n");
    fx.call(
        op::ADD_NOTE,
        serde_json::json!({ "dir": "input/notes", "slug": "tilt", "title": "Stylus tilt", "body": "b" }),
    );
    // Backdate note header *and* index cell — the state an ordinary revision
    // weeks ago leaves behind, so neither side is already correct by accident.
    let today = conventions::today_hyphen();
    for rel in ["input/notes/001-tilt.md", "input/CLAUDE.md"] {
        let p = fx.garden.join(rel);
        let stale = std::fs::read_to_string(&p)
            .unwrap()
            .replace(&today, "2020-01-01");
        std::fs::write(&p, stale).unwrap();
    }

    let resp = fx.call(
        op::SET_REVIEWED,
        serde_json::json!({ "path": "input/notes/001-tilt.md" }),
    );
    assert!(
        matches!(resp, Response::Ok { .. }),
        "set_reviewed: {resp:?}"
    );

    let note = std::fs::read_to_string(fx.garden.join("input/notes/001-tilt.md")).unwrap();
    assert!(note.contains(&format!("Last reviewed: {today}")), "{note}");
    let claude = std::fs::read_to_string(fx.garden.join("input/CLAUDE.md")).unwrap();
    assert!(
        claude.contains(&format!(
            "| 001 | [Stylus tilt](notes/001-tilt.md) | {today} |"
        )),
        "index cell must equal the note's header: {claude}"
    );
    assert!(
        !claude.contains("2020-01-01"),
        "stale cell survived: {claude}"
    );
}

/// Task 060 + review 031 D1: the `Reviewed` cell is derived. A hand edit of
/// it through `patch_file` used to be silently re-derived while the verb
/// reported Ok; it is refused now. The break-glass `replace_file` still lands,
/// re-derives the cell, and says so — its reply's version hashes the bytes on
/// disk, and `rederived` names the region. The `ir-face-root-cause` loop
/// hand-patched two of these cells (`hardware/` and `storage/`).
#[test]
fn hand_patched_index_cell_is_refused_or_re_derived() {
    let fx = Fixture::start();
    write_doc(&fx, "storage/CLAUDE.md", "# storage/\n");
    fx.call(
        op::ADD_NOTE,
        serde_json::json!({ "dir": "storage/notes", "slug": "zram", "title": "zram", "body": "b" }),
    );
    let today = conventions::today_hyphen();
    let row = |date: &str| format!("| 001 | [zram](notes/001-zram.md) | {date} |");

    let resp = fx.call(
        op::PATCH_FILE,
        serde_json::json!({
            "path": "storage/CLAUDE.md",
            "old": row(&today),
            "new": row("2026-09-06"),
        }),
    );
    assert_eq!(
        err_kind(resp),
        ErrorKind::BadArgs,
        "a managed cell is not patchable"
    );

    let host = std::fs::read_to_string(fx.garden.join("storage/CLAUDE.md")).unwrap();
    let resp = fx.call(
        op::REPLACE_FILE,
        serde_json::json!({ "path": "storage/CLAUDE.md", "content": host.replace(&today, "2026-09-06") }),
    );
    let reply = ok_data(resp);
    let claude = std::fs::read_to_string(fx.garden.join("storage/CLAUDE.md")).unwrap();
    assert!(
        claude.contains(&row(&today)),
        "cell re-derived from the note: {claude}"
    );
    assert!(
        !claude.contains("2026-09-06"),
        "hand-set cell persisted: {claude}"
    );
    assert_eq!(
        reply["version"].as_str().unwrap(),
        softfig_store::Hash::of(claude.as_bytes()).to_hex(),
        "replace_file's version must name the bytes on disk"
    );
    assert_eq!(reply["rederived"], serde_json::json!(["index notes"]));
}

/// Review 031 D1's deferred check: a chained `patch_file` → `patch_file` on a
/// host doc whose index cell had drifted. The first patch's upkeep re-derives
/// the cell, so the bytes on disk are not the patch's output — the reply's
/// version must still name them, or the chained call gets a spurious
/// `Conflict`.
#[test]
fn chained_patch_on_a_drifted_host_does_not_conflict() {
    let fx = Fixture::start();
    write_doc(&fx, "hardware/CLAUDE.md", "# hardware/\n\nlead prose\n");
    fx.call(
        op::ADD_NOTE,
        serde_json::json!({ "dir": "hardware/notes", "slug": "ipu3", "title": "IPU3", "body": "b" }),
    );
    // Drift the cell behind the daemon's back (a pre-060 garden, a FUSE hand edit).
    let host_abs = fx.garden.join("hardware/CLAUDE.md");
    let today = conventions::today_hyphen();
    let drifted = std::fs::read_to_string(&host_abs)
        .unwrap()
        .replace(&today, "2026-09-06");
    std::fs::write(&host_abs, drifted).unwrap();

    let first = ok_data(fx.call(
        op::PATCH_FILE,
        serde_json::json!({ "path": "hardware/CLAUDE.md", "old": "lead prose", "new": "lead" }),
    ));
    let on_disk = std::fs::read_to_string(&host_abs).unwrap();
    assert!(
        !on_disk.contains("2026-09-06"),
        "the upkeep re-derived the cell: {on_disk}"
    );
    assert_eq!(
        first["version"].as_str().unwrap(),
        softfig_store::Hash::of(on_disk.as_bytes()).to_hex()
    );
    assert_eq!(first["rederived"], serde_json::json!(["index notes"]));

    let second = fx.call(
        op::PATCH_FILE,
        serde_json::json!({
            "path": "hardware/CLAUDE.md",
            "old": "lead",
            "new": "lead, chained",
            "expected_version": first["version"],
        }),
    );
    assert!(
        matches!(second, Response::Ok { .. }),
        "chained patch: {second:?}"
    );
}

/// Review 031 D2: an `index <folder>` tag is file *content*, so a tag naming
/// `../../<elsewhere>/notes` must not steer the derivation outside the garden
/// — neither reading notes there nor rewriting the `CLAUDE.md` beside them.
#[test]
fn index_region_tag_cannot_reach_outside_the_garden() {
    let fx = Fixture::start();
    let outside = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(outside.path().join("notes")).unwrap();
    std::fs::write(
        outside.path().join("notes/001-secret.md"),
        "# OUTSIDE-SECRET\n\n> Last reviewed: 2026-01-01\n\nx\n",
    )
    .unwrap();
    let outside_claude = outside.path().join("CLAUDE.md");
    std::fs::write(&outside_claude, "# outside\n").unwrap();

    // garden/h/../../<outside>/notes == <outside>/notes (sibling temp dirs).
    let name = outside.path().file_name().unwrap().to_str().unwrap();
    let tag = format!("index ../../{name}/notes");
    let host = format!("# h/\n\n<!-- softfig:{tag} -->\n\nstale\n\n<!-- /softfig:{tag} -->\n");
    write_doc(&fx, "h/CLAUDE.md", "# h/\n");
    ok_data(fx.call(
        op::REPLACE_FILE,
        serde_json::json!({ "path": "h/CLAUDE.md", "content": host }),
    ));

    assert_eq!(
        std::fs::read_to_string(&outside_claude).unwrap(),
        "# outside\n",
        "a CLAUDE.md outside the garden was rewritten"
    );
    let written = std::fs::read_to_string(fx.garden.join("h/CLAUDE.md")).unwrap();
    assert!(
        !written.contains("OUTSIDE-SECRET"),
        "outside note read into the index: {written}"
    );
}

/// Review 031 posture 3: the host `CLAUDE.md` is usually unsealed, so a
/// sealed note's title must not be copied into its index row.
#[test]
fn sealed_note_title_stays_out_of_the_index() {
    let fx = Fixture::start();
    write_doc(&fx, "personal/CLAUDE.md", "# personal/\n");
    ok_data(fx.call(
        op::VAULT_SEAL,
        serde_json::json!({ "pattern": "personal/notes/**" }),
    ));
    ok_data(fx.call(
        op::ADD_NOTE,
        serde_json::json!({
            "dir": "personal/notes", "slug": "salary", "title": "Salary at ACME-CONFIDENTIAL", "body": "b"
        }),
    ));
    let host = std::fs::read_to_string(fx.garden.join("personal/CLAUDE.md")).unwrap();
    assert!(
        !host.contains("ACME-CONFIDENTIAL"),
        "sealed title leaked: {host}"
    );
    assert!(
        host.contains("| 001 | [(sealed)](notes/001-salary.md) |  |"),
        "{host}"
    );
}

/// Review 031 gap 3: an edit elsewhere in a host doc must not drop the index
/// region of a folder that is present but empty — dropping a region is the
/// folder lifecycle's job (`archive` of its last note), not a section edit's.
#[test]
fn unrelated_host_edit_keeps_an_empty_folder_region() {
    let fx = Fixture::start();
    let region = "<!-- softfig:index notes -->\n\n| # | Note | Reviewed |\n|---|------|----------|\n\n<!-- /softfig:index notes -->";
    write_doc(
        &fx,
        "audio/CLAUDE.md",
        &format!("# audio/\n\n## Routing\n\nold\n\n{region}\n"),
    );
    std::fs::create_dir_all(fx.garden.join("audio/notes")).unwrap();
    ok_data(fx.call(
        op::ADD_SECTION,
        serde_json::json!({ "path": "audio/CLAUDE.md", "heading": "Later", "body": "new" }),
    ));
    let host = std::fs::read_to_string(fx.garden.join("audio/CLAUDE.md")).unwrap();
    assert!(
        host.contains("<!-- softfig:index notes -->"),
        "region dropped: {host}"
    );
}

/// `revise_note` swaps a note's body wholesale. A caller only ever reads
/// inline `<vault>` regions as `[encrypted]`, so on a note carrying one the
/// swap could only destroy the secret — refused like the section verbs.
#[test]
fn revise_note_refuses_a_note_with_inline_vault_regions() {
    let fx = Fixture::start();
    write_doc(&fx, "users/CLAUDE.md", "# users/\n");
    write_doc(
        &fx,
        "users/notes/001-keys.md",
        "# Keys\n\n> Last reviewed: 2026-01-01\n\n<vault id=\"k\">s3cret</vault>\n",
    );
    let resp = fx.call(
        op::REVISE_NOTE,
        serde_json::json!({ "dir": "users/notes", "id": 1, "body": "<vault id=\"k\">[encrypted]</vault>" }),
    );
    assert_eq!(err_kind(resp), ErrorKind::VaultProtected);
}

/// Task 060's backfill: `migrate_reindex` finds an index cell that drifted by a
/// path no verb sees (here a direct disk edit — a pre-060 daemon's revision, or
/// a hand edit through the mount), reports it without writing on a dry run,
/// re-derives it on `apply` in one `index_reindexed` commit, and reports nothing
/// on a second run. Asserted on the rendered host file, against the note's own
/// header.
#[test]
fn migrate_reindex_backfills_drift_and_reruns_clean() {
    let fx = Fixture::start();
    write_doc(&fx, "storage/CLAUDE.md", "# storage/\n");
    for (slug, title) in [("debloat", "Debloat"), ("zram", "zram")] {
        fx.call(
            op::ADD_NOTE,
            serde_json::json!({ "dir": "storage/notes", "slug": slug, "title": title, "body": "b" }),
        );
    }
    // The observed shape: the note was revised to 2026-09-25, the index still
    // claims 2026-09-06. Note 002 stays in step, so only one row may move.
    let today = conventions::today_hyphen();
    let row1 = |date: &str| format!("| 001 | [Debloat](notes/001-debloat.md) | {date} |");
    for (rel, date) in [
        ("storage/notes/001-debloat.md", "2026-09-25"),
        ("storage/CLAUDE.md", "2026-09-06"),
    ] {
        let p = fx.garden.join(rel);
        let text = std::fs::read_to_string(&p).unwrap();
        let text = if rel.ends_with("CLAUDE.md") {
            text.replace(&row1(&today), &row1(date))
        } else {
            text.replace(&today, date)
        };
        std::fs::write(&p, text).unwrap();
    }
    // A hand-written region with no backing folder is reported, never touched.
    write_doc(
        &fx,
        "audio/CLAUDE.md",
        "# audio/\n\n<!-- softfig:index notes -->\n\n| 001 | [x](notes/001-x.md) | 2026-01-01 |\n\n\
         <!-- /softfig:index notes -->\n",
    );
    let audio_before = std::fs::read_to_string(fx.garden.join("audio/CLAUDE.md")).unwrap();
    let host = || std::fs::read_to_string(fx.garden.join("storage/CLAUDE.md")).unwrap();

    // Dry run: the drift is reported row by row; nothing is written.
    let resp = fx.call(op::MIGRATE_REINDEX, serde_json::json!({ "apply": false }));
    let reply: MigrateReindexReply = serde_json::from_value(ok_data(resp)).unwrap();
    assert!(!reply.applied && reply.hash.is_none());
    assert_eq!(reply.regions.len(), 1, "{:?}", reply.regions);
    let r = &reply.regions[0];
    assert_eq!(
        (r.host.as_str(), r.region.as_str()),
        ("storage/CLAUDE.md", "index notes")
    );
    assert_eq!(r.removed, vec![row1("2026-09-06")]);
    assert_eq!(r.added, vec![row1("2026-09-25")]);
    assert_eq!(reply.skipped.len(), 1, "{:?}", reply.skipped);
    assert_eq!(reply.skipped[0].host, "audio/CLAUDE.md");
    assert!(
        host().contains(&row1("2026-09-06")),
        "dry run wrote: {}",
        host()
    );

    // Apply: the cell now equals the note's header, in one commit.
    let resp = fx.call(op::MIGRATE_REINDEX, serde_json::json!({ "apply": true }));
    let reply: MigrateReindexReply = serde_json::from_value(ok_data(resp)).unwrap();
    assert!(reply.applied && reply.hash.is_some());
    let note = std::fs::read_to_string(fx.garden.join("storage/notes/001-debloat.md")).unwrap();
    assert!(note.contains("> Last reviewed: 2026-09-25"), "{note}");
    assert!(
        host().contains(&row1("2026-09-25")),
        "cell not re-derived: {}",
        host()
    );
    assert!(host().contains(&format!("| 002 | [zram](notes/002-zram.md) | {today} |")));
    let (intent, payload) = fx.tip_intent();
    assert_eq!(intent, "index_reindexed");
    assert_eq!(payload["hosts"], serde_json::json!(["storage/CLAUDE.md"]));
    assert_eq!(
        std::fs::read_to_string(fx.garden.join("audio/CLAUDE.md")).unwrap(),
        audio_before
    );

    // Re-runnable: a second pass finds nothing and commits nothing.
    let tip = fx.tip();
    let resp = fx.call(op::MIGRATE_REINDEX, serde_json::json!({ "apply": true }));
    let reply: MigrateReindexReply = serde_json::from_value(ok_data(resp)).unwrap();
    assert!(
        reply.regions.is_empty(),
        "second run drifted: {:?}",
        reply.regions
    );
    assert!(reply.hash.is_none());
    assert_eq!(fx.tip(), tip, "a clean re-run must not commit");
}

/// Archiving the only note empties the folder, so its index region is
/// dropped from the routing doc; a re-added note recreates it.
#[test]
fn archive_last_note_removes_index_region() {
    let fx = Fixture::start();
    write_doc(&fx, "audio/CLAUDE.md", "# audio/\n\nhow audio fits.\n");
    fx.call(
        op::ADD_NOTE,
        serde_json::json!({ "dir": "audio/notes", "slug": "pw", "title": "Pipewire", "body": "x" }),
    );
    assert!(
        std::fs::read_to_string(fx.garden.join("audio/CLAUDE.md"))
            .unwrap()
            .contains("<!-- softfig:index notes -->")
    );

    let resp = fx.call(
        op::ARCHIVE,
        serde_json::json!({ "src": "audio/notes/001-pw.md" }),
    );
    assert!(matches!(resp, Response::Ok { .. }), "archive: {resp:?}");
    let claude = std::fs::read_to_string(fx.garden.join("audio/CLAUDE.md")).unwrap();
    assert!(
        !claude.contains("softfig:index notes"),
        "region should be gone: {claude}"
    );
    // Hand-authored prose survives the removal.
    assert!(claude.contains("how audio fits."));
}

/// No host `CLAUDE.md` → index maintenance is silently skipped (the note
/// still lands). Guards the best-effort contract.
#[test]
fn add_note_without_host_claude_md_still_succeeds() {
    let fx = Fixture::start();
    make_concept_dir(&fx, "storage");
    let resp = fx.call(
        op::ADD_NOTE,
        serde_json::json!({ "dir": "storage/notes", "slug": "luks", "body": "b" }),
    );
    let reply: AddNoteReply = serde_json::from_value(ok_data(resp)).unwrap();
    assert_eq!(reply.path, "storage/notes/001-luks.md");
    assert!(!fx.garden.join("storage/CLAUDE.md").exists());
}

// ---- auto backlinks (Slice 5) -----------------------------------------

/// A `[[NNN-slug]]` sibling ref in one note grows a backlinks region in the
/// referenced note (listing the referrer's garden-relative path).
#[test]
fn add_note_sibling_ref_creates_backlink() {
    let fx = Fixture::start();
    write_doc(&fx, "services/waydroid/CLAUDE.md", "# services/waydroid/\n");
    fx.call(
        op::ADD_NOTE,
        serde_json::json!({ "dir": "services/waydroid/notes", "slug": "base", "title": "Base", "body": "the base" }),
    );
    fx.call(
        op::ADD_NOTE,
        serde_json::json!({ "dir": "services/waydroid/notes", "slug": "uses", "title": "Uses", "body": "builds on [[001-base]]." }),
    );

    let base =
        std::fs::read_to_string(fx.garden.join("services/waydroid/notes/001-base.md")).unwrap();
    assert!(base.contains("<!-- softfig:backlinks -->"), "{base}");
    assert!(
        base.contains("- `services/waydroid/notes/002-uses.md`"),
        "{base}"
    );
    // The referencing note keeps its `[[…]]` body verbatim.
    let uses =
        std::fs::read_to_string(fx.garden.join("services/waydroid/notes/002-uses.md")).unwrap();
    assert!(uses.contains("builds on [[001-base]]."));
}

/// A `[[path]]` ref authored in a non-accretive doc resolves once the target
/// is created — the previously-dangling edge lights up on `add_note`.
#[test]
fn path_ref_backlink_appears_when_target_added() {
    let fx = Fixture::start();
    write_doc(
        &fx,
        "storage/CLAUDE.md",
        "# storage/\n\nsee [[storage/notes/001-luks.md]] for the setup.\n",
    );
    fx.call(
        op::ADD_NOTE,
        serde_json::json!({ "dir": "storage/notes", "slug": "luks", "title": "LUKS", "body": "disk crypto" }),
    );
    let note = std::fs::read_to_string(fx.garden.join("storage/notes/001-luks.md")).unwrap();
    assert!(note.contains("- `storage/CLAUDE.md`"), "{note}");
}

/// Revising a note to drop its only `[[…]]` ref removes the now-stale
/// backlinks region from the former target.
#[test]
fn revise_note_dropping_ref_removes_backlink() {
    let fx = Fixture::start();
    write_doc(&fx, "input/CLAUDE.md", "# input/\n");
    fx.call(
        op::ADD_NOTE,
        serde_json::json!({ "dir": "input/notes", "slug": "base", "title": "Base", "body": "b" }),
    );
    fx.call(
        op::ADD_NOTE,
        serde_json::json!({ "dir": "input/notes", "slug": "uses", "title": "Uses", "body": "see [[001-base]]" }),
    );
    assert!(
        std::fs::read_to_string(fx.garden.join("input/notes/001-base.md"))
            .unwrap()
            .contains("softfig:backlinks")
    );

    fx.call(
        op::REVISE_NOTE,
        serde_json::json!({ "dir": "input/notes", "id": 2, "body": "no more refs" }),
    );
    let base = std::fs::read_to_string(fx.garden.join("input/notes/001-base.md")).unwrap();
    assert!(
        !base.contains("softfig:backlinks"),
        "stale region remained: {base}"
    );
}

/// Archiving a referenced note repoints inbound `[[…]]` refs at the archived
/// location so they don't dangle.
#[test]
fn archive_repoints_inbound_refs() {
    let fx = Fixture::start();
    write_doc(&fx, "audio/CLAUDE.md", "# audio/\n");
    fx.call(
        op::ADD_NOTE,
        serde_json::json!({ "dir": "audio/notes", "slug": "base", "title": "Base", "body": "b" }),
    );
    fx.call(
        op::ADD_NOTE,
        serde_json::json!({ "dir": "audio/notes", "slug": "uses", "title": "Uses", "body": "see [[001-base]]" }),
    );

    let resp = fx.call(
        op::ARCHIVE,
        serde_json::json!({ "src": "audio/notes/001-base.md", "archive_name": "base" }),
    );
    assert!(matches!(resp, Response::Ok { .. }), "archive: {resp:?}");

    let uses = std::fs::read_to_string(fx.garden.join("audio/notes/002-uses.md")).unwrap();
    assert!(
        uses.contains("[[journal/archive/base/001-base.md]]"),
        "ref not repointed: {uses}"
    );
    assert!(!uses.contains("[[001-base]]"), "old ref remained: {uses}");
}

// ---- migrate_split (one-time monolith → numbered notes) ---------------

#[test]
fn migrate_split_dry_run_then_apply_then_idempotent() {
    let fx = Fixture::start();
    // A concept dir with a legacy monolith carrying two `## ` sections plus
    // a preamble (title + reviewed stamp + intro) that the split drops.
    write_doc(&fx, "services/waydroid/CLAUDE.md", "# services/waydroid\n");
    write_doc(
        &fx,
        "services/waydroid/notes.md",
        "# notes\n\n> Last reviewed: 2026-05-01\n\nintro prose\n\n\
         ## container networking\n\nWaydroid uses an internal bridge.\n\n\
         ## GPU passthrough\n\nNeeds the venus driver.\n",
    );

    // Dry run: discovers the monolith, plans 2 notes, writes/commits nothing.
    let resp = fx.call(op::MIGRATE_SPLIT, serde_json::json!({ "apply": false }));
    let reply: MigrateSplitReply = serde_json::from_value(ok_data(resp)).unwrap();
    assert!(!reply.applied);
    assert_eq!(reply.splits.len(), 1);
    let s = &reply.splits[0];
    assert_eq!(s.from, "services/waydroid/notes.md");
    assert_eq!(s.folder, "services/waydroid/notes");
    assert_eq!(s.notes, 2);
    assert!(s.hash.is_none() && s.archived_to.is_none());
    assert!(reply.skipped.is_empty());
    // Nothing materialized by a dry run.
    assert!(!fx.garden.join("services/waydroid/notes").exists());
    assert!(fx.garden.join("services/waydroid/notes.md").exists());

    // Apply: materialize the folder, archive the monolith, commit.
    let resp = fx.call(op::MIGRATE_SPLIT, serde_json::json!({ "apply": true }));
    let reply: MigrateSplitReply = serde_json::from_value(ok_data(resp)).unwrap();
    assert!(reply.applied);
    assert_eq!(reply.splits.len(), 1);
    let s = &reply.splits[0];
    assert_eq!(s.notes, 2);
    assert_eq!(
        s.archived_to.as_deref(),
        Some("journal/archive/services-waydroid-notes/notes.md")
    );
    assert!(s.hash.is_some());

    // Numbered notes + seq materialized; the monolith left its old path.
    let n1 = std::fs::read_to_string(
        fx.garden
            .join("services/waydroid/notes/001-container-networking.md"),
    )
    .unwrap();
    assert!(n1.starts_with("# container networking\n"), "header: {n1:?}");
    assert!(n1.contains(&format!("> Last reviewed: {}", conventions::today_hyphen())));
    assert!(n1.contains("internal bridge"));
    let n2 = std::fs::read_to_string(
        fx.garden
            .join("services/waydroid/notes/002-gpu-passthrough.md"),
    )
    .unwrap();
    assert!(n2.contains("venus driver"));
    let seq = std::fs::read_to_string(fx.garden.join("services/waydroid/notes/.seq")).unwrap();
    assert_eq!(seq.trim(), "2");
    assert!(!fx.garden.join("services/waydroid/notes.md").exists());
    assert!(
        fx.garden
            .join("journal/archive/services-waydroid-notes/notes.md")
            .exists()
    );

    // The commit is a monolith_split with the right payload.
    let (intent, payload) = fx.tip_intent();
    assert_eq!(intent, "monolith_split");
    assert_eq!(payload["from"], "services/waydroid/notes.md");
    assert_eq!(payload["folder"], "services/waydroid/notes");
    assert_eq!(payload["notes"], 2);

    // Idempotent: the monolith is archived out of the tree, so a re-run finds
    // nothing to split and makes no further changes.
    let resp = fx.call(op::MIGRATE_SPLIT, serde_json::json!({ "apply": true }));
    let reply: MigrateSplitReply = serde_json::from_value(ok_data(resp)).unwrap();
    assert!(reply.splits.is_empty(), "re-run split: {:?}", reply.splits);
    assert!(
        reply.skipped.is_empty(),
        "re-run skipped: {:?}",
        reply.skipped
    );
}

/// A monolith whose accretive folder already exists (a partial/prior
/// migration) is reported as skipped, never clobbered.
#[test]
fn migrate_split_skips_when_folder_exists() {
    let fx = Fixture::start();
    write_doc(&fx, "audio/CLAUDE.md", "# audio\n");
    write_doc(&fx, "audio/troubleshooting.md", "## x\n\nbody\n");
    write_doc(&fx, "audio/troubleshooting/.seq", "0\n");

    let resp = fx.call(op::MIGRATE_SPLIT, serde_json::json!({ "apply": true }));
    let reply: MigrateSplitReply = serde_json::from_value(ok_data(resp)).unwrap();
    assert!(reply.splits.is_empty());
    assert_eq!(reply.skipped.len(), 1);
    assert_eq!(reply.skipped[0].path, "audio/troubleshooting.md");
    assert!(reply.skipped[0].reason.contains("already exists"));
    assert!(fx.garden.join("audio/troubleshooting.md").exists());
}

// ---- migrate_config (one-time keeper.toml → config/keeper.toml) --------

#[test]
fn migrate_config_dry_run_then_apply_then_idempotent() {
    use softfig_keeperd::keeper_toml::GardenConfig;
    let fx = Fixture::start();

    // Dry run: reports the path it would write; writes/commits nothing. This
    // garden never paired, so only keeper.toml is in play (no peers.toml).
    let resp = fx.call(op::MIGRATE_CONFIG, serde_json::json!({ "apply": false }));
    let reply: MigrateConfigReply = serde_json::from_value(ok_data(resp)).unwrap();
    assert!(!reply.applied);
    assert_eq!(reply.migrated, vec!["config/keeper.toml".to_string()]);
    assert!(reply.skipped.is_empty());
    assert!(reply.hash.is_none());
    assert!(!fx.garden.join("config/keeper.toml").exists());

    // Apply: write + commit config/keeper.toml.
    let resp = fx.call(op::MIGRATE_CONFIG, serde_json::json!({ "apply": true }));
    let reply: MigrateConfigReply = serde_json::from_value(ok_data(resp)).unwrap();
    assert!(reply.applied);
    assert_eq!(reply.migrated, vec!["config/keeper.toml".to_string()]);
    assert!(reply.hash.is_some());

    // The committed file parses and — from a born-minimal pointer — equals the
    // default policy.
    let gc = GardenConfig::load(&fx.garden).unwrap().unwrap();
    assert_eq!(gc, GardenConfig::default());

    // The commit is a `config_migrated` naming the migrated paths.
    let (intent, payload) = fx.tip_intent();
    assert_eq!(intent, "config_migrated");
    assert_eq!(payload["paths"][0], "config/keeper.toml");

    // Idempotent: a re-run finds keeper.toml present (skipped) and, with no
    // legacy ring, nothing else to do — no write, no commit.
    let resp = fx.call(op::MIGRATE_CONFIG, serde_json::json!({ "apply": true }));
    let reply: MigrateConfigReply = serde_json::from_value(ok_data(resp)).unwrap();
    assert!(!reply.applied);
    assert!(reply.migrated.is_empty());
    assert_eq!(reply.skipped, vec!["config/keeper.toml".to_string()]);
    assert!(reply.hash.is_none());
}
