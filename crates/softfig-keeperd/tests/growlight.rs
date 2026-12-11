//! growlight Phase 1 integration: the four work-loop pillar verbs end to
//! end (`log_baton`, `add_backlog_item`, `add_slice`, `set_item_status`),
//! happy paths + the key invariants — per-folder numbering, the authoritative
//! queue table (status + order in one managed region), the single-active
//! rule, and idempotent re-sets.
//!
//! Same harness as `m3a_actions` (M1c-compat garden, no FUSE, watcher off);
//! each action registers its own paths in the suppression map.

use std::path::{Path, PathBuf};

use softfig_ipc::verbs::{
    AddBacklogItemReply, AddQueueReply, AddSliceReply, FileReportReply, GrowlightInitReply,
    GrowlightSetResourcesReply, ListReportsReply, LogBatonReply, PostMessageReply, ReadInboxReply,
    ReorderBacklogItemReply, SetItemStatusReply, StatusReply, TailBusReply, op,
};
use softfig_ipc::{ErrorKind, Request, Response};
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
        let tmp = tempfile::tempdir().unwrap();
        let garden = tmp.path().to_path_buf();
        init_garden(&garden);
        let socket = garden.join("sock");
        let config = KeeperConfig::new(&garden)
            .without_watcher()
            .without_net()
            .with_socket(&socket);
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

    /// Cycle the daemon on the SAME garden + socket: shut the current one down
    /// and start a fresh `Daemon` over the persisted garden, then re-unlock. The
    /// committed queue table survives (on-disk), but every in-memory `DaemonInner`
    /// field — including the holder-identity store — is reconstructed empty, so
    /// this exercises the cross-`daemon cycle` first-claim-wins path.
    fn restart(&mut self) {
        if let Some(handle) = self.handle.take() {
            handle.shutdown();
            let _ = handle.join();
        }
        let config = KeeperConfig::new(&self.garden)
            .without_watcher()
            .without_net()
            .with_socket(&self.socket);
        let handle = Daemon::new(config).start().unwrap();
        wait_for_socket(&self.socket);
        let resp = send(
            &self.socket,
            &Request::new(op::UNLOCK, serde_json::json!({ "passphrase": PASS_STR })),
        );
        assert!(matches!(resp, Response::Ok { .. }), "re-unlock: {resp:?}");
        self.handle = Some(handle);
    }

    fn call(&self, op_name: &str, args: serde_json::Value) -> Response {
        send(&self.socket, &Request::new(op_name, args))
    }

    fn read(&self, rel: &str) -> String {
        std::fs::read_to_string(self.garden.join(rel)).unwrap()
    }

    fn backlog(&self) -> String {
        self.read("growlight/backlog/CLAUDE.md")
    }

    fn tip_intent(&self) -> (String, serde_json::Value) {
        let repo = Repo::open(&self.garden).unwrap();
        let tip = repo.tip().unwrap().unwrap();
        let row = repo.db().get_commit(&tip).unwrap();
        let payload: serde_json::Value = serde_json::from_str(&row.payload).unwrap();
        (row.intent, payload)
    }

    fn add_milestone(&self, slug: &str, title: &str) -> AddBacklogItemReply {
        let resp = self.call(
            op::ADD_BACKLOG_ITEM,
            serde_json::json!({
                "item_type": "milestone", "slug": slug, "title": title,
                "mission": "why it exists", "finish_criteria": "done when X",
            }),
        );
        serde_json::from_value(ok_data(resp)).unwrap()
    }

    fn add_task(&self, slug: &str, title: &str) -> AddBacklogItemReply {
        let resp = self.call(
            op::ADD_BACKLOG_ITEM,
            serde_json::json!({
                "item_type": "task", "slug": slug, "title": title,
                "mission": "m", "finish_criteria": "f",
            }),
        );
        serde_json::from_value(ok_data(resp)).unwrap()
    }

    fn add_queue(&self, name: &str, repo: &str) -> AddQueueReply {
        let resp = self.call(
            op::ADD_QUEUE,
            serde_json::json!({ "name": name, "repo": repo }),
        );
        serde_json::from_value(ok_data(resp)).unwrap()
    }

    fn add_milestone_in(&self, slug: &str, title: &str, queue: &str) -> AddBacklogItemReply {
        let resp = self.call(
            op::ADD_BACKLOG_ITEM,
            serde_json::json!({
                "item_type": "milestone", "slug": slug, "title": title,
                "mission": "why", "finish_criteria": "done", "queue": queue,
            }),
        );
        serde_json::from_value(ok_data(resp)).unwrap()
    }

    /// The text inside one managed item/registry region of the backlog doc.
    /// `queue`/`queue:<name>`/`queues` don't collide as substrings (the markers
    /// differ after the tag), so a plain split is precise.
    fn region(&self, tag: &str) -> String {
        let backlog = self.backlog();
        let open = format!("<!-- softfig:{tag} -->");
        let close = format!("<!-- /softfig:{tag} -->");
        let after = backlog.split_once(&open).expect("open marker present").1;
        after
            .split_once(&close)
            .expect("close marker present")
            .0
            .to_string()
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

// ---- log_baton --------------------------------------------------------

#[test]
fn log_baton_assigns_001_and_stamps_metadata() {
    let fx = Fixture::start();
    let resp = fx.call(
        op::LOG_BATON,
        serde_json::json!({
            "item": "m5b", "item_type": "milestone", "slice": "m5b-1",
            "iteration": 7, "status": "IN_PROGRESS", "ctx_pct": 41, "session_5h_pct": 63,
            "summary": "shipped the secure pipe; next: SAS ring",
        }),
    );
    let reply: LogBatonReply = serde_json::from_value(ok_data(resp)).unwrap();
    assert_eq!(reply.path, "growlight/baton-log/001-m5b-iter-7.md");

    let content = fx.read(&reply.path);
    assert!(
        content.starts_with("# baton m5b #7\n"),
        "header: {content:?}"
    );
    assert!(content.contains("- slice: `m5b-1`"));
    assert!(content.contains("- status: IN_PROGRESS"));
    assert!(content.contains("- context: 41% · 5h-session: 63%"));
    assert!(content.contains("shipped the secure pipe"));
    assert_eq!(fx.read("growlight/baton-log/.seq"), "1\n");

    let (intent, payload) = fx.tip_intent();
    assert_eq!(intent, "baton_logged");
    assert_eq!(payload["item"], "m5b");
    assert_eq!(payload["number"], 1);
}

#[test]
fn log_baton_increments_and_honors_custom_slug() {
    let fx = Fixture::start();
    fx.call(
        op::LOG_BATON,
        serde_json::json!({ "item": "m5b", "iteration": 1, "summary": "a" }),
    );
    let resp = fx.call(
        op::LOG_BATON,
        serde_json::json!({ "item": "m5b", "iteration": 2, "summary": "b", "slug": "halt" }),
    );
    let reply: LogBatonReply = serde_json::from_value(ok_data(resp)).unwrap();
    assert_eq!(reply.path, "growlight/baton-log/002-halt.md");
}

#[test]
fn log_baton_rejects_empty_summary() {
    let fx = Fixture::start();
    let resp = fx.call(
        op::LOG_BATON,
        serde_json::json!({ "item": "m5b", "iteration": 1, "summary": "   " }),
    );
    assert_eq!(err_kind(resp), ErrorKind::BadArgs);
}

// ---- add_backlog_item -------------------------------------------------

#[test]
fn add_milestone_scaffolds_and_enqueues_queued() {
    let fx = Fixture::start();
    let reply = fx.add_milestone("m5b", "Zero-knowledge backup");
    assert_eq!(reply.id, "m5b");
    assert_eq!(reply.path, "growlight/backlog/milestones/m5b/CLAUDE.md");

    // Mission/finish doc, no status line (status lives in the queue table).
    let doc = fx.read(&reply.path);
    assert!(doc.starts_with("# backlog: Zero-knowledge backup\n"));
    assert!(doc.contains("## Mission\n\nwhy it exists"));
    assert!(doc.contains("## Finish criteria\n\ndone when X"));
    assert!(!doc.contains("status:"));
    // slices/ seeded so the first slice counts from 001.
    assert_eq!(
        fx.read("growlight/backlog/milestones/m5b/slices/.seq"),
        "0\n"
    );

    // Enqueued as `queued` in the authoritative queue table.
    let backlog = fx.backlog();
    assert!(backlog.contains("<!-- softfig:queue -->"));
    assert!(backlog.contains("| 1 | m5b | milestone | Zero-knowledge backup | queued |"));

    let (intent, payload) = fx.tip_intent();
    assert_eq!(intent, "backlog_item_added");
    assert_eq!(payload["id"], "m5b");
}

#[test]
fn add_task_numbers_and_enqueues() {
    let fx = Fixture::start();
    let reply = fx.add_task("sigterm-unmount", "SIGTERM graceful unmount");
    assert_eq!(reply.id, "001");
    assert_eq!(reply.path, "growlight/backlog/tasks/001-sigterm-unmount.md");
    let doc = fx.read(&reply.path);
    assert!(doc.starts_with("# SIGTERM graceful unmount\n"));
    assert!(doc.contains("> Last reviewed:"));

    assert!(
        fx.backlog()
            .contains("| 1 | 001 | task | SIGTERM graceful unmount | queued |")
    );
}

#[test]
fn backlog_orders_items_by_insertion() {
    let fx = Fixture::start();
    fx.add_milestone("m5b", "Backup");
    fx.add_task("unmount", "Unmount");
    fx.add_milestone("m4b", "MiniJinja");
    let backlog = fx.backlog();
    let pos = |needle: &str| backlog.find(needle).unwrap();
    assert!(pos("| 1 | m5b ") < pos("| 2 | 001 ") && pos("| 2 | 001 ") < pos("| 3 | m4b "));
}

#[test]
fn add_backlog_item_rejects_duplicate_milestone() {
    let fx = Fixture::start();
    fx.add_milestone("m5b", "Backup");
    let resp = fx.call(
        op::ADD_BACKLOG_ITEM,
        serde_json::json!({
            "item_type": "milestone", "slug": "m5b", "title": "again",
            "mission": "m", "finish_criteria": "f",
        }),
    );
    assert_eq!(err_kind(resp), ErrorKind::PathAlreadyExists);
}

#[test]
fn add_backlog_item_rejects_bad_type_and_slug() {
    let fx = Fixture::start();
    assert_eq!(
        err_kind(fx.call(
            op::ADD_BACKLOG_ITEM,
            serde_json::json!({ "item_type": "epic", "slug": "x", "title": "t", "mission": "m", "finish_criteria": "f" }),
        )),
        ErrorKind::BadArgs
    );
    assert_eq!(
        err_kind(fx.call(
            op::ADD_BACKLOG_ITEM,
            serde_json::json!({ "item_type": "milestone", "slug": "M5b", "title": "t", "mission": "m", "finish_criteria": "f" }),
        )),
        ErrorKind::InvalidSlug
    );
}

// ---- add_slice --------------------------------------------------------

#[test]
fn add_slice_numbers_and_indexes_under_milestone() {
    let fx = Fixture::start();
    fx.add_milestone("m5b", "Backup");
    let resp = fx.call(
        op::ADD_SLICE,
        serde_json::json!({
            "milestone": "m5b", "slug": "secure-pipe",
            "title": "Secure pipe", "body": "Build the Noise channel.",
        }),
    );
    let reply: AddSliceReply = serde_json::from_value(ok_data(resp)).unwrap();
    assert_eq!(
        reply.path,
        "growlight/backlog/milestones/m5b/slices/001-secure-pipe.md"
    );
    let slice = fx.read(&reply.path);
    assert!(slice.starts_with("# Secure pipe\n"));

    // The milestone's CLAUDE.md grows a derived slices index.
    let milestone = fx.read("growlight/backlog/milestones/m5b/CLAUDE.md");
    assert!(milestone.contains("<!-- softfig:index slices -->"));
    assert!(milestone.contains("[Secure pipe](slices/001-secure-pipe.md)"));

    let (intent, _) = fx.tip_intent();
    assert_eq!(intent, "slice_added");
}

/// Task 060: the slices index's `Reviewed` cell is derived from each slice
/// doc's own `> Last reviewed:` header, so `set_reviewed` on a slice must
/// re-derive the milestone's table in the same commit — the growlight half of
/// the same drift (in the live garden every `fid-gate` / `psy-commerce` slice
/// row sat a day or two behind its own doc).
#[test]
fn set_reviewed_on_a_slice_refreshes_the_milestone_index() {
    let fx = Fixture::start();
    fx.add_milestone("m5b", "Backup");
    fx.call(
        op::ADD_SLICE,
        serde_json::json!({
            "milestone": "m5b", "slug": "secure-pipe",
            "title": "Secure pipe", "body": "Build the Noise channel.",
        }),
    );
    let slice_rel = "growlight/backlog/milestones/m5b/slices/001-secure-pipe.md";
    let host_rel = "growlight/backlog/milestones/m5b/CLAUDE.md";

    // Today's stamp, read off the doc the daemon just stamped — no clock import.
    let today = fx
        .read(slice_rel)
        .lines()
        .find_map(|l| l.split("Last reviewed:").nth(1))
        .map(|d| d.trim().to_string())
        .expect("slice carries a reviewed header");
    // Backdate both sides, so neither is already correct by accident.
    for rel in [slice_rel, host_rel] {
        let p = fx.garden.join(rel);
        let stale = std::fs::read_to_string(&p)
            .unwrap()
            .replace(&today, "2020-01-01");
        std::fs::write(&p, stale).unwrap();
    }

    let resp = fx.call(op::SET_REVIEWED, serde_json::json!({ "path": slice_rel }));
    assert!(
        matches!(resp, Response::Ok { .. }),
        "set_reviewed: {resp:?}"
    );

    let slice = fx.read(slice_rel);
    assert!(
        slice.contains(&format!("Last reviewed: {today}")),
        "{slice}"
    );
    let host = fx.read(host_rel);
    assert!(
        host.contains(&format!(
            "[Secure pipe](slices/001-secure-pipe.md) | {today} |"
        )),
        "slices index cell must equal the slice's header: {host}"
    );
    assert!(!host.contains("2020-01-01"), "stale cell survived: {host}");
}

#[test]
fn add_slice_rejects_unknown_milestone() {
    let fx = Fixture::start();
    let resp = fx.call(
        op::ADD_SLICE,
        serde_json::json!({ "milestone": "nope", "slug": "x", "body": "b" }),
    );
    assert_eq!(err_kind(resp), ErrorKind::NotFound);
}

// ---- set_item_status --------------------------------------------------

#[test]
fn set_item_status_flips_one_cell() {
    let fx = Fixture::start();
    fx.add_milestone("m5b", "Backup");
    let resp = fx.call(
        op::SET_ITEM_STATUS,
        serde_json::json!({ "id": "m5b", "status": "active" }),
    );
    let reply: SetItemStatusReply = serde_json::from_value(ok_data(resp)).unwrap();
    assert_eq!(reply.status, "active");
    assert_eq!(reply.path, "growlight/backlog/CLAUDE.md");
    assert!(
        fx.backlog()
            .contains("| 1 | m5b | milestone | Backup | active |")
    );

    let (intent, payload) = fx.tip_intent();
    assert_eq!(intent, "item_status_set");
    assert_eq!(payload["status"], "active");
}

#[test]
fn set_item_status_enforces_single_active() {
    let fx = Fixture::start();
    fx.add_milestone("m5b", "Backup");
    fx.add_task("unmount", "Unmount");
    assert!(matches!(
        fx.call(
            op::SET_ITEM_STATUS,
            serde_json::json!({ "id": "m5b", "status": "active" })
        ),
        Response::Ok { .. }
    ));
    // A second `active` is refused while m5b is active.
    assert_eq!(
        err_kind(fx.call(
            op::SET_ITEM_STATUS,
            serde_json::json!({ "id": "001", "status": "active" })
        )),
        ErrorKind::BadArgs
    );
    // After m5b is done, the task may go active.
    assert!(matches!(
        fx.call(
            op::SET_ITEM_STATUS,
            serde_json::json!({ "id": "m5b", "status": "done" })
        ),
        Response::Ok { .. }
    ));
    assert!(matches!(
        fx.call(
            op::SET_ITEM_STATUS,
            serde_json::json!({ "id": "001", "status": "active" })
        ),
        Response::Ok { .. }
    ));
    let backlog = fx.backlog();
    assert!(backlog.contains("| 1 | m5b | milestone | Backup | done |"));
    assert!(backlog.contains("| 2 | 001 | task | Unmount | active |"));
}

#[test]
fn set_item_status_is_idempotent_without_empty_commit() {
    let fx = Fixture::start();
    fx.add_milestone("m5b", "Backup");
    fx.call(
        op::SET_ITEM_STATUS,
        serde_json::json!({ "id": "m5b", "status": "active" }),
    );
    let tip_before = Repo::open(&fx.garden)
        .unwrap()
        .tip()
        .unwrap()
        .unwrap()
        .to_string();
    // Re-setting the same status is a no-op: returns the current tip, no commit.
    let resp = fx.call(
        op::SET_ITEM_STATUS,
        serde_json::json!({ "id": "m5b", "status": "active" }),
    );
    let reply: SetItemStatusReply = serde_json::from_value(ok_data(resp)).unwrap();
    assert_eq!(reply.hash, tip_before);
    let tip_after = Repo::open(&fx.garden)
        .unwrap()
        .tip()
        .unwrap()
        .unwrap()
        .to_string();
    assert_eq!(
        tip_after, tip_before,
        "no new commit for a no-op status set"
    );
}

#[test]
fn set_item_status_rejects_unknown_id_and_bad_status() {
    let fx = Fixture::start();
    fx.add_milestone("m5b", "Backup");
    assert_eq!(
        err_kind(fx.call(
            op::SET_ITEM_STATUS,
            serde_json::json!({ "id": "ghost", "status": "done" })
        )),
        ErrorKind::NotFound
    );
    assert_eq!(
        err_kind(fx.call(
            op::SET_ITEM_STATUS,
            serde_json::json!({ "id": "m5b", "status": "paused" })
        )),
        ErrorKind::BadArgs
    );
}

#[test]
fn set_item_status_without_backlog_is_not_found() {
    let fx = Fixture::start();
    assert_eq!(
        err_kind(fx.call(
            op::SET_ITEM_STATUS,
            serde_json::json!({ "id": "m5b", "status": "active" })
        )),
        ErrorKind::NotFound
    );
}

// ---- set_item_status: holder-identity CAS (milestone #40) -------------

/// (a) A claim of a part already `active` under a DIFFERENT holder is refused
/// (fail-closed `BadArgs`); (b) the SAME holder re-claiming stays an idempotent
/// `Ok` with no new commit (the load-bearing SpawnFailed-retry / resume path).
#[test]
fn active_claim_refuses_a_different_holder_but_not_the_same_one() {
    let fx = Fixture::start();
    fx.add_milestone("m5b", "Backup");
    // agent-a claims the part (queued → active), recording the holder.
    assert!(matches!(
        fx.call(
            op::SET_ITEM_STATUS,
            serde_json::json!({ "id": "m5b", "status": "active", "holder": "agent-a" })
        ),
        Response::Ok { .. }
    ));
    // (a) A DIFFERENT holder claiming the already-active part is refused.
    let denied = fx.call(
        op::SET_ITEM_STATUS,
        serde_json::json!({ "id": "m5b", "status": "active", "holder": "agent-b" }),
    );
    assert_eq!(err_kind(denied), ErrorKind::BadArgs);
    // (b) agent-a re-claiming its own part is an idempotent Ok — no new commit.
    let tip_before = Repo::open(&fx.garden)
        .unwrap()
        .tip()
        .unwrap()
        .unwrap()
        .to_string();
    let resp = fx.call(
        op::SET_ITEM_STATUS,
        serde_json::json!({ "id": "m5b", "status": "active", "holder": "agent-a" }),
    );
    let reply: SetItemStatusReply = serde_json::from_value(ok_data(resp)).unwrap();
    assert_eq!(
        reply.hash, tip_before,
        "same-holder re-claim mints no commit"
    );
    assert_eq!(
        Repo::open(&fx.garden)
            .unwrap()
            .tip()
            .unwrap()
            .unwrap()
            .to_string(),
        tip_before
    );
}

/// (c) An unknown/unrecorded holder claiming an already-`active` part wins
/// (first-claim-wins) — the post-`daemon cycle` resume case. Activating WITHOUT
/// a holder leaves the holder map empty (exactly the state a cycled daemon
/// starts in); the first holdered claim then records the holder.
#[test]
fn an_unknown_holder_claim_of_an_active_part_wins_first() {
    let fx = Fixture::start();
    fx.add_milestone("m5b", "Backup");
    // Active, no holder → CAS untracked, holder map stays empty.
    assert!(matches!(
        fx.call(
            op::SET_ITEM_STATUS,
            serde_json::json!({ "id": "m5b", "status": "active" })
        ),
        Response::Ok { .. }
    ));
    // The first holdered claim of the already-active part is granted + recorded.
    assert!(matches!(
        fx.call(
            op::SET_ITEM_STATUS,
            serde_json::json!({ "id": "m5b", "status": "active", "holder": "resumer" })
        ),
        Response::Ok { .. }
    ));
    // ...so a different agent is now refused (the resumer owns it).
    assert_eq!(
        err_kind(fx.call(
            op::SET_ITEM_STATUS,
            serde_json::json!({ "id": "m5b", "status": "active", "holder": "intruder" })
        )),
        ErrorKind::BadArgs
    );
}

/// The in-memory holder store is reset on every daemon start, so a part left
/// `active` across a real `daemon cycle` records no holder — a different agent
/// re-claims it (first-claim-wins), never a permanent refusal.
#[test]
fn the_holder_map_is_reset_across_a_daemon_cycle() {
    let mut fx = Fixture::start();
    fx.add_milestone("m5b", "Backup");
    assert!(matches!(
        fx.call(
            op::SET_ITEM_STATUS,
            serde_json::json!({ "id": "m5b", "status": "active", "holder": "agent-a" })
        ),
        Response::Ok { .. }
    ));
    // Before the cycle, a different agent is refused.
    assert_eq!(
        err_kind(fx.call(
            op::SET_ITEM_STATUS,
            serde_json::json!({ "id": "m5b", "status": "active", "holder": "agent-b" })
        )),
        ErrorKind::BadArgs
    );
    // Cycle the daemon on the same garden: the row stays `active` (persisted),
    // but the holder map starts empty.
    fx.restart();
    assert!(
        fx.backlog()
            .contains("| 1 | m5b | milestone | Backup | active |"),
        "the active row survives the cycle"
    );
    // agent-b now wins — unknown holder after the reset → first claim.
    assert!(matches!(
        fx.call(
            op::SET_ITEM_STATUS,
            serde_json::json!({ "id": "m5b", "status": "active", "holder": "agent-b" })
        ),
        Response::Ok { .. }
    ));
}

/// When a part leaves `active` (blocked → queued), its holder is dropped, so a
/// re-activation by a *different* agent is a fresh first-claim — the holder gate
/// only applies for the lifetime of the active claim.
#[test]
fn leaving_active_drops_the_holder() {
    let fx = Fixture::start();
    fx.add_milestone("m5b", "Backup");
    fx.call(
        op::SET_ITEM_STATUS,
        serde_json::json!({ "id": "m5b", "status": "active", "holder": "agent-a" }),
    );
    // Park then resume (active → blocked → queued), each dropping the holder.
    fx.call(
        op::SET_ITEM_STATUS,
        serde_json::json!({ "id": "m5b", "status": "blocked" }),
    );
    fx.call(
        op::SET_ITEM_STATUS,
        serde_json::json!({ "id": "m5b", "status": "queued" }),
    );
    // A different agent now claims it active — granted (the part was freed).
    assert!(matches!(
        fx.call(
            op::SET_ITEM_STATUS,
            serde_json::json!({ "id": "m5b", "status": "active", "holder": "agent-b" })
        ),
        Response::Ok { .. }
    ));
}

// ---- set_item_status: member write guards (report 036) ----------------

/// Unwrap an `Err` response's message, panicking if it was `Ok`.
fn err_msg(resp: &Response) -> String {
    match resp {
        Response::Err { error, .. } => error.clone(),
        Response::Ok { data, .. } => panic!("expected Err, got Ok: {data}"),
    }
}

/// Report 036: a member's reach over the legacy growlight verbs is exactly
/// `log_baton` and `set_item_status` on its OWN held item to a handoff status
/// (`done` | `deferred` | `blocked`). A claim (`active`), a resume (`queued`),
/// another item's status, and every shaping verb (`add_backlog_item`,
/// `add_slice`, `reorder_backlog_item`) are refused `member_not_allowed`; the
/// human is unrestricted.
#[test]
fn a_member_is_held_to_log_baton_and_its_own_items_handoff_status() {
    let fx = Fixture::start();
    fx.add_milestone("done", "Done");
    fx.add_milestone("deferred", "Deferred");
    fx.add_milestone("blocked", "Blocked");
    fx.add_task("unmount", "Unmount"); // id 001

    let member = |op_name: &str, args: serde_json::Value| {
        send(
            &fx.socket,
            &Request::new(op_name, args).with_member(Some("m-a")),
        )
    };

    // log_baton is a member verb (protocol-fleet.md step 5b).
    assert!(matches!(
        member(
            op::LOG_BATON,
            serde_json::json!({ "item": "done", "iteration": 1, "summary": "handed off" })
        ),
        Response::Ok { .. }
    ));

    // A claim (`active`) and a resume (`queued`) are refused, even on the
    // member's own item — those are growlightd's / the human's.
    for status in ["active", "queued"] {
        let resp = member(
            op::SET_ITEM_STATUS,
            serde_json::json!({ "id": "done", "status": status }),
        );
        assert!(
            err_msg(&resp).starts_with("member_not_allowed:"),
            "{status}"
        );
    }

    // Each own held item may go to exactly the handoff statuses.
    for (id, status) in [
        ("done", "done"),
        ("deferred", "deferred"),
        ("blocked", "blocked"),
    ] {
        // growlightd records the holder on the claim; the member then hands off.
        assert!(matches!(
            fx.call(
                op::SET_ITEM_STATUS,
                serde_json::json!({ "id": id, "status": "active", "holder": "m-a" })
            ),
            Response::Ok { .. }
        ));
        let resp = member(
            op::SET_ITEM_STATUS,
            serde_json::json!({ "id": id, "status": status }),
        );
        assert!(
            matches!(resp, Response::Ok { .. }),
            "{id} {status}: {resp:?}"
        );
    }

    // Another agent's held item is refused (the member holds only its own).
    assert!(matches!(
        fx.call(
            op::SET_ITEM_STATUS,
            serde_json::json!({ "id": "001", "status": "active", "holder": "m-b" })
        ),
        Response::Ok { .. }
    ));
    let resp = member(
        op::SET_ITEM_STATUS,
        serde_json::json!({ "id": "001", "status": "done" }),
    );
    assert!(
        err_msg(&resp).starts_with("member_not_allowed:"),
        "another item"
    );

    // The shaping verbs are refused outright.
    for (verb, args) in [
        (
            op::ADD_BACKLOG_ITEM,
            serde_json::json!({
                "item_type": "task", "slug": "x", "title": "X",
                "mission": "m", "finish_criteria": "f"
            }),
        ),
        (
            op::ADD_SLICE,
            serde_json::json!({ "milestone": "done", "slug": "s", "body": "b" }),
        ),
        (
            op::REORDER_BACKLOG_ITEM,
            serde_json::json!({ "id": "001", "position": "top" }),
        ),
        // Review 042 G74-7: registering a queue (and the repo it binds).
        (
            op::ADD_QUEUE,
            serde_json::json!({ "name": "evil", "repo": "/home/u" }),
        ),
    ] {
        let resp = member(verb, args);
        assert!(err_msg(&resp).starts_with("member_not_allowed:"), "{verb}");
    }

    // The human's calls are unchanged.
    assert!(matches!(
        fx.call(
            op::SET_ITEM_STATUS,
            serde_json::json!({ "id": "001", "status": "done" })
        ),
        Response::Ok { .. }
    ));
    assert!(matches!(
        fx.call(
            op::ADD_BACKLOG_ITEM,
            serde_json::json!({
                "item_type": "task", "slug": "human", "title": "H",
                "mission": "m", "finish_criteria": "f"
            })
        ),
        Response::Ok { .. }
    ));
}

/// Report 036's unknown-holder decision, fail-closed: a part `active` with no
/// recorded holder (a part left active without a holdered claim, or one whose
/// holder map was rebuilt empty by a `daemon cycle`) is refused for a member,
/// with a refusal that says to retry and then `post_message @human`.
/// growlightd's conditional re-assert (`active` + `holder` + `if_status`)
/// re-records the holder, and the member's handoff then lands (review 042
/// G74-5). Review 042 G74-10: the claim records a holder BEFORE the cycle, so
/// this proves a cycle drops a recorded holder.
#[test]
fn a_member_set_item_status_fails_closed_on_an_unknown_holder() {
    let mut fx = Fixture::start();
    fx.add_milestone("m5b", "Backup");
    assert!(matches!(
        fx.call(
            op::SET_ITEM_STATUS,
            serde_json::json!({ "id": "m5b", "status": "active", "holder": "m-a" })
        ),
        Response::Ok { .. }
    ));

    let socket = fx.socket.clone();
    let member_done = move || {
        send(
            &socket,
            &Request::new(
                op::SET_ITEM_STATUS,
                serde_json::json!({ "id": "m5b", "status": "done" }),
            )
            .with_member(Some("m-a")),
        )
    };
    // A real daemon cycle: the active row survives (persisted), the recorded
    // holder does not (in-memory), so the member's handoff is refused.
    fx.restart();
    assert!(
        fx.backlog()
            .contains("| 1 | m5b | milestone | Backup | active |")
    );
    let why = err_msg(&member_done());
    assert!(
        why.starts_with("member_not_allowed:") && why.contains("no holder is recorded"),
        "{why}"
    );
    assert!(
        why.contains("retry") && why.contains("post_message @human"),
        "says what to do: {why}"
    );

    // growlightd's re-assert re-records the holder without a commit…
    let tip_hash = |fx: &Fixture| Repo::open(&fx.garden).unwrap().tip().unwrap();
    let tip = tip_hash(&fx);
    let reassert = serde_json::json!({
        "id": "m5b", "status": "active", "holder": "m-a", "if_status": "active"
    });
    let reply: SetItemStatusReply =
        serde_json::from_value(ok_data(fx.call(op::SET_ITEM_STATUS, reassert.clone()))).unwrap();
    assert_eq!(reply.status, "active");
    assert_eq!(tip_hash(&fx), tip, "no commit");
    // …and the member's handoff lands.
    assert!(matches!(member_done(), Response::Ok { .. }));
    assert!(
        fx.backlog()
            .contains("| 1 | m5b | milestone | Backup | done |")
    );

    // The re-assert is conditional: on a part that has left `active` it is a
    // no-op reporting the real status — it never re-activates a handoff.
    let reply: SetItemStatusReply =
        serde_json::from_value(ok_data(fx.call(op::SET_ITEM_STATUS, reassert))).unwrap();
    assert_eq!(reply.status, "done");
    assert!(
        fx.backlog()
            .contains("| 1 | m5b | milestone | Backup | done |"),
        "still done"
    );
}

/// Review 042 G74-9: refusing another member's item says what to do instead.
#[test]
fn another_members_item_refusal_says_what_to_do() {
    let fx = Fixture::start();
    fx.add_milestone("theirs", "Theirs");
    assert!(matches!(
        fx.call(
            op::SET_ITEM_STATUS,
            serde_json::json!({ "id": "theirs", "status": "active", "holder": "m-b" })
        ),
        Response::Ok { .. }
    ));
    let why = err_msg(&as_member(
        &fx,
        op::SET_ITEM_STATUS,
        serde_json::json!({ "id": "theirs", "status": "done" }),
    ));
    assert!(
        why.contains("held by agent \"m-b\"") && why.contains("post_message @human"),
        "{why}"
    );
}

// ---- member write guards: the review 042 bypasses ----------------------

/// One request stamped with fleet member `m-a`'s identity, as softfig-mcp
/// sends it under `SOFTFIG_MEMBER=m-a`.
fn as_member(fx: &Fixture, op_name: &str, args: serde_json::Value) -> Response {
    send(
        &fx.socket,
        &Request::new(op_name, args).with_member(Some("m-a")),
    )
}

/// A task doc held human-only, written by the human: the shape each bypass
/// below tries to free.
fn held_task(fx: &Fixture) -> String {
    fx.add_task("loop-self-extend", "Loop self-extend"); // id 001
    let rel = "growlight/backlog/tasks/001-loop-self-extend.md".to_string();
    let doc = format!("{}\n> Fleet: no\n", fx.read(&rel));
    assert!(matches!(
        fx.call(
            op::REPLACE_FILE,
            serde_json::json!({ "path": rel, "content": doc })
        ),
        Response::Ok { .. }
    ));
    rel
}

/// Review 042 G74-3: `growlight/./backlog/…` and `growlight//backlog/…` are
/// the backlog. A member's `replace_file` through either alias that drops a
/// `> Fleet: no` hold is refused like the canonical path, and nothing lands.
#[test]
fn a_path_alias_does_not_skip_the_member_guard() {
    let fx = Fixture::start();
    let rel = held_task(&fx);
    let before = fx.read(&rel);
    for alias in [
        rel.replace("growlight/backlog", "growlight/./backlog"),
        rel.replace("growlight/backlog", "growlight//backlog"),
        format!("./{rel}"),
    ] {
        let resp = as_member(
            &fx,
            op::REPLACE_FILE,
            serde_json::json!({ "path": alias, "content": "# freed\n" }),
        );
        assert!(
            err_msg(&resp).contains("`> Fleet:` hold"),
            "{alias}: {resp:?}"
        );
        assert_eq!(fx.read(&rel), before, "{alias}: nothing written");
    }
}

/// Review 042 G74-1: a member's `replace_file` of the backlog doc may not
/// rewrite the queue tables growlightd schedules from — another item's status,
/// the row order, a `## Queues` repo cell — while the region upkeep the
/// member's sanctioned verbs trigger still lands: its own item's handoff (the
/// queue table), `file_report` (the reports index) and an edit to a slice doc
/// (the milestone's slices index).
#[test]
fn a_member_cannot_rewrite_the_queue_tables_with_replace_file() {
    let fx = Fixture::start();
    fx.add_milestone("ours", "Ours");
    fx.add_milestone("theirs", "Theirs");
    assert!(matches!(
        fx.call(
            op::ADD_QUEUE,
            serde_json::json!({ "name": "psy", "repo": "/home/u/psy" })
        ),
        Response::Ok { .. }
    ));
    let backlog = fx.backlog();
    for (what, forged) in [
        (
            "another item's status",
            backlog.replace("| Theirs | queued |", "| Theirs | done |"),
        ),
        (
            "a registry repo cell",
            backlog.replace("/home/u/psy", "/home/u"),
        ),
    ] {
        assert_ne!(forged, backlog, "{what}: the forgery changes something");
        let resp = as_member(
            &fx,
            op::REPLACE_FILE,
            serde_json::json!({ "path": "growlight/backlog/CLAUDE.md", "content": forged }),
        );
        assert!(
            err_msg(&resp).starts_with("member_not_allowed:"),
            "{what}: {resp:?}"
        );
        assert_eq!(fx.backlog(), backlog, "{what}: nothing written");
    }

    // The sanctioned verbs' region upkeep is unaffected.
    assert!(matches!(
        fx.call(
            op::SET_ITEM_STATUS,
            serde_json::json!({ "id": "ours", "status": "active", "holder": "m-a" })
        ),
        Response::Ok { .. }
    ));
    let resp = as_member(
        &fx,
        op::SET_ITEM_STATUS,
        serde_json::json!({ "id": "ours", "status": "deferred" }),
    );
    assert!(matches!(resp, Response::Ok { .. }), "own handoff: {resp:?}");
    let resp = as_member(
        &fx,
        op::FILE_REPORT,
        serde_json::json!({
            "title": "a thing I noticed", "body": "details", "tags": ["type:bug"], "from": "m-a"
        }),
    );
    assert!(matches!(resp, Response::Ok { .. }), "file_report: {resp:?}");
    let slice: AddSliceReply = serde_json::from_value(ok_data(fx.call(
        op::ADD_SLICE,
        serde_json::json!({ "milestone": "ours", "slug": "first", "body": "plan body" }),
    )))
    .unwrap();
    let resp = as_member(
        &fx,
        op::PATCH_FILE,
        serde_json::json!({ "path": slice.path, "old": "plan body", "new": "plan body, refined" }),
    );
    assert!(
        matches!(resp, Response::Ok { .. }),
        "a slice edit: {resp:?}"
    );
}

/// Review 042 G74-2: a member's `replace_file` of a new `001-0.md` beside the
/// held `001-loop-self-extend.md` is refused, so no shadow doc can sort ahead
/// of the real one and drop its hold.
#[test]
fn a_member_cannot_create_a_shadow_item_doc() {
    let fx = Fixture::start();
    held_task(&fx);
    let shadow = "growlight/backlog/tasks/001-0.md";
    let resp = as_member(
        &fx,
        op::REPLACE_FILE,
        serde_json::json!({ "path": shadow, "content": "# x\n" }),
    );
    assert!(
        err_msg(&resp).starts_with("member_not_allowed:"),
        "{resp:?}"
    );
    assert!(!fx.garden.join(shadow).exists(), "nothing written");
    // The human may still create it (break-glass is theirs).
    assert!(matches!(
        fx.call(
            op::REPLACE_FILE,
            serde_json::json!({ "path": shadow, "content": "# x\n" })
        ),
        Response::Ok { .. }
    ));
}

/// Review 042 G74-4: a member's `patch_file` that wraps the held task's
/// `> Fleet: no` line in an inline `<vault>` region is refused — growlightd's
/// redacted read would see `[encrypted]` and no hold.
#[test]
fn a_member_cannot_hide_a_hold_in_a_vault_region() {
    let fx = Fixture::start();
    let rel = held_task(&fx);
    let before = fx.read(&rel);
    let resp = as_member(
        &fx,
        op::PATCH_FILE,
        serde_json::json!({
            "path": rel, "old": "> Fleet: no", "new": "<vault id=\"h\">\n> Fleet: no\n</vault>"
        }),
    );
    assert!(
        err_msg(&resp).starts_with("member_not_allowed:"),
        "{resp:?}"
    );
    assert_eq!(fx.read(&rel), before, "nothing written");
}

// ---- reorder_backlog_item ---------------------------------------------

#[test]
fn reorder_moves_a_row_without_touching_status() {
    let fx = Fixture::start();
    fx.add_milestone("m5b", "Backup"); // 1
    fx.add_task("a", "A"); // 001 -> 2
    fx.add_task("b", "B"); // 002 -> 3
    fx.add_task("c", "C"); // 003 -> 4
    // Statuses we expect reorder to leave untouched.
    fx.call(
        op::SET_ITEM_STATUS,
        serde_json::json!({ "id": "m5b", "status": "active" }),
    );
    fx.call(
        op::SET_ITEM_STATUS,
        serde_json::json!({ "id": "001", "status": "done" }),
    );

    // Float the newest task (003) to the top of the queue.
    let resp = fx.call(
        op::REORDER_BACKLOG_ITEM,
        serde_json::json!({ "id": "003", "position": "top" }),
    );
    let reply: ReorderBacklogItemReply = serde_json::from_value(ok_data(resp)).unwrap();
    assert_eq!(reply.id, "003");
    assert_eq!(reply.index, 1);
    assert_eq!(reply.path, "growlight/backlog/CLAUDE.md");

    // New order 003, m5b, 001, 002 — every status cell preserved.
    let backlog = fx.backlog();
    assert!(backlog.contains("| 1 | 003 | task | C | queued |"));
    assert!(backlog.contains("| 2 | m5b | milestone | Backup | active |"));
    assert!(backlog.contains("| 3 | 001 | task | A | done |"));
    assert!(backlog.contains("| 4 | 002 | task | B | queued |"));

    let (intent, payload) = fx.tip_intent();
    assert_eq!(intent, "backlog_item_reordered");
    assert_eq!(payload["id"], "003");
    assert_eq!(payload["index"], 1);
}

#[test]
fn reorder_before_after_and_past_done_and_deferred_rows() {
    let fx = Fixture::start();
    fx.add_milestone("m5b", "Backup"); // 1
    fx.add_task("a", "A"); // 001 -> 2
    fx.add_task("b", "B"); // 002 -> 3
    fx.add_task("c", "C"); // 003 -> 4
    fx.call(
        op::SET_ITEM_STATUS,
        serde_json::json!({ "id": "m5b", "status": "done" }),
    );
    fx.call(
        op::SET_ITEM_STATUS,
        serde_json::json!({ "id": "001", "status": "deferred" }),
    );

    // Move 003 before 001 — jumps past the done milestone, lands ahead of the
    // deferred task. Order becomes m5b, 003, 001, 002.
    fx.call(
        op::REORDER_BACKLOG_ITEM,
        serde_json::json!({ "id": "003", "position": "before", "ref_id": "001" }),
    );
    // Sink the done milestone to the bottom via `after` the last row.
    let resp = fx.call(
        op::REORDER_BACKLOG_ITEM,
        serde_json::json!({ "id": "m5b", "position": "after", "ref_id": "002" }),
    );
    let reply: ReorderBacklogItemReply = serde_json::from_value(ok_data(resp)).unwrap();
    assert_eq!(reply.index, 4);

    // Final order 003, 001, 002, m5b with statuses intact.
    let backlog = fx.backlog();
    assert!(backlog.contains("| 1 | 003 | task | C | queued |"));
    assert!(backlog.contains("| 2 | 001 | task | A | deferred |"));
    assert!(backlog.contains("| 3 | 002 | task | B | queued |"));
    assert!(backlog.contains("| 4 | m5b | milestone | Backup | done |"));
}

#[test]
fn reorder_is_idempotent_without_empty_commit() {
    let fx = Fixture::start();
    fx.add_milestone("m5b", "Backup");
    fx.add_task("a", "A");
    let tip_before = Repo::open(&fx.garden)
        .unwrap()
        .tip()
        .unwrap()
        .unwrap()
        .to_string();
    // m5b is already first; moving it to top changes nothing.
    let resp = fx.call(
        op::REORDER_BACKLOG_ITEM,
        serde_json::json!({ "id": "m5b", "position": "top" }),
    );
    let reply: ReorderBacklogItemReply = serde_json::from_value(ok_data(resp)).unwrap();
    assert_eq!(reply.hash, tip_before);
    assert_eq!(reply.index, 1);
    let tip_after = Repo::open(&fx.garden)
        .unwrap()
        .tip()
        .unwrap()
        .unwrap()
        .to_string();
    assert_eq!(tip_after, tip_before, "no new commit for a no-op reorder");
}

#[test]
fn reorder_rejects_unknown_ids_and_bad_position() {
    let fx = Fixture::start();
    fx.add_milestone("m5b", "Backup");
    fx.add_task("a", "A"); // 001
    // The item to move doesn't exist.
    assert_eq!(
        err_kind(fx.call(
            op::REORDER_BACKLOG_ITEM,
            serde_json::json!({ "id": "ghost", "position": "top" })
        )),
        ErrorKind::NotFound
    );
    // The before/after reference doesn't exist.
    assert_eq!(
        err_kind(fx.call(
            op::REORDER_BACKLOG_ITEM,
            serde_json::json!({ "id": "001", "position": "before", "ref_id": "ghost" })
        )),
        ErrorKind::NotFound
    );
    // Positioning an item relative to itself is rejected.
    assert_eq!(
        err_kind(fx.call(
            op::REORDER_BACKLOG_ITEM,
            serde_json::json!({ "id": "001", "position": "after", "ref_id": "001" })
        )),
        ErrorKind::BadArgs
    );
    // Bad position keyword, and before/after without a ref_id.
    assert_eq!(
        err_kind(fx.call(
            op::REORDER_BACKLOG_ITEM,
            serde_json::json!({ "id": "001", "position": "sideways" })
        )),
        ErrorKind::BadArgs
    );
    assert_eq!(
        err_kind(fx.call(
            op::REORDER_BACKLOG_ITEM,
            serde_json::json!({ "id": "001", "position": "before" })
        )),
        ErrorKind::BadArgs
    );
}

// ---- growlight init (Phase 2a scaffolder) -----------------------------

/// A default-garden-shaped root `CLAUDE.md`: the two nav headings the
/// scaffolder edits, each with a trailing trap (`---` after the map, prose
/// after the boundary table) that a naive section-append would land in.
const SEED_CLAUDE: &str = "# test garden\n\n\
    ## Where does X belong? (boundary decision table)\n\n\
    | If about... | Read first | Then |\n\
    |---|---|---|\n\
    | packages | `packages/` | snapshots |\n\n\
    Boundary rule: own each concept once.\n\n\
    ---\n\n\
    ## Top-level map\n\n\
    - `meta/` — docs about the garden.\n\
    - `journal/` — dated decisions.\n\n\
    ---\n\n\
    ## How to behave\n\n\
    route via the table.\n";

const SEED_RESERVED: &str = "# Reserved filenames\n\n## v1 reserved set\n\n\
    | Name | Purpose |\n|---|---|\n| `CLAUDE.md` | navigator |\n";

const SEED_CONVENTIONS: &str =
    "# Conventions\n\n## Concept folders vs snapshots folders\n\nstable vs mutating.\n";

#[test]
fn growlight_init_scaffolds_the_pillar_and_commits() {
    let fx = Fixture::start();
    let resp = fx.call(op::GROWLIGHT_INIT, serde_json::json!({}));
    let reply: GrowlightInitReply = serde_json::from_value(ok_data(resp)).unwrap();

    assert!(reply.committed);
    // All fourteen pillar files + the in-garden fleet config are created on a fresh
    // garden.
    for rel in [
        "growlight/CLAUDE.md",
        "growlight/protocol.md",
        "growlight/protocol-fleet.md",
        "growlight/protocol-fleet-v2.md",
        "growlight/memory-read.md",
        "growlight/memory-write.md",
        "growlight/session-policy.md",
        "growlight/backlog/CLAUDE.md",
        "growlight/backlog/tasks/.seq",
        "growlight/baton-log/CLAUDE.md",
        "growlight/baton-log/.seq",
        "growlight/reports/CLAUDE.md",
        "growlight/reports/index.md",
        "growlight/reports/.seq",
        "config/growlight.toml",
    ] {
        assert!(reply.created.contains(&rel.to_string()), "missing {rel}");
    }
    // config-in-garden: the fleet config is seeded gate-off.
    assert!(
        fx.read("config/growlight.toml")
            .contains("fleet_enabled = false")
    );

    // Routing doc maps its children; protocol + policy come from the templates.
    assert!(fx.read("growlight/CLAUDE.md").contains("## Children"));
    assert!(
        fx.read("growlight/protocol.md")
            .contains("SOFT-FIG GROWLIGHT — operating protocol")
    );
    // The fleet variant ships too, with the no-self-pull step 7 (slice 002).
    let fleet = fx.read("growlight/protocol-fleet.md");
    assert!(fleet.contains("SOFT-FIG GROWLIGHT — operating protocol"));
    assert!(
        !fleet.contains("pull the next"),
        "fleet protocol must not self-pull"
    );
    // The v2 variant ships too (queue-v2-git slice 005): the fleet protocol plus
    // the §10 changes — the roll verbs named, the legacy endings gone.
    let v2 = fx.read("growlight/protocol-fleet-v2.md");
    assert!(v2.contains("SOFT-FIG GROWLIGHT — operating protocol"));
    assert!(
        v2.contains("`growlight_complete_slice`"),
        "v2 must name the roll verb"
    );
    assert!(
        v2.contains("`growlight_complete_entry`"),
        "v2 must name the close verb"
    );
    assert!(
        v2.contains("`growlight_block`"),
        "v2 must name the block verb"
    );
    assert!(
        !v2.contains("log_baton"),
        "v2 must drop the legacy log_baton step"
    );
    assert!(v2.contains("Do NOT call `set_item_status`"));
    // The opencode memory rules ship as two halves (opencode-v2-repin slice 005).
    assert!(
        fx.read("growlight/memory-read.md")
            .starts_with("CLAUDE MEMORY — reading")
    );
    assert!(
        fx.read("growlight/memory-write.md")
            .starts_with("CLAUDE MEMORY — writing")
    );
    assert!(
        fx.read("growlight/session-policy.md")
            .contains("## The two budgets")
    );
    // The backlog routing doc is the same stub the MCP verbs seed (empty queue).
    assert!(fx.backlog().contains("<!-- softfig:queue -->"));
    // Numbered folders start clean so their first entry is 001.
    assert_eq!(fx.read("growlight/backlog/tasks/.seq"), "0\n");
    assert_eq!(fx.read("growlight/baton-log/.seq"), "0\n");

    let (intent, _) = fx.tip_intent();
    assert_eq!(intent, "growlight_initialized");
}

#[test]
fn growlight_init_is_idempotent_without_an_empty_commit() {
    let fx = Fixture::start();
    fx.call(op::GROWLIGHT_INIT, serde_json::json!({}));
    let tip_before = Repo::open(&fx.garden)
        .unwrap()
        .tip()
        .unwrap()
        .unwrap()
        .to_string();

    let resp = fx.call(op::GROWLIGHT_INIT, serde_json::json!({}));
    let reply: GrowlightInitReply = serde_json::from_value(ok_data(resp)).unwrap();
    assert!(!reply.committed, "re-run must not commit");
    assert!(reply.created.is_empty());
    assert_eq!(reply.hash, tip_before, "re-run returns the current tip");
    // The fourteen pillar files + config/growlight.toml are reported kept, not recreated.
    assert_eq!(reply.skipped.len(), 15);

    let tip_after = Repo::open(&fx.garden)
        .unwrap()
        .tip()
        .unwrap()
        .unwrap()
        .to_string();
    assert_eq!(tip_after, tip_before, "no new commit on a no-op init");
}

#[test]
fn growlight_init_wires_nav_when_docs_are_present() {
    let fx = Fixture::start();
    std::fs::write(fx.garden.join("CLAUDE.md"), SEED_CLAUDE).unwrap();
    std::fs::create_dir_all(fx.garden.join("meta")).unwrap();
    std::fs::write(fx.garden.join("meta/reserved-filenames.md"), SEED_RESERVED).unwrap();
    std::fs::write(fx.garden.join("meta/conventions.md"), SEED_CONVENTIONS).unwrap();

    let resp = fx.call(op::GROWLIGHT_INIT, serde_json::json!({}));
    let reply: GrowlightInitReply = serde_json::from_value(ok_data(resp)).unwrap();
    for rel in [
        "CLAUDE.md",
        "meta/reserved-filenames.md",
        "meta/conventions.md",
    ] {
        assert!(
            reply.nav_wired.contains(&rel.to_string()),
            "nav missed {rel}"
        );
    }

    let root = fx.read("CLAUDE.md");
    // Map bullet lands after the last bullet, before the trailing `---`.
    assert!(root.contains("- `journal/` — dated decisions.\n- `growlight/` — the autonomous"));
    // Boundary row lands after the last table row, before the prose.
    assert!(root.contains("| packages | `packages/` | snapshots |\n| the autonomous work loop"));
    assert!(
        fx.read("meta/reserved-filenames.md")
            .contains("## growlight pillar reserved names")
    );
    assert!(
        fx.read("meta/conventions.md")
            .contains("## Agent runtime state lives outside the garden")
    );

    // Re-running does not duplicate the wiring.
    let before = fx.read("CLAUDE.md");
    let resp2 = fx.call(op::GROWLIGHT_INIT, serde_json::json!({}));
    let reply2: GrowlightInitReply = serde_json::from_value(ok_data(resp2)).unwrap();
    assert!(reply2.nav_wired.is_empty());
    assert_eq!(fx.read("CLAUDE.md"), before, "nav wiring is idempotent");
}

#[test]
fn growlight_init_coexists_with_phase1_verbs() {
    // The MCP verbs self-materialize backlog/CLAUDE.md; init must keep it.
    let fx = Fixture::start();
    fx.add_milestone("m5b", "Backup");
    let resp = fx.call(op::GROWLIGHT_INIT, serde_json::json!({}));
    let reply: GrowlightInitReply = serde_json::from_value(ok_data(resp)).unwrap();

    assert!(
        reply
            .skipped
            .contains(&"growlight/backlog/CLAUDE.md".to_string()),
        "must not clobber an existing backlog"
    );
    assert!(reply.created.contains(&"growlight/protocol.md".to_string()));
    // The queued item survived the scaffold.
    assert!(
        fx.backlog()
            .contains("| 1 | m5b | milestone | Backup | queued |")
    );
}

#[test]
fn baton_log_is_excluded_from_backlinks() {
    // A milestone with a `[[…]]` ref to a doc, then a baton entry that also
    // references it: only the milestone forges a backlink; the audit entry
    // must not. (Uses the milestone doc itself as the referenced target.)
    let fx = Fixture::start();
    fx.add_milestone("m5b", "Backup");
    // Reference the milestone from a slice (a real source) and from a baton.
    fx.call(
        op::ADD_SLICE,
        serde_json::json!({
            "milestone": "m5b", "slug": "ref",
            "body": "see [[growlight/backlog/milestones/m5b/CLAUDE]]",
        }),
    );
    fx.call(
        op::LOG_BATON,
        serde_json::json!({
            "item": "m5b", "iteration": 1,
            "summary": "see [[growlight/backlog/milestones/m5b/CLAUDE]]",
        }),
    );
    let milestone = fx.read("growlight/backlog/milestones/m5b/CLAUDE.md");
    // The slice's edge shows up; the baton entry's does not.
    assert!(milestone.contains("<!-- softfig:backlinks -->"));
    assert!(milestone.contains("slices/001-ref.md"));
    assert!(
        !milestone.contains("baton-log"),
        "baton-log must not appear as a backlink source"
    );
}

// ---- coordination bus: post_message / read_inbox ----------------------

fn post(fx: &Fixture, from: &str, to: &str, kind: &str, body: &str) -> PostMessageReply {
    let resp = fx.call(
        op::POST_MESSAGE,
        serde_json::json!({ "from": from, "to": to, "kind": kind, "body": body }),
    );
    serde_json::from_value(ok_data(resp)).unwrap()
}

fn inbox(fx: &Fixture, agent: &str) -> ReadInboxReply {
    let resp = fx.call(op::READ_INBOX, serde_json::json!({ "agent": agent }));
    serde_json::from_value(ok_data(resp)).unwrap()
}

#[test]
fn post_message_writes_numbered_doc_and_commits() {
    let fx = Fixture::start();
    let reply = post(&fx, "agent-a", "agent-b", "coord-request", "please rebase");
    assert_eq!(reply.number, 1);
    assert_eq!(
        reply.path,
        "growlight/chat/messages/001-agent-a-to-agent-b.md"
    );

    let doc = fx.read(&reply.path);
    assert!(doc.contains("- from: `agent-a`"));
    assert!(doc.contains("- to: `agent-b`"));
    assert!(doc.contains("- kind: `coord-request`"));
    assert!(doc.contains("please rebase"));
    assert_eq!(fx.read("growlight/chat/messages/.seq"), "1\n");

    let (intent, payload) = fx.tip_intent();
    assert_eq!(intent, "chat_message_posted");
    assert_eq!(payload["number"], 1);
    assert_eq!(payload["to"], "agent-b");
}

#[test]
fn two_agents_exchange_and_read_inbox_is_since_cursor() {
    let fx = Fixture::start();
    // A posts a direct message to B: B's inbox sees it, A's (the author) does not.
    post(&fx, "agent-a", "agent-b", "info", "hi b");
    let b = inbox(&fx, "agent-b");
    assert_eq!(b.messages.len(), 1);
    assert_eq!(b.messages[0].number, 1);
    assert_eq!(b.messages[0].from, "agent-a");
    assert_eq!(b.messages[0].to, "agent-b");
    assert_eq!(b.messages[0].kind, "info");
    assert_eq!(b.messages[0].body, "hi b");
    assert!(!b.messages[0].ts.is_empty());
    assert!(inbox(&fx, "agent-a").messages.is_empty());

    // Reading advanced B's cursor: a re-read is empty until a new message lands.
    assert!(inbox(&fx, "agent-b").messages.is_empty());
    post(&fx, "agent-a", "agent-b", "info", "and again");
    let b2 = inbox(&fx, "agent-b");
    assert_eq!(b2.messages.len(), 1);
    assert_eq!(b2.messages[0].number, 2);
    assert_eq!(b2.messages[0].body, "and again");
}

#[test]
fn at_all_reaches_every_agent_and_human_posts_are_readable() {
    let fx = Fixture::start();
    // An @all message fans into every other agent's lane.
    post(&fx, "agent-a", "@all", "info", "standup in 5");
    assert_eq!(inbox(&fx, "agent-b").messages.len(), 1);
    assert_eq!(inbox(&fx, "agent-c").messages.len(), 1);
    assert!(inbox(&fx, "agent-a").messages.is_empty()); // not the author's own post

    // The human is a first-class member: a message FROM @human is readable.
    post(&fx, "@human", "agent-b", "question", "what's the status?");
    let b = inbox(&fx, "agent-b");
    assert_eq!(b.messages.len(), 1);
    assert_eq!(b.messages[0].from, "@human");
    assert_eq!(b.messages[0].kind, "question");
    assert_eq!(b.messages[0].body, "what's the status?");
}

#[test]
fn empty_read_inbox_makes_no_commit() {
    let fx = Fixture::start();
    post(&fx, "agent-a", "@all", "info", "x");
    let tip_before = Repo::open(&fx.garden)
        .unwrap()
        .tip()
        .unwrap()
        .unwrap()
        .to_string();
    // agent-a is the author, so its inbox is empty → no cursor write, no commit.
    assert!(inbox(&fx, "agent-a").messages.is_empty());
    let tip_after = Repo::open(&fx.garden)
        .unwrap()
        .tip()
        .unwrap()
        .unwrap()
        .to_string();
    assert_eq!(
        tip_after, tip_before,
        "an empty read must not mint a commit"
    );
}

#[test]
fn post_message_rejects_unknown_kind_and_bad_sender() {
    let fx = Fixture::start();
    // An unknown kind token is rejected by the verb.
    assert_eq!(
        err_kind(fx.call(
            op::POST_MESSAGE,
            serde_json::json!({ "from": "agent-a", "to": "@all", "kind": "shout", "body": "x" }),
        )),
        ErrorKind::BadArgs
    );
    // A non-slug sender is rejected by the store's validation.
    assert_eq!(
        err_kind(fx.call(
            op::POST_MESSAGE,
            serde_json::json!({ "from": "Bad Sender", "to": "@all", "kind": "info", "body": "x" }),
        )),
        ErrorKind::InvalidSlug
    );
    // An empty body is rejected.
    assert_eq!(
        err_kind(fx.call(
            op::POST_MESSAGE,
            serde_json::json!({ "from": "agent-a", "to": "@all", "kind": "info", "body": "  " }),
        )),
        ErrorKind::BadArgs
    );
}

// ---- coordination bus: tail_bus (the growlightd subscribe fan-out source) ----

fn tail(fx: &Fixture, since: u32) -> TailBusReply {
    let resp = fx.call(op::TAIL_BUS, serde_json::json!({ "since": since }));
    serde_json::from_value(ok_data(resp)).unwrap()
}

#[test]
fn tail_bus_returns_the_whole_channel_since_a_watermark() {
    let fx = Fixture::start();
    post(&fx, "agent-a", "@all", "info", "one");
    post(&fx, "agent-a", "agent-b", "coord-request", "two");
    post(&fx, "@human", "agent-b", "question", "three");

    // since=0 → the whole channel in total order, INCLUDING the @human-addressed
    // message (tail_bus is the bus observer, not a per-agent lane like read_inbox).
    let all = tail(&fx, 0);
    let nums: Vec<u32> = all.messages.iter().map(|m| m.number).collect();
    assert_eq!(nums, vec![1, 2, 3]);
    assert_eq!(all.messages[2].from, "@human");
    assert_eq!(all.messages[2].to, "agent-b");
    assert_eq!(all.messages[1].kind, "coord-request");

    // The watermark is exclusive: since=2 skips #1 and #2.
    let tailed = tail(&fx, 2);
    assert_eq!(
        tailed.messages.iter().map(|m| m.number).collect::<Vec<_>>(),
        vec![3]
    );

    // Past the tip → empty.
    assert!(tail(&fx, 3).messages.is_empty());
}

#[test]
fn tail_bus_is_a_pure_read_and_mints_no_commit() {
    let fx = Fixture::start();
    post(&fx, "agent-a", "@all", "info", "x");
    let tip_before = Repo::open(&fx.garden)
        .unwrap()
        .tip()
        .unwrap()
        .unwrap()
        .to_string();
    // Tailing reads the channel without advancing any cursor or committing —
    // unlike read_inbox, which advances the reader's cursor.
    assert_eq!(tail(&fx, 0).messages.len(), 1);
    assert_eq!(
        tail(&fx, 0).messages.len(),
        1,
        "still there — no cursor consumed it"
    );
    let tip_after = Repo::open(&fx.garden)
        .unwrap()
        .tip()
        .unwrap()
        .unwrap()
        .to_string();
    assert_eq!(tip_after, tip_before, "tail_bus must never mint a commit");
}

#[test]
fn a_human_posted_message_is_in_an_agents_inbox_at_next_boot() {
    // The human-post seam (the `say` CLI / GUI input box): a `from: @human`
    // message lands in the addressed agent's inbox at its next boot (the agents
    // read at boot, post at handoff — async turn-boundary, spec §4a). Reuses the
    // slice-002 read_inbox harness.
    let fx = Fixture::start();
    post(&fx, "@human", "agent-b", "question", "what's blocking 003?");
    let b = inbox(&fx, "agent-b");
    assert_eq!(b.messages.len(), 1);
    assert_eq!(b.messages[0].from, "@human");
    assert_eq!(b.messages[0].body, "what's blocking 003?");
    // And it surfaces on the bus observer too (what growlightd fans to subscribe).
    assert_eq!(tail(&fx, 0).messages[0].from, "@human");
}

// ---- phase 4 slice 001: multiple named queues + part-unit assignment ---

#[test]
fn add_queue_registers_and_seeds_its_own_region() {
    let fx = Fixture::start();
    let reply = fx.add_queue("softfig", "~/projects/software-config_garden");
    assert_eq!(reply.name, "softfig");
    assert_eq!(reply.path, "growlight/backlog/CLAUDE.md");

    let backlog = fx.backlog();
    // Registry row + a fresh, empty per-queue item table under its own heading.
    assert!(backlog.contains("## Queues"));
    assert!(
        fx.region("queues")
            .contains("| softfig | ~/projects/software-config_garden |")
    );
    assert!(backlog.contains("## Queue: softfig"));
    assert!(backlog.contains("<!-- softfig:queue:softfig -->"));
    assert!(
        fx.region("queue:softfig")
            .contains("| # | id | type | title | status |")
    );
    // The default queue's region is still present and untouched.
    assert!(backlog.contains("<!-- softfig:queue -->"));

    let (intent, payload) = fx.tip_intent();
    assert_eq!(intent, "queue_added");
    assert_eq!(payload["name"], "softfig");
}

#[test]
fn add_queue_rejects_duplicate_and_the_reserved_default() {
    let fx = Fixture::start();
    fx.add_queue("softfig", "~/p");
    let dup = fx.call(
        op::ADD_QUEUE,
        serde_json::json!({ "name": "softfig", "repo": "~/p2" }),
    );
    assert_eq!(err_kind(dup), ErrorKind::PathAlreadyExists);
    let reserved = fx.call(
        op::ADD_QUEUE,
        serde_json::json!({ "name": "default", "repo": "~/p" }),
    );
    assert_eq!(err_kind(reserved), ErrorKind::BadArgs);
    let empty = fx.call(
        op::ADD_QUEUE,
        serde_json::json!({ "name": "phone", "repo": "" }),
    );
    assert_eq!(err_kind(empty), ErrorKind::BadArgs);
}

#[test]
fn an_item_lands_in_its_queues_region_not_the_default() {
    let fx = Fixture::start();
    fx.add_queue("softfig", "~/p");
    fx.add_milestone_in("m-stream", "Stream work", "softfig");
    // Lands in the softfig region; the default region never sees it.
    assert!(
        fx.region("queue:softfig")
            .contains("| 1 | m-stream | milestone | Stream work | queued |")
    );
    assert!(!fx.region("queue").contains("m-stream"));

    // A bare add still goes to the default queue (back-compat).
    fx.add_task("plain", "Plain task");
    assert!(
        fx.region("queue")
            .contains("| 1 | 001 | task | Plain task | queued |")
    );
    assert!(!fx.region("queue:softfig").contains("Plain task"));
}

#[test]
fn add_item_into_an_unregistered_queue_is_not_found() {
    let fx = Fixture::start();
    let resp = fx.call(
        op::ADD_BACKLOG_ITEM,
        serde_json::json!({
            "item_type": "task", "slug": "x", "title": "t",
            "mission": "m", "finish_criteria": "f", "queue": "ghost",
        }),
    );
    assert_eq!(err_kind(resp), ErrorKind::NotFound);
}

#[test]
fn active_is_enforced_per_queue_not_globally() {
    // The fleet invariant: one active part *per queue*, so two queues can each
    // run an active item concurrently — but a second active in the SAME queue
    // is still refused (back-compat for the default queue).
    let fx = Fixture::start();
    fx.add_milestone("m-def", "Default work");
    let a = fx.call(
        op::SET_ITEM_STATUS,
        serde_json::json!({ "id": "m-def", "status": "active" }),
    );
    assert!(matches!(a, Response::Ok { .. }));

    fx.add_queue("softfig", "~/p");
    fx.add_milestone_in("m-sf", "Stream work", "softfig");
    // Activating in the OTHER queue succeeds despite m-def being active.
    let b = fx.call(
        op::SET_ITEM_STATUS,
        serde_json::json!({ "id": "m-sf", "status": "active" }),
    );
    assert!(
        matches!(b, Response::Ok { .. }),
        "per-queue active should allow it: {b:?}"
    );
    let r: SetItemStatusReply = serde_json::from_value(ok_data(b)).unwrap();
    assert_eq!(r.status, "active");
    assert!(
        fx.region("queue:softfig")
            .contains("| 1 | m-sf | milestone | Stream work | active |")
    );

    // A second active within softfig is rejected.
    fx.add_milestone_in("m-sf2", "More", "softfig");
    let c = fx.call(
        op::SET_ITEM_STATUS,
        serde_json::json!({ "id": "m-sf2", "status": "active" }),
    );
    assert_eq!(err_kind(c), ErrorKind::BadArgs);
}

#[test]
fn status_and_reorder_resolve_a_named_queue_by_bare_id() {
    // Bare-id addressing keeps working across queues while ids stay unique:
    // set_item_status / reorder with no `queue` locate the item in softfig.
    let fx = Fixture::start();
    fx.add_queue("softfig", "~/p");
    fx.add_milestone_in("m-a", "A", "softfig");
    fx.add_milestone_in("m-b", "B", "softfig");
    fx.add_milestone_in("m-c", "C", "softfig");

    // status by bare id flips the cell in the softfig region.
    let s = fx.call(
        op::SET_ITEM_STATUS,
        serde_json::json!({ "id": "m-b", "status": "done" }),
    );
    assert!(matches!(s, Response::Ok { .. }));
    assert!(
        fx.region("queue:softfig")
            .contains("| 2 | m-b | milestone | B | done |")
    );

    // reorder by bare id is scoped to softfig's order (m-c to top).
    let r = fx.call(
        op::REORDER_BACKLOG_ITEM,
        serde_json::json!({ "id": "m-c", "position": "top" }),
    );
    let rr: ReorderBacklogItemReply = serde_json::from_value(ok_data(r)).unwrap();
    assert_eq!(rr.index, 1);
    let region = fx.region("queue:softfig");
    assert!(region.contains("| 1 | m-c "));
    assert!(region.contains("| 2 | m-a "));
    // The default queue stayed empty throughout.
    assert!(!fx.region("queue").contains("milestone"));
}

#[test]
fn passing_a_queue_scopes_status_resolution() {
    let fx = Fixture::start();
    fx.add_queue("softfig", "~/p");
    fx.add_milestone_in("m-x", "X", "softfig");
    // Wrong queue → NotFound; right queue → ok.
    let wrong = fx.call(
        op::SET_ITEM_STATUS,
        serde_json::json!({ "id": "m-x", "status": "done", "queue": "default" }),
    );
    assert_eq!(err_kind(wrong), ErrorKind::NotFound);
    let right = fx.call(
        op::SET_ITEM_STATUS,
        serde_json::json!({ "id": "m-x", "status": "done", "queue": "softfig" }),
    );
    assert!(matches!(right, Response::Ok { .. }));
}

// ---- growlight_set_resources: the keeperd persist handler glue (slice 010) ----

/// End-to-end over a live unlocked daemon (slice 010 — the pure `apply_build_caps`
/// is unit-tested, but the handler glue — WorkTree read, the idempotent no-commit
/// guard, the `growlight_resources_set` commit — was not): a first persist writes
/// `[build_caps]` and commits; an identical re-persist mints no commit; a changed
/// value commits again; and the surrounding fleet config + comments survive.
#[test]
fn growlight_set_resources_writes_the_table_commits_and_is_idempotent() {
    let fx = Fixture::start();
    // `growlight init` seeds config/growlight.toml (no `[build_caps]` table yet).
    fx.call(op::GROWLIGHT_INIT, serde_json::json!({}));

    // (a) First persist → committed, with a fresh `[build_caps]` table.
    let resp = fx.call(
        op::GROWLIGHT_SET_RESOURCES,
        serde_json::json!({ "cargo_build_jobs": 4, "memory_high": "5G", "cpu_weight": 80 }),
    );
    let reply: GrowlightSetResourcesReply = serde_json::from_value(ok_data(resp)).unwrap();
    assert!(reply.committed, "a first persist commits");
    assert_eq!(reply.path, "config/growlight.toml");
    let cfg = fx.read("config/growlight.toml");
    assert!(cfg.contains("[build_caps]"));
    assert!(cfg.contains("cargo_build_jobs = 4"));
    assert!(cfg.contains("memory_high = \"5G\""));
    assert!(cfg.contains("cpu_weight = 80"));
    // The surrounding fleet config + its heavy comments are byte-preserved.
    assert!(
        cfg.contains("fleet_enabled = false"),
        "fleet gate preserved"
    );
    assert!(
        cfg.contains("# soft-fig growlight fleet config."),
        "header comment preserved"
    );
    // The commit carries the `growlight_resources_set` intent (note the verb-last
    // spelling — slice 008).
    let (intent, _) = fx.tip_intent();
    assert_eq!(intent, "growlight_resources_set");

    // (b) Re-persist the SAME caps → idempotent no-commit: committed=false and the
    // tip is unchanged (the (a) commit hash).
    let resp = fx.call(
        op::GROWLIGHT_SET_RESOURCES,
        serde_json::json!({ "cargo_build_jobs": 4, "memory_high": "5G", "cpu_weight": 80 }),
    );
    let reply2: GrowlightSetResourcesReply = serde_json::from_value(ok_data(resp)).unwrap();
    assert!(!reply2.committed, "an identical re-persist mints no commit");
    assert_eq!(
        reply2.hash, reply.hash,
        "the tip is unchanged on the idempotent no-op"
    );

    // (c) A different value commits again, updating the key in place.
    let resp = fx.call(
        op::GROWLIGHT_SET_RESOURCES,
        serde_json::json!({ "cargo_build_jobs": 2, "memory_high": "5G", "cpu_weight": 80 }),
    );
    let reply3: GrowlightSetResourcesReply = serde_json::from_value(ok_data(resp)).unwrap();
    assert!(reply3.committed, "a changed value commits");
    assert_ne!(reply3.hash, reply.hash, "a new commit advances the tip");
    let cfg = fx.read("config/growlight.toml");
    assert!(cfg.contains("cargo_build_jobs = 2"));
    assert!(
        !cfg.contains("cargo_build_jobs = 4"),
        "the old value is gone"
    );
}

/// The absent-config branch: `growlight_set_resources` on a garden that never ran
/// `growlight init` (no config/growlight.toml) is a clean `NotFound`, not a panic
/// or a stray commit (slice 010).
#[test]
fn growlight_set_resources_is_not_found_when_the_config_is_absent() {
    let fx = Fixture::start(); // no growlight init ⇒ config/growlight.toml absent
    let resp = fx.call(
        op::GROWLIGHT_SET_RESOURCES,
        serde_json::json!({ "cargo_build_jobs": 4 }),
    );
    assert_eq!(err_kind(resp), ErrorKind::NotFound);
}

/// 020 slice 013: a REAL daemon's `status` reply carries the daemon-owned
/// `growlight_enabled` bit end to end — record 015 flagged that the gate had
/// unit coverage only, never through a live daemon's dispatch. The probed shape
/// is the exact fresh-garden disagreement the bit exists for: `config/
/// growlight.toml` PRESENT but the gate off, where client-side file-presence
/// probing used to say "enabled".
#[test]
fn status_reply_carries_the_fail_closed_growlight_gate() {
    let fx = Fixture::start();

    // Fresh garden: no config/growlight.toml at all ⇒ fail-closed false.
    let s: StatusReply =
        serde_json::from_value(ok_data(fx.call(op::STATUS, serde_json::json!({})))).unwrap();
    assert!(!s.growlight_enabled, "no toml ⇒ gate off");

    // toml-present / gate-off: file presence says "yes", the gate says "no".
    std::fs::create_dir_all(fx.garden.join("config")).unwrap();
    std::fs::write(
        fx.garden.join("config/growlight.toml"),
        "fleet_enabled = false\n",
    )
    .unwrap();
    let s: StatusReply =
        serde_json::from_value(ok_data(fx.call(op::STATUS, serde_json::json!({})))).unwrap();
    assert!(
        !s.growlight_enabled,
        "toml-present/gate-off garden must surface growlight_enabled = false"
    );

    // Arming the gate flips the very next status reply — the verb re-reads the
    // gate every call (refreshes every status tick, no daemon-side caching).
    std::fs::write(
        fx.garden.join("config/growlight.toml"),
        "fleet_enabled = true\n",
    )
    .unwrap();
    let s: StatusReply =
        serde_json::from_value(ok_data(fx.call(op::STATUS, serde_json::json!({})))).unwrap();
    assert!(s.growlight_enabled, "armed gate reads true through status");
}

// ---- growlight reports ------------------------------------------------------

fn file(fx: &Fixture, args: serde_json::Value) -> FileReportReply {
    serde_json::from_value(ok_data(fx.call(op::FILE_REPORT, args))).unwrap()
}

#[test]
fn file_report_numbers_tags_and_indexes() {
    let fx = Fixture::start();
    let reply = file(
        &fx,
        serde_json::json!({
            "title": "edit_section eats a trailing index",
            "body": "Editing the last section dropped the region.",
            "tags": ["Type:Bug", "severity:high", "area:softfig-mcp"],
            "item": "060",
            "from": "fleet-a",
        }),
    );
    assert_eq!(reply.number, 1);
    assert_eq!(
        reply.path,
        "growlight/reports/001-edit-section-eats-a-trailing-index.md"
    );
    assert_eq!(
        reply.tags,
        [
            "type:bug",
            "severity:high",
            "status:open",
            "by:fleet-a",
            "item:060",
            "area:softfig-mcp"
        ]
    );
    assert!(!reply.alerted, "a high bug does not page the human");

    let doc = fx.read(&reply.path);
    assert!(
        doc.starts_with("# edit_section eats a trailing index\n"),
        "{doc}"
    );
    assert!(doc.contains(
        "> Tags: type:bug severity:high status:open by:fleet-a item:060 area:softfig-mcp"
    ));
    assert!(doc.contains("## Report\n\nEditing the last section dropped the region.\n"));

    let index = fx.read("growlight/reports/index.md");
    assert!(index.contains("## Tags"), "routing doc scaffolded: {index}");
    assert!(index.contains("_1 report(s) — open 1_"), "{index}");
    assert!(
        index.contains(
            "| 001 | [edit_section eats a trailing index](001-edit-section-eats-a-trailing-index.md) \
             | bug | high | open | by:fleet-a item:060 area:softfig-mcp |"
        ),
        "{index}"
    );

    let (intent, payload) = fx.tip_intent();
    assert_eq!(intent, "report_filed");
    assert_eq!(payload["number"], 1);
    assert_eq!(payload["type"], "bug");
    assert_eq!(payload["severity"], "high");
}

#[test]
fn a_garden_from_before_the_move_loses_the_index_from_its_routing_doc() {
    let fx = Fixture::start();
    std::fs::create_dir_all(fx.garden.join("growlight/reports")).unwrap();
    std::fs::write(
        fx.garden.join("growlight/reports/CLAUDE.md"),
        "# r\n\nprose\n\n<!-- softfig:reports -->\n\nOLD\n\n<!-- /softfig:reports -->\n",
    )
    .unwrap();
    file(
        &fx,
        serde_json::json!({ "title": "T", "body": "B", "tags": ["type:idea"], "from": "human" }),
    );
    let routing = fx.read("growlight/reports/CLAUDE.md");
    assert!(
        !routing.contains("softfig:reports"),
        "the region moved out: {routing}"
    );
    assert!(
        routing.contains("prose"),
        "the rest of the doc stays: {routing}"
    );
    let index = fx.read("growlight/reports/index.md");
    assert!(
        index.contains("## Tags"),
        "the index doc is scaffolded: {index}"
    );
    assert!(index.contains("_1 report(s) — open 1_"), "{index}");
}

#[test]
fn file_report_enforces_the_tag_rules() {
    let fx = Fixture::start();
    let try_tags = |tags: serde_json::Value| {
        err_kind(fx.call(
            op::FILE_REPORT,
            serde_json::json!({ "title": "t", "body": "b", "tags": tags }),
        ))
    };
    assert_eq!(
        try_tags(serde_json::json!(["area:x"])),
        ErrorKind::BadArgs,
        "no type"
    );
    assert_eq!(
        try_tags(serde_json::json!(["type:typo"])),
        ErrorKind::BadArgs,
        "unknown type"
    );
    assert_eq!(
        try_tags(serde_json::json!(["type:bug", "type:flake"])),
        ErrorKind::BadArgs
    );
    assert_eq!(
        try_tags(serde_json::json!(["type:bug", "status:resolved"])),
        ErrorKind::BadArgs
    );
    assert_eq!(
        try_tags(serde_json::json!(["type:bug", "has space"])),
        ErrorKind::BadArgs
    );
    assert!(
        !fx.garden.join("growlight/reports/001-t.md").exists(),
        "nothing filed"
    );
}

#[test]
fn blocker_report_alerts_the_human_on_the_bus() {
    let fx = Fixture::start();
    let reply = file(
        &fx,
        serde_json::json!({
            "title": "needs the root password",
            "body": "The install step needs sudo.",
            "tags": ["type:blocker"],
            "from": "fleet-b",
        }),
    );
    assert!(reply.alerted);
    let (intent, _) = fx.tip_intent();
    assert_eq!(intent, "chat_message_posted", "the alert is its own commit");
    let bus = tail(&fx, 0);
    let alert = bus.messages.last().expect("one alert");
    assert_eq!(alert.from, "fleet-b");
    assert_eq!(alert.to, "@human");
    assert_eq!(alert.kind, "alert");
    assert!(alert.body.contains("report #001"), "{}", alert.body);
}

#[test]
fn update_report_moves_status_and_keeps_a_log() {
    let fx = Fixture::start();
    let reply = file(
        &fx,
        serde_json::json!({ "title": "flaky ceremony test", "body": "1 in 3", "tags": ["type:flake"] }),
    );

    let r = ok_data(fx.call(
        op::UPDATE_REPORT,
        serde_json::json!({
            "number": 1, "status": "triaged", "add_tags": ["item:061", "severity:medium"],
            "note": "queued as task 061", "from": "claude",
        }),
    ));
    assert_eq!(
        r["tags"],
        serde_json::json!([
            "type:flake",
            "severity:medium",
            "status:triaged",
            "item:061"
        ])
    );

    // Closing needs a reason.
    assert_eq!(
        err_kind(fx.call(
            op::UPDATE_REPORT,
            serde_json::json!({ "number": 1, "status": "resolved" })
        )),
        ErrorKind::BadArgs
    );
    ok_data(fx.call(
        op::UPDATE_REPORT,
        serde_json::json!({ "number": 1, "status": "resolved", "note": "fixed in abc123" }),
    ));

    let doc = fx.read(&reply.path);
    assert!(
        doc.contains("> Tags: type:flake severity:medium status:resolved item:061"),
        "{doc}"
    );
    assert!(doc.contains("## Log\n\n- "), "{doc}");
    assert!(
        doc.contains(
            "· claude · +item:061; +severity:medium; status open → triaged: queued as task 061"
        ),
        "{doc}"
    );
    assert!(
        doc.contains("· anon · status triaged → resolved: fixed in abc123"),
        "{doc}"
    );
    let index = fx.read("growlight/reports/index.md");
    assert!(
        index.contains("| flake | medium | resolved | item:061 |"),
        "{index}"
    );
    let (intent, payload) = fx.tip_intent();
    assert_eq!(intent, "report_updated");
    assert_eq!(payload["status"], "resolved");

    // Daemon namespaces and a lone type can't be removed; no-op updates refused.
    for args in [
        serde_json::json!({ "number": 1, "remove_tags": ["type:flake"] }),
        serde_json::json!({ "number": 1, "remove_tags": ["status:resolved"] }),
        serde_json::json!({ "number": 1, "add_tags": ["by:mallory"] }),
        serde_json::json!({ "number": 1 }),
    ] {
        assert_eq!(
            err_kind(fx.call(op::UPDATE_REPORT, args)),
            ErrorKind::BadArgs
        );
    }
    assert_eq!(
        err_kind(fx.call(
            op::UPDATE_REPORT,
            serde_json::json!({ "number": 9, "note": "x" })
        )),
        ErrorKind::NotFound
    );
}

#[test]
fn list_reports_matches_every_tag_and_namespace_wildcards() {
    let fx = Fixture::start();
    file(
        &fx,
        serde_json::json!({ "title": "a", "body": "b", "tags": ["type:bug", "area:fuse"] }),
    );
    file(
        &fx,
        serde_json::json!({ "title": "b", "body": "b", "tags": ["type:bug"] }),
    );
    file(
        &fx,
        serde_json::json!({ "title": "c", "body": "b", "tags": ["type:idea", "area:tui"] }),
    );

    let list = |tags: serde_json::Value| -> Vec<u32> {
        let r: ListReportsReply = serde_json::from_value(ok_data(
            fx.call(op::LIST_REPORTS, serde_json::json!({ "tags": tags })),
        ))
        .unwrap();
        r.reports.into_iter().map(|r| r.number).collect()
    };
    assert_eq!(list(serde_json::json!([])), [1, 2, 3]);
    assert_eq!(list(serde_json::json!(["type:bug"])), [1, 2]);
    assert_eq!(list(serde_json::json!(["area:*"])), [1, 3]);
    assert_eq!(list(serde_json::json!(["type:bug", "area:*"])), [1]);
    assert_eq!(list(serde_json::json!(["status:open", "type:idea"])), [3]);
    assert_eq!(
        err_kind(fx.call(
            op::LIST_REPORTS,
            serde_json::json!({ "tags": ["type:nope"] })
        )),
        ErrorKind::BadArgs
    );
}

/// The index is derived: a generic edit of a report re-derives it, and a
/// listed report is a referenced record (archive it, don't unlink it).
#[test]
fn reports_index_follows_generic_edits_and_refuses_unlink() {
    let fx = Fixture::start();
    let reply = file(
        &fx,
        serde_json::json!({ "title": "x", "body": "b", "tags": ["type:finding"] }),
    );
    ok_data(fx.call(
        op::PATCH_FILE,
        serde_json::json!({ "path": reply.path, "old": "status:open", "new": "status:triaged" }),
    ));
    assert!(
        fx.read("growlight/reports/index.md")
            .contains("| finding |  | triaged |")
    );
    assert_eq!(
        err_kind(fx.call(op::UNLINK, serde_json::json!({ "path": reply.path }))),
        ErrorKind::ReferencedElsewhere
    );
}
