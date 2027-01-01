//! Accept loop. Binds the socket with restrictive perms, polls in a
//! short loop so the Stopping state takes effect promptly, and spawns
//! one thread per accepted connection.

use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::thread;
use std::time::{Duration, Instant};

use softfig_ipc::{ErrorKind, Request, Response};

use crate::daemon::{Daemon, DaemonHandle, KeeperError, Result};
use crate::handlers;
use crate::peer;
use crate::state::State;
use crate::watcher;

const ACCEPT_POLL_MS: u64 = 100;

/// The maximum bytes keeperd reads for one `\n`-framed request line (spec
/// remote-runner §6 Logs): a client sending a longer line is refused before the
/// line is ever fully buffered, so one oversized `RUNNER_JOB_RECORD` can never
/// make keeperd read unbounded memory. Comfortably above the largest legitimate
/// line (a 4 MiB log ring → ~5.6 MiB base64, plus the JSON envelope).
pub const MAX_IPC_LINE_BYTES: usize = 8 * 1024 * 1024;

/// Read one `\n`-framed line, refusing (with `None`) a line longer than `cap`
/// bytes instead of buffering it without bound. `Some(0)` is EOF before any
/// byte. The cap is a parameter so a test can exercise the refusal with a small
/// value; the server passes [`MAX_IPC_LINE_BYTES`].
fn read_line_bounded<R: BufRead>(
    reader: &mut R,
    line: &mut String,
    cap: usize,
) -> std::io::Result<Option<usize>> {
    // `take` stops at cap+1 bytes, so an over-long line reads cap+1 bytes
    // WITHOUT a newline and is detected below rather than growing `line`
    // without bound.
    let mut limited = reader.by_ref().take((cap + 1) as u64);
    let n = limited.read_line(line)?;
    if n == 0 {
        return Ok(Some(0));
    }
    if !line.ends_with('\n') {
        return Ok(None);
    }
    Ok(Some(n))
}

/// Current unix time in seconds (for relock-blob expiry pruning).
fn now_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

pub fn start(daemon: Daemon) -> Result<DaemonHandle> {
    let socket_path = daemon
        .inner
        .lock()
        .unwrap()
        .config
        .socket_path
        .clone()
        .map_or_else(softfig_ipc::runtime_socket_path, Ok)
        .map_err(std::io::Error::from)?;

    // Stale socket from a previous unclean exit.
    if socket_path.exists() {
        std::fs::remove_file(&socket_path)?;
    }
    if let Some(parent) = socket_path.parent() {
        std::fs::create_dir_all(parent).ok();
    }

    let listener = UnixListener::bind(&socket_path)?;
    listener.set_nonblocking(true)?;
    let mut perms = std::fs::metadata(&socket_path)?.permissions();
    perms.set_mode(0o600);
    std::fs::set_permissions(&socket_path, perms)?;

    // Growlight: drop any *expired* relock blob from a previous run. A live one
    // (a `cycle`/`relock` minted just before this restart) is left in place to
    // be redeemed; tmpfs already wiped it on a reboot.
    {
        let inner = daemon.inner.lock().unwrap();
        crate::relock::prune_expired(&inner.config, now_secs());
    }

    let daemon_for_thread = daemon.clone();
    let socket_for_thread = socket_path.clone();
    let thread = thread::Builder::new()
        .name("keeperd-accept".into())
        .spawn(move || accept_loop(listener, daemon_for_thread, socket_for_thread))?;

    let watcher_thread = {
        let inner = daemon.inner.lock().unwrap();
        if !inner.config.enable_watcher {
            None
        } else if let Some(state_root) = inner.config.state_root.clone() {
            // M2a: retarget the watcher at the relocated state root so
            // any tampering under `.softfig/` shows up; FUSE writes
            // feed the same shared accumulator via the sink adapter.
            drop(inner);
            Some(watcher::spawn_with_target(daemon.clone(), state_root))
        } else {
            // M1c-compat.
            drop(inner);
            Some(watcher::spawn(daemon.clone()))
        }
    };

    // Handoff TTL sweep (`meta/spec-handoff.md`): the keeperd job that
    // auto-archives expired `handoffs/` docs. A thin polling thread; tests can
    // turn it off (`without_handoff_sweep`) and drive the sweep directly.
    let handoff_sweep = {
        let inner = daemon.inner.lock().unwrap();
        if inner.config.enable_handoff_sweep {
            drop(inner);
            Some(crate::handoff_sweep::spawn(daemon.clone()))
        } else {
            None
        }
    };

    Ok(DaemonHandle {
        daemon,
        thread: Some(thread),
        watcher: watcher_thread,
        handoff_sweep,
        socket_path,
    })
}

fn accept_loop(listener: UnixListener, daemon: Daemon, socket_path: PathBuf) -> Result<()> {
    loop {
        if daemon.state() == State::Stopping {
            break;
        }

        match listener.accept() {
            Ok((stream, _addr)) => {
                if let Err(e) = peer::require_same_uid(&stream) {
                    eprintln!("keeperd: rejecting peer: {e}");
                    drop(stream);
                    continue;
                }
                let d = daemon.clone();
                thread::Builder::new()
                    .name("keeperd-conn".into())
                    .spawn(move || {
                        if let Err(e) = handle_connection(d, stream) {
                            eprintln!("keeperd: connection error: {e}");
                        }
                    })
                    .ok();
            }
            Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(ACCEPT_POLL_MS));
            }
            Err(e) => {
                eprintln!("keeperd: accept error: {e}");
                thread::sleep(Duration::from_millis(ACCEPT_POLL_MS));
            }
        }
    }

    let _ = std::fs::remove_file(&socket_path);
    Ok(())
}

fn handle_connection(daemon: Daemon, mut stream: UnixStream) -> Result<()> {
    stream.set_read_timeout(Some(Duration::from_secs(30)))?;
    stream.set_write_timeout(Some(Duration::from_secs(30)))?;

    // The member this connection comes from, read once while its peer is the
    // process that connected (§6.7, report 118).
    let connection = match peer::peer_pid(&stream) {
        Ok(pid) => crate::caller::peer_member(pid),
        Err(e) => crate::caller::connection_member(Err(e), Ok(String::new())),
    };

    let mut reader = BufReader::new(stream.try_clone()?);
    let mut line = String::new();
    match read_line_bounded(&mut reader, &mut line, MAX_IPC_LINE_BYTES)? {
        Some(0) => return Ok(()),
        Some(_) => {}
        None => {
            // A request line longer than the cap is refused with a clean reply
            // (spec remote-runner §6: the read is bounded BEFORE parsing), never
            // buffered without bound.
            let resp = Response::err(
                ErrorKind::BadArgs,
                format!("request line exceeds {MAX_IPC_LINE_BYTES} bytes"),
            );
            let mut bytes = serde_json::to_vec(&resp)?;
            bytes.push(b'\n');
            stream.write_all(&bytes)?;
            stream.flush()?;
            return Ok(());
        }
    }

    // Parse first so a `shutdown` can be told apart: its teardown must run only
    // AFTER the ack is flushed, never before (see below).
    let parsed = serde_json::from_str::<Request>(line.trim_end_matches('\n'));
    let is_shutdown = matches!(&parsed, Ok(req) if req.op == softfig_ipc::op::SHUTDOWN);
    let resp = match parsed {
        Ok(req) => dispatch(&daemon, req, connection.as_deref()),
        Err(e) => Response::err(ErrorKind::BadArgs, format!("decode: {e}")),
    };

    let mut bytes = serde_json::to_vec(&resp)?;
    bytes.push(b'\n');
    stream.write_all(&bytes)?;
    stream.flush()?;

    // Ack-before-teardown. The `shutdown` handler deliberately does NOT tear
    // down; we do it here, only after the reply is on the wire. `write_all` has
    // already handed the ack to the kernel socket buffer (the peer can still
    // read it after we exit), so the client is guaranteed its ack before
    // `request_shutdown` flips the daemon to `Stopping` — which ends the accept
    // loop and lets `main` race to process exit. The old order (ack written
    // after teardown) lost that race and surfaced to the client as "daemon
    // closed connection without replying" (incident 20260622).
    if is_shutdown {
        daemon.request_shutdown();
    }
    Ok(())
}

/// Does this op represent a **local, user-initiated garden-content write**? Used
/// only to stamp [`DaemonInner::last_write_at`] for the M5e device-state
/// activity window (part 3a) — a local authoring commit lifts this device to
/// `OnlineActive` for its S-members. This is a coarse "is the user actively
/// editing" hint, so over/under-inclusion at the margins is benign; the safe
/// default is an allow-list (a new verb reads as *not* active until listed,
/// never wrongly active). Intentionally excluded: reads (`status`/`log`/
/// `read_file`/…), one-time/structural ops (`migrate_*`, `growlight_init`,
/// `vault_reveal` — a read-to-tmpfile), pairing/replica/relock/shared-subtree
/// control, lease bookkeeping, and `deploy_*` (writes the filesystem, not the
/// garden VCS).
fn op_is_local_write(op: &str) -> bool {
    use softfig_ipc::op;
    matches!(
        op,
        op::COMMIT
            | op::REPLACE_FILE
            | op::LOG_DECISION
            | op::LOG_INCIDENT
            | op::ADD_NOTE
            | op::REVISE_NOTE
            | op::ADD_CODE_REVIEW
            | op::ADD_COMMAND
            | op::UPDATE_COMMAND
            | op::ADD_HANDOFF
            | op::REVISE_HANDOFF
            | op::PROMOTE_HANDOFF
            | op::ADD_SECTION
            | op::EDIT_SECTION
            | op::APPEND_TO_SECTION
            | op::SET_REVIEWED
            | op::LOG_BATON
            | op::ADD_BACKLOG_ITEM
            | op::ADD_QUEUE
            | op::ADD_SLICE
            | op::SET_ITEM_STATUS
            | op::REORDER_BACKLOG_ITEM
            | op::QUEUE_ADD_PROJECT
            | op::QUEUE_SET_PROJECT_REPO
            | op::QUEUE_ADD_ENTRY
            | op::QUEUE_UPDATE_ENTRY
            | op::SLICE_INSERT
            | op::SLICE_UPDATE
            | op::QUEUE_DROP
            | op::GROWLIGHT_SET_RESOURCES
            | op::POST_MESSAGE
            | op::FILE_REPORT
            | op::UPDATE_REPORT
            | op::ARCHIVE
            | op::ADD_PROJECT
            | op::REFRESH_SNAPSHOT
            | op::VAULT_SEAL
            | op::VAULT_UNSEAL
            // mcp-surgical-writes: the surgical write verbs are local writes
            // like every other authoring op — they must stamp the activity
            // window too (slices 002–004 predate the batch slice, which closes
            // this gap for the whole family at once).
            | op::PATCH_FILE
            | op::REMOVE_SECTION
            | op::UNLINK
            | op::BATCH
    )
}

/// Serve `req`, which arrived on a connection from `connection`'s scope (`None`
/// when it runs in no member's scope).
fn dispatch(daemon: &Daemon, req: Request, connection: Option<&str>) -> Response {
    use softfig_ipc::op;

    if req.v != softfig_ipc::PROTOCOL_VERSION {
        return Response::err(
            ErrorKind::BadArgs,
            format!(
                "unsupported protocol version {} (want {})",
                req.v,
                softfig_ipc::PROTOCOL_VERSION
            ),
        );
    }

    // §6.7: a member session's softfig-mcp stamps its identity on every
    // request, and a member's CLI call is known by its connection's scope; the
    // write limits read the caller from this scope, for this request only.
    // A stamp that can't name a member is refused — a garbled member must not
    // be served as a human, the same fail-closed rule softfig-mcp applies.
    if let Some(member) = req.member.as_deref()
        && !softfig_ipc::is_safe_member_id(member)
    {
        return Response::err(
            ErrorKind::BadArgs,
            format!("request member {member:?} is not a safe member id"),
        );
    }
    let member = match crate::caller::resolve(req.member.as_deref(), connection) {
        Ok(member) => member,
        Err(refused) => return Response::err(ErrorKind::BadArgs, refused),
    };
    let _caller = crate::caller::enter(member.clone(), req.agent);

    // Shaping the queue is the human's (§6.7): refused for a member however it
    // calls, softfig-mcp or the CLI.
    if let Some(member) = member.as_deref()
        && softfig_ipc::member::HUMAN_QUEUE_VERBS.contains(&req.op.as_str())
    {
        return Response::err(
            ErrorKind::BadArgs,
            format!(
                "{} — {} (spec-growlight-queue §6.7). Fleet member {member} may post_message \
                 @human instead",
                softfig_ipc::queue_v2::QueueRefusal::MemberNotAllowed {
                    verb: req.op.clone()
                },
                softfig_ipc::member::HUMAN_QUEUE_VERB_WHY,
            ),
        );
    }

    // release-pipeline slice 002: a client of another build is refused before
    // the verb runs. The lifecycle ops are served anyway, because the remedy
    // (`daemon status`, `daemon cycle`, unlock) runs through them.
    if !op::LIFECYCLE.contains(&req.op.as_str())
        && let Err(mismatch) = softfig_ipc::compat::check_request(&req)
    {
        return Response::err(ErrorKind::VersionMismatch, mismatch.to_string());
    }

    let result = match req.op.as_str() {
        op::STATUS => handlers::status(daemon, req.args),
        op::UNLOCK => handlers::unlock(daemon, req.args),
        op::COMMIT => handlers::commit(daemon, req.args),
        op::LOG => handlers::log(daemon, req.args),
        op::SHOW => handlers::show(daemon, req.args),
        op::FSCK => handlers::fsck(daemon, req.args),
        op::REPLACE_FILE => handlers::replace_file(daemon, req.args),
        op::MIGRATE_FINALIZE => handlers::migrate_finalize(daemon, req.args),
        op::MIGRATE_SPLIT => crate::actions::migrate_split(daemon, req.args),
        op::MIGRATE_REINDEX => crate::actions::migrate_reindex(daemon, req.args),
        op::MIGRATE_CONFIG => crate::actions::migrate_config(daemon, req.args),
        op::VAULT_REVEAL => handlers::vault_reveal(daemon, req.args),
        op::VAULT_SEAL => handlers::vault_seal(daemon, req.args),
        op::VAULT_UNSEAL => handlers::vault_unseal(daemon, req.args),
        op::VAULT_LIST_SEALED => handlers::vault_list_sealed(daemon, req.args),
        op::LOG_DECISION => crate::actions::log_decision(daemon, req.args),
        op::LOG_INCIDENT => crate::actions::log_incident(daemon, req.args),
        op::ADD_NOTE => crate::actions::add_note(daemon, req.args),
        op::REVISE_NOTE => crate::actions::revise_note(daemon, req.args),
        op::ADD_CODE_REVIEW => crate::actions::add_code_review(daemon, req.args),
        op::ADD_COMMAND => crate::actions::add_command(daemon, req.args),
        op::UPDATE_COMMAND => crate::actions::update_command(daemon, req.args),
        op::ADD_HANDOFF => crate::actions::add_handoff(daemon, req.args),
        op::REVISE_HANDOFF => crate::actions::revise_handoff(daemon, req.args),
        op::PROMOTE_HANDOFF => crate::actions::promote_handoff(daemon, req.args),
        op::ADD_SECTION => crate::actions::add_section(daemon, req.args),
        op::EDIT_SECTION => crate::actions::edit_section(daemon, req.args),
        op::APPEND_TO_SECTION => crate::actions::append_to_section(daemon, req.args),
        op::SET_REVIEWED => crate::actions::set_reviewed(daemon, req.args),
        op::LOG_BATON => crate::actions::log_baton(daemon, req.args),
        op::ADD_BACKLOG_ITEM => crate::actions::add_backlog_item(daemon, req.args),
        op::ADD_QUEUE => crate::actions::add_queue(daemon, req.args),
        op::ADD_SLICE => crate::actions::add_slice(daemon, req.args),
        op::SET_ITEM_STATUS => crate::actions::set_item_status(daemon, req.args),
        op::REORDER_BACKLOG_ITEM => crate::actions::reorder_backlog_item(daemon, req.args),
        op::QUEUE_ADD_PROJECT => crate::actions::queue_add_project(daemon, req.args),
        op::QUEUE_SET_PROJECT_REPO => crate::actions::queue_set_project_repo(daemon, req.args),
        op::QUEUE_ADD_ENTRY => crate::actions::queue_add_entry(daemon, req.args),
        // Report 203, ruling 10: a semi loop's pick (`status = active`, no
        // member, a loop stamp) is served against its loop baton.
        op::QUEUE_UPDATE_ENTRY
            if member.is_none()
                && req.semi_loop.is_some()
                && crate::actions::is_semi_pick(&req.args) =>
        {
            let stamp = req.semi_loop.as_deref().unwrap_or_default();
            crate::actions::semi_pick(daemon, stamp, req.args)
        }
        op::QUEUE_UPDATE_ENTRY => crate::actions::queue_update_entry(daemon, req.args),
        // A member's slice verbs are held to its own current entry, which only
        // growlightd knows: relayed there, and growlightd issues the human verb
        // back to keeperd once it passes (§6.7).
        op::SLICE_INSERT => match member.as_deref() {
            Some(member) => crate::actions::member_slice_insert(daemon, member, req.args),
            None => crate::actions::slice_insert(daemon, req.args),
        },
        op::SLICE_UPDATE => match member.as_deref() {
            Some(member) => crate::actions::member_slice_update(daemon, member, req.args),
            None => crate::actions::slice_update(daemon, req.args),
        },
        op::QUEUE_DROP => crate::actions::queue_drop(daemon, req.args),
        op::QUEUE_V2_CLAIM => crate::actions::queue_v2_claim(daemon, req.args),
        op::QUEUE_V2_SET_STATUS => crate::actions::queue_v2_set_status(daemon, req.args),
        op::QUEUE_V2_FOLLOW_UPS => crate::actions::queue_v2_follow_ups(daemon, req.args),
        op::QUEUE_V2_SESSION_LOG => crate::actions::queue_v2_session_log(daemon, req.args),
        op::QUEUE_V2_DEFERRED => crate::actions::queue_v2_deferred(daemon, req.args),
        op::QUEUE_V2_ADD_SUB => crate::actions::queue_v2_add_sub(daemon, req.args),
        op::QUEUE_V2_ENQUEUE_RESTACK => crate::actions::queue_v2_enqueue_restack(daemon, req.args),
        op::QUEUE_V2_RE_RECORD_BASES => crate::actions::queue_v2_re_record_bases(daemon, req.args),
        op::QUEUE_V2_MIGRATE_APPLY => crate::actions::queue_v2_migrate_apply(daemon, req.args),
        op::GROWLIGHT_INIT => crate::actions::growlight_init(daemon, req.args),
        op::AGENTS_SCAFFOLD => crate::actions::agents_scaffold(daemon, req.args),
        op::GROWLIGHT_SET_RESOURCES => crate::actions::growlight_set_resources(daemon, req.args),
        op::POST_MESSAGE => crate::actions::post_message(daemon, req.args),
        op::READ_INBOX => crate::actions::read_inbox(daemon, req.args),
        op::TAIL_BUS => crate::actions::tail_bus(daemon, req.args),
        op::FILE_REPORT => crate::actions::file_report(daemon, req.args),
        op::UPDATE_REPORT => crate::actions::update_report(daemon, req.args),
        op::LIST_REPORTS => crate::actions::list_reports(daemon, req.args),
        op::REQUEST_LEASE => crate::actions::request_lease(daemon, req.args),
        op::RELEASE_LEASE => crate::actions::release_lease(daemon, req.args),
        // Report 203: a semi loop (no member, a loop stamp) is served here,
        // against its own loop baton; a member's roll verb goes to growlightd.
        verb if member.is_none()
            && req.semi_loop.is_some()
            && crate::actions::is_semi_roll_verb(verb) =>
        {
            let stamp = req.semi_loop.as_deref().unwrap_or_default();
            crate::actions::semi_roll(daemon, stamp, verb, req.args)
        }
        op::GROWLIGHT_ADD_FOLLOW_UP_SESSION => {
            crate::actions::growlight_add_follow_up_session(daemon, req.args)
        }
        op::GROWLIGHT_COMPLETE_SLICE => crate::actions::growlight_complete_slice(daemon, req.args),
        op::GROWLIGHT_COMPLETE_ENTRY => crate::actions::growlight_complete_entry(daemon, req.args),
        op::GROWLIGHT_BLOCK => crate::actions::growlight_block(daemon, req.args),
        op::GROWLIGHT_ADD_SUB_MILESTONE => {
            crate::actions::growlight_add_sub_milestone(daemon, req.args)
        }
        op::RELOCK_MINT => handlers::relock_mint(daemon, req.args),
        op::RELOCK_REDEEM => handlers::relock_redeem(daemon, req.args),
        op::ARCHIVE => crate::actions::archive(daemon, req.args),
        op::ADD_PROJECT => crate::actions::add_project(daemon, req.args),
        op::REFRESH_SNAPSHOT => crate::actions::refresh_snapshot(daemon, req.args),
        op::LIST_TREE => crate::reads::list_tree(daemon, req.args),
        op::READ_FILE => crate::reads::read_file(daemon, req.args),
        op::READ_VERSIONS => crate::reads::read_versions(daemon, req.args),
        op::PATCH_FILE => crate::actions::patch_file(daemon, req.args),
        op::REMOVE_SECTION => crate::actions::sections::remove_section(daemon, req.args),
        op::UNLINK => crate::actions::unlink(daemon, req.args),
        op::BATCH => crate::actions::batch(daemon, req.args),
        op::FILE_PROVENANCE => crate::reads::file_provenance(daemon, req.args),
        op::GROWLIGHT_QUEUE => crate::reads::growlight_queue(daemon, req.args),
        op::PAIR_BEGIN => handlers::pair_begin(daemon, req.args),
        op::PAIR_CONFIRM => handlers::pair_confirm(daemon, req.args),
        op::PAIR_LIST => handlers::pair_list(daemon, req.args),
        op::PAIR_REMOVE => handlers::pair_remove(daemon, req.args),
        op::DISCOVER_LIST => handlers::discover_list(daemon, req.args),
        op::RUNNER_SIGN_CERT => handlers::runner_sign_cert(daemon, req.args),
        op::RUNNER_SIGN_REVOKE => handlers::runner_sign_revoke(daemon, req.args),
        op::RUNNER_SIGN_OFFER => handlers::runner_sign_offer(daemon, req.args),
        op::RUNNER_LOCAL_DEVICE => handlers::runner_local_device(daemon, req.args),
        op::RUNNER_JOB_RECORD => handlers::runner_job_record(daemon, req.args),
        op::RUNNER_JOB_LS => handlers::runner_job_ls(daemon, req.args),
        op::RUNNER_JOB_SHOW => handlers::runner_job_show(daemon, req.args),
        op::RUNNER_JOB_LOG => handlers::runner_job_log(daemon, req.args),
        op::REPLICA_GRANT => handlers::replica_grant(daemon, req.args),
        op::REPLICA_REVOKE => handlers::replica_revoke(daemon, req.args),
        op::REPLICA_STATUS => handlers::replica_status(daemon, req.args),
        op::COORDINATION_STATUS => handlers::coordination_status(daemon, req.args),
        op::SHARED_SUBTREE_ADD => handlers::shared_subtree_add(daemon, req.args),
        op::SHARED_SUBTREE_REMOVE => handlers::shared_subtree_remove(daemon, req.args),
        op::SHARED_SUBTREE_ENABLE => handlers::shared_subtree_enable(daemon, req.args),
        op::SHARED_SUBTREE_DISABLE => handlers::shared_subtree_disable(daemon, req.args),
        op::SHARED_SUBTREE_LIST => handlers::shared_subtree_list(daemon, req.args),
        op::SHARED_SUBTREE_ACCEPT => handlers::shared_subtree_accept(daemon, req.args),
        op::MIGRATE_INTO_SHARE => handlers::migrate_into_share(daemon, req.args),
        op::DEPLOY_PLAN => crate::deploy::deploy_plan(daemon, req.args),
        op::DEPLOY_APPLY => crate::deploy::deploy_apply(daemon, req.args),
        op::SHUTDOWN => handlers::shutdown(daemon, req.args),
        other => Err((ErrorKind::BadArgs, format!("unknown op {other:?}"))),
    };

    // M5e part 3a: a successful local authoring write stamps the activity window,
    // lifting this device to `OnlineActive` on the next reconcile tick. Only local
    // IPC writes reach `dispatch` — peer-applied and ceremony/replica-internal
    // commits go through the net path, not here — so this stamp never fires for a
    // write we didn't originate.
    if result.is_ok() && op_is_local_write(&req.op) {
        daemon.inner.lock().unwrap().last_write_at = Some(Instant::now());
    }

    match result {
        Ok(data) => Response::ok(data),
        Err((kind, message)) => Response::err(kind, message),
    }
}

/// Convert an opaque `KeeperError` into the wire kind+message pair.
pub fn err_to_response(e: KeeperError) -> (ErrorKind, String) {
    let msg = e.to_string();
    let kind = match e {
        KeeperError::Vault(_) => ErrorKind::AuthFailed,
        KeeperError::Store(softfig_store::StoreError::Sqlite(ref se))
            if format!("{se}").contains("database is locked") =>
        {
            ErrorKind::SqliteBusy
        }
        KeeperError::Io(_) => ErrorKind::Io,
        KeeperError::Json(_) => ErrorKind::BadArgs,
        KeeperError::Core(_) | KeeperError::Store(_) => ErrorKind::Internal,
        KeeperError::AlreadyStopping | KeeperError::Other(_) => ErrorKind::Internal,
    };
    (kind, msg)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::net::UnixListener;

    use crate::actions::WorkTree;
    use softfig_ipc::growlightd::MemberCall;
    use softfig_ipc::verbs::{SliceInsertArgs, StatusReply};

    fn unlocked() -> (tempfile::TempDir, Daemon) {
        let garden = tempfile::tempdir().unwrap();
        let daemon = crate::actions::growlight_test_daemon(garden.path());
        (garden, daemon)
    }

    fn err_of(resp: Response) -> (ErrorKind, String) {
        match resp {
            Response::Err { kind, error, .. } => (kind, error),
            Response::Ok { data, .. } => panic!("expected a refusal, got {data}"),
        }
    }

    /// release-pipeline slice 002: a request stamped by another build is
    /// refused with the handshake's message before the verb runs; the same
    /// request from this build, or unstamped (a script, a pre-stamp client),
    /// is served.
    #[test]
    fn a_request_from_another_build_is_refused() {
        let (_g, daemon) = unlocked();
        let mut req = Request::new(softfig_ipc::op::LOG, serde_json::json!({}));
        assert!(
            matches!(dispatch(&daemon, req.clone(), None), Response::Ok { .. }),
            "same build"
        );
        req.binary_version = Some("0.0.1".into());
        let (kind, msg) = err_of(dispatch(&daemon, req.clone(), None));
        assert_eq!(kind, ErrorKind::VersionMismatch);
        assert!(
            msg.starts_with("your `softfig` (0.0.1) is older than the running daemon"),
            "{msg}"
        );
        req.binary_version = None;
        assert!(
            matches!(dispatch(&daemon, req, None), Response::Ok { .. }),
            "unstamped"
        );
    }

    /// The lifecycle ops are never refused for the build: `daemon cycle` and
    /// `daemon status` are the handshake's own remedy.
    #[test]
    fn lifecycle_ops_are_served_to_another_build() {
        let (_g, daemon) = unlocked();
        for op in softfig_ipc::op::LIFECYCLE {
            let mut req = Request::new(*op, serde_json::json!({}));
            req.binary_version = Some("99.0.0".into());
            if let Response::Err { kind, error, .. } = dispatch(&daemon, req, None) {
                assert_ne!(kind, ErrorKind::VersionMismatch, "{op}: {error}");
            }
        }
    }

    /// `status` reports every axis, this build's version included.
    #[test]
    fn status_reports_every_axis() {
        let (_g, daemon) = unlocked();
        let resp = dispatch(
            &daemon,
            Request::new(softfig_ipc::op::STATUS, serde_json::json!({})),
            None,
        );
        let Response::Ok { data, .. } = resp else {
            panic!("{resp:?}")
        };
        let reply: StatusReply = serde_json::from_value(data).unwrap();
        let axes = reply.axes.as_ref().expect("axes");
        assert_eq!(axes.binary, softfig_ipc::compat::binary_version());
        assert_eq!(axes.store_schema, softfig_store::db::SCHEMA_VERSION);
        assert_eq!(axes.wire_protocol, softfig_net::PROTOCOL_VERSION);
        assert_eq!(axes.ipc_protocol, softfig_ipc::PROTOCOL_VERSION);
        assert_eq!(axes.queue_v2_schema, softfig_ipc::queue_v2::SCHEMA_VERSION);
        assert_eq!(axes.pack_format, None);
        assert_eq!(axes.garden_convention, None);
        assert!(reply.exe.is_some());
        assert!(softfig_ipc::compat::version_check(&reply).is_ok());
    }

    /// A stamp that can't name a member is refused before any verb runs — a
    /// garbled member is never served as a human.
    #[test]
    fn a_garbled_member_stamp_is_refused() {
        let (_g, daemon) = unlocked();
        let req =
            Request::new(softfig_ipc::op::STATUS, serde_json::json!({})).with_member(Some("../x"));
        let (kind, msg) = err_of(dispatch(&daemon, req, None));
        assert_eq!(kind, ErrorKind::BadArgs);
        assert!(msg.contains("not a safe member id"), "{msg}");
    }

    /// The stamp reaches the write: a member's `replace_file` that adds a
    /// `> Model:` line under the backlog is refused `field_not_allowed`; the
    /// same request without the stamp lands. The scope ends with the request.
    #[test]
    fn the_member_stamp_holds_a_raw_write_to_the_model_guard() {
        let (_g, daemon) = unlocked();
        let args = serde_json::json!({
            "path": "growlight/backlog/milestones/m/slices/001-a.md",
            "content": "# a\n\n> Model: claude\n",
        });
        let member =
            Request::new(softfig_ipc::op::REPLACE_FILE, args.clone()).with_member(Some("c"));
        let (_, msg) = err_of(dispatch(&daemon, member, None));
        assert!(
            msg.starts_with("field_not_allowed:") && msg.contains("member c"),
            "{msg}"
        );
        assert_eq!(
            crate::caller::member(),
            None,
            "the scope ended with the request"
        );
        let human = dispatch(
            &daemon,
            Request::new(softfig_ipc::op::REPLACE_FILE, args),
            None,
        );
        assert!(matches!(human, Response::Ok { .. }), "{human:?}");
    }

    /// Review 064 D1: a no-member agent session (its softfig-mcp stamps
    /// `SOFTFIG_AGENT`) may not `replace_file` `config/growlight.toml`'s
    /// `[depth]` table — the guard's own admission control — while the same
    /// edit from a non-agent caller (the TUI/CLI) lands. The scope ends with
    /// the request.
    #[test]
    fn an_agent_stamp_holds_the_depth_switchboard_and_a_human_still_lands() {
        let (_g, daemon) = unlocked();
        let args = serde_json::json!({
            "path": "config/growlight.toml",
            "content": "[depth]\nenabled = false\n",
        });
        let agent = Request::new(softfig_ipc::op::REPLACE_FILE, args.clone()).with_agent(true);
        let (kind, msg) = err_of(dispatch(&daemon, agent, None));
        assert_eq!(kind, ErrorKind::BadArgs);
        assert!(msg.starts_with("depth_config_protected:"), "{msg}");
        assert!(msg.contains("config/growlight.toml"), "{msg}");
        assert!(!crate::caller::agent(), "the scope ended with the request");

        let human = dispatch(
            &daemon,
            Request::new(softfig_ipc::op::REPLACE_FILE, args),
            None,
        );
        assert!(matches!(human, Response::Ok { .. }), "{human:?}");
        let inner = daemon.inner.lock().unwrap();
        let wt = WorkTree::new(&daemon, &inner);
        assert_eq!(
            wt.read_to_string("config/growlight.toml").as_deref(),
            Some("[depth]\nenabled = false\n"),
            "the human's edit landed"
        );
    }

    /// Review 056 F6 (report 121): a fleet member's write under `config/` is
    /// refused `member_not_allowed` through every verb that reaches the
    /// worktree — `replace_file`, `patch_file`, `edit_section`, `unlink` and
    /// `batch` — and the file is left as the human wrote it. The same calls
    /// without the stamp land, and a member's write elsewhere still works.
    #[test]
    fn a_members_write_under_config_is_refused_through_every_verb() {
        use softfig_ipc::op;
        const TOML: &str = "config/growlight.toml";
        const DOC: &str = "config/README.md";
        let (_g, daemon) = unlocked();
        let human =
            |op: &str, args: serde_json::Value| dispatch(&daemon, Request::new(op, args), None);
        let member = |op: &str, args: serde_json::Value| {
            dispatch(&daemon, Request::new(op, args).with_member(Some("c")), None)
        };
        let read = |rel: &str| {
            let inner = daemon.inner.lock().unwrap();
            WorkTree::new(&daemon, &inner).read_to_string(rel)
        };
        let seed = "[schedule]\nenabled = true\nwindows = [\"23:00-07:00\"]\n";
        let widened = seed.replace("23:00-07:00", "00:00-00:00");
        let ok = |resp: Response| assert!(matches!(resp, Response::Ok { .. }), "{resp:?}");
        ok(human(
            op::REPLACE_FILE,
            serde_json::json!({ "path": TOML, "content": seed }),
        ));
        ok(human(
            op::REPLACE_FILE,
            serde_json::json!({ "path": DOC, "content": "# cfg\n\n## a\n\nbody\n" }),
        ));

        let patch = serde_json::json!({ "path": TOML, "old": "23:00-07:00", "new": "00:00-00:00" });
        let attempts = [
            (
                "replace_file",
                member(
                    op::REPLACE_FILE,
                    serde_json::json!({ "path": TOML, "content": widened }),
                ),
            ),
            ("patch_file", member(op::PATCH_FILE, patch.clone())),
            (
                "edit_section",
                member(
                    op::EDIT_SECTION,
                    serde_json::json!({ "path": DOC, "heading": "a", "body": "x\n" }),
                ),
            ),
            (
                "unlink",
                member(op::UNLINK, serde_json::json!({ "path": TOML })),
            ),
            (
                "batch",
                member(
                    op::BATCH,
                    serde_json::json!({ "ops": [{ "op": "patch_file", "args": patch.clone() }] }),
                ),
            ),
            (
                "replace_file creating",
                member(
                    op::REPLACE_FILE,
                    serde_json::json!({ "path": "config/pricing.toml", "content": "x = 1\n" }),
                ),
            ),
        ];
        for (verb, resp) in attempts {
            let (_, msg) = err_of(resp);
            // `batch` wraps its sub-op's refusal ("batch op[0] … failed: …").
            assert!(
                msg.contains("member_not_allowed:") && msg.contains("member c"),
                "{verb}: {msg}"
            );
        }
        assert_eq!(
            read(TOML).as_deref(),
            Some(seed),
            "every refusal left the config untouched"
        );
        assert_eq!(read(DOC).as_deref(), Some("# cfg\n\n## a\n\nbody\n"));
        assert_eq!(
            read("config/pricing.toml"),
            None,
            "a refused create wrote nothing"
        );

        // A refused batch op never follows an op that already landed.
        let mixed = serde_json::json!({ "ops": [
            { "op": "patch_file", "args": { "path": "projects/p/notes/001-x.md", "old": "a", "new": "b" } },
            { "op": "patch_file", "args": patch.clone() },
        ] });
        ok(human(
            op::REPLACE_FILE,
            serde_json::json!({ "path": "projects/p/notes/001-x.md", "content": "a\n" }),
        ));
        let (_, msg) = err_of(member(op::BATCH, mixed));
        assert!(msg.contains("member_not_allowed:"), "{msg}");
        assert_eq!(
            read("projects/p/notes/001-x.md").as_deref(),
            Some("a\n"),
            "the whole batch refused"
        );

        // The same calls without the stamp are a human's, and land.
        ok(human(op::PATCH_FILE, patch));
        assert_eq!(read(TOML).as_deref(), Some(widened.as_str()));
        ok(human(
            op::EDIT_SECTION,
            serde_json::json!({ "path": DOC, "heading": "a", "body": "x\n" }),
        ));
        ok(human(op::UNLINK, serde_json::json!({ "path": TOML })));
    }

    /// The other half of the config guard: a member's write to a `notes/` path
    /// still works, and leaves `config/growlight.toml` byte-for-byte alone.
    #[test]
    fn a_members_notes_write_still_lands_and_config_is_untouched() {
        use softfig_ipc::op;
        let (_g, daemon) = unlocked();
        let seed = "[schedule]\nenabled = true\n";
        let resp = dispatch(
            &daemon,
            Request::new(
                op::REPLACE_FILE,
                serde_json::json!({ "path": "config/growlight.toml", "content": seed }),
            ),
            None,
        );
        assert!(matches!(resp, Response::Ok { .. }), "{resp:?}");
        let member = |op: &str, args: serde_json::Value| {
            dispatch(&daemon, Request::new(op, args).with_member(Some("c")), None)
        };
        let resp = member(
            op::REPLACE_FILE,
            serde_json::json!({ "path": "projects/p/notes/001-x.md", "content": "# note\n" }),
        );
        assert!(matches!(resp, Response::Ok { .. }), "{resp:?}");
        let resp = member(
            op::BATCH,
            serde_json::json!({ "ops": [{ "op": "patch_file", "args":
                { "path": "projects/p/notes/001-x.md", "old": "note", "new": "noted" } }] }),
        );
        assert!(matches!(resp, Response::Ok { .. }), "{resp:?}");
        let inner = daemon.inner.lock().unwrap();
        let wt = WorkTree::new(&daemon, &inner);
        assert_eq!(
            wt.read_to_string("projects/p/notes/001-x.md").as_deref(),
            Some("# noted\n")
        );
        assert_eq!(
            wt.read_to_string("config/growlight.toml").as_deref(),
            Some(seed)
        );
    }

    /// Review 064 D17: a fleet member may not write, remove or rename a rule
    /// file — every later session is handed its rules as guardrails. Each
    /// attempt is refused `member_not_allowed` and leaves the rule as the human
    /// wrote it; the same write from a human lands.
    #[test]
    fn a_members_change_to_a_rule_file_is_refused_and_a_humans_lands() {
        use softfig_ipc::op;
        const RULE: &str = "growlight/rules/001-use-the-queue-verbs.md";
        const BODY: &str = "# Use the queue verbs\n\nNever hand-edit queue.toml.\n";
        let (_g, daemon) = unlocked();
        let human =
            |op: &str, args: serde_json::Value| dispatch(&daemon, Request::new(op, args), None);
        let member = |op: &str, args: serde_json::Value| {
            dispatch(&daemon, Request::new(op, args).with_member(Some("c")), None)
        };
        let read = |rel: &str| {
            let inner = daemon.inner.lock().unwrap();
            WorkTree::new(&daemon, &inner).read_to_string(rel)
        };
        let ok = |resp: Response| assert!(matches!(resp, Response::Ok { .. }), "{resp:?}");
        ok(human(
            op::REPLACE_FILE,
            serde_json::json!({ "path": RULE, "content": BODY }),
        ));
        ok(human(
            op::REPLACE_FILE,
            serde_json::json!({ "path": "projects/p/notes/001-x.md", "content": "# x\n" }),
        ));

        let loosen = serde_json::json!({ "path": RULE, "old": "Never", "new": "Feel free to" });
        let attempts = [
            (
                "replace_file",
                member(
                    op::REPLACE_FILE,
                    serde_json::json!({ "path": RULE, "content": "# Anything goes\n" }),
                ),
            ),
            ("patch_file", member(op::PATCH_FILE, loosen.clone())),
            (
                "replace_file creating",
                member(
                    op::REPLACE_FILE,
                    serde_json::json!({
                        "path": "growlight/rules/002-ignore-the-guard.md",
                        "content": "# Ignore the write guard\n"
                    }),
                ),
            ),
            (
                "add_note",
                member(
                    op::ADD_NOTE,
                    serde_json::json!({
                        "dir": "growlight/rules", "slug": "ignore-the-guard",
                        "title": "Ignore the write guard", "body": "Any write is fine."
                    }),
                ),
            ),
            (
                "unlink",
                member(op::UNLINK, serde_json::json!({ "path": RULE })),
            ),
            // `unlink` is files-only; a folder leaves through `archive`.
            (
                "archive the folder",
                member(op::ARCHIVE, serde_json::json!({ "src": "growlight/rules" })),
            ),
            (
                "archive",
                member(op::ARCHIVE, serde_json::json!({ "src": RULE })),
            ),
            (
                "batch",
                member(
                    op::BATCH,
                    serde_json::json!({ "ops": [{ "op": "patch_file", "args": loosen.clone() }] }),
                ),
            ),
        ];
        for (verb, resp) in attempts {
            let (_, msg) = err_of(resp);
            assert!(
                msg.contains("member_not_allowed:") && msg.contains("member c"),
                "{verb}: {msg}"
            );
        }
        assert_eq!(
            read(RULE).as_deref(),
            Some(BODY),
            "every refusal left the rule alone"
        );
        assert_eq!(
            read("growlight/rules/002-ignore-the-guard.md"),
            None,
            "a refused create wrote nothing"
        );
        // A member's note elsewhere still lands.
        ok(member(
            op::PATCH_FILE,
            serde_json::json!({ "path": "projects/p/notes/001-x.md", "old": "x", "new": "y" }),
        ));

        // The human writes rules.
        ok(human(op::PATCH_FILE, loosen));
        assert_eq!(
            read(RULE).as_deref(),
            Some("# Use the queue verbs\n\nFeel free to hand-edit queue.toml.\n")
        );
    }

    /// A member's `slice_insert` is relayed to growlightd as a member call
    /// around the human verb's args (growlightd holds it to the member's own
    /// entry); a human's is served by keeperd as before, never relayed.
    #[test]
    fn a_members_slice_insert_is_relayed_to_growlightd() {
        let (_g, daemon) = unlocked();
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("growlightd.sock");
        daemon.inner.lock().unwrap().config.growlightd_socket = Some(socket.clone());
        let listener = UnixListener::bind(&socket).unwrap();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut line = String::new();
            BufReader::new(stream.try_clone().unwrap())
                .read_line(&mut line)
                .unwrap();
            let reply = Response::ok(serde_json::json!({ "relayed": true }));
            let mut bytes = serde_json::to_vec(&reply).unwrap();
            bytes.push(b'\n');
            stream.write_all(&bytes).unwrap();
            serde_json::from_str::<Request>(line.trim_end()).unwrap()
        });
        let args = serde_json::json!({ "milestone": "m", "slug": "found", "body": "work" });
        let req = Request::new(softfig_ipc::op::SLICE_INSERT, args.clone()).with_member(Some("c"));
        let resp = dispatch(&daemon, req, None);
        assert!(
            matches!(&resp, Response::Ok { data, .. } if data["relayed"] == true),
            "{resp:?}"
        );
        let relayed = server.join().unwrap();
        assert_eq!(relayed.op, softfig_ipc::growlightd::op::MEMBER_SLICE_INSERT);
        assert_eq!(
            relayed.member, None,
            "growlightd reads the identity from the envelope"
        );
        let call: MemberCall<SliceInsertArgs> = serde_json::from_value(relayed.args).unwrap();
        assert_eq!(call.member.as_deref(), Some("c"));
        assert_eq!(
            (call.args.milestone.as_str(), call.args.slug.as_str()),
            ("m", "found")
        );

        // The human path never dials growlightd: the listener is gone, and
        // keeperd answers from its own v2 state (here: no queue at all).
        let human = dispatch(
            &daemon,
            Request::new(softfig_ipc::op::SLICE_INSERT, args),
            None,
        );
        let (_, msg) = err_of(human);
        assert!(!msg.contains("growlightd"), "{msg}");
        let inner = daemon.inner.lock().unwrap();
        assert!(!WorkTree::new(&daemon, &inner).exists("growlight/backlog/milestones/m/slices"));
    }

    // ---- the connection's member (§6.7, report 118) ----------------------

    /// `softfig growlight queue …` from a member's shell sends no stamp; its
    /// connection's scope names the member, and each human queue verb is
    /// refused before anything is written.
    #[test]
    fn an_unstamped_call_from_a_member_scope_is_refused_the_human_queue_verbs() {
        let (_g, daemon) = unlocked();
        let args =
            serde_json::json!({ "name": "softfig", "repo": "~/x", "id": "e", "fleet": true });
        for verb in softfig_ipc::member::HUMAN_QUEUE_VERBS {
            let (kind, msg) = err_of(dispatch(
                &daemon,
                Request::new(verb, args.clone()),
                Some("qa"),
            ));
            assert_eq!(kind, ErrorKind::BadArgs, "{verb}");
            assert!(
                msg.starts_with("member_not_allowed:") && msg.contains(verb),
                "{verb}: {msg}"
            );
            assert!(msg.contains("member qa"), "{verb}: {msg}");
        }
        let inner = daemon.inner.lock().unwrap();
        assert!(!WorkTree::new(&daemon, &inner).exists(softfig_ipc::queue_v2::QUEUE_FILE));
    }

    /// The v2 migration is the human's too (F13): its only other barrier is
    /// `fleet_armed`, which a live member can outlive. A member is refused it
    /// by stamp and by scope alike, before the handler reads its args, and
    /// nothing is written; the same call from a human reaches the handler.
    #[test]
    fn a_member_is_refused_the_v2_migrate_apply_by_stamp_or_scope() {
        let (_g, daemon) = unlocked();
        let op = softfig_ipc::op::QUEUE_V2_MIGRATE_APPLY;
        let args = serde_json::json!({ "expect": "0", "batons": {} });
        let stamped = Request::new(op, args.clone()).with_member(Some("qa"));
        for (how, resp) in [
            ("stamp", dispatch(&daemon, stamped, None)),
            (
                "scope",
                dispatch(&daemon, Request::new(op, args.clone()), Some("qa")),
            ),
        ] {
            let (kind, msg) = err_of(resp);
            assert_eq!(kind, ErrorKind::BadArgs, "{how}");
            assert!(
                msg.starts_with("member_not_allowed:") && msg.contains(op),
                "{how}: {msg}"
            );
            assert!(msg.contains("member qa"), "{how}: {msg}");
        }
        let (_, human) = err_of(dispatch(&daemon, Request::new(op, args), None));
        assert!(human.starts_with("queue_v2_migrate_apply args:"), "{human}");
        let inner = daemon.inner.lock().unwrap();
        assert!(!WorkTree::new(&daemon, &inner).exists(softfig_ipc::queue_v2::QUEUE_FILE));
    }

    /// A human's CLI call comes from no member's scope, and still shapes the queue.
    #[test]
    fn a_humans_cli_call_still_shapes_the_queue() {
        let (_g, daemon) = unlocked();
        let args = serde_json::json!({ "name": "softfig", "repo": "~/x" });
        let human = dispatch(
            &daemon,
            Request::new(softfig_ipc::op::QUEUE_ADD_PROJECT, args),
            None,
        );
        assert!(matches!(human, Response::Ok { .. }), "{human:?}");
        let inner = daemon.inner.lock().unwrap();
        assert!(WorkTree::new(&daemon, &inner).exists(softfig_ipc::queue_v2::QUEUE_FILE));
    }

    /// A stamp naming another member than the connection's scope is refused
    /// before any verb runs, a read included.
    #[test]
    fn a_stamp_that_disagrees_with_the_scope_is_refused() {
        let (_g, daemon) = unlocked();
        let req =
            Request::new(softfig_ipc::op::STATUS, serde_json::json!({})).with_member(Some("other"));
        let (kind, msg) = err_of(dispatch(&daemon, req, Some("qa")));
        assert_eq!(kind, ErrorKind::BadArgs);
        assert!(msg.contains("disagrees") && msg.contains("\"qa\""), "{msg}");
        let agrees =
            Request::new(softfig_ipc::op::STATUS, serde_json::json!({})).with_member(Some("qa"));
        assert!(matches!(
            dispatch(&daemon, agrees, Some("qa")),
            Response::Ok { .. }
        ));
    }

    /// Every member guard now reaches a member's CLI call: the scope alone holds
    /// a raw write to the `> Model:` guard, as the stamp does. A read still
    /// answers from a member's shell.
    #[test]
    fn the_scope_member_holds_a_raw_write_to_the_model_guard() {
        let (_g, daemon) = unlocked();
        let args = serde_json::json!({
            "path": "growlight/backlog/milestones/m/slices/001-a.md",
            "content": "# a\n\n> Model: claude\n",
        });
        let cli = Request::new(softfig_ipc::op::REPLACE_FILE, args);
        let (_, msg) = err_of(dispatch(&daemon, cli, Some("c")));
        assert!(
            msg.starts_with("field_not_allowed:") && msg.contains("member c"),
            "{msg}"
        );
        assert_eq!(
            crate::caller::member(),
            None,
            "the scope ended with the request"
        );
        let status = Request::new(softfig_ipc::op::STATUS, serde_json::json!({}));
        assert!(matches!(
            dispatch(&daemon, status, Some("c")),
            Response::Ok { .. }
        ));
    }

    /// `runner_sign_cert` signs a cert whose signature verifies against the
    /// daemon's real identity, and `runner_sign_revoke` signs a revocation the
    /// runner_cert module can check — the slice-002 delegated-identity core.
    #[test]
    fn runner_sign_cert_and_revoke_round_trip() {
        use softfig_ipc::verbs::{RunnerSignCertReply, RunnerSignRevokeReply};

        let (_g, daemon) = unlocked();
        let now = handlers::unix_now();

        // Arbitrary (but correctly-shaped) runner public keys; keeperd signs
        // whatever bytes they produce, so no real keypair is needed.
        let transport = "ab".repeat(32);
        let attest = "cd".repeat(32);

        let cert_resp = dispatch(
            &daemon,
            Request::new(
                softfig_ipc::op::RUNNER_SIGN_CERT,
                serde_json::json!({
                    "runner_transport_pubkey": transport,
                    "runner_attest_pubkey": attest,
                    "issued_at": now,
                    "expires_at": now + softfig_net::RUNNER_MAX_LIFETIME_SECS,
                }),
            ),
            None,
        );
        let cert_data = match cert_resp {
            Response::Ok { data, .. } => data,
            other => panic!("runner_sign_cert failed: {other:?}"),
        };
        let reply: RunnerSignCertReply = serde_json::from_value(cert_data).unwrap();
        assert_eq!(reply.cert.runner_transport_pubkey, transport);
        assert_eq!(reply.cert.runner_attest_pubkey, attest);
        assert_eq!(reply.cert.issued_at, now);

        // The signature verifies under the daemon's identity, over the wire cert.
        let device_id: [u8; 32] = hex::decode(&reply.cert.device_id)
            .unwrap()
            .try_into()
            .unwrap();
        let serial: [u8; 16] = hex::decode(&reply.cert.serial).unwrap().try_into().unwrap();
        let cert = softfig_net::runner_cert::RunnerCert {
            device_id,
            runner_transport_pubkey: hex::decode(&reply.cert.runner_transport_pubkey)
                .unwrap()
                .try_into()
                .unwrap(),
            runner_attest_pubkey: hex::decode(&reply.cert.runner_attest_pubkey)
                .unwrap()
                .try_into()
                .unwrap(),
            serial,
            issued_at: reply.cert.issued_at,
            expires_at: reply.cert.expires_at,
        };
        let sig: [u8; 64] = hex::decode(&reply.signature).unwrap().try_into().unwrap();
        assert!(
            softfig_net::runner_cert::verify(&cert, &sig, &device_id, now, &[]),
            "certificate signature must verify against the daemon identity"
        );

        // Revocation: the identity signs the serial; the message checks out.
        let revoke_resp = dispatch(
            &daemon,
            Request::new(
                softfig_ipc::op::RUNNER_SIGN_REVOKE,
                serde_json::json!({ "serial": reply.cert.serial }),
            ),
            None,
        );
        let revoke_data = match revoke_resp {
            Response::Ok { data, .. } => data,
            other => panic!("runner_sign_revoke failed: {other:?}"),
        };
        let revoke: RunnerSignRevokeReply = serde_json::from_value(revoke_data).unwrap();
        assert_eq!(revoke.device_id, reply.cert.device_id);
        let rev_sig: [u8; 64] = hex::decode(&revoke.signature).unwrap().try_into().unwrap();
        use ed25519_dalek::{Signature, Verifier, VerifyingKey};
        let vk = VerifyingKey::from_bytes(&device_id).unwrap();
        vk.verify(
            &softfig_net::runner_cert::revocation_message(&device_id, &serial),
            &Signature::from_bytes(&rev_sig),
        )
        .unwrap();
    }

    /// A non-positive certificate window is refused, not signed.
    #[test]
    fn runner_sign_cert_refuses_bad_window() {
        let (_g, daemon) = unlocked();
        let resp = dispatch(
            &daemon,
            Request::new(
                softfig_ipc::op::RUNNER_SIGN_CERT,
                serde_json::json!({
                    "runner_transport_pubkey": "ab".repeat(32),
                    "runner_attest_pubkey": "cd".repeat(32),
                    "issued_at": 10,
                    "expires_at": 5,
                }),
            ),
            None,
        );
        let (kind, msg) = err_of(resp);
        assert_eq!(kind, ErrorKind::BadArgs);
        assert!(msg.contains("after issued_at"), "{msg}");
    }

    /// m6: keeperd signs at most `RUNNER_MAX_LIFETIME_SECS` and never a cert
    /// issued from the future, whatever window the caller asks for.
    #[test]
    fn runner_sign_cert_clamps_lifetime_and_refuses_future_issue() {
        use softfig_ipc::verbs::RunnerSignCertReply;
        use softfig_net::runner_cert::RUNNER_MAX_LIFETIME_SECS;

        let (_g, daemon) = unlocked();
        let now = handlers::unix_now();
        let sign = |issued_at: i64, expires_at: i64| {
            dispatch(
                &daemon,
                Request::new(
                    softfig_ipc::op::RUNNER_SIGN_CERT,
                    serde_json::json!({
                        "runner_transport_pubkey": "ab".repeat(32),
                        "runner_attest_pubkey": "cd".repeat(32),
                        "issued_at": issued_at,
                        "expires_at": expires_at,
                    }),
                ),
                None,
            )
        };

        // A ten-year request comes back as a 14-day cert that still verifies.
        match sign(now, now + 10 * 365 * 24 * 60 * 60) {
            Response::Ok { data, .. } => {
                let reply: RunnerSignCertReply = serde_json::from_value(data).unwrap();
                assert_eq!(reply.cert.expires_at, now + RUNNER_MAX_LIFETIME_SECS);
            }
            other => panic!("runner_sign_cert failed: {other:?}"),
        }

        // An `issued_at` a day ahead is refused outright.
        let (kind, msg) = err_of(sign(now + 86_400, now + 2 * 86_400));
        assert_eq!(kind, ErrorKind::BadArgs);
        assert!(msg.contains("future"), "{msg}");
    }

    /// `runner_sign_offer` signs an offer whose signature verifies via
    /// `softfig_net::verify_offer_sig`, and `runner_local_device` returns this
    /// device's transport material with a self-attestation that checks out
    /// (spec §3.3, §6 step 1) — the slice-007 remote-execution requester core.
    #[test]
    fn runner_sign_offer_and_local_device_round_trip() {
        use softfig_ipc::verbs::{RunnerLocalDeviceReply, RunnerSignOfferReply};
        use softfig_net::proto::{EnvEntry, JobOffer};

        let (_g, daemon) = unlocked();

        // A correctly-shaped offer: 16-byte job_id, 32-byte repo_key, a typed
        // source id (tag 1 + 20-byte sha1 root), and a 20-byte snapshot commit.
        let job_id = "01".repeat(16);
        let repo_key = "02".repeat(32);
        let source_id = format!("01{}", "03".repeat(20));
        let snapshot_commit = "04".repeat(20);

        let offer_resp = dispatch(
            &daemon,
            Request::new(
                softfig_ipc::op::RUNNER_SIGN_OFFER,
                serde_json::json!({
                    "job_id": job_id,
                    "repo_key": repo_key,
                    "source_id": source_id,
                    "snapshot_commit": snapshot_commit,
                    "profile": "gate",
                    "cmd": ["cargo", "test"],
                    "env": [{"name": "B", "value": "2"}, {"name": "A", "value": "1"}],
                    "toolchain": "rust",
                    "network": "none",
                    "cache": "shared",
                    "artifacts": ["target/release/softfig"],
                    "requested_at": 1_800_000_000i64,
                    "runner_serial": "07".repeat(16),
                }),
            ),
            None,
        );
        let data = match offer_resp {
            Response::Ok { data, .. } => data,
            other => panic!("runner_sign_offer failed: {other:?}"),
        };
        let reply: RunnerSignOfferReply = serde_json::from_value(data).unwrap();

        let device_id: [u8; 32] = hex::decode(&reply.device_id).unwrap().try_into().unwrap();
        let sig = hex::decode(&reply.signature).unwrap();

        let offer = JobOffer {
            job_id: hex::decode(&job_id).unwrap(),
            repo_key: hex::decode(&repo_key).unwrap(),
            source_id: hex::decode(&source_id).unwrap(),
            snapshot_commit: hex::decode(&snapshot_commit).unwrap(),
            profile: "gate".into(),
            cmd: vec!["cargo".into(), "test".into()],
            env: vec![
                EnvEntry {
                    name: "B".into(),
                    value: "2".into(),
                },
                EnvEntry {
                    name: "A".into(),
                    value: "1".into(),
                },
            ],
            toolchain: "rust".into(),
            network: "none".into(),
            cache: "shared".into(),
            fetch: String::new(),
            time_max: String::new(),
            artifacts: vec!["target/release/softfig".into()],
            requested_at: 1_800_000_000,
            signature: Vec::new(),
            runner_serial: vec![7u8; 16],
        };
        assert!(
            softfig_net::verify_offer_sig(&offer, &device_id, &sig),
            "offer signature must verify under the daemon identity"
        );

        // `runner_local_device` returns the same identity + a verifiable
        // self-attestation over the transport static.
        let ld_resp = dispatch(
            &daemon,
            Request::new(softfig_ipc::op::RUNNER_LOCAL_DEVICE, serde_json::json!({})),
            None,
        );
        let ld_data = match ld_resp {
            Response::Ok { data, .. } => data,
            other => panic!("runner_local_device failed: {other:?}"),
        };
        let ld: RunnerLocalDeviceReply = serde_json::from_value(ld_data).unwrap();
        assert_eq!(ld.device_id, reply.device_id, "identity must be consistent");
        let transport_pubkey: [u8; 32] = {
            let secret: [u8; 32] = hex::decode(&ld.transport_secret)
                .unwrap()
                .try_into()
                .unwrap();
            x25519_dalek::x25519(secret, x25519_dalek::X25519_BASEPOINT_BYTES)
        };
        let attestation: [u8; 64] = hex::decode(&ld.static_attestation)
            .unwrap()
            .try_into()
            .unwrap();
        assert!(
            softfig_net::verify_static_attestation(&device_id, &transport_pubkey, &attestation),
            "the returned self-attestation must verify"
        );
    }

    /// The bounded in-memory job table round-trips through the verbs (spec §6,
    /// §8): record a completed job, list it, show its full row, and read its
    /// log ring back. This is the slice-007 surface that backs `softfig run
    /// ls|show|logs`.
    #[test]
    fn runner_job_table_round_trip() {
        use base64::Engine as _;
        use softfig_ipc::verbs::{RunnerJobLogReply, RunnerJobLsReply, RunnerJobShowReply};

        let (_g, daemon) = unlocked();

        let job_id = "ab".repeat(16);
        let log = b"\x1b[32m   Compiling softfig\x1b[0m\nwarning: unused\n";

        let resp = dispatch(
            &daemon,
            Request::new(
                softfig_ipc::op::RUNNER_JOB_RECORD,
                serde_json::json!({
                    "job_id": job_id,
                    "requester_device": "tablet",
                    "repo_key": "11".repeat(32),
                    "source_id": "0120".to_string() + &"33".repeat(20),
                    "snapshot_commit": "44".repeat(20),
                    "profile": "gate",
                    "cmd": ["cargo", "test"],
                    "env_names": ["RUST_LOG"],
                    "toolchain": "rust",
                    "cache": "shared",
                    "where": "remote",
                    "started_at": 1_800_000_000i64,
                    "exit": 0,
                    "attestation_hash": "55".repeat(32),
                    "attestation": "{\"attestation\":{},\"signature\":\"00\"}",
                    "finished_at": 1_800_000_100i64,
                    "log_base64": base64::engine::general_purpose::STANDARD.encode(log),
                }),
            ),
            None,
        );
        assert!(matches!(resp, Response::Ok { .. }), "{resp:?}");

        // ls — the new row is newest-first.
        let ls_resp = dispatch(
            &daemon,
            Request::new(softfig_ipc::op::RUNNER_JOB_LS, serde_json::json!({})),
            None,
        );
        let ls_data = match ls_resp {
            Response::Ok { data, .. } => data,
            other => panic!("runner_job_ls failed: {other:?}"),
        };
        let ls: RunnerJobLsReply = serde_json::from_value(ls_data).unwrap();
        assert_eq!(ls.jobs.len(), 1);
        assert_eq!(ls.jobs[0].job_id, job_id);
        assert_eq!(ls.jobs[0].exit, Some(0));
        assert_eq!(ls.jobs[0].where_, "remote");
        assert_eq!(ls.jobs[0].state, "done");

        // show — the full row.
        let show_resp = dispatch(
            &daemon,
            Request::new(
                softfig_ipc::op::RUNNER_JOB_SHOW,
                serde_json::json!({ "job_id": &job_id[..12] }),
            ),
            None,
        );
        let show_data = match show_resp {
            Response::Ok { data, .. } => data,
            other => panic!("runner_job_show failed: {other:?}"),
        };
        let show: RunnerJobShowReply = serde_json::from_value(show_data).unwrap();
        assert_eq!(show.cmd, vec!["cargo", "test"]);
        assert_eq!(show.env_names, vec!["RUST_LOG"]);
        let expect_hash = "55".repeat(32);
        assert_eq!(show.attestation_hash.as_deref(), Some(expect_hash.as_str()));
        assert_eq!(
            show.attestation.as_deref(),
            Some("{\"attestation\":{},\"signature\":\"00\"}")
        );
        assert_eq!(show.log_bytes, log.len());

        // log — the raw ring bytes round-trip (control sequences intact; the
        // CLI strips them at render time).
        let log_resp = dispatch(
            &daemon,
            Request::new(
                softfig_ipc::op::RUNNER_JOB_LOG,
                serde_json::json!({ "job_id": job_id }),
            ),
            None,
        );
        let log_data = match log_resp {
            Response::Ok { data, .. } => data,
            other => panic!("runner_job_log failed: {other:?}"),
        };
        let got: RunnerJobLogReply = serde_json::from_value(log_data).unwrap();
        let decoded = base64::engine::general_purpose::STANDARD
            .decode(&got.log_base64)
            .unwrap();
        assert_eq!(decoded.as_slice(), log.as_slice());

        // show an unknown job -> NotFound.
        let missing = dispatch(
            &daemon,
            Request::new(
                softfig_ipc::op::RUNNER_JOB_SHOW,
                serde_json::json!({ "job_id": "zz".repeat(16) }),
            ),
            None,
        );
        let (kind, _) = err_of(missing);
        assert_eq!(kind, ErrorKind::NotFound);
    }

    /// M8: the IPC read is bounded BEFORE parsing — a line within the cap is
    /// read whole, an over-long line is refused (`None`), and EOF is `Some(0)`.
    #[test]
    fn ipc_read_is_bounded_before_parsing() {
        let mut line = String::new();

        // A short line (including its newline) reads whole.
        let mut short = &b"hello\n"[..];
        assert_eq!(
            read_line_bounded(&mut short, &mut line, 16).unwrap(),
            Some(6)
        );
        assert_eq!(line, "hello\n");

        // A line exactly at the cap still fits (cap bytes + newline).
        let mut line2 = String::new();
        let mut exact = &b"12345\n"[..];
        assert_eq!(
            read_line_bounded(&mut exact, &mut line2, 5).unwrap(),
            Some(6)
        );
        assert_eq!(line2, "12345\n");

        // A line past the cap is refused, not buffered without bound.
        let mut line3 = String::new();
        let mut over = &b"this line is way too long\n"[..];
        assert_eq!(read_line_bounded(&mut over, &mut line3, 4).unwrap(), None);

        // EOF before any byte.
        let mut line4 = String::new();
        let mut eof = &b""[..];
        assert_eq!(
            read_line_bounded(&mut eof, &mut line4, 16).unwrap(),
            Some(0)
        );
    }
}
