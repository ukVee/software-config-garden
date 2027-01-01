//! M3a — typed, daemon-mediated garden write actions.
//!
//! Each verb takes high-level args (`log_decision({slug, body})`) and the
//! daemon — not the calling Claude session — stamps the garden-convention
//! path, header, intent, and payload from one source of truth
//! ([`conventions`]). All five actions share the same skeleton:
//!
//! 1. parse + validate args (charset, date, snapshot-prefix rules),
//! 2. resolve the garden-relative path(s) from [`conventions`],
//! 3. reject-on-exists for create-style actions,
//! 4. register each path in the daemon's self-event suppression map,
//! 5. write the bytes (or `rename`, for `archive`),
//! 6. exactly one `commit_workdir` under a [`PriorTipGuard`], with the
//!    explicit intent (already present in `KNOWN_INTENTS`).
//!
//! Module shape resolves the decision file's first open question in favor
//! of per-action files + a shared `conventions` module. The server
//! dispatches straight here (no pass-through layer in `handlers.rs`); the
//! `HandlerResult` type alias is reused so the wire-error contract is
//! identical to every other verb.

pub mod conventions;

mod add_code_review;
mod add_command;
mod add_note;
mod add_project;
mod agents_scaffold;
mod archive;
mod backlinks;
mod batch;
mod growlight;
mod handoff;
pub(crate) mod index;
mod log_decision;
mod log_incident;
pub(crate) mod managed;
mod migrate_config;
mod numbering;
mod patch_file;
mod refresh_snapshot;
mod reindex;
pub(crate) mod sections;
mod shared_pull;
mod split;
mod sync_conflict;
mod thrash;
mod unlink;
pub(crate) mod worktree;

pub use add_code_review::add_code_review;
pub use add_command::{add_command, update_command};
pub use add_note::{add_note, revise_note};
pub use add_project::add_project;
pub use agents_scaffold::{agents_scaffold, scaffold_on_unlock};
pub use archive::archive;
pub use batch::batch;
pub use growlight::{
    HolderStore, add_backlog_item, add_queue, add_slice, file_report,
    growlight_add_follow_up_session, growlight_add_sub_milestone, growlight_block,
    growlight_complete_entry, growlight_complete_slice, growlight_init, growlight_set_resources,
    is_semi_pick, is_semi_roll_verb, list_reports, log_baton, member_slice_insert,
    member_slice_update, post_message, queue_add_entry, queue_add_project, queue_drop,
    queue_set_project_repo, queue_update_entry, queue_v2_add_sub, queue_v2_claim,
    queue_v2_deferred, queue_v2_enqueue_restack, queue_v2_follow_ups, queue_v2_migrate_apply,
    queue_v2_re_record_bases, queue_v2_session_log, queue_v2_set_status, read_inbox, release_lease,
    reorder_backlog_item, request_lease, semi_pick, semi_roll, set_item_status, slice_insert,
    slice_update, tail_bus, update_report,
};
// Crate-internal helpers behind the `growlight_queue` read verb (020 slice 002):
// the queue-grammar parser + the backlog-doc path. `pub(crate)`, so they can't
// ride the `pub use` above.
#[cfg(test)]
pub(crate) use growlight::unlocked as growlight_test_daemon;
pub(crate) use growlight::{default_queue_rows, growlight_backlog_claude};
pub use handoff::{
    HandoffSweepReport, add_handoff, promote_handoff, revise_handoff, sweep_expired_handoffs,
};
pub use log_decision::log_decision;
pub use log_incident::log_incident;
pub use migrate_config::migrate_config;
pub use patch_file::patch_file;
pub use refresh_snapshot::refresh_snapshot;
pub use reindex::migrate_reindex;
pub use sections::{add_section, append_to_section, edit_section, set_reviewed};
pub(crate) use shared_pull::{SharedPullInput, SharedPullOutcome, apply_shared_pull};
pub use split::migrate_split;
pub(crate) use sync_conflict::{ConflictResolution, ConflictSides, resolve_sync_conflict};
pub use thrash::ThrashDetector;
pub use unlink::unlink;
pub(crate) use worktree::{Tree, WorkTree};

use std::path::Path;

use softfig_ipc::ErrorKind;
use softfig_store::Hash;
use softfig_vcs::Intent;
use softfig_vcs::{CommitOutcome, SameTreePolicy};

use crate::daemon::DaemonInner;
use crate::layer_b::PriorTipGuard;
use crate::server::err_to_response;

/// Create the parent dir (if needed) and write `bytes` to `abs`.
pub(crate) fn write_file(abs: &Path, bytes: &[u8]) -> Result<(), (ErrorKind, String)> {
    if let Some(parent) = abs.parent() {
        std::fs::create_dir_all(parent).map_err(|e| (ErrorKind::Io, e.to_string()))?;
    }
    std::fs::write(abs, bytes).map_err(|e| (ErrorKind::Io, e.to_string()))
}

/// Run one action commit, mirroring the M2c-aware commit at every other
/// daemon write site. The caller must hold the inner lock, have already
/// written every file into the working tree, and have registered each path
/// in the suppression map.
///
/// In FUSE mode the daemon serves `garden_root` itself, so the legacy
/// `commit_workdir` (which walks `garden_root`) would recursively self-read
/// the mount while we hold `inner` — the 2026-06-21 commit-path deadlock.
/// We commit from the FUSE driver's in-memory (tip ∪ overlay) snapshot
/// instead. The snapshots are captured **before** the commits because each
/// commit's `tip_changed` rotates the view and absorbs its chain's overlay
/// entries. [`MountHandle`](softfig_fuse::MountHandle)'s snapshot methods
/// lock the *FUSE* `SharedState` mutex (a different lock from `daemon.inner`)
/// and never re-enter the kernel, so they are safe under `inner`. Non-FUSE /
/// M1c-compat callers keep walking the working tree via `commit_workdir`.
///
/// M5c slice 006 — the commit **routes per owning chain**, like the watcher
/// flush: every chain with a staged overlay write/removal
/// ([`MountHandle::pending_chain_refs`](softfig_fuse::MountHandle::pending_chain_refs))
/// gets its carve-out committed to its own ref, so an action-verb write under
/// an enabled shared mount lands in that chain instead of vanishing through
/// the device carve-out + rotation (interim-review finding 1). The device
/// chain keeps the Layer-B [`PriorTipGuard`] path; shared chains (plaintext
/// in m5c) take a plain `commit_snapshot_to`, matching the watcher. Only
/// pending chains are committed — no no-op commit is minted on a ref whose
/// content didn't change. Returns the device commit hash when the device
/// chain advanced (the common case, and always in `device_only`), else the
/// last shared chain's.
///
/// The hash is the chain's tip **after** the call, which is not always a new
/// commit: the vcs commit path skips a commit whose tree matches its parent's
/// (task 028, [`softfig_vcs::CommitOutcome`]), so an action that rewrote a file
/// with identical bytes — a same-day `set_reviewed` re-stamp is the canonical
/// one — returns the untouched tip. Use [`commit_now_outcome`] when that
/// difference matters.
pub(crate) fn commit_now(
    inner: &mut DaemonInner,
    intent: Intent,
) -> Result<Hash, (ErrorKind, String)> {
    Ok(commit_now_outcome(inner, intent)?.hash)
}

/// [`commit_now`], reporting whether any ref actually advanced. `committed` is
/// the OR over every chain this call touched, so a call that minted nothing
/// anywhere reads false and the replica push loop is left asleep.
pub(crate) fn commit_now_outcome(
    inner: &mut DaemonInner,
    intent: Intent,
) -> Result<CommitOutcome, (ErrorKind, String)> {
    commit_now_with(inner, intent, SameTreePolicy::Skip)
}

/// [`commit_now_outcome`] with an explicit [`SameTreePolicy`]. `Record` is for
/// the vault's audit intents — a `vault_reveal` log entry, a `sealed-paths.toml`
/// edit — whose whole value is the record: they change no tracked content (the
/// sealed-paths file lives under `.softfig/`, and a reveal writes only a temp
/// file outside the garden), so the same-tree guard would erase the audit trail
/// along with the churn. Everything else takes `Skip`.
///
/// The policy applies to the **device chain only**; a shared chain is always
/// guarded, because an empty commit there is peer-synced churn.
pub(crate) fn commit_now_with(
    inner: &mut DaemonInner,
    intent: Intent,
    policy: SameTreePolicy,
) -> Result<CommitOutcome, (ErrorKind, String)> {
    // Reborrow `inner.fuse` on its own (disjoint from `repo`/`session`/`hook`
    // below) and finish the snapshots into owned values before touching the
    // repo, so no two `DaemonInner` fields are borrowed at once.
    let fuse_snapshots = match inner.fuse.as_ref() {
        Some(mount) => {
            // Pending refs BEFORE the snapshot capture: a write racing in
            // between lands at a later overlay generation than the snapshot
            // stamps, so the rotation retains it either way.
            let pending = mount.pending_chain_refs();
            let snaps = mount
                .chain_snapshots()
                .map_err(|e| (ErrorKind::Io, format!("workdir snapshot: {e}")))?;
            let mut device = None;
            let mut shared = Vec::new();
            for (ref_name, snap) in snaps {
                if ref_name == softfig_vcs::TIP_REF {
                    // Always eligible: an action with nothing staged (or in a
                    // device_only registry) keeps today's contract of minting
                    // its intent on the device chain.
                    device = Some(snap);
                } else if pending.contains(&ref_name) {
                    shared.push((ref_name, snap));
                }
            }
            let device_pending =
                pending.is_empty() || pending.iter().any(|r| r == softfig_vcs::TIP_REF);
            Some((
                device.filter(|_| device_pending || shared.is_empty()),
                shared,
            ))
        }
        None => None,
    };
    // M5e part 3b-ii: gate each shared chain's ref advance on holding its write
    // turn. A quiesced (peer holds the turn) chain is skipped below — its staged
    // write stays in the FUSE overlay and lands on a later boundary once we are
    // granted the turn. No-op / self-acquire when net is down (a solo device
    // never blocks), so every non-mesh commit path is byte-unchanged.
    let mut deferred_shared: std::collections::HashSet<String> = std::collections::HashSet::new();
    if let Some((_, shared)) = &fuse_snapshots {
        for (ref_name, _) in shared {
            if !crate::net::gate_shared_chain_commit(inner, ref_name) {
                deferred_shared.insert(ref_name.clone());
            }
        }
    }
    let hook = inner.layer_b.clone();
    let outcome = {
        let session = inner.session.as_ref().expect("unlocked");
        let repo = inner.repo.as_mut().expect("unlocked");
        match fuse_snapshots {
            Some((device_snapshot, shared_snapshots)) => {
                let mut last = None;
                let mut advanced = false;
                if let Some(snapshot) = device_snapshot {
                    let _guard =
                        PriorTipGuard::install(&hook, repo, session).map_err(err_to_response)?;
                    last = Some(
                        repo.commit_snapshot_to_with(
                            softfig_vcs::TIP_REF,
                            session,
                            snapshot,
                            intent.clone(),
                            policy,
                        )
                        .map_err(|e| err_to_response(e.into()))?,
                    );
                }
                let device_outcome = last;
                advanced |= device_outcome.is_some_and(|o| o.committed);
                for (ref_name, snap) in shared_snapshots {
                    // Quiesced on its write turn (a peer holds it) — leave the
                    // snapshot staged in the overlay for a later boundary.
                    if deferred_shared.contains(&ref_name) {
                        continue;
                    }
                    // Always `Skip` on a shared chain, whatever the device
                    // policy: an audit record belongs to this device's own
                    // chain, and an empty commit on a shared ref is exactly the
                    // peer-synced churn the guard exists to stop.
                    let o = repo
                        .commit_snapshot_to_with(
                            &ref_name,
                            session,
                            snap,
                            intent.clone(),
                            SameTreePolicy::Skip,
                        )
                        .map_err(|e| err_to_response(e.into()))?;
                    advanced |= o.committed;
                    last = Some(o);
                }
                match device_outcome.or(last) {
                    // `hash` is the device tip when the device chain was in play,
                    // else the last shared chain's — but `committed` is the OR over
                    // every chain, so a device no-op alongside a real shared-chain
                    // commit still reports an advance (task 028).
                    Some(o) => CommitOutcome {
                        hash: o.hash,
                        committed: advanced,
                    },
                    // Every advancing chain was deferred on its write turn: nothing
                    // committed this call — return the device tip unchanged (the
                    // staged writes land on a later boundary once granted).
                    None => CommitOutcome {
                        hash: repo
                            .tip()
                            .map_err(|e| err_to_response(e.into()))?
                            .expect("device chain always has a genesis tip"),
                        committed: false,
                    },
                }
            }
            None => {
                let _guard =
                    PriorTipGuard::install(&hook, repo, session).map_err(err_to_response)?;
                repo.commit_workdir_with(session, intent, policy)
                    .map_err(|e| err_to_response(e.into()))?
            }
        }
    };
    // Slice 1 (M5b-hardening): a tip-advancing commit landed — wake the replica
    // push loop so it pushes to online granted hosts now, instead of on the next
    // ~20s reconcile tick. No-op when net is down or nothing is granted.
    // Task 028: a same-tree no-op advanced nothing and has nothing for a peer to
    // pull, so it must not wake the loop either.
    if outcome.committed
        && let Some(net) = inner.net.as_ref()
    {
        net.signal_commit();
    }
    Ok(outcome)
}

/// Commit a pre-built `snapshot` to an arbitrary chain `ref_name` under a fresh
/// [`PriorTipGuard`] — the M5c slice 003 path for creating a shared chain's
/// genesis ref (an empty snapshot on a not-yet-existing ref, so the union mount
/// can compose it). Mirrors [`commit_now`] but targets `ref_name` with a
/// caller-supplied snapshot instead of the device chain's FUSE workdir snapshot,
/// so it never self-reads the mount. The caller holds the inner lock and has
/// verified the vault is unlocked.
pub(crate) fn commit_snapshot_to_now(
    inner: &mut DaemonInner,
    ref_name: &str,
    snapshot: softfig_vcs::WalkSnapshot,
    intent: Intent,
) -> Result<Hash, (ErrorKind, String)> {
    let hook = inner.layer_b.clone();
    let outcome = {
        let session = inner.session.as_ref().expect("unlocked");
        let repo = inner.repo.as_mut().expect("unlocked");
        let _guard = PriorTipGuard::install(&hook, repo, session).map_err(err_to_response)?;
        repo.commit_snapshot_to_outcome(ref_name, session, snapshot, intent)
            .map_err(|e| err_to_response(e.into()))?
    };
    // A genesis on a shared ref never advances the device tip, so the device-only
    // replica push loop no-ops; wake it anyway for parity with `commit_now` —
    // but only when the ref actually moved (task 028).
    if outcome.committed
        && let Some(net) = inner.net.as_ref()
    {
        net.signal_commit();
    }
    Ok(outcome.hash)
}

#[cfg(test)]
mod commit_now_tests {
    //! M5c slice 006 (d): an action-verb write staged under an enabled shared
    //! mount must commit to the owning chain's ref — not vanish through the
    //! device carve-out + rotation (interim-review finding 1). Headless via
    //! `FuseMount::attach_unmounted`: the full overlay/registry/commit state
    //! machine with no kernel mount behind it.

    use std::sync::Arc;

    use softfig_fuse::{DirtyEventSink, FuseMount};
    use softfig_vault::{Vault, VaultSession, params::VaultParams};
    use softfig_vcs::{Chain, ChainRegistry, Repo, TIP_REF, WalkSnapshot};

    use super::commit_now;
    use crate::config::KeeperConfig;
    use crate::daemon::DaemonInner;
    use crate::state::State;

    const PASS: &[u8] = b"pw-test-12345";
    const SHARED_REF: &str = "chain/proj";

    struct NullSink;
    impl DirtyEventSink for NullSink {
        fn created(&self, _: &str) {}
        fn modified(&self, _: &str) {}
        fn removed(&self, _: &str) {}
        fn renamed(&self, _: &str, _: &str) {}
        fn nudge(&self) {}
    }

    /// An Unlocked FUSE-mode `DaemonInner` over a tempdir garden with a shared
    /// chain mounted at `proj/`, minus only the kernel mount.
    fn fuse_inner(garden: &std::path::Path) -> (DaemonInner, Arc<VaultSession>) {
        let mut p = VaultParams::default();
        p.argon2.m_cost = 8;
        p.argon2.t_cost = 1;
        p.argon2.p_cost = 1;
        let (_v, session, _recovery) = Vault::init_with_params(garden, PASS, p).unwrap();
        let session = Arc::new(session);
        let (mut repo, _genesis) = Repo::init(garden, &session).unwrap();
        repo.commit_snapshot_to(
            SHARED_REF,
            &session,
            WalkSnapshot::empty(),
            softfig_vcs::Intent::init("genesis"),
        )
        .unwrap();
        let registry = ChainRegistry::new(
            Chain::device(),
            vec![Chain::shared("proj", SHARED_REF, "proj", true)],
        );
        let handle = FuseMount::attach_unmounted(
            garden,
            garden,
            session.clone(),
            Arc::new(NullSink),
            None,
            registry,
        )
        .unwrap();
        FuseMount::install_tip_callback(&mut repo, &handle);

        let mut inner = DaemonInner::new(KeeperConfig::new(garden));
        inner.state = State::Unlocked;
        inner.session = Some(session.clone());
        inner.repo = Some(repo);
        inner.fuse = Some(handle);
        (inner, session)
    }

    #[test]
    fn a_shared_only_action_write_commits_to_the_owning_chain_not_the_device() {
        let garden = tempfile::tempdir().unwrap();
        let (mut inner, _session) = fuse_inner(garden.path());
        inner
            .fuse
            .as_ref()
            .unwrap()
            .stage_write("proj/note.md", b"hello".to_vec());
        let repo = inner.repo.as_ref().unwrap();
        let dev_before = repo.tip_of(TIP_REF).unwrap();
        let shared_before = repo.tip_of(SHARED_REF).unwrap();

        commit_now(&mut inner, softfig_vcs::Intent::init("action")).unwrap();

        let repo = inner.repo.as_ref().unwrap();
        assert_eq!(
            repo.tip_of(TIP_REF).unwrap(),
            dev_before,
            "a shared-only write must not advance (or churn) the device ref"
        );
        assert_ne!(
            repo.tip_of(SHARED_REF).unwrap(),
            shared_before,
            "the owning chain's ref advanced"
        );
        let mount = inner.fuse.as_ref().unwrap();
        assert!(
            mount.pending_chain_refs().is_empty(),
            "staged write absorbed"
        );
        assert_eq!(
            mount.read_workfile("proj/note.md").unwrap().unwrap(),
            b"hello",
            "the write serves from the shared chain's committed tip"
        );
    }

    #[test]
    fn a_mixed_action_write_advances_both_chains_and_returns_the_device_hash() {
        let garden = tempfile::tempdir().unwrap();
        let (mut inner, _session) = fuse_inner(garden.path());
        let mount = inner.fuse.as_ref().unwrap();
        mount.stage_write("note.md", b"device".to_vec());
        mount.stage_write("proj/x.md", b"shared".to_vec());
        let shared_before = inner.repo.as_ref().unwrap().tip_of(SHARED_REF).unwrap();

        let hash = commit_now(&mut inner, softfig_vcs::Intent::init("action")).unwrap();

        let repo = inner.repo.as_ref().unwrap();
        assert_eq!(
            repo.tip_of(TIP_REF).unwrap(),
            Some(hash),
            "the returned hash is the device commit"
        );
        assert_ne!(repo.tip_of(SHARED_REF).unwrap(), shared_before);
        let mount = inner.fuse.as_ref().unwrap();
        assert!(mount.pending_chain_refs().is_empty());
        assert_eq!(mount.read_workfile("note.md").unwrap().unwrap(), b"device");
        assert_eq!(
            mount.read_workfile("proj/x.md").unwrap().unwrap(),
            b"shared"
        );
    }
}
