//! Per-verb handlers. Each takes the shared daemon handle and the raw
//! args `Value`, returns either the success-data `Value` or an
//! (ErrorKind, message) pair.

use std::os::unix::fs::OpenOptionsExt;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use softfig_fuse::SealedQuery;
use softfig_ipc::ErrorKind;
use softfig_ipc::compat::this_build_axes;
use softfig_ipc::verbs::{
    CommitArgs, CommitReply, CoordinationStatusReply, DiscoverListReply, FsckReply, HostedChain,
    LogArgs, LogEntry, LogReply, MigrateFinalizeArgs, MigrateFinalizeReply, MigrateIntoShareArgs,
    MigrateIntoShareReply, PairBeginArgs, PairBeginReply, PairConfirmArgs, PairConfirmReply,
    PairListReply, PairPeer, PairRemoveArgs, PairRemoveReply, PeerCoordRow, PendingPairing,
    PendingShareOfferInfo, PushTarget, RelockMintArgs, RelockMintReply, RelockRedeemArgs,
    RelockRedeemReply, ReplaceFileArgs, ReplaceFileReply, ReplicaGrantArgs, ReplicaGrantReply,
    ReplicaRevokeArgs, ReplicaRevokeReply, ReplicaStatusReply, SharedSubtreeAcceptArgs,
    SharedSubtreeAcceptReply, SharedSubtreeAddArgs, SharedSubtreeAddReply, SharedSubtreeInfo,
    SharedSubtreeListReply, SharedSubtreeRemoveArgs, SharedSubtreeRemoveReply,
    SharedSubtreeToggleArgs, SharedSubtreeToggleReply, ShowArgs, ShowCommit, ShowReply,
    ShowTreeEntry, StatusReply, TurnCoordRow, UnlockArgs, UnlockReply, VaultListSealedReply,
    VaultRevealArgs, VaultRevealReply, VaultSealArgs, VaultSealReply, VaultUnsealArgs,
    VaultUnsealReply,
};
use softfig_net::{DeviceState, WriteTurn};
use softfig_store::{Hash, TreeEntryKind};
use softfig_vault::{RELOCK_TTL_SECS, RelockToken, Vault};
use softfig_vcs::{Intent, Repo, fsck as run_fsck, log_collect};

use crate::daemon::{Daemon, KeeperError};
use crate::layer_b::{self, LayerBHook, SealedPaths};
use crate::server::err_to_response;
use crate::state::State;

pub type HandlerResult = std::result::Result<serde_json::Value, (ErrorKind, String)>;

const PROJECT: &str = "softfig-keeperd";

pub fn status(daemon: &Daemon, _args: serde_json::Value) -> HandlerResult {
    let (
        state_label,
        tip_hex,
        garden_root,
        state_dir,
        relock_expires_at,
        shared_key_divergence,
        relock_enabled,
    ) = {
        let inner = daemon.inner.lock().unwrap();
        let tip_hex = match inner.repo.as_ref() {
            Some(repo) => repo.tip().ok().flatten().map(|h| h.to_string()),
            None => None,
        };
        // Growlight: surface an armed relock token (lazily prunes an expired
        // one). The state dir is real disk (never the mount), safe under `inner`.
        let relock_expires_at = crate::relock::pending_expires_at(&inner.config, unix_now());
        (
            inner.state.label().to_string(),
            tip_hex,
            inner.config.garden_root.clone(),
            inner.config.state_dir().display().to_string(),
            relock_expires_at,
            // M5d slice 006: in-memory daemon field, safe under `inner`.
            inner.last_shared_key_divergence.clone(),
            inner.config.growlight.allow_relock,
        )
    };
    // Growlight enablement — the daemon's own fail-closed `fleet_enabled()` gate,
    // surfaced so the TUI never re-derives it from `config/growlight.toml`
    // presence (which disagrees on a fresh garden: toml-present, pillar-absent).
    // Read AFTER `inner` is dropped: in FUSE mode this reads the daemon's own
    // mount, and mount I/O under `inner` is the forbidden deadlock class (same
    // discipline as `apply_garden_config` below).
    let growlight_enabled = crate::growlight_unit::fleet_enabled(&garden_root);
    let reply = StatusReply {
        state: state_label,
        tip: tip_hex,
        garden_root: garden_root.display().to_string(),
        state_dir,
        protocol_version: softfig_ipc::PROTOCOL_VERSION,
        relock_pending: relock_expires_at.is_some(),
        relock_expires_at,
        relock_enabled,
        growlight_enabled,
        shared_key_divergence,
        // release-pipeline slice 002: every compatibility axis, this build's
        // own version included, and the executable the kernel says is running.
        axes: Some(this_build_axes(
            softfig_store::db::SCHEMA_VERSION,
            softfig_net::PROTOCOL_VERSION,
        )),
        exe: std::env::current_exe()
            .ok()
            .map(|p| p.display().to_string()),
    };
    Ok(serde_json::to_value(reply).unwrap())
}

/// Current unix time in seconds (saturating at 0 before the epoch).
pub(crate) fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

pub fn unlock(daemon: &Daemon, args: serde_json::Value) -> HandlerResult {
    let args: UnlockArgs = serde_json::from_value(args)
        .map_err(|e| (ErrorKind::BadArgs, format!("unlock args: {e}")))?;

    let mut inner = daemon.inner.lock().unwrap();
    if inner.state == State::Stopping {
        return Err((ErrorKind::Internal, "daemon stopping".into()));
    }
    if inner.state == State::Unlocked {
        return Ok(serde_json::to_value(UnlockReply {
            state: State::Unlocked.label().to_string(),
        })
        .unwrap());
    }

    let state_dir = inner.config.state_dir().to_path_buf();
    let vault = Vault::at_state_root(&state_dir);
    if !vault.is_initialized() {
        return Err((
            ErrorKind::NotFound,
            format!("no vault at {}/.softfig/vault", state_dir.display()),
        ));
    }

    let session = vault
        .unlock(args.passphrase.as_bytes())
        .map_err(|e| (ErrorKind::AuthFailed, e.to_string()))?;

    establish_session_locked(daemon, &mut inner, session)?;
    drop(inner);
    apply_garden_config(daemon);
    start_net_if_enabled(daemon);
    // review 064 D9: the garden half of the agents scaffold, best-effort. Before
    // the fleet gate, so a growlightd it starts finds the garden `opencode.json`
    // its launch check (D3) compares.
    crate::actions::scaffold_on_unlock(daemon);
    crate::growlight_unit::apply_fleet_gate(daemon);

    Ok(serde_json::to_value(UnlockReply {
        state: State::Unlocked.label().to_string(),
    })
    .unwrap())
}

/// Build the live daemon state from a freshly-unlocked `VaultSession`: open the
/// repo, wire the Layer B hook as blob-encryptor + sealed-query, mount FUSE,
/// and flip to `Unlocked`. Shared by `unlock` (passphrase/recovery) and
/// `relock_redeem` so every route to Unlocked lands an identical session —
/// masters / identity / transport / FUSE all brought up the same way. The
/// caller holds `inner` and is responsible for the `start_net_if_enabled`
/// tail (which must drop the lock across thread spawns).
fn establish_session_locked(
    daemon: &Daemon,
    inner: &mut crate::daemon::DaemonInner,
    session: softfig_vault::VaultSession,
) -> std::result::Result<(), (ErrorKind, String)> {
    let garden_root = inner.config.garden_root.clone();
    let state_root = inner.config.state_root.clone();
    let mut repo = Repo::open_with(&garden_root, state_root.as_deref())
        .map_err(|e| err_to_response(e.into()))?;

    let session_arc = Arc::new(session);

    // M2b: load (or initialize-empty) the sealed-paths matcher from
    // `<state_dir>/.softfig/vault/sealed-paths.toml`. The hook
    // double-duties as the Repo's blob encryptor (commit-time routing)
    // and the FUSE driver's SealedQuery (read-path placeholder).
    let state_dir = inner.config.state_dir().to_path_buf();
    let sealed = match SealedPaths::load(&state_dir) {
        Ok(sp) => sp,
        Err(e) => {
            eprintln!(
                "keeperd: unlock: sealed-paths.toml load failed ({e}); \
                 continuing with empty matcher"
            );
            SealedPaths::empty()
        }
    };
    let hook: Arc<LayerBHook> = Arc::new(LayerBHook::new(sealed));
    // M2c — give the hook a session handle so its read-path
    // `redact_regions` can trial-decrypt inline region bodies without
    // going through the BlobEncryptor write path.
    hook.set_session(Some(session_arc.clone()));
    repo.set_blob_encryptor(hook.clone());

    // M2a: mount the FUSE filesystem and register the tip-changed
    // callback. M1c-compat (no state_root) skips this entirely.
    let fuse_handle = if inner.config.is_fuse_mode() && inner.config.enable_fuse {
        let sink = crate::fuse_sink::AccumulatorSink::spawn(daemon.accumulator.clone());
        let sealed_q: Arc<dyn SealedQuery> = hook.clone();
        // M5c slice 003 — derive the union-mount registry from the in-garden
        // allow-list (`config/shared-subtrees.toml` + local toggle sidecar).
        // Absent/empty ⇒ device_only ⇒ byte-identical to today.
        let registry = load_chain_registry(&repo, &session_arc, &state_dir);
        // M5d slice 002 — prime the encrypt router with the keyed chains.
        hook.set_shared_chain_keys(&registry);
        match softfig_fuse::FuseMount::mount_with(
            &garden_root,
            &state_dir,
            session_arc.clone(),
            sink,
            Some(sealed_q),
            registry,
        ) {
            Ok(handle) => {
                softfig_fuse::FuseMount::install_tip_callback(&mut repo, &handle);
                Some(handle)
            }
            Err(e) => {
                return Err((
                    ErrorKind::Io,
                    format!("fuse mount at {}: {e}", garden_root.display()),
                ));
            }
        }
    } else if inner.config.fuse_attach_unmounted {
        // Headless test seam (slice 007): the full FUSE state machine —
        // overlay staging, union view, registry hot-swap, commit routing —
        // with no kernel mount, so integration tests exercise the production
        // FUSE paths (and verbs gated on a live mount) without `/dev/fuse`.
        let sink = crate::fuse_sink::AccumulatorSink::spawn(daemon.accumulator.clone());
        let sealed_q: Arc<dyn SealedQuery> = hook.clone();
        let registry = load_chain_registry(&repo, &session_arc, &state_dir);
        hook.set_shared_chain_keys(&registry);
        match softfig_fuse::FuseMount::attach_unmounted(
            &garden_root,
            &state_dir,
            session_arc.clone(),
            sink,
            Some(sealed_q),
            registry,
        ) {
            Ok(handle) => {
                softfig_fuse::FuseMount::install_tip_callback(&mut repo, &handle);
                Some(handle)
            }
            Err(e) => {
                return Err((
                    ErrorKind::Io,
                    format!("fuse attach (test seam) at {}: {e}", garden_root.display()),
                ));
            }
        }
    } else {
        None
    };

    inner.session = Some(session_arc);
    inner.repo = Some(repo);
    inner.fuse = fuse_handle;
    inner.layer_b = hook;
    inner.last_reveal_at = None;
    inner.state = State::Unlocked;
    Ok(())
}

/// Overlay the in-garden `config/keeper.toml` (`[net]`/`[relay]`/`[replica]`/
/// `[reveal]`) onto the running config once the session is up and FUSE is
/// mounted — must run *after* `establish_session_locked` (so the file is
/// readable through the mount) and *before* `start_net_if_enabled` (which reads
/// `config.net`). An absent file leaves the boot-time pointer values in place
/// (the non-migrated path); a parse error logs and does the same rather than
/// failing the unlock. Reads the file with no lock held (FUSE serves it on its
/// own threads), then locks `inner` only to apply.
fn apply_garden_config(daemon: &Daemon) {
    let garden_root = {
        let inner = daemon.inner.lock().unwrap();
        inner.config.garden_root.clone()
    };
    match crate::keeper_toml::GardenConfig::load(&garden_root) {
        Ok(Some(gc)) => {
            daemon.inner.lock().unwrap().config.apply_garden_config(gc);
        }
        Ok(None) => {}
        Err(e) => {
            eprintln!("keeperd: config/keeper.toml load failed ({e}); using pointer/default values")
        }
    }
}

/// M5a-4: host the softfig-net instance (inbound listener + mDNS + optional
/// relay) for cross-device pairing/reconnect, if `[net] enabled` and the
/// `enable_net` runtime flag are both on. Best-effort — a bind/mDNS failure
/// never fails the unlock. Locks `inner` itself and drops the lock across the
/// thread spawns (the inbound loop parks via the daemon handle).
fn start_net_if_enabled(daemon: &Daemon) {
    let inner = daemon.inner.lock().unwrap();
    if !daemon_enable_net(&inner) {
        return;
    }
    let session = match inner.session.as_ref() {
        Some(s) => s.clone(),
        None => return,
    };
    let name = crate::net::device_name(&inner.config);
    let local = crate::net::build_local_device(&session, name);
    let config = inner.config.clone();
    // Load the live ring through the WorkTree while we still hold `inner`
    // (mount-safe, in-memory in FUSE mode), then drop the lock so the network
    // setup — binds, mDNS, relay — runs entirely off the daemon mutex.
    let state_dir = config.state_dir().to_path_buf();
    let ring = {
        let wt = crate::actions::WorkTree::new(daemon, &inner);
        crate::net::load_ring(&wt, &state_dir).unwrap_or_default()
    };
    drop(inner);
    let runtime = crate::net::NetRuntime::start(daemon, &config, local, ring);
    daemon.inner.lock().unwrap().net = Some(runtime);
}

/// Whether the net host should start: the user's `[net] enabled` AND the
/// `enable_net` runtime flag (the latter off in tests).
fn daemon_enable_net(inner: &crate::daemon::DaemonInner) -> bool {
    inner.config.enable_net && inner.config.net.enabled
}

/// Growlight relock — mint. Wrap the live KEK under a one-time token and write
/// the blob to tmpfs so an unattended daemon restart can resume this session.
/// Requires Unlocked **and** `[growlight] allow_relock` (the human's opt-in;
/// the agent cannot self-enable it). `persist=false` returns the token hex in
/// the reply (held in the `cycle` CLI's RAM); `persist=true` writes it to a
/// second `0600` tmpfs file and returns the path.
pub fn relock_mint(daemon: &Daemon, args: serde_json::Value) -> HandlerResult {
    let args: RelockMintArgs = serde_json::from_value(args)
        .map_err(|e| (ErrorKind::BadArgs, format!("relock_mint args: {e}")))?;

    let inner = daemon.inner.lock().unwrap();
    require_unlocked(&inner)?;
    if !inner.config.growlight.allow_relock {
        return Err((
            ErrorKind::RelockDisabled,
            "relock disabled: set [growlight] allow_relock = true in keeper.toml".into(),
        ));
    }

    let relock_config = inner.config.clone();
    let session = inner.session.as_ref().expect("unlocked").clone();
    let now = unix_now();
    let (token, blob) = session
        .mint_relock(now, RELOCK_TTL_SECS)
        .map_err(|e| (ErrorKind::Internal, format!("mint relock: {e}")))?;

    let blob_path = crate::relock::blob_path(&relock_config)
        .map_err(|e| (ErrorKind::Io, e.to_string()))?
        .ok_or((ErrorKind::Internal, "vault not initialized".into()))?;
    crate::relock::write_secret_file(&blob_path, &blob.encode())
        .map_err(|e| (ErrorKind::Io, format!("write relock blob: {e}")))?;

    let mut reply = RelockMintReply {
        persisted: args.persist,
        expires_at: blob.expires_at,
        blob_path: blob_path.display().to_string(),
        token: None,
        token_path: None,
    };
    if args.persist {
        let token_path = crate::relock::token_path(&relock_config)
            .map_err(|e| (ErrorKind::Io, e.to_string()))?
            .ok_or((ErrorKind::Internal, "vault not initialized".into()))?;
        crate::relock::write_secret_file(&token_path, token.to_hex().as_bytes())
            .map_err(|e| (ErrorKind::Io, format!("write relock token: {e}")))?;
        reply.token_path = Some(token_path.display().to_string());
    } else {
        reply.token = Some(token.to_hex());
    }

    eprintln!(
        "keeperd: relock token minted (persisted={}, expires_at={})",
        args.persist, blob.expires_at
    );
    Ok(serde_json::to_value(reply).unwrap())
}

/// Growlight relock — redeem. On a freshly-restarted (Locked) daemon, unwrap
/// the KEK from the tmpfs blob with the token and rebuild the session exactly
/// as `unlock` does. `token` absent = `cycle`/`relock` (the daemon reads its own
/// persisted token file); `token` present redeems an in-RAM token (hex held in
/// CLI RAM). The blob (and any persisted token) is deleted on success — single
/// use.
pub fn relock_redeem(daemon: &Daemon, args: serde_json::Value) -> HandlerResult {
    let args: RelockRedeemArgs = serde_json::from_value(args)
        .map_err(|e| (ErrorKind::BadArgs, format!("relock_redeem args: {e}")))?;

    let mut inner = daemon.inner.lock().unwrap();
    match inner.state {
        State::Locked => {}
        State::Unlocked => {
            // Already unlocked — nothing to redeem. Leave the blob to prune.
            return Ok(serde_json::to_value(RelockRedeemReply {
                state: State::Unlocked.label().to_string(),
            })
            .unwrap());
        }
        State::Stopping => return Err((ErrorKind::Internal, "daemon stopping".into())),
    }

    let state_dir = inner.config.state_dir().to_path_buf();
    let relock_config = inner.config.clone();
    let blob_path = crate::relock::blob_path(&relock_config)
        .map_err(|e| (ErrorKind::Io, e.to_string()))?
        .ok_or((ErrorKind::NotFound, "vault not initialized".into()))?;
    let blob_bytes = std::fs::read(&blob_path).map_err(|_| {
        (
            ErrorKind::NotFound,
            "no relock token armed (mint one first, or it expired)".into(),
        )
    })?;

    // Token source: the hex in args (cycle), else the daemon's own persisted
    // token file (relock). The persisted path is daemon-derived, so a caller
    // can never point the redeem at an arbitrary file.
    let token = match args.token.as_deref() {
        Some(hex) => RelockToken::from_hex(hex)
            .map_err(|e| (ErrorKind::BadArgs, format!("relock token: {e}")))?,
        None => {
            let token_path = crate::relock::token_path(&relock_config)
                .map_err(|e| (ErrorKind::Io, e.to_string()))?
                .ok_or((ErrorKind::NotFound, "vault not initialized".into()))?;
            let hex = std::fs::read_to_string(&token_path).map_err(|_| {
                (
                    ErrorKind::NotFound,
                    "no persisted relock token (mint with persist, or pass the token)".into(),
                )
            })?;
            RelockToken::from_hex(hex.trim())
                .map_err(|e| (ErrorKind::BadArgs, format!("persisted relock token: {e}")))?
        }
    };

    let vault = Vault::at_state_root(&state_dir);
    let session = vault
        .redeem_relock(&token, &blob_bytes, unix_now())
        .map_err(|e| match e {
            softfig_vault::VaultError::RelockExpired => {
                (ErrorKind::AuthFailed, "relock token expired".into())
            }
            other => (ErrorKind::AuthFailed, other.to_string()),
        })?;

    establish_session_locked(daemon, &mut inner, session)?;
    drop(inner);
    apply_garden_config(daemon);
    start_net_if_enabled(daemon);
    // review 064 D9: as on `unlock` — `softfig upgrade`'s relock cycle lands here,
    // and the new build's templates reach the garden now.
    crate::actions::scaffold_on_unlock(daemon);
    // Resume re-applies the gate: a fleet left running across the cycle is
    // re-confirmed (idempotent start), one not yet up arms now, and one whose gate
    // was flipped off between cycles is stopped (live disable, locked-decision 6).
    crate::growlight_unit::apply_fleet_gate(daemon);

    // Single-use: remove the blob + any persisted token now that it redeemed.
    crate::relock::remove_artifacts(&relock_config);
    eprintln!("keeperd: relock token redeemed; session resumed");

    Ok(serde_json::to_value(RelockRedeemReply {
        state: State::Unlocked.label().to_string(),
    })
    .unwrap())
}

pub fn commit(daemon: &Daemon, args: serde_json::Value) -> HandlerResult {
    let args: CommitArgs = serde_json::from_value(args)
        .map_err(|e| (ErrorKind::BadArgs, format!("commit args: {e}")))?;

    let mut inner = daemon.inner.lock().unwrap();
    require_unlocked(&inner)?;

    let intent =
        Intent::new(&args.intent, args.payload).map_err(|e| (ErrorKind::BadArgs, e.to_string()))?;

    // FUSE-mode-safe commit: in FUSE mode this snapshots the in-memory
    // (tip ∪ overlay) tree rather than walking the mount under `inner`.
    let outcome = crate::actions::commit_now_outcome(&mut inner, intent)?;
    Ok(serde_json::to_value(CommitReply {
        hash: outcome.hash.to_string(),
        committed: outcome.committed,
    })
    .unwrap())
}

pub fn log(daemon: &Daemon, args: serde_json::Value) -> HandlerResult {
    let args: LogArgs = serde_json::from_value(args).unwrap_or(LogArgs { limit: 0 });
    let inner = daemon.inner.lock().unwrap();
    require_unlocked(&inner)?;

    let repo = inner.repo.as_ref().expect("unlocked");
    let tip = match repo.tip().map_err(|e| err_to_response(e.into()))? {
        Some(h) => h,
        None => return Ok(serde_json::to_value(LogReply { commits: vec![] }).unwrap()),
    };

    let commits = log_collect(repo.db(), tip).map_err(|e| err_to_response(e.into()))?;
    let limit = if args.limit == 0 {
        commits.len()
    } else {
        args.limit.min(commits.len())
    };

    let entries = commits
        .iter()
        .take(limit)
        .map(|c| LogEntry {
            hash: c.hash.to_string(),
            timestamp: c.timestamp,
            intent: c.intent.clone(),
            summary: short_summary(&c.payload),
        })
        .collect();

    Ok(serde_json::to_value(LogReply { commits: entries }).unwrap())
}

pub fn show(daemon: &Daemon, args: serde_json::Value) -> HandlerResult {
    let args: ShowArgs = serde_json::from_value(args).unwrap_or(ShowArgs { hash: None });
    let inner = daemon.inner.lock().unwrap();
    require_unlocked(&inner)?;

    let repo = inner.repo.as_ref().expect("unlocked");
    let target = match args.hash {
        Some(hex) => {
            Hash::from_hex(&hex).map_err(|e| (ErrorKind::BadArgs, format!("hash: {e}")))?
        }
        None => repo
            .tip()
            .map_err(|e| err_to_response(e.into()))?
            .ok_or_else(|| (ErrorKind::NotFound, "no commits".into()))?,
    };

    let row = repo
        .db()
        .get_commit(&target)
        .map_err(|e| err_to_response(KeeperError::Store(e)))?;
    let entries = repo
        .db()
        .get_tree(&row.root_tree)
        .map_err(|e| err_to_response(KeeperError::Store(e)))?;

    let reply = ShowReply {
        commit: ShowCommit {
            hash: row.hash.to_string(),
            parent: row.parent.map(|h| h.to_string()),
            root_tree: row.root_tree.to_string(),
            author_device: row.author_device,
            author_pubkey_hex: hex::encode(row.author_pubkey),
            timestamp: row.timestamp,
            intent: row.intent,
            master_key_id: row.master_key_id,
            signature_hex: hex::encode(row.signature),
            payload: row.payload,
        },
        root_tree: entries
            .into_iter()
            .map(|e| ShowTreeEntry {
                name: e.name,
                kind: match e.kind {
                    TreeEntryKind::Blob => "blob".into(),
                    TreeEntryKind::Tree => "tree".into(),
                },
                mode: e.mode,
                target_hex: e.target.to_string(),
            })
            .collect(),
    };
    Ok(serde_json::to_value(reply).unwrap())
}

pub fn fsck(daemon: &Daemon, _args: serde_json::Value) -> HandlerResult {
    let inner = daemon.inner.lock().unwrap();
    require_unlocked(&inner)?;
    let repo = inner.repo.as_ref().expect("unlocked");
    let report = run_fsck(repo.db(), repo.objects()).map_err(|e| err_to_response(e.into()))?;
    let reply = FsckReply {
        commits_checked: report.commits_checked as u64,
        trees_checked: report.trees_checked as u64,
        objects_checked: report.objects_checked as u64,
        orphan_objects: report
            .orphan_objects
            .iter()
            .map(|h| h.to_string())
            .collect(),
        problems: report.problems,
    };
    Ok(serde_json::to_value(reply).unwrap())
}

/// Phase 3 whole-file CAS guard shared by the whole-file write verbs
/// (`replace_file`, `patch_file`): when the caller pinned an
/// `expected_version`, the file must still exist with that whole-file content
/// version (hashed over the working-tree bytes — the same bytes the edit path
/// rewrites), else `Conflict` (stale — the caller re-reads + reapplies). No
/// lock is held at any point; a crashed caller strands nothing.
pub(crate) fn cas_check_whole_file(
    wt: &crate::actions::WorkTree,
    rel: &str,
    expected: &Option<String>,
) -> Result<(), (ErrorKind, String)> {
    if let Some(want) = expected {
        let current = wt.read(rel).map(|b| softfig_store::Hash::of(&b).to_hex());
        if current.as_deref() != Some(want.as_str()) {
            return Err((
                ErrorKind::Conflict,
                format!("stale: {rel} changed since version {want} — re-read and retry"),
            ));
        }
    }
    Ok(())
}

/// Break-glass verbatim file write — the narrowed/renamed
/// `propose_doc_update`. Writes one file with no convention stamping and
/// commits `memory_edit`. Callers should prefer the structural verbs.
pub fn replace_file(daemon: &Daemon, args: serde_json::Value) -> HandlerResult {
    let args: ReplaceFileArgs = serde_json::from_value(args)
        .map_err(|e| (ErrorKind::BadArgs, format!("replace_file args: {e}")))?;

    let mut inner = daemon.inner.lock().unwrap();
    require_unlocked(&inner)?;
    let garden_root = inner.config.garden_root.clone();

    let abs = validate_repo_path(&garden_root, &args.path).map_err(|m| (ErrorKind::BadArgs, m))?;
    let rel = path_to_repo_rel_string(&garden_root, &abs)
        .ok_or((ErrorKind::BadArgs, "path outside garden root".into()))?;

    // Write through the worktree: in FUSE mode this stages into the overlay
    // (no self-write of the mount under `inner`); in disk mode it suppresses
    // the watcher event + writes. Scoped so its borrow ends before the commit.
    let (version, rederived) = {
        let wt = crate::actions::WorkTree::new(daemon, &inner);
        // Phase 3 CAS: the read rides the worktree (no mount I/O under `inner`).
        cas_check_whole_file(&wt, &rel, &args.expected_version)?;
        wt.write(&rel, args.content.as_bytes())?;
        // Task 060: the one maintenance pass a *verbatim* write still owes the
        // garden. An index table's `Reviewed` cell is derived state, not
        // content, so a break-glass rewrite of a note (new `Last reviewed:`)
        // or of a host doc (a hand-typed cell) must re-derive it — otherwise
        // this verb is the remaining way to make an index lie.
        crate::actions::index::refresh_index_for(&wt, &inner, &rel);
        // Review 031 D1: that re-derivation can rewrite this very file, so
        // the reply's version hashes what is on disk now, and `rederived`
        // names the regions where it differs from the caller's bytes. (A
        // non-UTF-8 write can't host a region; its own bytes stand.)
        match (
            std::str::from_utf8(args.content.as_bytes()).ok(),
            wt.read(&rel),
        ) {
            (Some(written), Some(on_disk)) => (
                softfig_store::Hash::of(&on_disk).to_hex(),
                crate::actions::managed::changed_regions(
                    written,
                    &String::from_utf8_lossy(&on_disk),
                ),
            ),
            _ => (
                softfig_store::Hash::of(args.content.as_bytes()).to_hex(),
                Vec::new(),
            ),
        }
    };

    let payload = serde_json::json!({ "path": args.path });
    let intent =
        Intent::new("memory_edit", payload).map_err(|e| (ErrorKind::Internal, e.to_string()))?;

    // FUSE-mode-safe commit: snapshot the in-memory tree rather than walking
    // the mount under `inner`.
    let hash = crate::actions::commit_now(&mut inner, intent)?;

    Ok(serde_json::to_value(ReplaceFileReply {
        path: args.path,
        hash: hash.to_string(),
        version,
        rederived,
    })
    .unwrap())
}

pub fn shutdown(_daemon: &Daemon, _args: serde_json::Value) -> HandlerResult {
    // Ack-before-teardown: just return the ack. The connection handler runs the
    // graceful teardown (`request_shutdown`) only AFTER this reply is flushed to
    // the client (see `server::handle_connection`). Tearing down here — the old
    // order — could close the socket and flip the daemon to `Stopping` (ending
    // the accept loop, racing `main` to process exit) before the ack reached the
    // wire, so the client saw "closed without replying" and a `daemon cycle`
    // aborted pre-redeem, stranding the daemon Locked (incident 20260622).
    // SIGTERM/SIGINT and `DaemonHandle::drop` still call `request_shutdown`.
    Ok(serde_json::json!({ "stopped": true }))
}

pub fn migrate_finalize(daemon: &Daemon, args: serde_json::Value) -> HandlerResult {
    let _: MigrateFinalizeArgs = serde_json::from_value(args.clone()).unwrap_or_default();

    // Snapshot the bits we need before mutating state, then drop the
    // lock so the FUSE handlers can wind down without deadlocking.
    let (garden_root, state_dir, was_fuse, reveal_idle) = {
        let inner = daemon.inner.lock().unwrap();
        require_unlocked(&inner)?;
        if !inner.config.is_fuse_mode() {
            return Err((
                ErrorKind::BadArgs,
                "migrate_finalize requires a FUSE-mode daemon (state_root must be set)".into(),
            ));
        }
        if inner.fuse.is_none() {
            return Err((
                ErrorKind::BadArgs,
                "FUSE not mounted — start the daemon with FUSE enabled before finalize".into(),
            ));
        }
        (
            inner.config.garden_root.clone(),
            inner.config.state_dir().to_path_buf(),
            inner.fuse.is_some(),
            inner.config.reveal.idle_seconds,
        )
    };

    // Step 1: drop the mount handle (unmounts).
    {
        let mut inner = daemon.inner.lock().unwrap();
        let _ = inner.fuse.take();
    }
    let unmounted = was_fuse;

    // Step 2: best-effort sweep of plaintext under garden_root,
    // skipping the legacy `.softfig/` directory (handled in step 3).
    let mut plaintext_skipped = Vec::new();
    let plaintext_deleted =
        crate::migrate::delete_tree_except(&garden_root, &[".softfig"], &mut plaintext_skipped);

    // Step 3: delete the orphan `garden_root/.softfig/` tree. The
    // canonical state already lives at state_dir.
    let (old_state_deleted, old_state_skipped) =
        crate::migrate::delete_dir(&garden_root.join(".softfig"));

    // Step 3.5: re-establish the discovery pointer. Step 3 removed
    // `garden_root/.softfig` wholesale, including the `keeper.toml` that
    // `KeeperConfig::discover` reads on the next daemon start. Without it a
    // rebooted daemon resolves to M1c-compat (no FUSE) and the migrated
    // garden never remounts — its ciphertext stays safe in `state_dir` but
    // orphaned, and `~/<garden>` comes up empty. Write a fresh pointer onto
    // the real (still-unmounted) garden root, mirroring the born-in-FUSE
    // layout. MUST precede the step-4 remount: once FUSE is back up, a
    // `garden_root/.softfig` write lands in the overlay, not on disk.
    let pointer = crate::keeper_toml::KeeperToml {
        state_root: Some(state_dir.clone()),
        reveal: crate::keeper_toml::RevealToml {
            idle_seconds: reveal_idle,
        },
        ..Default::default()
    };
    if let Err(e) = pointer.store(&garden_root) {
        eprintln!(
            "keeperd: migrate_finalize: FAILED to re-write \
             {}/.softfig/keeper.toml ({e}); the garden will NOT auto-FUSE-mount \
             after a restart until that pointer is restored (state_root = {})",
            garden_root.display(),
            state_dir.display()
        );
    }

    // Step 4: remount FUSE on top of the now-pointer-only garden_root.
    let remounted = {
        let mut inner = daemon.inner.lock().unwrap();
        let session = match inner.session.as_ref() {
            Some(s) => s.clone(),
            None => {
                return Err((ErrorKind::Internal, "session vanished mid-finalize".into()));
            }
        };
        if !inner.config.enable_fuse {
            true
        } else {
            let sink = crate::fuse_sink::AccumulatorSink::spawn(daemon.accumulator.clone());
            let sealed_q: Arc<dyn SealedQuery> = inner.layer_b.clone();
            // M5c slice 003 — config-derived registry (see `load_chain_registry`).
            // Absent repo/config ⇒ default() = device_only ⇒ byte-identical.
            let registry = inner
                .repo
                .as_ref()
                .map(|r| load_chain_registry(r, &session, &state_dir))
                .unwrap_or_default();
            inner.layer_b.set_shared_chain_keys(&registry);
            match softfig_fuse::FuseMount::mount_with(
                &garden_root,
                &state_dir,
                session,
                sink,
                Some(sealed_q),
                registry,
            ) {
                Ok(handle) => {
                    if let Some(repo) = inner.repo.as_mut() {
                        softfig_fuse::FuseMount::install_tip_callback(repo, &handle);
                    }
                    inner.fuse = Some(handle);
                    true
                }
                Err(e) => {
                    eprintln!("keeperd: migrate_finalize: remount failed: {e}");
                    false
                }
            }
        }
    };

    let reply = MigrateFinalizeReply {
        unmounted,
        plaintext_deleted,
        plaintext_skipped,
        old_state_deleted,
        old_state_skipped,
        remounted,
    };
    Ok(serde_json::to_value(reply).unwrap())
}

// ---- M2b: Layer B reveal + seal/unseal/list-sealed --------------------

/// Enumerate the tracked working-tree files matched by `sealed`. In FUSE mode
/// the file list comes from the driver's in-memory (tip ∪ overlay) state
/// ([`MountHandle::live_repo_paths`]); direct-mode / M1c-compat daemons (no
/// mount) fall back to the `garden_root` disk walk. Either way the daemon never
/// `WalkDir`-walks the mount it serves under `inner` (the 2026-06-21
/// commit-path deadlock).
fn enumerate_sealed(
    inner: &crate::daemon::DaemonInner,
    sealed: &SealedPaths,
) -> std::result::Result<Vec<String>, (ErrorKind, String)> {
    match inner.fuse.as_ref() {
        Some(mount) => {
            let paths = mount
                .live_repo_paths()
                .map_err(|e| (ErrorKind::Io, format!("live repo paths: {e}")))?;
            Ok(layer_b::enumerate_matching_from_paths(&paths, sealed))
        }
        None => Ok(layer_b::enumerate_matching(
            &inner.config.garden_root,
            sealed,
        )),
    }
}

pub fn vault_reveal(daemon: &Daemon, args: serde_json::Value) -> HandlerResult {
    let args: VaultRevealArgs = serde_json::from_value(args)
        .map_err(|e| (ErrorKind::BadArgs, format!("vault_reveal args: {e}")))?;

    let mut inner = daemon.inner.lock().unwrap();
    require_unlocked(&inner)?;

    // Idle-window check: skip the prompt if a previous successful
    // reveal happened within `idle_seconds`.
    let idle_seconds = inner.config.reveal.idle_seconds;
    let now = Instant::now();
    let needs_prompt = match (idle_seconds, inner.last_reveal_at) {
        (0, _) => true,
        (_n, None) => true,
        (n, Some(prev)) => prev.elapsed().as_secs() > n,
    };

    if args.probe_only {
        let msg = if needs_prompt {
            "prompt_required"
        } else {
            "within_idle_window"
        };
        return Err((ErrorKind::IdleStatusOnly, msg.to_string()));
    }

    if needs_prompt {
        let pw = args.master_password.as_deref().ok_or((
            ErrorKind::MasterPasswordRequired,
            "master password required".into(),
        ))?;
        let session = inner.session.as_ref().expect("unlocked").clone();
        session
            .verify_master_passphrase(pw.as_bytes())
            .map_err(|e| (ErrorKind::AuthFailed, e.to_string()))?;
    }

    // Validate the path. Sealed-path enforcement only applies to the
    // M2b whole-file reveal (id = None); M2c region reveal works on
    // any path that has an inline `<vault id="…">` tag with the
    // matching id.
    let garden_root = inner.config.garden_root.clone();
    // Refuse before decrypting anything: plaintext never goes to a `/tmp`
    // guess (report 174).
    let reveal_dir = inner
        .config
        .runtime_dir("the revealed plaintext")
        .map_err(|e| (ErrorKind::Io, e.to_string()))?;
    let rel = validate_repo_path(&garden_root, &args.path).map_err(|m| (ErrorKind::BadArgs, m))?;
    let rel_string = path_to_repo_rel_string(&garden_root, &rel)
        .ok_or((ErrorKind::BadArgs, "path outside garden root".into()))?;

    if let Some(id) = args.id.as_deref() {
        validate_reveal_id(id)?;
    }

    let layer_b_hook = inner.layer_b.clone();
    let is_whole_file_sealed = layer_b_hook.snapshot().is_sealed(&rel_string);

    // Resolve the blob via the tip view.
    let session = inner.session.as_ref().expect("unlocked").clone();
    let repo = inner.repo.as_ref().expect("unlocked");
    let tip = repo
        .tip()
        .map_err(|e| err_to_response(e.into()))?
        .ok_or((ErrorKind::SealedPathNotFound, "no commits yet".into()))?;
    let row = repo
        .db()
        .get_commit(&tip)
        .map_err(|e| err_to_response(KeeperError::Store(e)))?;
    let blob_hash = resolve_path_in_tree(repo, &row.root_tree, &rel_string)?.ok_or((
        ErrorKind::SealedPathNotFound,
        format!("{rel_string}: not in tip tree"),
    ))?;
    let cipher = repo
        .objects()
        .get(&blob_hash)
        .map_err(|e| err_to_response(KeeperError::Store(e)))?;

    // Resolve the plaintext written to the temp file based on `id`:
    //   id = None && whole-file-sealed → existing M2b decrypt
    //   id = None && has inline regions → restore every region's
    //       plaintext in place; non-region bytes pass through
    //   id = None && no tags && not sealed → SealedPathNotFound
    //   id = Some(name) → look up region by id, decrypt body, write
    //       only the region's plaintext
    let plaintext: Vec<u8> = match (&args.id, is_whole_file_sealed) {
        (None, true) => session
            .decrypt_tracked_blob(&rel_string, &cipher)
            .map_err(|e| (ErrorKind::AuthFailed, format!("sealed decrypt: {e}")))?,
        (None, false) => {
            let layer_a = session
                .decrypt_tracked_blob(&rel_string, &cipher)
                .map_err(|e| (ErrorKind::AuthFailed, format!("decrypt: {e}")))?;
            let parser = layer_b::regions::parser_for(&rel_string);
            let spans =
                layer_b::regions::parse(parser, &layer_a, &session, &rel_string).map_err(|e| {
                    (
                        ErrorKind::MalformedVaultTag,
                        format!("vault tag parse failed: {e}"),
                    )
                })?;
            if spans.is_empty() {
                return Err((
                    ErrorKind::SealedPathNotFound,
                    format!("{rel_string}: not sealed and no inline <vault> regions"),
                ));
            }
            // Restore every region's plaintext in place. For each
            // Ciphertext span, decrypt body and substitute. Plaintext
            // spans pass through unchanged.
            let mut subs: Vec<(std::ops::Range<usize>, Vec<u8>)> = Vec::new();
            for span in &spans {
                if span.kind == layer_b::regions::RegionKind::Ciphertext {
                    let b64 = &layer_a[span.body_byte_range.clone()];
                    let raw = base64::engine::general_purpose::STANDARD
                        .decode(b64)
                        .map_err(|e| {
                            (
                                ErrorKind::MalformedVaultTag,
                                format!("base64 decode failed: {e}"),
                            )
                        })?;
                    let pt = session
                        .decrypt_layer_b_region(&rel_string, &span.id, &raw)
                        .map_err(|e| {
                            (
                                ErrorKind::AuthFailed,
                                format!("region decrypt failed for id {:?}: {e}", span.id),
                            )
                        })?;
                    subs.push((span.body_byte_range.clone(), pt));
                }
            }
            layer_b::regions::with_substitutions(layer_a, &subs)
        }
        (Some(name), _) => {
            // Region reveal — load Layer A bytes, parse for the named
            // id, decrypt the body, return only that plaintext. Works
            // whether or not the whole file is sealed.
            let layer_a = session
                .decrypt_tracked_blob(&rel_string, &cipher)
                .map_err(|e| (ErrorKind::AuthFailed, format!("decrypt: {e}")))?;
            let parser = layer_b::regions::parser_for(&rel_string);
            let spans =
                layer_b::regions::parse(parser, &layer_a, &session, &rel_string).map_err(|e| {
                    (
                        ErrorKind::MalformedVaultTag,
                        format!("vault tag parse failed: {e}"),
                    )
                })?;
            let span = spans.into_iter().find(|s| s.id == *name).ok_or_else(|| {
                (
                    ErrorKind::SealedPathNotFound,
                    format!("{rel_string}: no <vault id={name:?}> region"),
                )
            })?;
            if span.kind == layer_b::regions::RegionKind::Plaintext {
                // Region body is not encrypted yet — return as-is so
                // the user can still see what's in there.
                layer_a[span.body_byte_range].to_vec()
            } else {
                let b64 = &layer_a[span.body_byte_range.clone()];
                let raw = base64::engine::general_purpose::STANDARD
                    .decode(b64)
                    .map_err(|e| {
                        (
                            ErrorKind::MalformedVaultTag,
                            format!("base64 decode failed: {e}"),
                        )
                    })?;
                session
                    .decrypt_layer_b_region(&rel_string, name, &raw)
                    .map_err(|e| {
                        (
                            ErrorKind::AuthFailed,
                            format!("region decrypt failed for id {name:?}: {e}"),
                        )
                    })?
            }
        }
    };

    // Write 0600 temp file in XDG_RUNTIME_DIR. Caller `open()`s it.
    let temp_path =
        write_reveal_temp_file(&reveal_dir, &rel_string, args.id.as_deref(), &plaintext)
            .map_err(|e| (ErrorKind::Io, e))?;

    // Commit a `vault_reveal` audit intent. Failure to commit is fatal
    // — we'd rather not surface the temp path without the log entry.
    let unix_ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let actor = "device:local".to_string();
    let intent = layer_b::vault_reveal_intent(&rel_string, &actor, unix_ts, args.id.as_deref())
        .map_err(|e| (ErrorKind::Internal, e.to_string()))?;
    // Commit the audit intent from the in-memory snapshot (FUSE) / disk walk
    // (direct mode) — `commit_now_with` installs the `PriorTipGuard` and never
    // self-reads the mount under `inner`. `Record`: a reveal writes only a temp
    // file *outside* the garden, so its tree is identical to the tip by
    // construction and the task-028 same-tree guard would skip it — erasing the
    // very log entry this handler treats as a precondition for surfacing a
    // plaintext path.
    crate::actions::commit_now_with(&mut inner, intent, softfig_vcs::SameTreePolicy::Record)?;
    inner.last_reveal_at = Some(now);

    let expires_at = if idle_seconds == 0 {
        unix_ts
    } else {
        unix_ts + idle_seconds as i64
    };
    Ok(serde_json::to_value(VaultRevealReply {
        temp_path: temp_path.to_string_lossy().into_owned(),
        expires_at,
    })
    .unwrap())
}

pub fn vault_seal(daemon: &Daemon, args: serde_json::Value) -> HandlerResult {
    let args: VaultSealArgs = serde_json::from_value(args)
        .map_err(|e| (ErrorKind::BadArgs, format!("vault_seal args: {e}")))?;
    if args.pattern.trim().is_empty() {
        return Err((ErrorKind::BadArgs, "empty pattern".into()));
    }
    // Refuse the commit at the boundary per open-question 4 lean:
    // malformed globs are rejected at edit time so the editor (FUSE
    // write or CLI verb) gets an immediate error.
    let _ = globset::Glob::new(&args.pattern)
        .map_err(|e| (ErrorKind::BadArgs, format!("invalid glob: {e}")))?;

    let mut inner = daemon.inner.lock().unwrap();
    require_unlocked(&inner)?;
    let state_dir = inner.config.state_dir().to_path_buf();

    // Mark the on-disk sealed-paths.toml as a self-write so the
    // (state-root-targeted) watcher's accept filter skips it.
    daemon.mark_self_write(layer_b::sealed_paths_file_path(&state_dir));

    let added = layer_b::append_glob(&state_dir, &args.pattern).map_err(err_to_response)?;

    // Reload the matcher and reinstall (Arc swap inside the hook).
    let hook = inner.layer_b.clone();
    hook.reload(&state_dir).map_err(err_to_response)?;

    // Which tracked files the enlarged glob set newly covers. Read from the
    // working tree, before committing, so the commit this call mints can name
    // them in its intent.
    let mut newly_sealed = Vec::new();
    if added {
        let snapshot = hook.snapshot();
        newly_sealed = enumerate_sealed(&inner, &snapshot)?;
    }

    // ONE commit, from the in-memory snapshot (FUSE) / disk walk (direct mode)
    // — `commit_now_with` installs the `PriorTipGuard` and never self-reads the
    // mount under `inner`. The reloaded matcher seals the newly-matched paths on
    // this pass, so this commit *is* the Layer-B migration.
    //
    // Task 028: it used to be two commits — a `schema_change` that did the
    // re-encryption, then a `vault_seal` that re-snapshotted the already-sealed
    // tree. `sealed-paths.toml` lives under `.softfig/` and is never in the
    // tree, so that second commit was empty by construction: it carried the
    // audit payload (which paths were newly sealed) and nothing else. The
    // same-tree guard drops empty commits, which would have dropped the record
    // with it — so the `vault_seal` intent now rides the commit that actually
    // seals. `schema_change` is left for the nothing-to-seal case, where it is
    // itself a no-op and is skipped.
    let intent = if newly_sealed.is_empty() {
        layer_b::schema_change_intent("softfig-layer-b-impl", layer_b::SEALED_PATHS_CHANGED_KIND)
    } else {
        layer_b::vault_seal_intent(&newly_sealed, "sealed-paths.toml glob added")
    }
    .map_err(|e| (ErrorKind::Internal, e.to_string()))?;
    // `Record` when the glob set actually changed: `sealed-paths.toml` lives
    // under `.softfig/` and is never in the tree, so a glob edit that seals no
    // existing file changes no content — and the commit recording it is the only
    // trace the history keeps. A repeat `seal` of a glob already present
    // (`added == false`) records nothing and stays guarded.
    let policy = if added {
        softfig_vcs::SameTreePolicy::Record
    } else {
        softfig_vcs::SameTreePolicy::Skip
    };
    let outcome = crate::actions::commit_now_with(&mut inner, intent, policy)?;
    let tip = outcome.hash.to_string();
    // `seal_commit` is the migration commit — `None` when nothing was newly
    // sealed. The `committed` check is belt-and-braces: never name a hash as a
    // commit unless one was really written.
    let seal_commit = (outcome.committed && !newly_sealed.is_empty()).then(|| tip.clone());

    Ok(serde_json::to_value(VaultSealReply {
        schema_commit: tip,
        seal_commit,
        newly_sealed,
    })
    .unwrap())
}

pub fn vault_unseal(daemon: &Daemon, args: serde_json::Value) -> HandlerResult {
    let args: VaultUnsealArgs = serde_json::from_value(args)
        .map_err(|e| (ErrorKind::BadArgs, format!("vault_unseal args: {e}")))?;

    let mut inner = daemon.inner.lock().unwrap();
    require_unlocked(&inner)?;
    let state_dir = inner.config.state_dir().to_path_buf();

    daemon.mark_self_write(layer_b::sealed_paths_file_path(&state_dir));

    // Edit the file first, but DO NOT reload the matcher yet. Per the
    // locked picks, `unseal` must not bulk-decrypt previously-sealed
    // blobs — so we commit the `schema_change` while the old matcher
    // is still active. Its tree build still routes the now-deglobbed
    // paths through Layer B (same plaintext + same path-keyed subkey
    // → same blob hash, no new ciphertext written). Reload happens
    // afterward so future commits stop sealing.
    let removed = layer_b::remove_glob(&state_dir, &args.pattern).map_err(err_to_response)?;

    // Commit while the OLD matcher is still active, from the in-memory snapshot
    // (FUSE) / disk walk (direct mode) — never self-reading the mount under
    // `inner`. The snapshot reconstructs each still-sealed file's plaintext (a
    // Layer B tip blob is decrypted under its subkey), and the old matcher
    // re-seals it to the identical blob (convergent), so no bulk-decrypt leaks.
    let intent =
        layer_b::schema_change_intent("softfig-layer-b-impl", layer_b::SEALED_PATHS_CHANGED_KIND)
            .map_err(|e| (ErrorKind::Internal, e.to_string()))?;
    // `Record` when a glob was actually removed. Unsealing deliberately re-seals
    // every still-matching file to its identical blob, and `sealed-paths.toml`
    // is not in the tree — so this commit is empty by construction and the
    // same-tree guard would drop the audit record of a security downgrade. An
    // unseal of a pattern that wasn't there records nothing and stays guarded.
    let policy = if removed {
        softfig_vcs::SameTreePolicy::Record
    } else {
        softfig_vcs::SameTreePolicy::Skip
    };
    let schema_commit = crate::actions::commit_now_with(&mut inner, intent, policy)?.hash;

    // Now swap the matcher to the new (smaller) glob set.
    inner.layer_b.reload(&state_dir).map_err(err_to_response)?;

    Ok(serde_json::to_value(VaultUnsealReply {
        schema_commit: schema_commit.to_string(),
        removed,
    })
    .unwrap())
}

pub fn vault_list_sealed(daemon: &Daemon, _args: serde_json::Value) -> HandlerResult {
    let inner = daemon.inner.lock().unwrap();
    require_unlocked(&inner)?;

    let snapshot = inner.layer_b.snapshot();
    let globs = snapshot.globs().to_vec();
    let matching_files = enumerate_sealed(&inner, &snapshot)?;

    Ok(serde_json::to_value(VaultListSealedReply {
        globs,
        matching_files,
    })
    .unwrap())
}

// ---- M5a-4: network pairing (transport + trust ring) ------------------

pub fn pair_begin(daemon: &Daemon, args: serde_json::Value) -> HandlerResult {
    let args: PairBeginArgs = serde_json::from_value(args)
        .map_err(|e| (ErrorKind::BadArgs, format!("pair_begin args: {e}")))?;
    let fp_query = normalize_fingerprint(&args.fingerprint)?;

    // Snapshot the LocalDevice + resolve the endpoint under the lock, then
    // release it for the *blocking* XX handshake (never hold the daemon mutex
    // across network IO).
    let (local, endpoint) = {
        let inner = daemon.inner.lock().unwrap();
        require_unlocked(&inner)?;
        let session = inner.session.as_ref().expect("unlocked").clone();
        let name = crate::net::device_name(&inner.config);
        let local = crate::net::build_local_device(&session, name);
        let endpoint = match &args.endpoint {
            Some(ep) => Some(ep.clone()),
            None => inner
                .net
                .as_ref()
                .and_then(|n| n.resolve_endpoint(&fp_query)),
        };
        (local, endpoint)
    };
    let endpoint = endpoint.ok_or((
        ErrorKind::NotFound,
        format!("peer {fp_query} not discovered; pass --endpoint host:port"),
    ))?;

    let pending = crate::net::initiate_pairing(&local, &endpoint)
        .map_err(|e| (ErrorKind::PairFailed, format!("pairing {endpoint}: {e}")))?;

    // The XX handshake authenticated the peer; make sure it is the one asked
    // for (defends against dialing the wrong endpoint for a fingerprint).
    let peer = pending.peer();
    let actual_fp = peer.fingerprint();
    if !actual_fp.starts_with(&fp_query) {
        return Err((
            ErrorKind::PairFailed,
            format!("connected peer {actual_fp} does not match requested {fp_query}"),
        ));
    }
    let sas = pending.sas().grouped();
    let name = peer.name.clone();

    let parked = crate::net::ParkedPairing {
        sas: sas.clone(),
        fingerprint: actual_fp.clone(),
        name: name.clone(),
        created: Instant::now(),
        pending,
    };
    // Capacity is shared with inbound pairings; refuse rather than silently
    // dropping a pairing the user deliberately started.
    let pairing_id = daemon
        .inner
        .lock()
        .unwrap()
        .pending_pairs
        .park(parked)
        .ok_or_else(|| {
            (
                ErrorKind::PairFailed,
                format!(
                    "paired with {actual_fp} but cannot park the result: too many unconfirmed \
                 pairings are already held. Confirm or let the stale ones expire \
                 (`softfig pair list`), then retry"
                ),
            )
        })?;

    Ok(serde_json::to_value(PairBeginReply {
        pairing_id,
        sas,
        fingerprint: actual_fp,
        name,
    })
    .unwrap())
}

pub fn pair_confirm(daemon: &Daemon, args: serde_json::Value) -> HandlerResult {
    let args: PairConfirmArgs = serde_json::from_value(args)
        .map_err(|e| (ErrorKind::BadArgs, format!("pair_confirm args: {e}")))?;

    let mut inner = daemon.inner.lock().unwrap();
    require_unlocked(&inner)?;
    let state_dir = inner.config.state_dir().to_path_buf();

    let parked = inner.pending_pairs.take(&args.pairing_id).ok_or((
        ErrorKind::NotFound,
        format!("unknown pairing_id {:?}", args.pairing_id),
    ))?;

    // The user confirmed the SAS matched; add the peer to the ring's
    // membership, which is the source of truth inside the garden. Load (with
    // the legacy fallback), upsert, then write `config/peers.toml` + commit
    // `peers_changed` + refresh the endpoint sidecar.
    let (_session, entry) = parked.pending.confirm();
    let fingerprint = entry.fingerprint();
    let name = entry.name.clone();
    let mut ring = {
        let wt = crate::actions::WorkTree::new(daemon, &inner);
        crate::net::load_ring(&wt, &state_dir)
            .map_err(|e| (ErrorKind::Io, format!("load ring: {e}")))?
    };
    ring.upsert(entry);
    crate::net::write_and_commit_membership(daemon, &mut inner, &state_dir, &ring)?;

    // Mirror into the live ring so the inbound listener authorizes the new
    // peer's IK reconnects immediately.
    if let Some(net) = inner.net.as_ref() {
        net.sync_ring(&ring);
    }

    Ok(serde_json::to_value(PairConfirmReply { fingerprint, name }).unwrap())
}

pub fn pair_list(daemon: &Daemon, _args: serde_json::Value) -> HandlerResult {
    let inner = daemon.inner.lock().unwrap();
    require_unlocked(&inner)?;
    let state_dir = inner.config.state_dir().to_path_buf();

    let ring = {
        let wt = crate::actions::WorkTree::new(daemon, &inner);
        crate::net::load_ring(&wt, &state_dir)
            .map_err(|e| (ErrorKind::Io, format!("load ring: {e}")))?
    };
    let peers = ring
        .peers()
        .iter()
        .map(|p| PairPeer {
            fingerprint: p.fingerprint(),
            name: p.name.clone(),
            transport_pubkey: hex::encode(p.transport_pubkey),
            endpoints: p.endpoints.clone(),
            paired_at: p.paired_at,
        })
        .collect();
    let pending = inner
        .pending_pairs
        .list()
        .into_iter()
        .map(|(pairing_id, sas, fingerprint, name)| PendingPairing {
            pairing_id,
            sas,
            fingerprint,
            name,
        })
        .collect();

    Ok(serde_json::to_value(PairListReply { peers, pending }).unwrap())
}

pub fn pair_remove(daemon: &Daemon, args: serde_json::Value) -> HandlerResult {
    let args: PairRemoveArgs = serde_json::from_value(args)
        .map_err(|e| (ErrorKind::BadArgs, format!("pair_remove args: {e}")))?;
    let fp_query = normalize_fingerprint(&args.fingerprint)?;

    let mut inner = daemon.inner.lock().unwrap();
    require_unlocked(&inner)?;
    let state_dir = inner.config.state_dir().to_path_buf();

    let mut ring = {
        let wt = crate::actions::WorkTree::new(daemon, &inner);
        crate::net::load_ring(&wt, &state_dir)
            .map_err(|e| (ErrorKind::Io, format!("load ring: {e}")))?
    };
    let matches: Vec<[u8; 32]> = ring
        .peers()
        .iter()
        .filter(|p| p.fingerprint().starts_with(&fp_query))
        .map(|p| p.device_id)
        .collect();
    let device_id = match matches.as_slice() {
        [] => {
            return Err((
                ErrorKind::NotFound,
                format!("no ring peer matching {fp_query}"),
            ));
        }
        [id] => *id,
        many => {
            return Err((
                ErrorKind::BadArgs,
                format!(
                    "ambiguous fingerprint {fp_query}: {} ring peers match",
                    many.len()
                ),
            ));
        }
    };
    let full_fp = hex::encode(device_id);
    let removed = ring.remove(&device_id);
    if removed {
        crate::net::write_and_commit_membership(daemon, &mut inner, &state_dir, &ring)?;
        if let Some(net) = inner.net.as_ref() {
            net.sync_ring(&ring);
        }
    }

    Ok(serde_json::to_value(PairRemoveReply {
        removed,
        fingerprint: full_fp,
    })
    .unwrap())
}

/// Pairing-UX Slice A: the LAN pick-list. Surfaces the mDNS discovery cache's
/// nearby-but-unpaired devices so the CLI/TUI can pair by name. Read-only; no
/// network IO (the browse loop fills the cache out of band).
pub fn discover_list(daemon: &Daemon, _args: serde_json::Value) -> HandlerResult {
    let inner = daemon.inner.lock().unwrap();
    require_unlocked(&inner)?;
    let state_dir = inner.config.state_dir().to_path_buf();

    let ring = {
        let wt = crate::actions::WorkTree::new(daemon, &inner);
        crate::net::load_ring(&wt, &state_dir)
            .map_err(|e| (ErrorKind::Io, format!("load ring: {e}")))?
    };
    let local_fp = hex::encode(
        inner
            .session
            .as_ref()
            .expect("unlocked")
            .identity_pubkey()
            .to_bytes(),
    );

    let devices = match inner.net.as_ref() {
        Some(net) => net.discover_list(&ring, &local_fp),
        None => Vec::new(),
    };

    Ok(serde_json::to_value(DiscoverListReply { devices }).unwrap())
}

// ---- remote runner (delegated identity, spec §3.1) ---------------------

/// Decode a lowercase-hex string into a fixed-size byte array, naming the
/// field in the refusal so a CLI user sees which value was malformed.
fn decode_hex_array<const N: usize>(
    s: &str,
    field: &'static str,
) -> std::result::Result<[u8; N], (ErrorKind, String)> {
    let bytes = hex::decode(s.trim())
        .map_err(|_| (ErrorKind::BadArgs, format!("{field} is not valid hex")))?;
    bytes.try_into().map_err(|_| {
        (
            ErrorKind::BadArgs,
            format!("{field} has wrong length (want {N} bytes)"),
        )
    })
}

/// `runner_sign_cert`: sign a runner certificate with this device's identity
/// key. Generates the serial, fills `device_id` from the vault-held identity,
/// and signs the canonical bytes — the secret never leaves the vault. The
/// caller (the CLI) supplies the runner's two public keys (read back from
/// runnerd's admin socket on `enable`) and the validity window.
pub fn runner_sign_cert(daemon: &Daemon, args: serde_json::Value) -> HandlerResult {
    use softfig_ipc::verbs::{RunnerCertWire, RunnerSignCertArgs, RunnerSignCertReply};
    use softfig_net::runner_cert::{
        self, RUNNER_CLOCK_SKEW_SECS, RUNNER_MAX_LIFETIME_SECS, RUNNER_SERIAL_LEN,
    };

    let args: RunnerSignCertArgs = serde_json::from_value(args)
        .map_err(|e| (ErrorKind::BadArgs, format!("runner_sign_cert args: {e}")))?;

    let runner_transport_pubkey =
        decode_hex_array::<32>(&args.runner_transport_pubkey, "runner_transport_pubkey")?;
    let runner_attest_pubkey =
        decode_hex_array::<32>(&args.runner_attest_pubkey, "runner_attest_pubkey")?;

    // A non-positive window is a caller bug, never something to sign.
    if args.expires_at <= args.issued_at {
        return Err((
            ErrorKind::BadArgs,
            format!(
                "expires_at ({}) must be after issued_at ({})",
                args.expires_at, args.issued_at
            ),
        ));
    }

    // The caller picks the window, so keeperd bounds it: a certificate is never
    // issued from the future (verifiers reject it past a small clock skew) and
    // never lives longer than the spec's ceiling. An over-long request is
    // clamped, not refused; the reply carries the `expires_at` actually signed.
    if args.issued_at > unix_now().saturating_add(RUNNER_CLOCK_SKEW_SECS) {
        return Err((
            ErrorKind::BadArgs,
            format!("issued_at ({}) is in the future", args.issued_at),
        ));
    }
    let expires_at = args
        .expires_at
        .min(args.issued_at.saturating_add(RUNNER_MAX_LIFETIME_SECS));

    let inner = daemon.inner.lock().unwrap();
    require_unlocked(&inner)?;
    let session = inner.session.as_ref().expect("unlocked").clone();
    let device_id = session.identity_pubkey().to_bytes();

    // Fresh random serial — the unit of revocation.
    let mut serial = [0u8; RUNNER_SERIAL_LEN];
    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut serial);

    let cert = runner_cert::RunnerCert {
        device_id,
        runner_transport_pubkey,
        runner_attest_pubkey,
        serial,
        issued_at: args.issued_at,
        expires_at,
    };
    let signature = session
        .sign(&runner_cert::signing_message(&cert))
        .to_bytes();

    Ok(serde_json::to_value(RunnerSignCertReply {
        cert: RunnerCertWire {
            device_id: hex::encode(device_id),
            runner_transport_pubkey: hex::encode(runner_transport_pubkey),
            runner_attest_pubkey: hex::encode(runner_attest_pubkey),
            serial: hex::encode(serial),
            issued_at: cert.issued_at,
            expires_at: cert.expires_at,
        },
        signature: hex::encode(signature),
    })
    .unwrap())
}

/// `runner_sign_revoke`: sign a runner-certificate revocation over a serial
/// with the device identity key. The record is held locally until slice 003's
/// `RunnerCertRevoke` wire frame distributes it to the ring.
pub fn runner_sign_revoke(daemon: &Daemon, args: serde_json::Value) -> HandlerResult {
    use softfig_ipc::verbs::{RunnerSignRevokeArgs, RunnerSignRevokeReply};
    use softfig_net::runner_cert::{self, RUNNER_SERIAL_LEN};

    let args: RunnerSignRevokeArgs = serde_json::from_value(args)
        .map_err(|e| (ErrorKind::BadArgs, format!("runner_sign_revoke args: {e}")))?;
    let serial = decode_hex_array::<RUNNER_SERIAL_LEN>(&args.serial, "serial")?;

    let inner = daemon.inner.lock().unwrap();
    require_unlocked(&inner)?;
    let session = inner.session.as_ref().expect("unlocked").clone();
    let device_id = session.identity_pubkey().to_bytes();

    let signature = session
        .sign(&runner_cert::revocation_message(&device_id, &serial))
        .to_bytes();

    Ok(serde_json::to_value(RunnerSignRevokeReply {
        device_id: hex::encode(device_id),
        signature: hex::encode(signature),
    })
    .unwrap())
}

/// `runner_sign_offer`: sign a job offer's canonical bytes with this device's
/// identity key (secret never leaves the vault). The CLI builds the offer and
/// hands over its signing-relevant fields; keeperd rebuilds it, derives the
/// canonical bytes ([`softfig_net::offer_signing_bytes`]), and signs — the
/// verifier ([`softfig_net::verify_offer_sig`]) re-derives the same bytes from
/// the received fields, so a reordered `env` still verifies.
pub fn runner_sign_offer(daemon: &Daemon, args: serde_json::Value) -> HandlerResult {
    use softfig_ipc::verbs::{RunnerSignOfferArgs, RunnerSignOfferReply};
    use softfig_net::proto::{EnvEntry, JobOffer};

    let args: RunnerSignOfferArgs = serde_json::from_value(args)
        .map_err(|e| (ErrorKind::BadArgs, format!("runner_sign_offer args: {e}")))?;

    let decode = |s: &str,
                  field: &'static str|
     -> std::result::Result<Vec<u8>, (ErrorKind, String)> {
        hex::decode(s.trim()).map_err(|_| (ErrorKind::BadArgs, format!("{field} is not valid hex")))
    };

    let runner_serial = decode(&args.runner_serial, "runner_serial")?;
    if runner_serial.len() != softfig_net::RUNNER_SERIAL_LEN {
        return Err((
            ErrorKind::BadArgs,
            format!(
                "runner_serial must be {} bytes",
                softfig_net::RUNNER_SERIAL_LEN
            ),
        ));
    }

    let offer = JobOffer {
        job_id: decode(&args.job_id, "job_id")?,
        repo_key: decode(&args.repo_key, "repo_key")?,
        source_id: decode(&args.source_id, "source_id")?,
        snapshot_commit: decode(&args.snapshot_commit, "snapshot_commit")?,
        profile: args.profile,
        cmd: args.cmd,
        env: args
            .env
            .into_iter()
            .map(|e| EnvEntry {
                name: e.name,
                value: e.value,
            })
            .collect(),
        toolchain: args.toolchain,
        network: args.network,
        cache: args.cache,
        fetch: args.fetch,
        time_max: args.time_max,
        artifacts: args.artifacts,
        requested_at: args.requested_at,
        signature: Vec::new(),
        runner_serial,
    };

    let inner = daemon.inner.lock().unwrap();
    require_unlocked(&inner)?;
    let session = inner.session.as_ref().expect("unlocked").clone();
    let device_id = session.identity_pubkey().to_bytes();

    let signature = session
        .sign(&softfig_net::offer_signing_bytes(&offer))
        .to_bytes();

    Ok(serde_json::to_value(RunnerSignOfferReply {
        device_id: hex::encode(device_id),
        signature: hex::encode(signature),
    })
    .unwrap())
}

/// `runner_local_device`: hand the requester its own transport material (X25519
/// static + self-attestation + identity + name) for the one-connection-per-job
/// Noise session to a runner (spec §3.3). Only the transport static is
/// exposed; the Ed25519 identity signing secret stays in the vault.
pub fn runner_local_device(daemon: &Daemon, _args: serde_json::Value) -> HandlerResult {
    use softfig_ipc::verbs::RunnerLocalDeviceReply;

    let inner = daemon.inner.lock().unwrap();
    require_unlocked(&inner)?;
    let session = inner.session.as_ref().expect("unlocked").clone();
    let name = crate::net::device_name(&inner.config);
    let local = crate::net::build_local_device(&session, name);

    Ok(serde_json::to_value(RunnerLocalDeviceReply {
        device_id: hex::encode(local.device_id),
        device_name: local.device_name,
        transport_secret: hex::encode(local.transport_secret),
        static_attestation: hex::encode(local.static_attestation),
    })
    .unwrap())
}

/// `runner_job_record`: record (or update) one job row in the bounded in-memory
/// job table (spec §6, §8). The CLI records a completed job after the remote
/// run returns: it inserts a fresh row (upsert by job id) and appends the log
/// bytes. In-memory only — no disk, and no `require_unlocked` (the table is
/// readable/writable independent of the vault; it resets on a daemon cycle).
pub fn runner_job_record(daemon: &Daemon, args: serde_json::Value) -> HandlerResult {
    use base64::Engine as _;
    use softfig_ipc::verbs::RunnerJobRecordArgs;

    let args: RunnerJobRecordArgs = serde_json::from_value(args)
        .map_err(|e| (ErrorKind::BadArgs, format!("runner_job_record args: {e}")))?;
    let job_id = args.job_id.trim().to_lowercase();
    if job_id.is_empty() || job_id.len() > 64 {
        return Err((ErrorKind::BadArgs, "runner_job_record: bad job_id".into()));
    }

    let log_bytes = if args.log_base64.is_empty() {
        Vec::new()
    } else {
        base64::engine::general_purpose::STANDARD
            .decode(args.log_base64.trim())
            .map_err(|_| {
                (
                    ErrorKind::BadArgs,
                    "runner_job_record: log_base64 is not valid base64".into(),
                )
            })?
    };

    let mut inner = daemon.inner.lock().unwrap();
    if args.discard {
        inner.runner_jobs.discard_unstarted(&job_id);
        return Ok(serde_json::json!({}));
    }
    // Upsert by job id: a re-record (retry, or the attach path later) replaces.
    if let Some(existing) = inner.runner_jobs.find_mut(&job_id) {
        if !log_bytes.is_empty() {
            existing.log.append(&log_bytes);
        }
        if let Some(exit) = args.exit {
            existing.exit = Some(exit);
        }
        if let Some(h) = args.attestation_hash {
            existing.attestation_hash = Some(h);
        }
        if let Some(a) = args.attestation {
            existing.attestation = Some(a);
        }
        if let Some(t) = args.finished_at {
            existing.finished_at = Some(t);
        }
        // A cancel marker never rewrites a job that already has a terminal exit.
        if args.cancelled && existing.exit.is_none() {
            existing.cancelled = true;
        }
    } else {
        let mut log = crate::runner_jobs::JobLogRing::new(crate::runner_jobs::LOG_RING_CAP);
        log.append(&log_bytes);
        inner.runner_jobs.insert(crate::runner_jobs::RunnerJob {
            job_id: job_id.clone(),
            requester_device: args.requester_device,
            repo_key: args.repo_key,
            source_id: args.source_id,
            snapshot_commit: args.snapshot_commit,
            profile: args.profile,
            cmd: args.cmd,
            env_names: args.env_names,
            toolchain: args.toolchain,
            cache: args.cache,
            where_: args.where_,
            started_at: args.started_at,
            finished_at: args.finished_at,
            exit: args.exit,
            attestation_hash: args.attestation_hash,
            attestation: args.attestation,
            endpoint: args.endpoint,
            runner_identity: args.runner_identity,
            cancelled: args.cancelled,
            log,
        });
    }
    // The table-wide budget (spec §6): after any insert/append, trim the oldest
    // rows' rings so the SUM of every job's log stays within one bound.
    inner.runner_jobs.enforce_log_budget();
    Ok(serde_json::json!({}))
}

/// `runner_job_ls`: list the bounded job table (newest first).
pub fn runner_job_ls(daemon: &Daemon, _args: serde_json::Value) -> HandlerResult {
    let inner = daemon.inner.lock().unwrap();
    Ok(serde_json::to_value(inner.runner_jobs.ls()).unwrap())
}

/// `runner_job_show`: the full row for one job (by id or unique prefix).
pub fn runner_job_show(daemon: &Daemon, args: serde_json::Value) -> HandlerResult {
    #[derive(serde::Deserialize)]
    struct ShowArgs {
        job_id: String,
    }
    let args: ShowArgs = serde_json::from_value(args)
        .map_err(|e| (ErrorKind::BadArgs, format!("runner_job_show args: {e}")))?;
    let inner = daemon.inner.lock().unwrap();
    match inner.runner_jobs.find(&args.job_id) {
        Ok(job) => Ok(serde_json::to_value(job.to_show()).unwrap()),
        Err(e) => Err(job_find_error(e, &args.job_id)),
    }
}

/// `runner_job_log`: one job's bounded log ring (raw bytes, base64). The caller
/// strips terminal control sequences before rendering (spec §6 Logs).
pub fn runner_job_log(daemon: &Daemon, args: serde_json::Value) -> HandlerResult {
    #[derive(serde::Deserialize)]
    struct LogArgs {
        job_id: String,
    }
    let args: LogArgs = serde_json::from_value(args)
        .map_err(|e| (ErrorKind::BadArgs, format!("runner_job_log args: {e}")))?;
    let inner = daemon.inner.lock().unwrap();
    match inner.runner_jobs.find(&args.job_id) {
        Ok(job) => Ok(serde_json::to_value(job.to_log()).unwrap()),
        Err(e) => Err(job_find_error(e, &args.job_id)),
    }
}

fn job_find_error(e: crate::runner_jobs::FindError, job_id: &str) -> (ErrorKind, String) {
    use crate::runner_jobs::FindError;
    let kind = match e {
        FindError::NotFound => ErrorKind::NotFound,
        FindError::TooShort | FindError::Ambiguous => ErrorKind::BadArgs,
    };
    (kind, e.message(job_id))
}

// ---- M5b: replication (zero-knowledge device-chain backup) ------------

pub fn replica_grant(daemon: &Daemon, args: serde_json::Value) -> HandlerResult {
    let args: ReplicaGrantArgs = serde_json::from_value(args)
        .map_err(|e| (ErrorKind::BadArgs, format!("replica_grant args: {e}")))?;
    let fp_query = normalize_fingerprint(&args.fingerprint)?;

    let inner = daemon.inner.lock().unwrap();
    require_unlocked(&inner)?;
    let state_dir = inner.config.state_dir().to_path_buf();

    // You may only grant a *paired* peer (a ring member): resolve the query to a
    // single ring device-id, so a typo can't authorize a stranger.
    let full_fp = {
        let wt = crate::actions::WorkTree::new(daemon, &inner);
        resolve_ring_fingerprint(&wt, &state_dir, &fp_query)?
    };

    let mut ledger = crate::replica::GrantLedger::load(&state_dir)
        .map_err(|e| (ErrorKind::Io, format!("load replica ledger: {e}")))?;
    let granted = ledger.grant(&full_fp);
    if granted {
        ledger
            .save(&state_dir)
            .map_err(|e| (ErrorKind::Io, format!("save replica ledger: {e}")))?;
    }
    Ok(serde_json::to_value(ReplicaGrantReply {
        fingerprint: full_fp,
        granted,
    })
    .unwrap())
}

pub fn replica_revoke(daemon: &Daemon, args: serde_json::Value) -> HandlerResult {
    let args: ReplicaRevokeArgs = serde_json::from_value(args)
        .map_err(|e| (ErrorKind::BadArgs, format!("replica_revoke args: {e}")))?;
    let fp_query = normalize_fingerprint(&args.fingerprint)?;

    let inner = daemon.inner.lock().unwrap();
    require_unlocked(&inner)?;
    let state_dir = inner.config.state_dir().to_path_buf();

    let mut ledger = crate::replica::GrantLedger::load(&state_dir)
        .map_err(|e| (ErrorKind::Io, format!("load replica ledger: {e}")))?;
    // Revoke works against the ledger itself (not the ring) so an unpaired host
    // can still be cleaned up. Match the query as a full id or a unique prefix.
    let matches: Vec<String> = ledger
        .push_to
        .iter()
        .filter(|f| f.starts_with(&fp_query))
        .cloned()
        .collect();
    let full_fp = match matches.as_slice() {
        [] => {
            return Err((
                ErrorKind::NotFound,
                format!("no replication grant matching {fp_query}"),
            ));
        }
        [one] => one.clone(),
        many => {
            return Err((
                ErrorKind::BadArgs,
                format!(
                    "ambiguous fingerprint {fp_query}: {} grants match",
                    many.len()
                ),
            ));
        }
    };
    let revoked = ledger.revoke(&full_fp);
    if revoked {
        ledger
            .save(&state_dir)
            .map_err(|e| (ErrorKind::Io, format!("save replica ledger: {e}")))?;
    }
    Ok(serde_json::to_value(ReplicaRevokeReply {
        fingerprint: full_fp,
        revoked,
    })
    .unwrap())
}

/// `replica_status({}) -> {host, push_to, hosted}`.
///
/// Backup *health*, not just backup membership (task `058`). Each granted host
/// carries the reconcile loop's recorded push state and the daemon's staleness
/// judgement, and each hosted mirror the same judgement over its inbound syncs,
/// so no frontend has to age a raw unix timestamp by hand — which is how a chain
/// that stopped replicating three weeks ago came to look identical to one that
/// synced a minute ago.
pub fn replica_status(daemon: &Daemon, _args: serde_json::Value) -> HandlerResult {
    let inner = daemon.inner.lock().unwrap();
    require_unlocked(&inner)?;
    let state_dir = inner.config.state_dir().to_path_buf();
    let replica_root = inner.config.replica_root();
    let host = inner.config.replica.host;

    let granted = crate::replica::GrantLedger::load(&state_dir)
        .map_err(|e| (ErrorKind::Io, format!("load replica ledger: {e}")))?
        .push_to;

    let now = crate::actions::conventions::now_unix_secs();
    let health = crate::replica_health::PushHealth::load(&state_dir);
    // Names are a display nicety the ring supplies; a grant carries only a
    // fingerprint. Best-effort — an unloadable ring just means unnamed rows.
    let ring = {
        let wt = crate::actions::WorkTree::new(daemon, &inner);
        crate::net::load_ring(&wt, &state_dir).unwrap_or_default()
    };
    let push_to = granted
        .into_iter()
        .map(|fingerprint| {
            let h = health.get(&fingerprint);
            PushTarget {
                name: ring
                    .peers()
                    .iter()
                    .find(|p| p.fingerprint() == fingerprint)
                    .map(|p| p.name.clone())
                    .filter(|n| !n.is_empty()),
                last_ok: h.and_then(|h| h.last_ok),
                last_ok_age_secs: h.and_then(|h| h.ok_age_secs(now)),
                // A host the daemon has never observed (just granted, or the
                // reconcile loop has not ticked yet) has no successful push on
                // record, which is exactly what `stale` means.
                stale: h.is_none_or(|h| h.is_stale(now)),
                state: h.map(|h| h.state.as_str().to_string()).unwrap_or_default(),
                state_since: h.map(|h| h.since),
                detail: h.and_then(|h| h.detail.clone()),
                fingerprint,
            }
        })
        .collect();

    // Reading the mirror dirs is filesystem-only (no network, no decryption), so
    // it is fine under the lock; the trees are tiny metadata reads.
    let hosted = crate::replica::list_hosted(&replica_root)
        .into_iter()
        .map(|m| HostedChain {
            fingerprint: m.fingerprint,
            name: m.name,
            tip: m.tip,
            height: m.height,
            objects: m.objects,
            bytes: m.bytes,
            last_sync: m.last_sync,
            last_sync_age_secs: m.last_sync.map(|t| now.saturating_sub(t).max(0) as u64),
            stale: crate::replica_health::is_stale_at(m.last_sync, now),
        })
        .collect();

    Ok(serde_json::to_value(ReplicaStatusReply {
        host,
        push_to,
        hosted,
    })
    .unwrap())
}

/// `coordination_status({}) -> {local_device_id, local_state, peers, turns}`.
/// A read-only snapshot of the daemon's live write-turn + device-state
/// coordination surface — the turn holder per shared chain plus the local and
/// each peer's device state. This state lives only in the running daemon (it is
/// cleared on lock) so `list_tree`/`read_file` can't reach it; hence a dedicated
/// read verb. Require Unlocked; no mutation, no commit. v1 exposes the turn
/// holder only (waiter-queue depth deferred). See
/// `decision-m5e-coordination-status-verb`.
pub fn coordination_status(daemon: &Daemon, _args: serde_json::Value) -> HandlerResult {
    let inner = daemon.inner.lock().unwrap();
    require_unlocked(&inner)?;
    // The session is present under Unlocked (require_unlocked guarantees it); its
    // identity pubkey IS this device's coordination id — the same bytes peers key
    // their `DeviceStateAnnounce`s on — so it needs no separate stored field.
    let local_device_id = inner
        .session
        .as_ref()
        .expect("unlocked")
        .identity_pubkey()
        .to_bytes();
    let reply = marshal_coordination_status(
        local_device_id,
        inner.device_state,
        &inner.peer_states,
        &inner.write_turns,
    );
    Ok(serde_json::to_value(reply).unwrap())
}

/// The wire/display label for a coordination [`DeviceState`] — the same three
/// tokens the announce's `as_u32` encoding names (0 offline / 1 online-idle /
/// 2 online-active).
fn device_state_label(state: DeviceState) -> &'static str {
    match state {
        DeviceState::Offline => "offline",
        DeviceState::OnlineIdle => "online-idle",
        DeviceState::OnlineActive => "online-active",
    }
}

/// Pure marshaller for [`coordination_status`]: fold the three live sources into
/// the read-only reply. Split out from the handler (this crate's pure-vs-daemon
/// idiom, e.g. `decide_turn_gate`) so the reply shape is unit-testable without a
/// live session. Both vecs are sorted — the source maps are unordered, so this
/// gives a stable render and deterministic assertions.
fn marshal_coordination_status(
    local_device_id: [u8; 32],
    local_state: DeviceState,
    peer_states: &std::collections::HashMap<[u8; 32], crate::net::PeerAnnounce>,
    write_turns: &std::collections::HashMap<String, WriteTurn>,
) -> CoordinationStatusReply {
    let mut peers: Vec<PeerCoordRow> = peer_states
        .iter()
        .map(|(id, announce)| PeerCoordRow {
            device_id: hex::encode(id),
            state: device_state_label(announce.state).to_string(),
        })
        .collect();
    peers.sort_by(|a, b| a.device_id.cmp(&b.device_id));

    let mut turns: Vec<TurnCoordRow> = write_turns
        .iter()
        .map(|(chain, turn)| TurnCoordRow {
            chain: chain.clone(),
            holder_device_id: turn.holder().map(hex::encode),
        })
        .collect();
    turns.sort_by(|a, b| a.chain.cmp(&b.chain));

    CoordinationStatusReply {
        local_device_id: hex::encode(local_device_id),
        local_state: device_state_label(local_state).to_string(),
        peers,
        turns,
    }
}

/// Resolve a fingerprint query (full or unique prefix) to a single ring
/// member's full device-id fingerprint, or an error if none / ambiguous.
fn resolve_ring_fingerprint(
    worktree: &crate::actions::WorkTree<'_>,
    state_dir: &std::path::Path,
    fp_query: &str,
) -> std::result::Result<String, (ErrorKind, String)> {
    let ring = crate::net::load_ring(worktree, state_dir)
        .map_err(|e| (ErrorKind::Io, format!("load ring: {e}")))?;
    let matches: Vec<String> = ring
        .peers()
        .iter()
        .map(|p| p.fingerprint())
        .filter(|f| f.starts_with(fp_query))
        .collect();
    match matches.as_slice() {
        [] => Err((
            ErrorKind::NotFound,
            format!("no paired peer matching {fp_query}; pair it first"),
        )),
        [one] => Ok(one.clone()),
        many => Err((
            ErrorKind::BadArgs,
            format!(
                "ambiguous fingerprint {fp_query}: {} ring peers match",
                many.len()
            ),
        )),
    }
}

/// Normalize a fingerprint argument: lowercase, validate as 1–64 hex chars
/// (a full device-id is 64; a unique prefix is accepted for `pair_remove`).
fn normalize_fingerprint(s: &str) -> std::result::Result<String, (ErrorKind, String)> {
    let fp = s.trim().to_ascii_lowercase();
    if fp.is_empty() || fp.len() > 64 || !fp.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err((
            ErrorKind::BadArgs,
            format!("invalid fingerprint {s:?}: expect 1–64 hex chars"),
        ));
    }
    Ok(fp)
}

// ---- helpers ----

/// Walk a tree's nested rows looking for the blob hash at
/// `repo_relative`. Returns `None` if the path doesn't exist or names
/// a directory.
/// Build the live [`softfig_vcs::ChainRegistry`] from the in-garden
/// shared-subtree allow-list (M5c slice 003). Two sources, deliberately split:
/// the **committed** membership (`config/shared-subtrees.toml`) is read from the
/// device chain's tip tree — the registry is needed *before* the FUSE mount
/// exists, so unlike `config/keeper.toml`/`config/peers.toml` (read through the
/// mount) it comes straight from the encrypted store; the per-device
/// enable/disable state merges in from the never-committed
/// `.softfig/shared-subtrees-local.toml` sidecar. Any absent file — or a
/// decode/parse failure, logged and treated as sharing-off — falls back to an
/// empty allow-list, i.e. [`softfig_vcs::ChainRegistry::device_only`]
/// (byte-identical to today).
pub(crate) fn load_chain_registry(
    repo: &Repo,
    session: &softfig_vault::VaultSession,
    state_dir: &Path,
) -> softfig_vcs::ChainRegistry {
    let membership = read_committed_shared_subtrees(repo, session).unwrap_or_default();
    let local = load_local_toggles(state_dir);
    softfig_vcs::ChainRegistry::from_shared_config(&membership, &local)
}

/// Fetch + decrypt the committed `config/shared-subtrees.toml` text from the
/// device chain tip. `Ok(None)` when there are no commits yet or the file is
/// absent from the tip tree; `Err` when the file (or the tip it lives in)
/// could not be read, decrypted, or decoded.
fn read_committed_shared_subtrees_text(
    repo: &Repo,
    session: &softfig_vault::VaultSession,
) -> std::result::Result<Option<String>, String> {
    let rel = shared_subtrees_rel();
    let Some(tip) = repo.tip().map_err(|e| format!("read device tip: {e}"))? else {
        return Ok(None);
    };
    let row = repo
        .db()
        .get_commit(&tip)
        .map_err(|e| format!("read tip commit: {e}"))?;
    let Some(blob) = resolve_path_in_tree(repo, &row.root_tree, &rel).map_err(|(_, e)| e)? else {
        return Ok(None);
    };
    let cipher = repo
        .objects()
        .get(&blob)
        .map_err(|e| format!("read {rel} blob: {e}"))?;
    // The config lives under `config/`, not a sealed path, but decode any
    // container defensively so a future seal can't silently break the router.
    let plain = session
        .decrypt_tracked_blob(&rel, &cipher)
        .map_err(|e| format!("decrypt {rel}: {e}"))?;
    String::from_utf8(plain)
        .map(Some)
        .map_err(|_| format!("{rel} is not UTF-8"))
}

/// Read + decrypt + parse a committed shared-ceremony transcript record for
/// `key_id` from the device chain tip (M5d slice 003 rotation trigger). Mirrors
/// [`read_committed_shared_subtrees_text`]: resolve the record's committed path
/// ([`crate::ceremony::ceremony_record_rel`]), fetch its blob, decrypt under the
/// tracked-blob path, parse. `Ok(None)` when there are no commits yet or the
/// record is absent (a key whose transcript this device never committed). The
/// caller judges staleness from the parsed transcript's member set; this only
/// reads it back — `Transcript::verify` re-checks it from first principles when
/// a rotation actually consumes it.
pub(crate) fn read_committed_transcript(
    repo: &Repo,
    session: &softfig_vault::VaultSession,
    key_id: &str,
) -> std::result::Result<Option<softfig_net::ceremony::Transcript>, String> {
    let rel = crate::ceremony::ceremony_record_rel(key_id);
    let Some(tip) = repo.tip().map_err(|e| format!("read device tip: {e}"))? else {
        return Ok(None);
    };
    let row = repo
        .db()
        .get_commit(&tip)
        .map_err(|e| format!("read tip commit: {e}"))?;
    let Some(blob) = resolve_path_in_tree(repo, &row.root_tree, &rel).map_err(|(_, e)| e)? else {
        return Ok(None);
    };
    let cipher = repo
        .objects()
        .get(&blob)
        .map_err(|e| format!("read {rel} blob: {e}"))?;
    let plain = session
        .decrypt_tracked_blob(&rel, &cipher)
        .map_err(|e| format!("decrypt {rel}: {e}"))?;
    let text = String::from_utf8(plain).map_err(|_| format!("{rel} is not UTF-8"))?;
    crate::ceremony::parse_transcript_record(&text).map(Some)
}

/// The **read/compose** view of the committed membership (registry derivation,
/// `list`, toggle membership checks). `None` when there are no commits yet or
/// the file is absent; a present-but-broken file logs and yields `None`
/// (fail-safe = sharing off). Parses leniently so a newer-schema file with
/// additive fields still composes what this version understands (slice 007).
fn read_committed_shared_subtrees(
    repo: &Repo,
    session: &softfig_vault::VaultSession,
) -> Option<softfig_vcs::SharedSubtreesConfig> {
    let rel = shared_subtrees_rel();
    let text = match read_committed_shared_subtrees_text(repo, session) {
        Ok(text) => text?,
        Err(e) => {
            eprintln!("keeperd: {rel} unreadable ({e}); shared subtrees off");
            return None;
        }
    };
    match softfig_vcs::SharedSubtreesConfig::from_toml_str_lenient(&text) {
        Ok(cfg) => Some(cfg),
        Err(e) => {
            eprintln!("keeperd: {rel} parse failed ({e}); shared subtrees off");
            None
        }
    }
}

/// The **mutation** read (slice 007, interim-review finding 5): `add`/`remove`
/// rewrite the membership file, so a present-but-unreadable — or newer-schema,
/// the strict parse is `deny_unknown_fields` — file must hard-error instead of
/// defaulting to empty: an `.unwrap_or_default()` here would turn one corrupt
/// read into a committed allow-list wipe (and a lenient rewrite would silently
/// drop fields this daemon doesn't understand). Only a genuinely-absent file
/// (or a repo with no commits yet) may start from an empty allow-list.
pub(crate) fn read_committed_shared_subtrees_for_mutation(
    repo: &Repo,
    session: &softfig_vault::VaultSession,
) -> std::result::Result<softfig_vcs::SharedSubtreesConfig, (ErrorKind, String)> {
    let rel = shared_subtrees_rel();
    let text = read_committed_shared_subtrees_text(repo, session).map_err(|e| {
        (
            ErrorKind::Io,
            format!(
                "could not read committed {rel} ({e}); refusing to modify shared-subtree membership"
            ),
        )
    })?;
    match text {
        None => Ok(softfig_vcs::SharedSubtreesConfig::default()),
        Some(text) => softfig_vcs::SharedSubtreesConfig::from_toml_str(&text).map_err(|e| {
            (
                ErrorKind::Internal,
                format!(
                    "{rel} did not parse strictly ({e}); refusing to rewrite a membership file \
                     this daemon does not fully understand"
                ),
            )
        }),
    }
}

/// Load the per-device local-toggle sidecar (`.softfig/shared-subtrees-local.toml`,
/// never committed — same `.softfig/` home as the peers endpoint cache). Absent
/// ⇒ nothing disabled; present-but-broken logs and yields defaults.
fn load_local_toggles(state_dir: &Path) -> softfig_vcs::LocalToggles {
    let path = state_dir
        .join(".softfig")
        .join(softfig_vcs::LOCAL_TOGGLES_FILE);
    match std::fs::read_to_string(&path) {
        Ok(raw) => softfig_vcs::LocalToggles::from_toml_str(&raw).unwrap_or_else(|e| {
            eprintln!(
                "keeperd: {} parse failed ({e}); no local toggles",
                path.display()
            );
            softfig_vcs::LocalToggles::default()
        }),
        // Absent sidecar is the common case (nothing disabled).
        Err(_) => softfig_vcs::LocalToggles::default(),
    }
}

// ---- M5c slice 003: shared-subtree lifecycle -------------------------------
//
// Two control axes, deliberately split ([[decision-softfig-shared-subtrees-impl]]
// pick 3): `add`/`remove` edit the committed, ring-membership file
// `config/shared-subtrees.toml` (the collaborative key ceremony hangs off the
// add's commit — the m5d net reconcile sweep runs it and fills `key_id`);
// `enable`/`disable` flip ONLY the never-committed
// `.softfig/shared-subtrees-local.toml` sidecar, so the on/off toggle is
// provably ceremony-free (no membership/key_id/commit side-effect).
// After any change the mount's registry is hot-swapped so the union view
// recomposes live (a no-op in non-FUSE mode; re-derived at the next mount).

/// Repo-relative path of the committed membership file (`config/shared-subtrees.toml`).
pub(crate) fn shared_subtrees_rel() -> String {
    format!(
        "{}/{}",
        crate::keeper_toml::CONFIG_DIR,
        softfig_vcs::SHARED_SUBTREES_FILE
    )
}

/// Persist the per-device local-toggle sidecar (never committed; lives in the
/// state dir's `.softfig/`, next to the peers endpoint cache). Written
/// tmp+rename (slice 007, interim-review finding 11): the sidecar is the only
/// record of which shares this device disabled, and a crash-truncated file
/// fails *open* — the broken-parse fallback is "nothing disabled", silently
/// re-enabling every disabled share. The rename makes the swap atomic; the
/// single-writer daemon mutex makes the fixed tmp name safe.
fn save_local_toggles(
    state_dir: &Path,
    local: &softfig_vcs::LocalToggles,
) -> std::result::Result<(), (ErrorKind, String)> {
    let dir = state_dir.join(".softfig");
    std::fs::create_dir_all(&dir).map_err(|e| (ErrorKind::Io, format!("create .softfig: {e}")))?;
    let path = dir.join(softfig_vcs::LOCAL_TOGGLES_FILE);
    let tmp = dir.join(format!("{}.tmp", softfig_vcs::LOCAL_TOGGLES_FILE));
    let toml = local
        .to_toml()
        .map_err(|e| (ErrorKind::Internal, format!("serialize local toggles: {e}")))?;
    std::fs::write(&tmp, toml)
        .map_err(|e| (ErrorKind::Io, format!("write {}: {e}", tmp.display())))?;
    std::fs::rename(&tmp, &path).map_err(|e| {
        (
            ErrorKind::Io,
            format!("rename {} -> {}: {e}", tmp.display(), path.display()),
        )
    })
}

/// Validate an explicit share id: 1–64 chars of `[a-z0-9-]` (the slug charset,
/// safe as both a `chain/<id>` ref component and a config key), and not the
/// reserved device-chain id.
pub(crate) fn validate_share_id(raw: &str) -> std::result::Result<String, (ErrorKind, String)> {
    let id = raw.trim();
    let ok = !id.is_empty()
        && id.len() <= 64
        && id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && id != softfig_vcs::DEVICE_CHAIN_ID;
    if ok {
        Ok(id.to_string())
    } else {
        Err((
            ErrorKind::BadArgs,
            format!(
                "invalid share id {raw:?}: expect 1–64 chars of [a-z0-9-], not the reserved device id"
            ),
        ))
    }
}

/// Derive a default share id from a mount path's last component (slugified).
fn derive_share_id(mount_path: &str) -> std::result::Result<String, (ErrorKind, String)> {
    let last = mount_path.rsplit('/').find(|c| !c.is_empty()).unwrap_or("");
    let slug: String = last
        .chars()
        .map(|c| {
            let l = c.to_ascii_lowercase();
            if l.is_ascii_lowercase() || l.is_ascii_digit() {
                l
            } else {
                '-'
            }
        })
        .collect();
    let slug = slug.trim_matches('-').to_string();
    validate_share_id(&slug).map_err(|_| {
        (
            ErrorKind::BadArgs,
            format!("could not derive a share id from {mount_path:?}; pass an explicit id"),
        )
    })
}

/// Normalize a mount-path argument to a clean `/`-joined garden-relative prefix
/// (no leading/trailing slash, no `.`), rejecting the obviously-bad shapes early;
/// [`softfig_vcs::validate_share_add`] remains the authority for the machine-dir
/// denylist + disjointness.
fn normalize_mount_path(raw: &str) -> std::result::Result<String, (ErrorKind, String)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.starts_with('/') {
        return Err((
            ErrorKind::BadArgs,
            format!("mount_path {raw:?} must be a non-empty garden-relative path"),
        ));
    }
    let comps: Vec<&str> = trimmed
        .split('/')
        .filter(|c| !c.is_empty() && *c != ".")
        .collect();
    if comps.is_empty() || comps.contains(&"..") {
        return Err((
            ErrorKind::BadArgs,
            format!("mount_path {raw:?} is not a clean garden-relative path"),
        ));
    }
    Ok(comps.join("/"))
}

/// Rebuild the live chain registry from the committed membership + local sidecar
/// and hot-swap it into the FUSE mount (if any) so the union view recomposes
/// live — and into the Layer B hook's shared-chain key router (M5d slice 002)
/// so a freshly keyed chain's next write seals under its `S`. In non-FUSE
/// (Disk / M1c-compat) mode only the router refresh matters — the registry is
/// re-derived from the same two sources at the next mount there.
pub(crate) fn refresh_mount_registry(inner: &crate::daemon::DaemonInner, state_dir: &Path) {
    let registry = {
        let session = inner.session.as_ref().expect("unlocked");
        let repo = inner.repo.as_ref().expect("unlocked");
        load_chain_registry(repo, session, state_dir)
    };
    inner.layer_b.set_shared_chain_keys(&registry);
    if let Some(mount) = inner.fuse.as_ref() {
        mount.set_registry(registry);
    }
}

/// The composed (device tip ∪ FUSE overlay) placement probe shared by
/// [`shared_subtree_add`] and [`shared_subtree_accept`]. A mount path that
/// already holds device content would vanish behind the graft — the new chain's
/// empty genesis shadows it and the next device commit's carve-out drops it
/// (slice 007 finding 4 + m5c residual slice 009 finding 1). Probe the composed
/// view via the [`WorkTree`](crate::actions::WorkTree), not just the committed
/// tip: a write staged through the live mount inside the ~200ms flush-debounce
/// window is real content the empty graft would still swallow. And a committed
/// device FILE at an *ancestor* of the mount path is untraversable behind the
/// file (m5c-residual slice 011 / 018 finding 10) — refuse it explicitly before
/// the emptiness check, which would otherwise read the mount as absent and mint
/// a dead share. Pure guard — no mutation. At recipient accept-time this runs
/// against THIS device's own garden at THIS device's chosen path.
fn probe_placement_free(
    daemon: &Daemon,
    inner: &crate::daemon::DaemonInner,
    mount_path: &str,
) -> std::result::Result<(), (ErrorKind, String)> {
    let wt = crate::actions::WorkTree::new(daemon, inner);
    let mut prefix = String::new();
    for comp in mount_path.split('/') {
        if !prefix.is_empty() {
            prefix.push('/');
        }
        prefix.push_str(comp);
        if prefix == mount_path {
            break; // the leaf is the mount root itself — covered below
        }
        if wt.exists(&prefix) && !wt.is_dir(&prefix) {
            return Err((
                ErrorKind::BadArgs,
                format!(
                    "cannot share {mount_path:?}: ancestor {prefix:?} is a device file, so the \
                     mount would be untraversable — remove or move that file first"
                ),
            ));
        }
    }
    if wt.exists(mount_path) {
        return Err((
            ErrorKind::PathAlreadyExists,
            format!(
                "{mount_path:?} already has device-chain content (committed or staged); \
                 migrating an existing subtree into a shared chain is not supported yet — \
                 share an empty path or move the content aside first"
            ),
        ));
    }
    Ok(())
}

pub fn shared_subtree_add(daemon: &Daemon, args: serde_json::Value) -> HandlerResult {
    let args: SharedSubtreeAddArgs = serde_json::from_value(args)
        .map_err(|e| (ErrorKind::BadArgs, format!("shared_subtree_add args: {e}")))?;
    let mount_path = normalize_mount_path(&args.mount_path)?;

    let mut inner = daemon.inner.lock().unwrap();
    require_unlocked(&inner)?;

    // Slice 007 (interim-review finding 14): without a union mount nothing
    // splits — writes under the "shared" path would fold into the device chain
    // and reach its backup replicas. Refuse instead of leaking; a direct-mode
    // (no-FUSE / M1c-compat) daemon doesn't get a lesser version of sharing,
    // it gets none.
    if inner.fuse.is_none() {
        return Err((
            ErrorKind::BadArgs,
            "shared_subtree_add requires the FUSE union mount; in direct (M1c-compat) mode \
             shared-marked content would fold into the device chain and its replicas"
                .into(),
        ));
    }

    let state_dir = inner.config.state_dir().to_path_buf();

    // Current committed membership from the device tip. Mutation read: absent
    // ⇒ empty, unreadable/unparseable ⇒ hard error (never wipe — finding 5).
    let mut membership = {
        let session = inner.session.as_ref().expect("unlocked");
        let repo = inner.repo.as_ref().expect("unlocked");
        read_committed_shared_subtrees_for_mutation(repo, session)?
    };

    // Reject a machine/reserved dir + any overlap with an existing share
    // (v1 = disjoint).
    softfig_vcs::validate_share_add(&membership, &mount_path)
        .map_err(|e| (ErrorKind::BadArgs, e.to_string()))?;

    let id = match args.id {
        Some(raw) => validate_share_id(&raw)?,
        None => derive_share_id(&mount_path)?,
    };
    if membership.contains(&id) {
        return Err((
            ErrorKind::BadArgs,
            format!("shared subtree id {id:?} already exists"),
        ));
    }
    let ref_name = format!("chain/{id}");

    // A mount path already holding device content would vanish behind the empty
    // graft — refuse it (the composed tip ∪ overlay probe; the migration into a
    // populated path is a later slice).
    probe_placement_free(daemon, &inner, &mount_path)?;

    // Slice 007 (finding 10): the chain ref is created BEFORE the membership
    // commit, so a mid-add failure leaves a harmless orphan ref instead of a
    // committed membership row routing to a ref-less chain. A ref that already
    // exists — an orphan from a retried add, or a chain kept through a prior
    // `remove` (remove keeps the ref, and every ref is live for gc so its objects
    // survive — m5c-residual slice 011) — is reused as-is, never reset: re-adding
    // an id resumes its chain intact. No key ceremony here (m5d).
    let ref_exists = {
        let repo = inner.repo.as_ref().expect("unlocked");
        repo.tip_of(&ref_name)
            .map_err(|e| err_to_response(e.into()))?
            .is_some()
    };
    if !ref_exists {
        let genesis = Intent::init(format!("shared subtree {id} created"));
        crate::actions::commit_snapshot_to_now(
            &mut inner,
            &ref_name,
            softfig_vcs::WalkSnapshot::empty(),
            genesis,
        )?;
    }

    // Append the membership row with `key_id` empty and stage the config edit
    // through the WorkTree. The collaborative key ceremony (m5d) is deferred,
    // never an inline block: this commit signals the net reconcile loop, whose
    // ceremony sweep runs the commit-reveal with the peer and fills `key_id`
    // when members are next online (`net::reconcile_ceremonies`).
    //
    // The adder is the sharer, so its chosen placement doubles as the advisory
    // `recommended_path` — committed in the row so a late-joining device still
    // sees the recommendation; recipients place independently (m5f slice 002,
    // [[decision-shared-subtree-recipient-placement]]).
    membership.subtrees.push(softfig_vcs::SharedSubtreeEntry {
        id: id.clone(),
        mount_path: mount_path.clone(),
        ref_name: ref_name.clone(),
        key_id: None,
        recommended_path: Some(mount_path.clone()),
    });
    let toml = membership.to_toml().map_err(|e| {
        (
            ErrorKind::Internal,
            format!("serialize shared-subtrees: {e}"),
        )
    })?;
    {
        let wt = crate::actions::WorkTree::new(daemon, &inner);
        wt.write(&shared_subtrees_rel(), toml.as_bytes())?;
    }
    let payload = serde_json::json!({ "summary": format!("add shared subtree {id}") });
    let intent = Intent::new("shared_subtrees_changed", payload)
        .map_err(|e| (ErrorKind::Internal, e.to_string()))?;
    crate::actions::commit_now(&mut inner, intent)?;

    // A re-add of a previously-removed id resumes the SAME chain ref, so a
    // verdict latched before the removal is reachable here, not theoretical
    // (task 059).
    inner.chain_health.forget_chain(&ref_name);

    refresh_mount_registry(&inner, &state_dir);

    Ok(serde_json::to_value(SharedSubtreeAddReply {
        id,
        mount_path,
        ref_name,
    })
    .unwrap())
}

/// M5f slice 003: accept a device-local pending share-offer at THIS device's
/// chosen placement. The offer (fanned by the sharer, held in the never-committed
/// `.softfig/pending-share-offers.toml` sidecar) names the chain + an advisory
/// `recommended_path`; the recipient picks its own `mount_path` (default = the
/// recommendation) and the add-time guards run LOCALLY against this garden. The
/// row lands with `key_id` empty — the collaborative key ceremony runs on the
/// next reconcile sweep and composes with slice 001 (until keyed the mount
/// accepts no content). Placement never crosses the wire
/// ([[decision-shared-subtree-recipient-placement]]).
pub fn shared_subtree_accept(daemon: &Daemon, args: serde_json::Value) -> HandlerResult {
    let args: SharedSubtreeAcceptArgs = serde_json::from_value(args).map_err(|e| {
        (
            ErrorKind::BadArgs,
            format!("shared_subtree_accept args: {e}"),
        )
    })?;
    let id = validate_share_id(&args.id)?;

    let mut inner = daemon.inner.lock().unwrap();
    require_unlocked(&inner)?;

    // Same union-mount requirement as `add`: without a FUSE mount the accepted
    // subtree would fold into the device chain (and its replicas) instead of
    // splitting off. Refuse rather than leak.
    if inner.fuse.is_none() {
        return Err((
            ErrorKind::BadArgs,
            "shared_subtree_accept requires the FUSE union mount; in direct (M1c-compat) mode \
             shared-marked content would fold into the device chain and its replicas"
                .into(),
        ));
    }

    let state_dir = inner.config.state_dir().to_path_buf();

    // The offer must exist — accepting an id we were never offered is a user
    // error, not a silent add of an unknown chain.
    let mut offers = crate::pending_offers::PendingOffers::load(&state_dir);
    let Some(offer) = offers.get(&id).cloned() else {
        return Err((
            ErrorKind::BadArgs,
            format!("no pending share offer {id:?}; nothing to accept"),
        ));
    };

    // Current committed membership (mutation read: hard error rather than wipe).
    let mut membership = {
        let session = inner.session.as_ref().expect("unlocked");
        let repo = inner.repo.as_ref().expect("unlocked");
        read_committed_shared_subtrees_for_mutation(repo, session)?
    };

    // Idempotent: an id we already accepted (a re-offer race, or a stale pending
    // row) is a no-op — consume the offer and report the existing placement.
    if let Some(existing) = membership.subtrees.iter().find(|e| e.id == id) {
        let reply = SharedSubtreeAcceptReply {
            id: id.clone(),
            mount_path: existing.mount_path.clone(),
            ref_name: existing.ref_name.clone(),
            already_accepted: true,
        };
        if offers.remove(&id) {
            let _ = offers.save(&state_dir);
        }
        return Ok(serde_json::to_value(reply).unwrap());
    }

    // Placement is THIS device's choice: the arg, else the sharer's advisory
    // recommendation. Neither ⇒ the recipient must name one (advisory-only means
    // an offer with no recommendation is legal, it just can't self-place).
    let raw_placement = args
        .mount_path
        .clone()
        .or_else(|| offer.recommended_path.clone())
        .ok_or_else(|| {
            (
                ErrorKind::BadArgs,
                format!(
                    "offer {id:?} carries no recommended_path; pass a mount_path to choose where \
                     to mount it"
                ),
            )
        })?;
    let mount_path = normalize_mount_path(&raw_placement)?;

    // Placement-time validation is LOCAL — the exact add-time guards against THIS
    // device's own garden at THIS device's chosen path (the sharer's path is
    // never authoritative). On refusal the offer stays PENDING (not consumed) so
    // the recipient can retry at a different path.
    softfig_vcs::validate_share_add(&membership, &mount_path)
        .map_err(|e| (ErrorKind::BadArgs, e.to_string()))?;
    probe_placement_free(daemon, &inner, &mount_path)?;

    // Adopt the offered chain ref. It is normally unborn locally (the sharer's
    // content arrives via shared_pull once keyed); create an EMPTY genesis so the
    // union mount can compose it and the first inbound push fast-forwards from
    // the matching empty tree — exactly as `shared_subtree_add` seeds a chain. A
    // ref that already exists (an offer re-accepted after a partial run) is
    // reused as-is.
    let ref_name = offer.ref_name.clone();
    let ref_exists = {
        let repo = inner.repo.as_ref().expect("unlocked");
        repo.tip_of(&ref_name)
            .map_err(|e| err_to_response(e.into()))?
            .is_some()
    };
    if !ref_exists {
        let genesis = Intent::init(format!("shared subtree {id} accepted"));
        crate::actions::commit_snapshot_to_now(
            &mut inner,
            &ref_name,
            softfig_vcs::WalkSnapshot::empty(),
            genesis,
        )?;
    }

    // Append THIS device's membership row: our chosen `mount_path`, `key_id`
    // empty (the ceremony fills it on the next reconcile tick), and the sharer's
    // recommendation carried forward in the row for a late surface.
    membership.subtrees.push(softfig_vcs::SharedSubtreeEntry {
        id: id.clone(),
        mount_path: mount_path.clone(),
        ref_name: ref_name.clone(),
        key_id: None,
        recommended_path: offer.recommended_path.clone(),
    });
    let toml = membership.to_toml().map_err(|e| {
        (
            ErrorKind::Internal,
            format!("serialize shared-subtrees: {e}"),
        )
    })?;
    {
        let wt = crate::actions::WorkTree::new(daemon, &inner);
        wt.write(&shared_subtrees_rel(), toml.as_bytes())?;
    }
    let payload = serde_json::json!({ "summary": format!("accept shared subtree {id}") });
    let intent = Intent::new("shared_subtrees_changed", payload)
        .map_err(|e| (ErrorKind::Internal, e.to_string()))?;
    crate::actions::commit_now(&mut inner, intent)?;

    // The canonical case (task 059): the peer refused our push because we held
    // no membership row, and now we do.
    inner.chain_health.forget_chain(&ref_name);

    refresh_mount_registry(&inner, &state_dir);

    // Consume the offer only after the membership row is durably committed — a
    // crash before this leaves the offer pending, so accept is safely retryable.
    if offers.remove(&id) {
        let _ = offers.save(&state_dir);
    }

    Ok(serde_json::to_value(SharedSubtreeAcceptReply {
        id,
        mount_path,
        ref_name,
        already_accepted: false,
    })
    .unwrap())
}

/// M5f slice 004: migrate existing DEVICE-chain content at garden path `from`
/// into an already-**keyed** shared chain — the explicit, only M→S path
/// ([[decision-shared-subtree-recipient-placement]] point 4). Key-before-content
/// is the precondition (the mirror of slice 001, refusing the opposite
/// direction): an unkeyed target is refused, because migrating into it would
/// seal the content under this device's `M`, unreadable to peers and converted
/// by neither establishment nor the rotation heal.
///
/// The move is a paired cross-chain commit ordered for a **no-loss** interrupt
/// window: (1) re-encrypt the source under the share's `S` and commit it onto
/// the share ref FIRST (durable), then (2) carve the source out of the device
/// chain. `commit_now` advances the device carve-out before any shared one and
/// can defer a shared advance on its write turn, so a device-first single commit
/// would strand the removal ahead of the add — instead each step is its own
/// commit and the durable share add precedes the device removal. A crash between
/// them leaves the content in BOTH chains (re-run the migrate to finish), never
/// gone from both. The source read and the share re-seal are repo-only
/// (`snapshot_*_plaintext` + `commit_snapshot_to_now`), so nothing self-reads the
/// mount under `inner`.
pub fn migrate_into_share(daemon: &Daemon, args: serde_json::Value) -> HandlerResult {
    let args: MigrateIntoShareArgs = serde_json::from_value(args)
        .map_err(|e| (ErrorKind::BadArgs, format!("migrate_into_share args: {e}")))?;
    let id = validate_share_id(&args.id)?;
    let from = normalize_mount_path(&args.from)?;

    let mut inner = daemon.inner.lock().unwrap();
    require_unlocked(&inner)?;

    // Same union-mount requirement as add/accept: without the FUSE mount there
    // are no shared chains at all (add refuses in direct mode), so nothing to
    // migrate into.
    if inner.fuse.is_none() {
        return Err((
            ErrorKind::BadArgs,
            "migrate_into_share requires the FUSE union mount; direct (M1c-compat) mode has no \
             shared chains"
                .into(),
        ));
    }

    let state_dir = inner.config.state_dir().to_path_buf();

    // Committed membership (mutation read: hard error rather than a silent wipe).
    let membership = {
        let session = inner.session.as_ref().expect("unlocked");
        let repo = inner.repo.as_ref().expect("unlocked");
        read_committed_shared_subtrees_for_mutation(repo, session)?
    };

    // The target share must exist and be KEYED (key-before-content).
    let Some(target) = membership.subtrees.iter().find(|s| s.id == id) else {
        return Err((
            ErrorKind::BadArgs,
            format!("no shared subtree {id:?} to migrate into"),
        ));
    };
    if target.key_id.is_none() {
        return Err((
            ErrorKind::SharedChainUnkeyed,
            format!(
                "shared subtree {id:?} has no established key yet (key-before-content): migrate \
                 only after its key ceremony has run — an unkeyed chain would seal the content \
                 under this device's key, unreadable to every other member"
            ),
        ));
    }
    let ref_name = target.ref_name.clone();
    let mount_path = target.mount_path.clone();

    // `from` must be device-owned content disjoint from every share: not inside a
    // share (already sealed under another chain's S), and not equal to / an
    // ancestor of one (removing it would detach a live mount).
    for row in &membership.subtrees {
        if paths_overlap(&from, &row.mount_path) {
            return Err((
                ErrorKind::BadArgs,
                format!(
                    "cannot migrate {from:?}: it overlaps shared subtree {:?} mounted at {:?} — \
                     migrate device-owned content that is disjoint from every share",
                    row.id, row.mount_path
                ),
            ));
        }
    }

    // Read the device-chain source subtree as plaintext (repo-only; each `M` blob
    // decrypted at its garden path) and the share's current content, then compose
    // the source onto the share at its root (source-relative == share-relative).
    let source_snapshot = {
        let session = inner.session.as_ref().expect("unlocked");
        let repo = inner.repo.as_ref().expect("unlocked");
        crate::ceremony::snapshot_device_subtree_plaintext(repo, session, &from)?
    };
    if source_snapshot.files().is_empty() {
        return Ok(serde_json::to_value(MigrateIntoShareReply {
            id,
            mount_path,
            from,
            files: 0,
        })
        .unwrap());
    }
    let mut share_snapshot = {
        let session = inner.session.as_ref().expect("unlocked");
        let repo = inner.repo.as_ref().expect("unlocked");
        crate::ceremony::snapshot_chain_plaintext(repo, session, &ref_name, &mount_path)?
    };
    // Skip files already in the share (idempotent: after a crash between the
    // two commits below, re-running the migrate finds the content already
    // durably in the share from commit 1 and should proceed to commit 2).
    let existing: std::collections::HashSet<PathBuf> = share_snapshot
        .files()
        .into_iter()
        .map(|(p, _, _)| p)
        .collect();
    let mut files = 0usize;
    for (rel, mode, content) in source_snapshot.files() {
        if existing.contains(&rel) {
            continue;
        }
        share_snapshot
            .insert_file(&rel, mode, content.to_vec())
            .map_err(|e| {
                (
                    ErrorKind::Internal,
                    format!("compose {rel:?} into share: {e}"),
                )
            })?;
        files += 1;
    }

    // Point the router at the share's committed `S` before the seal (defensive —
    // mirrors the rotation heal's pre-refresh; a keyed row installs S here).
    refresh_mount_registry(&inner, &state_dir);

    // Commit 1 — the shared add, DURABLE first. `commit_snapshot_to_now` re-seals
    // every composed blob under the share's `S` via the router (bypassing the
    // FUSE overlay + the write-turn gate, exactly as genesis-seed and the rekey
    // re-encrypt do), so migrated content is S-keyed from birth.
    // On re-run after a crash between the two commits, all files are already
    // in the share (skipped above); skip commit 1 and proceed to the carve-out.
    if files > 0 {
        let add_intent = Intent::new(
            "migrate_into_share",
            serde_json::json!({
                "id": id,
                "from": from,
                "mount_path": mount_path,
                "files": files,
                "summary": format!("migrate {from} into shared subtree {id}"),
            }),
        )
        .map_err(|e| (ErrorKind::Internal, e.to_string()))?;
        crate::actions::commit_snapshot_to_now(&mut inner, &ref_name, share_snapshot, add_intent)?;
    }

    // Commit 2 — carve the migrated content out of the device chain, only now
    // that it is durably in the share. Staged as a recursive overlay removal and
    // committed device-only (the share ref is not pending, so `commit_now` writes
    // only the device carve-out); untouched device blobs are content-addressed
    // and reused — no whole-chain re-encrypt.
    {
        let wt = crate::actions::WorkTree::new(daemon, &inner);
        wt.remove(&from)?;
    }
    let carve_intent = Intent::new(
        "migrate_into_share_carve",
        serde_json::json!({
            "id": id,
            "from": from,
            "summary": format!("carve {from} out of the device chain (migrated into {id})"),
        }),
    )
    .map_err(|e| (ErrorKind::Internal, e.to_string()))?;
    crate::actions::commit_now(&mut inner, carve_intent)?;

    refresh_mount_registry(&inner, &state_dir);

    Ok(serde_json::to_value(MigrateIntoShareReply {
        id,
        mount_path,
        from,
        files,
    })
    .unwrap())
}

/// Two garden-relative paths overlap when they are equal or one is a proper
/// path-prefix of the other (component-wise: `a/b` overlaps `a/b/c` and itself,
/// but not the sibling `a/bx`). Used to keep a `migrate-into-share` source
/// disjoint from every share mount.
fn paths_overlap(a: &str, b: &str) -> bool {
    a == b
        || a.strip_prefix(b).is_some_and(|r| r.starts_with('/'))
        || b.strip_prefix(a).is_some_and(|r| r.starts_with('/'))
}

pub fn shared_subtree_remove(daemon: &Daemon, args: serde_json::Value) -> HandlerResult {
    let args: SharedSubtreeRemoveArgs = serde_json::from_value(args).map_err(|e| {
        (
            ErrorKind::BadArgs,
            format!("shared_subtree_remove args: {e}"),
        )
    })?;
    let id = args.id.trim().to_string();

    let mut inner = daemon.inner.lock().unwrap();
    require_unlocked(&inner)?;
    let state_dir = inner.config.state_dir().to_path_buf();

    // Mutation read: absent ⇒ empty, unreadable/unparseable ⇒ hard error —
    // a lenient default here would let one corrupt read rewrite the file as
    // an empty allow-list (slice 007, finding 5).
    let mut membership = {
        let session = inner.session.as_ref().expect("unlocked");
        let repo = inner.repo.as_ref().expect("unlocked");
        read_committed_shared_subtrees_for_mutation(repo, session)?
    };
    let before = membership.subtrees.len();
    // Capture the chain ref before dropping the row: the push-health latch is
    // keyed on the ref, not the share id (task 059), and after `retain` the row
    // that knew the ref is gone.
    let removed_refs: Vec<String> = membership
        .subtrees
        .iter()
        .filter(|s| s.id == id)
        .map(|s| s.ref_name.clone())
        .collect();
    membership.subtrees.retain(|s| s.id != id);
    let removed = membership.subtrees.len() != before;

    if removed {
        // Un-share = drop the membership row + commit. The chain ref + objects
        // are left in place and stay live for gc (retention is keyed on ref
        // existence — Repo::live_tips over db.list_refs, not registry membership),
        // so a later re-add of this id resumes the chain intact (m5c-residual
        // slice 011, contract (a): every ref is live). Reclaiming the objects
        // needs an explicit chain-drop verb (not built); this only stops
        // composing the subtree.
        let toml = membership.to_toml().map_err(|e| {
            (
                ErrorKind::Internal,
                format!("serialize shared-subtrees: {e}"),
            )
        })?;
        {
            let wt = crate::actions::WorkTree::new(daemon, &inner);
            wt.write(&shared_subtrees_rel(), toml.as_bytes())?;
        }
        let payload = serde_json::json!({ "summary": format!("remove shared subtree {id}") });
        let intent = Intent::new("shared_subtrees_changed", payload)
            .map_err(|e| (ErrorKind::Internal, e.to_string()))?;
        crate::actions::commit_now(&mut inner, intent)?;

        // We are no longer a member, so there is nothing left to suppress — and a
        // later re-add resumes this same ref and must start from a clean slate
        // (task 059).
        for chain in &removed_refs {
            inner.chain_health.forget_chain(chain);
        }

        // Slice 007 (finding 9): purge the id from the local-toggle sidecar so
        // disable → remove → re-add is never born disabled. The membership
        // commit above already landed, so a sidecar write failure is logged
        // loudly rather than failing an op that did remove the member.
        let mut local = load_local_toggles(&state_dir);
        if local.enable(&id)
            && let Err((_, e)) = save_local_toggles(&state_dir, &local)
        {
            eprintln!(
                "keeperd: shared_subtree_remove {id}: could not purge the local toggle \
                     sidecar ({e}); a future re-add of this id would start disabled here"
            );
        }
        refresh_mount_registry(&inner, &state_dir);
    }

    Ok(serde_json::to_value(SharedSubtreeRemoveReply { id, removed }).unwrap())
}

pub fn shared_subtree_enable(daemon: &Daemon, args: serde_json::Value) -> HandlerResult {
    toggle_shared_subtree(daemon, args, false)
}

pub fn shared_subtree_disable(daemon: &Daemon, args: serde_json::Value) -> HandlerResult {
    toggle_shared_subtree(daemon, args, true)
}

/// The shared body of `enable`/`disable`: flip ONLY the never-committed local
/// sidecar (no membership change, no commit, no ceremony), then live-recompose.
fn toggle_shared_subtree(daemon: &Daemon, args: serde_json::Value, disable: bool) -> HandlerResult {
    let args: SharedSubtreeToggleArgs = serde_json::from_value(args).map_err(|e| {
        (
            ErrorKind::BadArgs,
            format!("shared_subtree toggle args: {e}"),
        )
    })?;
    let id = args.id.trim().to_string();

    let inner = daemon.inner.lock().unwrap();
    require_unlocked(&inner)?;
    let state_dir = inner.config.state_dir().to_path_buf();

    // Only a real member may be toggled, so a typo can't seed a phantom disable.
    let mount_path = {
        let session = inner.session.as_ref().expect("unlocked");
        let repo = inner.repo.as_ref().expect("unlocked");
        let membership = read_committed_shared_subtrees(repo, session).unwrap_or_default();
        match membership.subtrees.iter().find(|s| s.id == id) {
            Some(entry) => entry.mount_path.clone(),
            None => {
                return Err((
                    ErrorKind::NotFound,
                    format!("no shared subtree with id {id:?}"),
                ));
            }
        }
    };

    // m5c residual slice 009 (finding 2a): enabling a share whose mount path
    // already holds content would shadow it behind the graft. While the share is
    // disabled the chain is transparent, so a write at/under the mount path
    // routes to the *device* chain; re-enabling grafts the shared chain over it
    // (`retain(!starts_with(prefix))`) and the committed device content vanishes
    // — the exact shape the add-guard prevents, reached through the sibling verb.
    // Probe the composed (device tip ∪ FUSE overlay) view; refuse the enable if
    // populated (disable has nothing to shadow, so it stays unguarded).
    if !disable {
        let wt = crate::actions::WorkTree::new(daemon, &inner);
        if wt.exists(&mount_path) {
            return Err((
                ErrorKind::PathAlreadyExists,
                format!(
                    "{mount_path:?} holds device-chain content written while the share was \
                     disabled; enabling would shadow it behind the shared graft — move it \
                     aside first"
                ),
            ));
        }
    }

    let mut local = load_local_toggles(&state_dir);
    let changed = if disable {
        local.disable(&id)
    } else {
        local.enable(&id)
    };
    if changed {
        save_local_toggles(&state_dir, &local)?;
        refresh_mount_registry(&inner, &state_dir);
    }

    Ok(serde_json::to_value(SharedSubtreeToggleReply {
        id,
        enabled: !disable,
        changed,
    })
    .unwrap())
}

pub fn shared_subtree_list(daemon: &Daemon, _args: serde_json::Value) -> HandlerResult {
    let inner = daemon.inner.lock().unwrap();
    require_unlocked(&inner)?;
    let state_dir = inner.config.state_dir().to_path_buf();

    let membership = {
        let session = inner.session.as_ref().expect("unlocked");
        let repo = inner.repo.as_ref().expect("unlocked");
        read_committed_shared_subtrees(repo, session).unwrap_or_default()
    };
    let local = load_local_toggles(&state_dir);
    // Member ids first (offer dedup, below) — the map consumes `subtrees`.
    let member_ids: std::collections::HashSet<String> =
        membership.subtrees.iter().map(|e| e.id.clone()).collect();
    let subtrees = membership
        .subtrees
        .into_iter()
        .map(|e| {
            let enabled = !local.is_disabled(&e.id);
            SharedSubtreeInfo {
                id: e.id,
                mount_path: e.mount_path,
                ref_name: e.ref_name,
                enabled,
                key_id: e.key_id,
                // The advisory sharer hint (slice 002) — was dropped at this
                // boundary before slice 006; the surface shows it when it
                // differs from this device's `mount_path`.
                recommended_path: e.recommended_path,
            }
        })
        .collect();

    let offers = surface_pending_offers(
        &crate::pending_offers::PendingOffers::load(&state_dir),
        &member_ids,
    );

    // Task 059: a membership split used to be visible only in the journal of the
    // side that could not fix it, so it could run for 27 days unnoticed. Names
    // are cosmetic, so a ring that will not load costs hex ids, not the surface.
    let ring = {
        let wt = crate::actions::WorkTree::new(daemon, &inner);
        crate::net::load_ring(&wt, &state_dir).unwrap_or_default()
    };
    let divergences = marshal_chain_divergences(
        &inner.chain_health.divergences(crate::net::now_secs()),
        &ring,
    );

    Ok(serde_json::to_value(SharedSubtreeListReply {
        subtrees,
        offers,
        divergences,
    })
    .unwrap())
}

/// Project the daemon's live membership-divergence rows onto the wire surface
/// (task 059). Pure over its inputs (this crate's pure-vs-daemon idiom, e.g.
/// [`marshal_coordination_status`]) so the shape the CLI and TUI render is
/// unit-testable without a live session, and so the staleness/terminality
/// judgement stays the daemon's rather than being re-derived per frontend.
///
/// `chain_health::divergences` already sorted the rows and already dropped the
/// healthy ones, so an empty vec here means "no disagreement", which is exactly
/// what both surfaces key their silence on.
fn marshal_chain_divergences(
    divergences: &[crate::chain_health::Divergence],
    ring: &softfig_net::ring::Ring,
) -> Vec<softfig_ipc::verbs::ChainDivergenceInfo> {
    divergences
        .iter()
        .map(|d| softfig_ipc::verbs::ChainDivergenceInfo {
            chain: d.chain.clone(),
            peer: hex::encode(d.peer),
            peer_name: ring
                .peers()
                .iter()
                .find(|p| p.device_id == d.peer)
                .map(|p| p.name.clone()),
            role: d.role.slug().to_string(),
            verb: d.role.verb().to_string(),
            reason: d.class.slug(),
            since: d.since,
            age_secs: d.age_secs.max(0) as u64,
            count: d.count,
            terminal: d.class.is_terminal(),
        })
        .collect()
}

/// Map device-local pending offers onto the wire surface (M5f slice 006),
/// dropping any whose id is already an accepted member. `handle_share_offer`
/// already refuses to persist a re-offer of a member, so this only bites in the
/// crash window between an accept committing membership and its offer-row
/// removal — but it keeps the surface from ever double-listing an accepted
/// share. Pure over its inputs.
fn surface_pending_offers(
    offers: &crate::pending_offers::PendingOffers,
    member_ids: &std::collections::HashSet<String>,
) -> Vec<PendingShareOfferInfo> {
    offers
        .iter()
        .filter(|o| !member_ids.contains(&o.id))
        .map(|o| PendingShareOfferInfo {
            id: o.id.clone(),
            ref_name: o.ref_name.clone(),
            recommended_path: o.recommended_path.clone(),
            offered_by: o.offered_by.clone(),
        })
        .collect()
}

pub(crate) fn resolve_path_in_tree(
    repo: &Repo,
    root_tree: &Hash,
    rel: &str,
) -> std::result::Result<Option<Hash>, (ErrorKind, String)> {
    let components: Vec<&str> = rel.split('/').filter(|c| !c.is_empty()).collect();
    if components.is_empty() {
        return Ok(None);
    }
    let mut current = *root_tree;
    for (i, name) in components.iter().enumerate() {
        let entries = repo
            .db()
            .get_tree(&current)
            .map_err(|e| err_to_response(KeeperError::Store(e)))?;
        let entry = entries.into_iter().find(|e| e.name == *name);
        let Some(entry) = entry else {
            return Ok(None);
        };
        let is_last = i + 1 == components.len();
        match entry.kind {
            TreeEntryKind::Blob if is_last => return Ok(Some(entry.target)),
            TreeEntryKind::Blob => return Ok(None),
            TreeEntryKind::Tree if is_last => return Ok(None),
            TreeEntryKind::Tree => current = entry.target,
        }
    }
    Ok(None)
}

fn write_reveal_temp_file(
    runtime_dir: &Path,
    rel: &str,
    id: Option<&str>,
    plaintext: &[u8],
) -> std::result::Result<PathBuf, String> {
    if !runtime_dir.exists() {
        std::fs::create_dir_all(runtime_dir).map_err(|e| format!("create runtime dir: {e}"))?;
    }
    // Crude random suffix from nanos — sufficient for collision
    // avoidance in $XDG_RUNTIME_DIR; not a security boundary.
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or(0);
    let pid = std::process::id();
    // M2c: region reveals name the temp file after the region id
    // (`softfig-reveal-<id>-<rand>.txt`) so an op can tell which secret
    // they're holding when several reveals are open at once. Whole-file
    // reveals keep the M2b shape (`softfig-reveal-<pid>-<rand>.<ext>`).
    let path = match id {
        Some(name) => runtime_dir.join(format!("softfig-reveal-{name}-{nanos:08x}.txt")),
        None => {
            let ext = Path::new(rel)
                .extension()
                .and_then(|s| s.to_str())
                .unwrap_or("bin");
            runtime_dir.join(format!("softfig-reveal-{pid}-{nanos:08x}.{ext}"))
        }
    };

    // Open with mode 0600 so the plaintext is readable only by the
    // running user.
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true).mode(0o600);
    let mut f = opts
        .open(&path)
        .map_err(|e| format!("open {}: {e}", path.display()))?;
    use std::io::Write;
    f.write_all(plaintext)
        .map_err(|e| format!("write {}: {e}", path.display()))?;
    f.sync_all().ok();
    Ok(path)
}

/// Validate a `--id <id>` argument for `softfig reveal`. Mirrors the
/// charset / length rule the parser enforces — fails fast on the
/// daemon side so the CLI gets `BadArgs` instead of leaking malformed
/// ids into the audit log.
fn validate_reveal_id(id: &str) -> std::result::Result<(), (ErrorKind, String)> {
    if id.is_empty() {
        return Err((ErrorKind::BadArgs, "reveal --id must be non-empty".into()));
    }
    if id.len() > layer_b::regions::REGION_ID_MAX {
        return Err((
            ErrorKind::BadArgs,
            format!(
                "reveal --id exceeds {} bytes",
                layer_b::regions::REGION_ID_MAX
            ),
        ));
    }
    if !id
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Err((
            ErrorKind::BadArgs,
            format!("reveal --id {id:?}: charset must be [a-zA-Z0-9_-]+"),
        ));
    }
    Ok(())
}

/// `abs` relative to `garden_root`, canonicalised by
/// [`crate::actions::worktree::canonical_rel`] — the same spelling the
/// worktree's guards compare against. `strip_prefix` alone keeps the raw slice,
/// so `growlight/./backlog/x` would come back with its `./` (review 042 G74-3).
pub(crate) fn path_to_repo_rel_string(garden_root: &Path, abs: &Path) -> Option<String> {
    abs.strip_prefix(garden_root)
        .ok()
        .and_then(|p| p.to_str())
        .and_then(|s| crate::actions::worktree::canonical_rel(&s.replace('\\', "/")))
}

pub(crate) fn require_unlocked(
    inner: &crate::daemon::DaemonInner,
) -> std::result::Result<(), (ErrorKind, String)> {
    match inner.state {
        State::Unlocked => Ok(()),
        State::Locked => Err((ErrorKind::VaultLocked, "vault is locked".into())),
        State::Stopping => Err((ErrorKind::Internal, "daemon stopping".into())),
    }
}

pub(crate) fn validate_repo_path(
    garden_root: &Path,
    rel: &str,
) -> std::result::Result<PathBuf, String> {
    if rel.is_empty() {
        return Err("empty path".into());
    }
    let p = Path::new(rel);
    if p.is_absolute() {
        return Err(format!("{rel}: must be repo-relative, got absolute"));
    }
    for c in p.components() {
        match c {
            Component::Normal(_) => {}
            Component::CurDir => {}
            Component::ParentDir => {
                return Err(format!("{rel}: must not contain '..'"));
            }
            Component::RootDir | Component::Prefix(_) => {
                return Err(format!("{rel}: invalid component"));
            }
        }
    }
    let abs = garden_root.join(p);
    // Defense-in-depth: even after the component check, assert the joined
    // path is lexically rooted under the garden. This is a PURE path
    // comparison and must NOT stat the filesystem. `canonicalize()` here
    // would round-trip through the FUSE mount under `inner` — exactly the
    // deadlock the commit-from-memory invariant exists to prevent
    // (decision-softfig-commit-from-memory). It is also unnecessary: the
    // component loop above already rejects `..`, absolute paths and root
    // components, so nothing can climb out of `garden_root` lexically; and
    // every caller resolves the returned path against the in-memory git
    // tree (path_to_repo_rel_string -> resolve_path_in_tree / WorkTree),
    // never the live mount, so on-disk symlink resolution would buy nothing.
    if !abs.starts_with(garden_root) {
        return Err(format!("{rel}: resolves outside garden root"));
    }
    Ok(abs)
}

fn short_summary(payload_canon: &str) -> String {
    let v: serde_json::Value = match serde_json::from_str(payload_canon) {
        Ok(v) => v,
        Err(_) => return String::new(),
    };
    if let Some(s) = v.get("summary").and_then(|v| v.as_str()) {
        return s.to_string();
    }
    if let Some(s) = v.get("slug").and_then(|v| v.as_str()) {
        return s.to_string();
    }
    if let Some(arr) = v.get("files").and_then(|v| v.as_array()) {
        let names: Vec<String> = arr
            .iter()
            .filter_map(|s| s.as_str().map(String::from))
            .take(3)
            .collect();
        return format!("[{}]", names.join(", "));
    }
    String::new()
}

#[allow(dead_code)]
fn project_label() -> &'static str {
    PROJECT
}

#[cfg(test)]
mod tests {
    use super::*;

    // Intentionally a path that does NOT exist on disk: validate_repo_path is
    // purely lexical and must never stat the (mount) root — see the no-mount-IO
    // invariant in decision-softfig-commit-from-memory.
    fn root() -> PathBuf {
        PathBuf::from("/nonexistent/garden-root")
    }

    #[test]
    fn surface_pending_offers_maps_and_dedups_members() {
        use crate::pending_offers::{PendingOffer, PendingOffers};
        use std::collections::HashSet;

        let mut store = PendingOffers::default();
        store.upsert(PendingOffer {
            id: "wiki".into(),
            ref_name: "chain/wiki".into(),
            recommended_path: Some("shared/wiki".into()),
            offered_by: "aa".repeat(32),
        });
        // An offer whose id is already an accepted member must not surface (the
        // accept-crash window; steady state never gets here).
        store.upsert(PendingOffer {
            id: "journals".into(),
            ref_name: "chain/journals".into(),
            recommended_path: None,
            offered_by: "bb".repeat(32),
        });

        let members: HashSet<String> = ["journals".to_string()].into_iter().collect();
        let surfaced = surface_pending_offers(&store, &members);
        assert_eq!(
            surfaced.len(),
            1,
            "the accepted-member offer must be deduped"
        );
        assert_eq!(surfaced[0].id, "wiki");
        assert_eq!(surfaced[0].ref_name, "chain/wiki");
        assert_eq!(surfaced[0].recommended_path.as_deref(), Some("shared/wiki"));
        assert_eq!(surfaced[0].offered_by, "aa".repeat(32));

        // No accepted members ⇒ every pending offer surfaces.
        assert_eq!(surface_pending_offers(&store, &HashSet::new()).len(), 2);
    }

    #[test]
    fn accepts_simple_relative_paths() {
        let r = root();
        assert_eq!(validate_repo_path(&r, "foo.md").unwrap(), r.join("foo.md"));
        assert_eq!(
            validate_repo_path(&r, "a/b/c.md").unwrap(),
            r.join("a/b/c.md")
        );
        // A leading ./ is allowed and normalizes away on the join.
        assert_eq!(
            validate_repo_path(&r, "./a/b.md").unwrap(),
            r.join("a/b.md")
        );
    }

    #[test]
    fn validates_without_touching_the_filesystem() {
        // The root does not exist; a purely lexical validator still succeeds.
        // This guards against ever reintroducing a canonicalize/exists() stat
        // of the mount under `inner`.
        let r = root();
        assert!(!r.exists());
        let abs = validate_repo_path(&r, "journal/x.md").unwrap();
        assert!(abs.starts_with(&r));
    }

    #[test]
    fn rejects_empty() {
        assert!(
            validate_repo_path(&root(), "")
                .unwrap_err()
                .contains("empty")
        );
    }

    #[test]
    fn rejects_absolute() {
        let e = validate_repo_path(&root(), "/etc/passwd").unwrap_err();
        assert!(e.contains("absolute"), "{e}");
        // A bare root is also absolute.
        assert!(
            validate_repo_path(&root(), "/")
                .unwrap_err()
                .contains("absolute")
        );
    }

    #[test]
    fn rejects_parent_dir_traversal() {
        // Every form of `..` escape is rejected lexically, with or without an
        // interior prefix — the protection canonicalize used to backstop.
        for p in ["..", "../escape", "foo/../bar", "a/b/../../../etc/passwd"] {
            let e = validate_repo_path(&root(), p).unwrap_err();
            assert!(e.contains(".."), "{p}: {e}");
        }
    }

    // A device id filled with a single byte, so its hex is easy to eyeball.
    fn dev(b: u8) -> [u8; 32] {
        [b; 32]
    }

    /// Task 059: the surface must carry the daemon's judgement, not re-derive it.
    /// A terminal reason (`unknown-chain`) is the one that suppresses pushing, so
    /// `terminal` is what both frontends key their alarm on.
    #[test]
    fn chain_divergences_marshal_with_the_daemons_own_verdict() {
        use crate::chain_health::{Class, Divergence, Role};
        use softfig_net::ChainRejectReason;

        let peer = [0x11u8; 32];
        let rows = vec![
            Divergence {
                role: Role::Outbound,
                chain: "chain/personal".to_string(),
                peer,
                class: Class::Rejected(ChainRejectReason::UnknownChain),
                since: 100,
                age_secs: 27 * 86_400,
                count: 12_854,
            },
            Divergence {
                role: Role::Inbound,
                chain: "chain/work".to_string(),
                peer,
                class: Class::Rejected(ChainRejectReason::NotReady),
                since: 200,
                age_secs: 30,
                count: 1,
            },
        ];
        // An empty ring is the honest default here: names are cosmetic, and the
        // surface must still name the peer when the ring will not load.
        let out = marshal_chain_divergences(&rows, &softfig_net::ring::Ring::default());

        assert_eq!(out.len(), 2);
        assert_eq!(out[0].chain, "chain/personal");
        assert_eq!(out[0].role, "outbound");
        assert_eq!(out[0].reason, "unknown-chain");
        assert_eq!(out[0].age_secs, 27 * 86_400);
        assert_eq!(out[0].count, 12_854);
        assert!(
            out[0].terminal,
            "a membership verdict must read as terminal"
        );
        assert_eq!(out[0].peer, hex::encode(peer));
        assert_eq!(out[0].peer_name, None);

        // Transient: real, worth showing, but NOT the thing that stops a push.
        assert_eq!(out[1].role, "inbound");
        assert_eq!(out[1].reason, "not-ready");
        assert!(!out[1].terminal);
    }

    #[test]
    fn coordination_status_marshals_local_peers_and_turns() {
        use std::collections::HashMap;

        let local = dev(0xaa);

        // Two peers with distinct announced states, inserted out of id order so
        // the sort is actually exercised.
        let mut peer_states: HashMap<[u8; 32], crate::net::PeerAnnounce> = HashMap::new();
        peer_states.insert(
            dev(0x02),
            crate::net::PeerAnnounce {
                state: DeviceState::OnlineActive,
                unlocked: true,
                seq: 7,
            },
        );
        peer_states.insert(
            dev(0x01),
            crate::net::PeerAnnounce {
                state: DeviceState::OnlineIdle,
                unlocked: false,
                seq: 3,
            },
        );

        // One held chain (holder = dev(0x09)) + one free chain, again out of order.
        let mut held = WriteTurn::whole_subtree();
        held.request(dev(0x09), 5);
        held.poll(1_000);
        assert_eq!(
            held.holder(),
            Some(dev(0x09)),
            "turn should be granted after poll"
        );
        let free = WriteTurn::whole_subtree();
        let mut write_turns: HashMap<String, WriteTurn> = HashMap::new();
        write_turns.insert("shared/projects".to_string(), held);
        write_turns.insert("shared/journals".to_string(), free);

        let reply = marshal_coordination_status(
            local,
            DeviceState::OnlineActive,
            &peer_states,
            &write_turns,
        );

        // Local identity + state.
        assert_eq!(reply.local_device_id, hex::encode(local));
        assert_eq!(reply.local_state, "online-active");

        // Peers sorted by device-id hex: dev(0x01) before dev(0x02).
        assert_eq!(reply.peers.len(), 2);
        assert_eq!(reply.peers[0].device_id, hex::encode(dev(0x01)));
        assert_eq!(reply.peers[0].state, "online-idle");
        assert_eq!(reply.peers[1].device_id, hex::encode(dev(0x02)));
        assert_eq!(reply.peers[1].state, "online-active");

        // Turns sorted by chain name: "shared/journals" (free) before
        // "shared/projects" (held); free turn marshals a null holder.
        assert_eq!(reply.turns.len(), 2);
        assert_eq!(reply.turns[0].chain, "shared/journals");
        assert_eq!(reply.turns[0].holder_device_id, None);
        assert_eq!(reply.turns[1].chain, "shared/projects");
        assert_eq!(
            reply.turns[1].holder_device_id,
            Some(hex::encode(dev(0x09)))
        );
    }
}
