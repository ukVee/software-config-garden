//! softfig-run — the requester client for the remote runner (spec remote-runner
//! §3.3, §4, §6, §9).
//!
//! Shared by `softfig run` (the CLI) and `softfig-mcp`'s `run_job`/`job_log`/
//! `job_cancel` verbs. keeperd stays the thin identity + job-table service: it
//! signs the offer (`runner_sign_offer`), hands out this device's transport
//! material (`runner_local_device`), and stores the bounded job table
//! (`runner_job_*`) — this crate owns the orchestration that blocks on git
//! (snapshot + bundle) and the network (dial → Noise handshake → transfer →
//! run/attach/cancel), which therefore lives in the caller's process, never in
//! the daemon's IPC loop.

use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Result, anyhow};
use softfig_ipc::{
    Request,
    verbs::{
        PairListReply, ReadFileArgs, ReadFileReply, RunnerJobLogReply, RunnerJobRecordArgs,
        RunnerJobShowReply, RunnerLocalDeviceReply, RunnerOfferEnv, RunnerSignOfferArgs,
        RunnerSignOfferReply, StatusReply, op,
    },
};
use softfig_net::proto::{EnvEntry, JobLog, JobOffer};
use softfig_net::{
    LocalDevice, REQUESTER_LOG_RING_BYTES, ResolvedRun, RunFailure, RunnerCache, RunnerConfig,
    Target, Timeouts, job_attest, run_remote_attach, run_remote_cancel,
    run_remote_collecting_stream, run_remote_start, runner_cache_path, strip_control_sequences,
};
use softfig_source::{SubmodulePolicy, create_bundle, repo_key, root_commits, snapshot_repo};

// Re-export the run-facing net types so a consumer (softfig-mcp) depends on
// this one crate rather than reaching into softfig-net for variant matching.
pub use softfig_net::{CancelOutcome, JobOutcome};

/// The failure modes a remote run reports: a §9 fallback-driving [`RunFailure`]
/// (a transient availability/trust problem), or a requester-side error that
/// aborts without fallback (snapshot, sign, or config — never a "runner
/// unavailable" event).
#[derive(Debug)]
pub enum AttemptFailure {
    Runner(RunFailure),
    Fatal(anyhow::Error),
}

impl From<anyhow::Error> for AttemptFailure {
    fn from(e: anyhow::Error) -> Self {
        AttemptFailure::Fatal(e)
    }
}

impl From<RunFailure> for AttemptFailure {
    fn from(f: RunFailure) -> Self {
        AttemptFailure::Runner(f)
    }
}

/// A completed remote run: the job id (lowercase hex), the outcome, and the
/// ordered log frames (unsorted — call [`log_tail`] to render).
pub struct CompletedRun {
    pub job_id: String,
    pub outcome: JobOutcome,
    pub logs: Vec<JobLog>,
}

/// Read + parse the garden's `config/runner.toml` `[use]`/`[[project]]` tables
/// through keeperd (works in FUSE and Disk modes alike), rejecting bad config.
pub fn load_config(socket: &Path) -> Result<RunnerConfig> {
    let read: ReadFileReply = serde_json::from_value(daemon_call(
        socket,
        op::READ_FILE,
        serde_json::to_value(ReadFileArgs {
            path: "config/runner.toml".to_string(),
        })?,
    )?)?;
    if read.sealed {
        return Err(anyhow!(
            "config/runner.toml is sealed; cannot read the requester tables"
        ));
    }
    RunnerConfig::parse(&read.content).map_err(|e| anyhow!("config/runner.toml: {e}"))
}

/// Run one job on a runner (spec §3.3, §4, §6, §9): snapshot the worktree,
/// build + sign the offer via keeperd, resolve the runner, transfer the source,
/// and wait for the result. Records a `running` row BEFORE dialing (review 041
/// M10) so a Ctrl-C'd run has a job `cancel` can find, then the completed job
/// into keeperd's bounded in-memory table (best-effort — a recording failure
/// never changes the job's own outcome). `on_start` is called once with the hex
/// job id before the dial; `on_log` observes each live `JobLog` frame as it
/// arrives. Returns the outcome, or a fallback-driving failure.
pub fn run_remote_job<H, S>(
    socket: &Path,
    cwd: &Path,
    resolved: &ResolvedRun,
    peers: &[String],
    on: Option<&str>,
    on_log: H,
    on_start: S,
) -> Result<CompletedRun, AttemptFailure>
where
    H: FnMut(&JobLog),
    S: FnOnce(&str),
{
    // This device's transport material (the identity signing secret never
    // leaves the vault; only the X25519 static is handed to this process).
    let local = local_device(socket)?;

    // Snapshot the worktree (immutable tree + synthetic commit), leaving refs,
    // index and worktree byte-identical (spec §4.2).
    let submodules = match resolved.submodules {
        softfig_net::Submodules::Refuse => SubmodulePolicy::Refuse,
        softfig_net::Submodules::Ignore => SubmodulePolicy::Ignore,
    };
    let snapshot = snapshot_repo(cwd, submodules).map_err(|e| anyhow!("snapshot: {e}"))?;
    let roots = root_commits(cwd).map_err(|e| anyhow!("root commits: {e}"))?;
    let repo_key = repo_key(&local.device_id, &roots);

    let mut offer = build_offer(&snapshot, &repo_key, resolved);

    let (endpoint, ring_identity) = resolve_runner(socket, on, peers)?;

    // Load the cert sidecar so `--detach`/`attach`/`cancel` share one cache; a
    // missing/corrupt cache is empty (certs are re-learnable via XX).
    let (mut cache, cache_path) = load_runner_cache(socket)?;
    let timeouts = requester_timeouts(socket);

    let source_id = snapshot.source_id;
    let commit = snapshot.commit;
    let repo = cwd.to_path_buf();
    let now = unix_now();
    let started_at = now;

    // Record the `running` row and surface the job id BEFORE dialing (review
    // 041 M10): a Ctrl-C'd synchronous run must have a row `cancel` can find —
    // today the row is only written on completion, so an interrupted job runs
    // on with nothing to cancel. A `Lost` job keeps this row (it may still be
    // running on the runner); a job that never started there has it dropped
    // below, so failed and retried attempts never push history out of the table.
    let job_id = hex::encode(&offer.job_id);
    on_start(&job_id);
    record_start(socket, &local, &offer, &endpoint, &ring_identity, now);

    let result = run_remote_collecting_stream(
        &local,
        &ring_identity,
        &Target::new(&endpoint, timeouts),
        &mut cache,
        &mut offer,
        |offer| sign_offer(socket, offer).map_err(|e| format!("{e:#}")),
        move |haves: &[Vec<u8>]| {
            create_bundle(&repo, &source_id, &commit, haves).map_err(|e| e.to_string())
        },
        now,
        on_log,
    );
    // Saved on the failure path too: a revocation learned from a refused
    // runner is the very state the next attempt must not forget.
    save_runner_cache(&cache, &cache_path);
    let (outcome, logs, _events) = match result {
        Ok(run) => run,
        Err(failure) => {
            if !failure.job_may_have_run() {
                discard_start(socket, &job_id, started_at);
            }
            return Err(AttemptFailure::Runner(failure));
        }
    };

    record_job(
        socket,
        &local,
        &offer,
        &outcome,
        &logs,
        started_at,
        (&endpoint, &ring_identity),
    );

    Ok(CompletedRun {
        job_id,
        outcome,
        logs,
    })
}

/// The `--detach` path (spec §6): snapshot, sign, resolve, then start the job on
/// the runner and return its id (hex) — WITHOUT waiting for logs or the result.
/// The runner runs to completion independently. No local fallback: a detached
/// job is remote by definition, so a runner-side failure is a [`RunFailure`].
pub fn start_detached_job(
    socket: &Path,
    cwd: &Path,
    resolved: &ResolvedRun,
    peers: &[String],
    on: Option<&str>,
) -> Result<String, AttemptFailure> {
    let local = local_device(socket)?;
    let submodules = match resolved.submodules {
        softfig_net::Submodules::Refuse => SubmodulePolicy::Refuse,
        softfig_net::Submodules::Ignore => SubmodulePolicy::Ignore,
    };
    let snapshot = snapshot_repo(cwd, submodules).map_err(|e| anyhow!("snapshot: {e}"))?;
    let roots = root_commits(cwd).map_err(|e| anyhow!("root commits: {e}"))?;
    let repo_key = repo_key(&local.device_id, &roots);
    let mut offer = build_offer(&snapshot, &repo_key, resolved);
    let (endpoint, ring_identity) = resolve_runner(socket, on, peers)?;

    let (mut cache, cache_path) = load_runner_cache(socket)?;
    let timeouts = requester_timeouts(socket);
    let source_id = snapshot.source_id;
    let commit = snapshot.commit;
    let repo = cwd.to_path_buf();
    let now = unix_now();
    let result = run_remote_start(
        &local,
        &ring_identity,
        &Target::new(&endpoint, timeouts),
        &mut cache,
        &mut offer,
        |offer| sign_offer(socket, offer).map_err(|e| format!("{e:#}")),
        move |haves: &[Vec<u8>]| {
            create_bundle(&repo, &source_id, &commit, haves).map_err(|e| e.to_string())
        },
        now,
    );
    save_runner_cache(&cache, &cache_path);
    // A start that was lost after the runner accepted it needs its row too:
    // `attach` finds the runner through it.
    if result
        .as_ref()
        .map_or_else(RunFailure::job_may_have_run, |()| true)
    {
        record_start(socket, &local, &offer, &endpoint, &ring_identity, now);
    }
    result.map_err(AttemptFailure::Runner)?;

    Ok(hex::encode(&offer.job_id))
}

/// `attach` a detached job (spec §6): re-dial the runner (IK via the cached
/// static) and resume — replay the retained log tail, record the terminal row.
/// Returns the outcome + the replayed log frames (unsorted — call [`log_tail`]).
///
/// A failure of the requester itself is `Fatal`; anything that goes wrong
/// talking to the runner (a lost connection to a job that may still be
/// running included) is `Runner`, so the caller can tell the two apart.
pub fn attach_job(
    socket: &Path,
    job_id: &str,
) -> std::result::Result<CompletedRun, AttemptFailure> {
    let row: RunnerJobShowReply = serde_json::from_value(daemon_call(
        socket,
        op::RUNNER_JOB_SHOW,
        serde_json::json!({ "job_id": job_id }),
    )?)
    .map_err(anyhow::Error::from)?;
    if row.endpoint.is_empty() || row.runner_identity.is_empty() {
        return Err(anyhow!(
            "job {job_id:?} has no recorded runner — was it started with `--detach`?"
        )
        .into());
    }
    let local = local_device(socket)?;
    let ring_identity = fixed_bytes::<32>(&row.runner_identity, "runner_identity")?;
    let job_id_bytes = hex::decode(&row.job_id).map_err(|e| anyhow!("job_id: {e}"))?;
    let (mut cache, cache_path) = load_runner_cache(socket)?;
    let timeouts = requester_timeouts(socket);

    let result = run_remote_attach(
        &local,
        &ring_identity,
        &Target::new(&row.endpoint, timeouts),
        &mut cache,
        &job_id_bytes,
        0,
        unix_now(),
    );
    save_runner_cache(&cache, &cache_path);
    let (outcome, logs, _events) = result?;
    if let JobOutcome::Accepted(result) = &outcome {
        job_attest::verify_requested(result, &requested_of(&row)?)
            .map_err(RunFailure::Attestation)
            .map_err(AttemptFailure::Runner)?;
    }

    record_attach_terminal(socket, &row.job_id, &outcome, &logs, row.started_at);

    Ok(CompletedRun {
        job_id: row.job_id,
        outcome,
        logs,
    })
}

/// The job as its row records it, for holding an attached result against.
fn requested_of(row: &RunnerJobShowReply) -> Result<job_attest::Requested> {
    let unhex = |field: &str, v: &str| hex::decode(v).map_err(|e| anyhow!("job row {field}: {e}"));
    Ok(job_attest::Requested {
        source_id: unhex("source_id", &row.source_id)?,
        snapshot_commit: unhex("snapshot_commit", &row.snapshot_commit)?,
        repo_key: unhex("repo_key", &row.repo_key)?,
        profile: row.profile.clone(),
        cmd: row.cmd.clone(),
        env_names: row.env_names.clone(),
        cache: row.cache.clone(),
    })
}

/// `cancel` a running job (spec §6): re-dial and send `JobCancel`; the runner
/// marks the job cancelled and stops its unit. Records a `cancelled` row on
/// success, but never over a job that had already finished (`Finished`: the
/// runner's stored outcome comes back and the row is left alone).
/// `Lost`/`Rejected`/`Finished` are returned (not errors) so the caller can
/// render them distinctly.
pub fn cancel_job(socket: &Path, job_id: &str) -> Result<CancelOutcome> {
    let row: RunnerJobShowReply = serde_json::from_value(daemon_call(
        socket,
        op::RUNNER_JOB_SHOW,
        serde_json::json!({ "job_id": job_id }),
    )?)?;
    if row.endpoint.is_empty() || row.runner_identity.is_empty() {
        return Err(anyhow!(
            "job {job_id:?} has no recorded runner — was it started with `--detach`?"
        ));
    }
    let local = local_device(socket)?;
    let ring_identity = fixed_bytes::<32>(&row.runner_identity, "runner_identity")?;
    let job_id_bytes = hex::decode(&row.job_id).map_err(|e| anyhow!("job_id: {e}"))?;
    let (mut cache, cache_path) = load_runner_cache(socket)?;
    let timeouts = requester_timeouts(socket);

    let result = run_remote_cancel(
        &local,
        &ring_identity,
        &Target::new(&row.endpoint, timeouts),
        &mut cache,
        &job_id_bytes,
        unix_now(),
    );
    save_runner_cache(&cache, &cache_path);
    match result {
        Ok(CancelOutcome::Cancelled) => {
            // A row that already holds a terminal outcome keeps it: the runner
            // may answer `cancelled` for a job whose end the row has recorded.
            if row.exit.is_none() {
                record_cancel(socket, &row.job_id, row.started_at);
            }
            Ok(CancelOutcome::Cancelled)
        }
        Ok(other) => Ok(other),
        Err(f) => Err(anyhow!("cancel: {}", f.reason())),
    }
}

/// Read one job's stored log ring from keeperd, control sequences stripped
/// (logs are untrusted bytes — spec §6 Logs). The full sanitized bytes.
pub fn read_job_log(socket: &Path, job_id: &str) -> Result<Vec<u8>> {
    use base64::Engine as _;

    let reply: RunnerJobLogReply = serde_json::from_value(daemon_call(
        socket,
        op::RUNNER_JOB_LOG,
        serde_json::json!({ "job_id": job_id }),
    )?)?;
    let raw = base64::engine::general_purpose::STANDARD
        .decode(reply.log_base64.trim())
        .map_err(|e| anyhow!("runner_job_log: bad base64: {e}"))?;
    Ok(strip_control_sequences(&raw))
}

/// A run's log frames ordered by `JobLog.seq` and concatenated, control
/// sequences stripped (logs are untrusted bytes). The full sanitized bytes.
pub fn log_bytes(logs: &[JobLog]) -> Vec<u8> {
    let mut ordered: Vec<&JobLog> = logs.iter().collect();
    ordered.sort_by_key(|l| l.seq);
    let mut buf = Vec::new();
    for l in ordered {
        buf.extend_from_slice(&l.bytes);
    }
    strip_control_sequences(&buf)
}

/// The last `lines` lines of a run's log (by `JobLog.seq`), control sequences
/// stripped, joined as text. Bounded by BOTH `lines` and `max_bytes`: the tail
/// is cut to the last `max_bytes` bytes first, so a single enormous line cannot
/// carry an unbounded tail (spec §6, review 041 M8) — an agent surface never
/// ships more than the caller asks.
pub fn log_tail(logs: &[JobLog], lines: usize, max_bytes: usize) -> String {
    let stripped = log_bytes(logs);
    let window = if stripped.len() > max_bytes {
        &stripped[stripped.len() - max_bytes..]
    } else {
        &stripped[..]
    };
    let text = String::from_utf8_lossy(window);
    let mut ls: Vec<&str> = text.lines().collect();
    if ls.len() > lines {
        ls = ls.split_off(ls.len() - lines);
    }
    ls.join("\n")
}

/// The job's own exit code, or `None` when the runner rejected the offer.
pub fn exit_code(outcome: &JobOutcome) -> Option<i32> {
    match outcome {
        JobOutcome::Accepted(result) => Some(result.exit_code),
        JobOutcome::Rejected(_) => None,
    }
}

/// The canonical `JobAttestation::hash()` (spec §8) of the result's attestation
/// — the same digest the runner journals as `attestation_hash` — `None` when the
/// run produced no (parseable) attestation (a reject, or an empty one). The
/// result has already been verified by the time it gets here.
pub fn attestation_hash(outcome: &JobOutcome) -> Option<String> {
    match outcome {
        JobOutcome::Accepted(result) if !result.attestation.is_empty() => {
            let signed =
                softfig_net::job_attest::SignedAttestation::from_bytes(&result.attestation).ok()?;
            Some(hex::encode(signed.attestation.hash().ok()?))
        }
        _ => None,
    }
}

/// The signed attestation as JSON text, for the keeperd job row.
pub fn attestation_text(outcome: &JobOutcome) -> Option<String> {
    match outcome {
        JobOutcome::Accepted(result) if !result.attestation.is_empty() => {
            String::from_utf8(result.attestation.clone()).ok()
        }
        _ => None,
    }
}

/// Call keeperd, surfacing an absent daemon as a clear error.
fn daemon_call(socket: &Path, op: &str, args: serde_json::Value) -> Result<serde_json::Value> {
    let mut stream = softfig_ipc::connect(socket).map_err(|e| {
        if e.is_daemon_absent() {
            anyhow!("daemon not running — start it and unlock the vault first")
        } else {
            anyhow!("{e}")
        }
    })?;
    let resp = softfig_ipc::call(&mut stream, &Request::new(op, args))?;
    match resp.into_result() {
        Ok(v) => Ok(v),
        Err((kind, message)) => {
            Err(anyhow!("{message}").context(format!("daemon error ({kind:?})")))
        }
    }
}

/// The terminal row fields for an outcome + log frames: exit code, the canonical
/// attestation hash, the signed attestation text, and the ordered log bytes as
/// base64.
fn outcome_row(
    outcome: &JobOutcome,
    logs: &[JobLog],
) -> (Option<i32>, Option<String>, Option<String>, String) {
    use base64::Engine as _;

    let exit = exit_code(outcome);

    let mut ordered: Vec<&JobLog> = logs.iter().collect();
    ordered.sort_by_key(|l| l.seq);
    let mut buf = Vec::new();
    for l in ordered {
        buf.extend_from_slice(&l.bytes);
    }
    // Bound the shipped log to the requester ring size (spec §6 Logs): a single
    // `RUNNER_JOB_RECORD` line stays bounded even if the caller hands an
    // unbounded log slice. Keep the newest tail.
    if buf.len() > REQUESTER_LOG_RING_BYTES {
        buf = buf.split_off(buf.len() - REQUESTER_LOG_RING_BYTES);
    }

    (
        exit,
        attestation_hash(outcome),
        attestation_text(outcome),
        base64::engine::general_purpose::STANDARD.encode(&buf),
    )
}

/// Record a completed remote job into keeperd's bounded in-memory table (spec
/// §6, §8). The log frames are interleaved in arrival order (like a terminal);
/// the attestation hash is the canonical `JobAttestation::hash()` and the signed
/// attestation itself is stored for `show --attestation`. Never
/// fails the run — a recording problem is a warning, not a different outcome.
fn record_job(
    socket: &Path,
    local: &LocalDevice,
    offer: &JobOffer,
    outcome: &JobOutcome,
    logs: &[JobLog],
    started_at: i64,
    target: (&str, &[u8; 32]),
) {
    let (exit, attestation_hash, attestation, log_base64) = outcome_row(outcome, logs);

    let mut env_names: Vec<String> = offer.env.iter().map(|e| e.name.clone()).collect();
    env_names.sort();

    let args = RunnerJobRecordArgs {
        job_id: hex::encode(&offer.job_id),
        requester_device: local.device_name.clone(),
        repo_key: hex::encode(&offer.repo_key),
        source_id: hex::encode(&offer.source_id),
        snapshot_commit: hex::encode(&offer.snapshot_commit),
        profile: offer.profile.clone(),
        cmd: offer.cmd.clone(),
        env_names,
        toolchain: offer.toolchain.clone(),
        cache: offer.cache.clone(),
        where_: "remote".to_string(),
        started_at,
        exit,
        attestation_hash,
        attestation,
        finished_at: Some(unix_now()),
        log_base64,
        endpoint: target.0.to_string(),
        runner_identity: hex::encode(target.1),
        cancelled: false,
        discard: false,
    };

    if let Err(e) = daemon_call(
        socket,
        op::RUNNER_JOB_RECORD,
        serde_json::to_value(args).unwrap(),
    ) {
        eprintln!("warning: could not record job in the keeperd table: {e:#}");
    }
}

/// Record a `running` row (the start of a detached job, spec §6): no exit, no
/// finish, an empty log ring. Reads as state `running` until a terminal record
/// lands via `attach`/`cancel`.
fn record_start(
    socket: &Path,
    local: &LocalDevice,
    offer: &JobOffer,
    endpoint: &str,
    runner_identity: &[u8; 32],
    started_at: i64,
) {
    let mut env_names: Vec<String> = offer.env.iter().map(|e| e.name.clone()).collect();
    env_names.sort();

    let args = RunnerJobRecordArgs {
        job_id: hex::encode(&offer.job_id),
        requester_device: local.device_name.clone(),
        repo_key: hex::encode(&offer.repo_key),
        source_id: hex::encode(&offer.source_id),
        snapshot_commit: hex::encode(&offer.snapshot_commit),
        profile: offer.profile.clone(),
        cmd: offer.cmd.clone(),
        env_names,
        toolchain: offer.toolchain.clone(),
        cache: offer.cache.clone(),
        where_: "remote".to_string(),
        started_at,
        exit: None,
        attestation_hash: None,
        attestation: None,
        finished_at: None,
        log_base64: String::new(),
        endpoint: endpoint.to_string(),
        runner_identity: hex::encode(runner_identity),
        cancelled: false,
        discard: false,
    };

    if let Err(e) = daemon_call(
        socket,
        op::RUNNER_JOB_RECORD,
        serde_json::to_value(args).unwrap(),
    ) {
        eprintln!("warning: could not record the running job in the keeperd table: {e:#}");
    }
}

/// Drop the `running` row of an attempt that never started on the runner.
fn discard_start(socket: &Path, job_id: &str, started_at: i64) {
    let args = RunnerJobRecordArgs {
        job_id: job_id.to_string(),
        requester_device: String::new(),
        repo_key: String::new(),
        source_id: String::new(),
        snapshot_commit: String::new(),
        profile: String::new(),
        cmd: Vec::new(),
        env_names: Vec::new(),
        toolchain: String::new(),
        cache: String::new(),
        where_: String::new(),
        started_at,
        exit: None,
        attestation_hash: None,
        attestation: None,
        finished_at: None,
        log_base64: String::new(),
        endpoint: String::new(),
        runner_identity: String::new(),
        cancelled: false,
        discard: true,
    };
    if let Err(e) = daemon_call(
        socket,
        op::RUNNER_JOB_RECORD,
        serde_json::to_value(args).unwrap(),
    ) {
        eprintln!("warning: could not drop the unstarted job from the keeperd table: {e:#}");
    }
}

/// Record a local-fallback run (spec §9): a `where: local` row with the
/// command's own exit code and no endpoint/attestation (the job ran on this
/// device, not a runner — review 041 m10). Mirrors [`record_job`] for the
/// fields a local run has.
pub fn record_local(socket: &Path, resolved: &ResolvedRun, started_at: i64, exit: i32) {
    let mut env_names: Vec<String> = resolved.env.keys().cloned().collect();
    env_names.sort();
    let requester_device = local_device(socket)
        .map(|l| l.device_name)
        .unwrap_or_default();

    let args = RunnerJobRecordArgs {
        job_id: hex::encode(random_job_id()),
        requester_device,
        repo_key: String::new(),
        source_id: String::new(),
        snapshot_commit: String::new(),
        profile: resolved.profile.clone(),
        cmd: resolved.cmd.clone(),
        env_names,
        toolchain: resolved.toolchain.clone(),
        cache: resolved.cache.clone(),
        where_: "local".to_string(),
        started_at,
        exit: Some(exit),
        attestation_hash: None,
        attestation: None,
        finished_at: Some(unix_now()),
        log_base64: String::new(),
        endpoint: String::new(),
        runner_identity: String::new(),
        cancelled: false,
        discard: false,
    };

    if let Err(e) = daemon_call(
        socket,
        op::RUNNER_JOB_RECORD,
        serde_json::to_value(args).unwrap(),
    ) {
        eprintln!("warning: could not record the local job in the keeperd table: {e:#}");
    }
}

/// Record the terminal outcome of an `attach` (spec §6): upserts the existing
/// row, appending the resumed log and setting exit/attestation/finish.
fn record_attach_terminal(
    socket: &Path,
    job_id: &str,
    outcome: &JobOutcome,
    logs: &[JobLog],
    started_at: i64,
) {
    let (exit, attestation_hash, attestation, log_base64) = outcome_row(outcome, logs);
    let args = RunnerJobRecordArgs {
        job_id: job_id.to_string(),
        requester_device: String::new(),
        repo_key: String::new(),
        source_id: String::new(),
        snapshot_commit: String::new(),
        profile: String::new(),
        cmd: Vec::new(),
        env_names: Vec::new(),
        toolchain: String::new(),
        cache: String::new(),
        where_: String::new(),
        started_at,
        exit,
        attestation_hash,
        attestation,
        finished_at: Some(unix_now()),
        log_base64,
        endpoint: String::new(),
        runner_identity: String::new(),
        cancelled: false,
        discard: false,
    };

    if let Err(e) = daemon_call(
        socket,
        op::RUNNER_JOB_RECORD,
        serde_json::to_value(args).unwrap(),
    ) {
        eprintln!("warning: could not record the attached job in the keeperd table: {e:#}");
    }
}

/// Mark a row `cancelled` (spec §6): upserts the existing row with `cancelled`
/// and a finished time; no exit code or log.
fn record_cancel(socket: &Path, job_id: &str, started_at: i64) {
    let args = RunnerJobRecordArgs {
        job_id: job_id.to_string(),
        requester_device: String::new(),
        repo_key: String::new(),
        source_id: String::new(),
        snapshot_commit: String::new(),
        profile: String::new(),
        cmd: Vec::new(),
        env_names: Vec::new(),
        toolchain: String::new(),
        cache: String::new(),
        where_: String::new(),
        started_at,
        exit: None,
        attestation_hash: None,
        attestation: None,
        finished_at: Some(unix_now()),
        log_base64: String::new(),
        endpoint: String::new(),
        runner_identity: String::new(),
        cancelled: true,
        discard: false,
    };

    if let Err(e) = daemon_call(
        socket,
        op::RUNNER_JOB_RECORD,
        serde_json::to_value(args).unwrap(),
    ) {
        eprintln!("warning: could not record the cancelled job in the keeperd table: {e:#}");
    }
}

/// Build the unsigned [`JobOffer`] from a snapshot + resolved run (spec §6 step
/// 1). The runner serial and signature are filled in once the runner's
/// certificate has verified (keeperd's `runner_sign_offer` signs the result).
fn build_offer(
    snapshot: &softfig_source::Snapshot,
    repo_key: &[u8; 32],
    resolved: &ResolvedRun,
) -> JobOffer {
    JobOffer {
        job_id: random_job_id(),
        repo_key: repo_key.to_vec(),
        source_id: snapshot.source_id.encode(),
        snapshot_commit: snapshot.commit.clone(),
        profile: resolved.profile.clone(),
        cmd: resolved.cmd.clone(),
        env: resolved
            .env
            .iter()
            .map(|(name, value)| EnvEntry {
                name: name.clone(),
                value: value.clone(),
            })
            .collect(),
        toolchain: resolved.toolchain.clone(),
        network: resolved.network.clone(),
        cache: resolved.cache.clone(),
        fetch: resolved.fetch.clone(),
        time_max: resolved.time_max.clone().unwrap_or_default(),
        artifacts: resolved.artifacts.clone(),
        requested_at: unix_now(),
        signature: Vec::new(),
        // Addressed to a runner certificate only after the handshake verifies one.
        runner_serial: Vec::new(),
    }
}

/// This device's transport material, read back from keeperd.
fn local_device(socket: &Path) -> Result<LocalDevice> {
    let reply: RunnerLocalDeviceReply = serde_json::from_value(daemon_call(
        socket,
        op::RUNNER_LOCAL_DEVICE,
        serde_json::json!({}),
    )?)?;
    Ok(LocalDevice {
        transport_secret: fixed_bytes::<32>(&reply.transport_secret, "transport_secret")?,
        device_id: fixed_bytes::<32>(&reply.device_id, "device_id")?,
        device_name: reply.device_name,
        static_attestation: fixed_bytes::<64>(&reply.static_attestation, "static_attestation")?,
    })
}

/// Sign the offer's canonical bytes via keeperd (the identity secret never
/// leaves the vault); the reply signature (hex) becomes `offer.signature`.
fn sign_offer(socket: &Path, offer: &JobOffer) -> Result<Vec<u8>> {
    let reply: RunnerSignOfferReply = serde_json::from_value(daemon_call(
        socket,
        op::RUNNER_SIGN_OFFER,
        serde_json::to_value(RunnerSignOfferArgs {
            job_id: hex::encode(&offer.job_id),
            repo_key: hex::encode(&offer.repo_key),
            source_id: hex::encode(&offer.source_id),
            snapshot_commit: hex::encode(&offer.snapshot_commit),
            profile: offer.profile.clone(),
            cmd: offer.cmd.clone(),
            env: offer
                .env
                .iter()
                .map(|e| RunnerOfferEnv {
                    name: e.name.clone(),
                    value: e.value.clone(),
                })
                .collect(),
            toolchain: offer.toolchain.clone(),
            network: offer.network.clone(),
            cache: offer.cache.clone(),
            fetch: offer.fetch.clone(),
            time_max: offer.time_max.clone(),
            artifacts: offer.artifacts.clone(),
            requested_at: offer.requested_at,
            runner_serial: hex::encode(&offer.runner_serial),
        })?,
    )?)?;
    let sig =
        hex::decode(&reply.signature).map_err(|e| anyhow!("runner_sign_offer: bad hex: {e}"))?;
    if sig.len() != 64 {
        return Err(anyhow!("runner_sign_offer: signature wrong length"));
    }
    Ok(sig)
}

/// How long a requester browses `_softfig-runner._tcp` before it falls back to
/// the stored endpoint. mDNS answers arrive well inside a second on a LAN, so
/// the window is capped below `[use] connect_timeout` (spec §3.3 "short").
const BROWSE_WINDOW: std::time::Duration = std::time::Duration::from_secs(3);

/// Resolve the runner endpoint + the owner identity (for cert verification).
///
/// `on` may be a literal `host:port` (direct dial) or a peer name/fingerprint;
/// otherwise the first `[use] peers` entry names the peer. For a peer the
/// endpoint is **runnerd's**, found in spec §3.3 order: an mDNS browse of
/// `_softfig-runner._tcp` for the runner signed by that peer, then the runner
/// endpoint the last successful browse stored in the cert sidecar. The peer's
/// ring endpoints are keeperd's sync listener, a different port that runnerd
/// does not serve, so they are never dialled. The blind relay is a later slice.
fn resolve_runner(
    socket: &Path,
    on: Option<&str>,
    peers: &[String],
) -> Result<(String, [u8; 32]), RunFailure> {
    let window = requester_timeouts(socket).connect.min(BROWSE_WINDOW);
    resolve_runner_with(socket, on, peers, &|fingerprint| {
        match softfig_net::discovery::locate_runner(fingerprint, window) {
            Ok(found) => found,
            Err(e) => {
                eprintln!(
                    "softfig run: mDNS runner discovery unavailable ({e}); trying the stored runner endpoint"
                );
                None
            }
        }
    })
}

/// [`resolve_runner`] with the mDNS browse injected: `browse(fingerprint)` returns
/// the runner endpoint a LAN browse found for the peer with that fingerprint.
fn resolve_runner_with(
    socket: &Path,
    on: Option<&str>,
    peers: &[String],
    browse: &dyn Fn(&str) -> Option<String>,
) -> Result<(String, [u8; 32]), RunFailure> {
    // Direct dial: `--on host:port`.
    if let Some(hostport) = on
        && looks_like_hostport(hostport)
    {
        let ring = first_peer_identity(socket, peers)?;
        return Ok((hostport.to_string(), ring));
    }
    // A peer by name/fingerprint (from `--on`, else the first `[use] peers`).
    let query = on.map(str::to_string).or_else(|| peers.first().cloned());
    let query = query.ok_or(RunFailure::NoRunner)?;
    let peer = resolve_peer(socket, &query).map_err(|_| RunFailure::NoRunner)?;
    let device_id = fixed_bytes::<32>(&peer.fingerprint, "peer fingerprint")
        .map_err(|_| RunFailure::NoRunner)?;
    let fingerprint = hex::encode(device_id);

    // The sidecar is best-effort throughout: an unreadable garden root only
    // costs the stored-endpoint fallback and the memo of a fresh browse.
    let cache = load_runner_cache(socket).ok();
    if let Some(endpoint) = browse(&fingerprint) {
        if let Some((mut cache, path)) = cache {
            cache.set_endpoint(&fingerprint, &endpoint);
            save_runner_cache(&cache, &path);
        }
        return Ok((endpoint, device_id));
    }
    let stored = cache.and_then(|(cache, _)| cache.endpoint(&fingerprint).map(str::to_string));
    stored
        .map(|endpoint| (endpoint, device_id))
        .ok_or(RunFailure::NoRunner)
}

/// The identity of the first `[use] peers` entry (the runner owner, whose
/// identity signed the runner certificate).
fn first_peer_identity(socket: &Path, peers: &[String]) -> Result<[u8; 32], RunFailure> {
    let query = peers.first().ok_or(RunFailure::NoRunner)?;
    let peer = resolve_peer(socket, query).map_err(|_| RunFailure::NoRunner)?;
    fixed_bytes::<32>(&peer.fingerprint, "peer fingerprint").map_err(|_| RunFailure::NoRunner)
}

/// Resolve a peer name/fingerprint to its ring entry (via keeperd `pair_list`).
fn resolve_peer(socket: &Path, query: &str) -> Result<softfig_ipc::verbs::PairPeer> {
    let reply: PairListReply =
        serde_json::from_value(daemon_call(socket, op::PAIR_LIST, serde_json::json!({}))?)?;
    let q = query.to_lowercase();
    reply
        .peers
        .into_iter()
        .find(|p| p.name == query || p.fingerprint == q || p.fingerprint.starts_with(&q))
        .ok_or_else(|| anyhow!("no ring peer matches {query:?} — pair it first"))
}

/// The deadlines for dialing and talking to a runner: `[use] connect_timeout`
/// from `config/runner.toml`, and the library default for the read deadline. A
/// config that cannot be read here has already failed `load_config` for the
/// caller that needed it, so the default is only reached by attach/cancel.
fn requester_timeouts(socket: &Path) -> Timeouts {
    let mut timeouts = Timeouts::default();
    if let Ok(cfg) = load_config(socket)
        && let Ok(secs) = softfig_net::parse_runner_duration(&cfg.use_.connect_timeout)
    {
        timeouts.connect = std::time::Duration::from_secs(secs);
    }
    timeouts
}

/// The directory holding the never-committed `.softfig/` sidecars, read from
/// keeperd's `status` (spec §3.1). In FUSE mode that is the relocated state
/// root, NOT the garden mount; a daemon that predates `state_dir` reports it
/// empty and its `garden_root` is the state root.
fn sidecar_root(socket: &Path) -> Result<PathBuf> {
    let reply: StatusReply =
        serde_json::from_value(daemon_call(socket, op::STATUS, serde_json::Value::Null)?)?;
    Ok(PathBuf::from(if reply.state_dir.is_empty() {
        reply.garden_root
    } else {
        reply.state_dir
    }))
}

/// Load (or empty) the runner cert cache from `<state_dir>/.softfig/runners.toml`
/// (spec §3.1). A missing file is an empty cache (first contact), but an
/// unreadable or corrupt one is an error naming the file: the cache holds the
/// revocations this requester has learned, and silently starting empty would
/// forget them. The fix is the operator's (repair or delete the file).
fn load_runner_cache(socket: &Path) -> Result<(RunnerCache, PathBuf)> {
    let path = runner_cache_path(&sidecar_root(socket)?);
    let cache = RunnerCache::load(&path).map_err(|e| {
        anyhow!(
            "the runner certificate cache {} is unreadable ({e}); repair or delete it — \
             refusing to run with an empty cache that would forget learned revocations",
            path.display()
        )
    })?;
    Ok((cache, path))
}

/// Persist the cert cache, loudly on failure. Callers hold a job outcome (or a
/// typed runner failure) that must still reach the user, so a save error is a
/// stderr warning rather than a replacement for it — but never silent.
fn save_runner_cache(cache: &RunnerCache, path: &Path) {
    if let Err(e) = merge_and_save(cache, path) {
        eprintln!(
            "softfig: warning: could not save the runner certificate cache {}: {e}",
            path.display()
        );
    }
}

/// The write half of the sidecar's read-modify-write. A run holds its loaded
/// cache across the whole job, so another run may have saved in between: under
/// an exclusive lock on `runners.lock`, fold the current file into `cache` and
/// write the result.
fn merge_and_save(cache: &RunnerCache, path: &Path) -> Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let lock = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(path.with_extension("lock"))?;
    // SAFETY: flock on a descriptor `lock` owns; closing it releases the lock.
    if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX) } != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    let mut merged = cache.clone();
    merged.merge_saved(RunnerCache::load(path)?);
    merged.save(path)?;
    Ok(())
}

/// A random 128-bit job id (spec §6 step 1), from `/dev/urandom`.
fn random_job_id() -> Vec<u8> {
    use std::io::Read;
    let mut b = [0u8; 16];
    if std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut b))
        .is_ok()
    {
        return b.to_vec();
    }
    // Fallback: still unique per invocation (time + pid).
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let mut m = [0u8; 16];
    m[..8].copy_from_slice(&now.to_be_bytes());
    m[8..12].copy_from_slice(&std::process::id().to_be_bytes());
    m.to_vec()
}

/// Decode a lowercase-hex string into a fixed-size byte array.
fn fixed_bytes<const N: usize>(hex_s: &str, what: &str) -> Result<[u8; N]> {
    let bytes = hex::decode(hex_s.trim()).map_err(|e| anyhow!("{what}: bad hex: {e}"))?;
    bytes
        .try_into()
        .map_err(|_| anyhow!("{what}: wrong length (want {N} bytes)"))
}

/// Whether `s` looks like a direct `host:port` dial (an IPv4/IPv6 literal or a
/// bare hostname followed by a numeric port).
fn looks_like_hostport(s: &str) -> bool {
    let (host, port) = match s.rsplit_once(':') {
        Some((h, p)) => (h, p),
        None => return false,
    };
    if host.contains('/') || host.contains(' ') {
        return false;
    }
    port.parse::<u16>().is_ok()
}

/// Current unix time in seconds.
fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

#[cfg(test)]
mod resolve_tests {
    use super::*;
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::net::UnixListener;

    /// What the fake peer's keeperd says its sync endpoint is — a different
    /// port from runnerd's, as on a real laptop (:9100 vs :9200).
    const KEEPERD_ENDPOINT: &str = "192.0.2.10:9100";
    const RUNNER_ENDPOINT: &str = "192.0.2.10:9200";

    struct Fake {
        socket: PathBuf,
        garden: PathBuf,
        fingerprint: String,
        _dir: tempfile::TempDir,
    }

    /// A keeperd that answers `status` and `pair_list` for one ring peer whose
    /// only ring endpoint is [`KEEPERD_ENDPOINT`].
    fn fake_keeperd() -> Fake {
        fake_keeperd_with_state_dir(None)
    }

    /// [`fake_keeperd`] whose `status` also reports `state_dir` (a FUSE-mode
    /// daemon, whose sidecars are NOT under `garden_root`).
    fn fake_keeperd_with_state_dir(state_dir: Option<PathBuf>) -> Fake {
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("keeperd.sock");
        let garden = dir.path().join("garden");
        let fingerprint = hex::encode([7u8; 32]);
        let listener = UnixListener::bind(&socket).unwrap();
        let (garden_s, fp) = (garden.display().to_string(), fingerprint.clone());
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { return };
                let mut line = String::new();
                BufReader::new(&stream).read_line(&mut line).unwrap();
                let req: Request = serde_json::from_str(&line).unwrap();
                let data = match req.op.as_str() {
                    op::STATUS => {
                        let mut status = serde_json::json!({
                            "state": "unlocked", "tip": null,
                            "garden_root": garden_s, "protocol_version": 1,
                        });
                        if let Some(dir) = &state_dir {
                            status["state_dir"] = dir.display().to_string().into();
                        }
                        status
                    }
                    op::PAIR_LIST => serde_json::json!({ "peers": [{
                        "fingerprint": fp, "name": "sillyguy76",
                        "transport_pubkey": hex::encode([8u8; 32]),
                        "endpoints": [KEEPERD_ENDPOINT], "paired_at": 0,
                    }]}),
                    other => panic!("unexpected op {other}"),
                };
                let resp = softfig_ipc::Response::ok(data);
                let mut bytes = serde_json::to_vec(&resp).unwrap();
                bytes.push(b'\n');
                stream.write_all(&bytes).unwrap();
            }
        });
        Fake {
            socket,
            garden,
            fingerprint,
            _dir: dir,
        }
    }

    fn peers() -> Vec<String> {
        vec!["sillyguy76".to_string()]
    }

    #[test]
    fn a_browsed_runner_is_dialled_not_the_peers_keeperd_endpoint() {
        let fake = fake_keeperd();
        let seen = std::cell::RefCell::new(Vec::new());
        let (endpoint, identity) = resolve_runner_with(&fake.socket, None, &peers(), &|fp| {
            seen.borrow_mut().push(fp.to_string());
            Some(RUNNER_ENDPOINT.to_string())
        })
        .unwrap();
        assert_eq!(endpoint, RUNNER_ENDPOINT);
        assert_ne!(endpoint, KEEPERD_ENDPOINT);
        assert_eq!(hex::encode(identity), fake.fingerprint);
        // The browse is keyed on the peer's signing-device fingerprint.
        assert_eq!(*seen.borrow(), vec![fake.fingerprint.clone()]);
        // …and the sighting is remembered in the never-committed cert sidecar.
        let cache = RunnerCache::load(&runner_cache_path(&fake.garden)).unwrap();
        assert_eq!(cache.endpoint(&fake.fingerprint), Some(RUNNER_ENDPOINT));
    }

    #[test]
    fn the_sidecar_lives_under_keeperds_state_dir_not_the_garden_root() {
        let state = tempfile::tempdir().unwrap();
        let fake = fake_keeperd_with_state_dir(Some(state.path().to_path_buf()));
        let (_, path) = load_runner_cache(&fake.socket).unwrap();
        assert_eq!(path, runner_cache_path(state.path()));
        resolve_runner_with(&fake.socket, None, &peers(), &|_| {
            Some(RUNNER_ENDPOINT.into())
        })
        .unwrap();
        assert!(
            path.exists(),
            "the sighting is saved beside keeperd's state"
        );
        assert!(
            !runner_cache_path(&fake.garden).exists(),
            "nothing lands in the garden root"
        );
    }

    #[test]
    fn a_daemon_without_state_dir_falls_back_to_the_garden_root() {
        let fake = fake_keeperd();
        let (_, path) = load_runner_cache(&fake.socket).unwrap();
        assert_eq!(path, runner_cache_path(&fake.garden));
    }

    #[test]
    fn a_corrupt_sidecar_fails_closed_naming_the_file() {
        let fake = fake_keeperd();
        let path = runner_cache_path(&fake.garden);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, "this is [not valid toml").unwrap();

        let err = load_runner_cache(&fake.socket).unwrap_err().to_string();
        assert!(err.contains(&path.display().to_string()), "{err}");
        assert!(err.contains("unreadable"), "{err}");

        // The endpoint memo must not paper over (or overwrite) a corrupt file.
        let _ = resolve_runner_with(&fake.socket, None, &peers(), &|_| {
            Some(RUNNER_ENDPOINT.into())
        });
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            "this is [not valid toml"
        );
    }

    /// D15: a run that loaded before another run learned a revocation must not
    /// write the file back without it.
    #[test]
    fn a_later_save_keeps_a_revocation_another_run_learned() {
        let dir = tempfile::tempdir().unwrap();
        let path = runner_cache_path(dir.path());
        let mut stale = RunnerCache::default();

        let mut other = RunnerCache::default();
        other.revoke(&"ab".repeat(16));
        save_runner_cache(&other, &path);

        stale.set_endpoint("fingerprint", RUNNER_ENDPOINT);
        save_runner_cache(&stale, &path);

        let saved = RunnerCache::load(&path).unwrap();
        assert!(saved.is_serial_revoked(&[0xab; 16]));
        assert_eq!(saved.endpoint("fingerprint"), Some(RUNNER_ENDPOINT));
    }

    /// D15: concurrent saves are serialised, so none of them is lost between
    /// another's read and write.
    #[test]
    fn concurrent_saves_lose_no_revocation() {
        let dir = tempfile::tempdir().unwrap();
        let path = runner_cache_path(dir.path());
        std::thread::scope(|scope| {
            for t in 0..8u8 {
                let path = &path;
                scope.spawn(move || {
                    for i in 0..16u8 {
                        let mut cache = RunnerCache::default();
                        let mut serial = [0u8; 16];
                        (serial[0], serial[1]) = (t, i);
                        cache.revoke(&hex::encode(serial));
                        save_runner_cache(&cache, path);
                    }
                });
            }
        });
        let saved = RunnerCache::load(&path).unwrap();
        assert_eq!(saved.revoked_serial_bytes().len(), 8 * 16);
    }

    #[test]
    fn a_failed_save_is_reported_not_swallowed() {
        // The sidecar's parent is a regular file, so `create_dir_all` fails.
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join(".softfig"), b"in the way").unwrap();
        let path = runner_cache_path(dir.path());
        assert!(merge_and_save(&RunnerCache::default(), &path).is_err());
        // `save_runner_cache` must not panic on that error (it warns on stderr).
        save_runner_cache(&RunnerCache::default(), &path);
    }

    #[test]
    fn with_no_browse_hit_the_stored_runner_endpoint_is_used() {
        let fake = fake_keeperd();
        let mut cache = RunnerCache::default();
        cache.set_endpoint(&fake.fingerprint, RUNNER_ENDPOINT);
        cache.save(&runner_cache_path(&fake.garden)).unwrap();

        let (endpoint, _) = resolve_runner_with(&fake.socket, None, &peers(), &|_| None).unwrap();
        assert_eq!(endpoint, RUNNER_ENDPOINT);
    }

    #[test]
    fn with_no_runner_endpoint_known_the_run_goes_local_never_to_keeperd() {
        let fake = fake_keeperd();
        let err = resolve_runner_with(&fake.socket, None, &peers(), &|_| None).unwrap_err();
        assert!(matches!(err, RunFailure::NoRunner), "{err:?}");
    }

    #[test]
    fn a_named_peer_via_on_resolves_the_same_way() {
        let fake = fake_keeperd();
        let (endpoint, _) = resolve_runner_with(&fake.socket, Some("sillyguy76"), &[], &|_| {
            Some(RUNNER_ENDPOINT.to_string())
        })
        .unwrap();
        assert_eq!(endpoint, RUNNER_ENDPOINT);
    }

    #[test]
    fn on_host_port_still_dials_directly_without_browsing() {
        let fake = fake_keeperd();
        let (endpoint, identity) =
            resolve_runner_with(&fake.socket, Some("203.0.113.5:9999"), &peers(), &|_| {
                panic!("a literal --on host:port must not browse")
            })
            .unwrap();
        assert_eq!(endpoint, "203.0.113.5:9999");
        assert_eq!(hex::encode(identity), fake.fingerprint);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hostport_detection() {
        assert!(looks_like_hostport("127.0.0.1:8080"));
        assert!(looks_like_hostport("[::1]:8080"));
        assert!(looks_like_hostport("runner.lan:9999"));
        assert!(!looks_like_hostport("no-port"));
        assert!(!looks_like_hostport("http://x/y:80"));
        assert!(!looks_like_hostport("host:notaport"));
    }

    #[test]
    fn fixed_bytes_round_trip() {
        let hex_s = "00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff";
        let bytes: [u8; 32] = fixed_bytes(hex_s, "test").unwrap();
        assert_eq!(hex::encode(bytes), hex_s);
        assert!(fixed_bytes::<32>("short", "test").is_err());
        assert!(fixed_bytes::<32>("zz", "test").is_err());
    }

    #[test]
    fn exit_and_attestation_of_reject_are_none() {
        use softfig_net::proto::JobResult;
        let rejected = JobOutcome::Rejected(softfig_net::JobRejectReason::Disabled);
        assert_eq!(exit_code(&rejected), None);
        assert_eq!(attestation_hash(&rejected), None);

        let empty = JobOutcome::Accepted(JobResult::default());
        assert_eq!(exit_code(&empty), Some(0));
        assert_eq!(attestation_hash(&empty), None);
    }

    /// M2: the requester records the canonical `JobAttestation::hash()` — the
    /// digest the runner journals — not a BLAKE3 of the transport bytes, and
    /// keeps the signed attestation for `show --attestation`.
    #[test]
    fn the_recorded_attestation_hash_is_the_canonical_one() {
        use softfig_net::job_attest::{
            ExitInfo, JobAttestation, SignedAttestation, SourceRef, ToolchainInfo,
        };
        use softfig_net::proto::JobResult;
        let attestation = JobAttestation {
            job_id: "ab".repeat(16),
            requester_device: "cd".repeat(32),
            runner_device: "ef".repeat(32),
            runner_cert_serial: "11".repeat(16),
            source: SourceRef {
                format: "git-sha1".into(),
                root: "aa".repeat(20),
                commit: "bb".repeat(20),
            },
            repo_key: "cc".repeat(32),
            profile: "gate".into(),
            cmd: vec!["true".into()],
            env: vec![],
            network: "none".into(),
            cache: "shared".into(),
            toolchain: ToolchainInfo::default(),
            sandbox_policy: None,
            exit: ExitInfo::code(0),
            started_at: 1,
            finished_at: 2,
            artifacts: vec![],
            log_blake3: "ff".repeat(32),
        };
        let bytes = SignedAttestation {
            attestation: attestation.clone(),
            signature: "00".repeat(64),
        }
        .to_bytes()
        .unwrap();
        let outcome = JobOutcome::Accepted(JobResult {
            job_id: vec![0xab; 16],
            exit_code: 0,
            attestation: bytes.clone(),
        });

        let canonical = hex::encode(attestation.hash().unwrap());
        assert_eq!(
            attestation_hash(&outcome).as_deref(),
            Some(canonical.as_str())
        );
        assert_ne!(canonical, hex::encode(blake3::hash(&bytes).as_bytes()));
        assert_eq!(
            attestation_text(&outcome).map(String::into_bytes),
            Some(bytes)
        );
    }

    #[test]
    fn log_tail_sorts_by_seq_and_bounds() {
        let mk = |seq: u64, bytes: &[u8]| JobLog {
            job_id: Vec::new(),
            seq,
            stream: 0,
            bytes: bytes.to_vec(),
        };
        let logs = vec![mk(1, b"one\n"), mk(0, b"zero\n"), mk(2, b"two\n")];
        assert_eq!(log_tail(&logs, 2, 1024), "one\ntwo");
        assert_eq!(log_tail(&logs, 10, 1024), "zero\none\ntwo");
    }

    /// M8: the tail is byte-bounded too — a single enormous line is truncated,
    /// never shipped whole (review 041 M8: the run tail was line- but not
    /// byte-bounded).
    #[test]
    fn log_tail_is_byte_bounded_across_one_huge_line() {
        let mk = |seq: u64, bytes: &[u8]| JobLog {
            job_id: Vec::new(),
            seq,
            stream: 0,
            bytes: bytes.to_vec(),
        };
        let big = vec![b'a'; 4096];
        let logs = vec![mk(0, &big)];
        let tail = log_tail(&logs, 10, 128);
        assert_eq!(tail.len(), 128);
        assert!(tail.bytes().all(|b| b == b'a'));
    }
}
