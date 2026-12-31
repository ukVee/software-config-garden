//! `softfig run …` — the requester surface of the remote runner (spec §9).
//!
//! Explicit, not transparent (decided): the caller names `softfig run`, so
//! every gate line says where the job ran. Exit codes follow §9 exactly — the
//! job's own code on success, **254** for runner-side failures (with the
//! reason printed), and local fallback only on the §9 triggers.
//!
//! The run/attach/cancel orchestration (snapshot → sign → connect → run) lives
//! in [`softfig_run`] and is shared with `softfig-mcp`'s `run_job`/`job_log`/
//! `job_cancel` verbs; this module is the CLI's thin dispatch + exit-code +
//! fallback layer. A runner named by peer is found by an mDNS
//! `_softfig-runner._tcp` browse, falling back to the last endpoint seen;
//! `--on host:port` dials one directly.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Result, anyhow};
use clap::{Args, Subcommand, ValueEnum};
use softfig_ipc::{
    runtime_socket_path,
    verbs::{RunnerJobLsReply, RunnerJobShowReply, op},
};
use softfig_net::proto::JobLog;
use softfig_net::{
    CancelOutcome, Fallback, FallbackAction, ResolvedRun, RunFailure, UseConfig, fallback_action,
    is_fallback_trigger, outcome_exit_code, strip_control_sequences,
};
use softfig_run::{
    AttemptFailure, CompletedRun, attach_job, cancel_job, load_config, log_bytes, read_job_log,
    record_local, run_remote_job, start_detached_job,
};

/// The per-call `--fallback` override (mirrors `[use] fallback`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
enum FallbackArg {
    Local,
    Wait,
    Fail,
}

impl From<FallbackArg> for Fallback {
    fn from(f: FallbackArg) -> Self {
        match f {
            FallbackArg::Local => Fallback::Local,
            FallbackArg::Wait => Fallback::Wait,
            FallbackArg::Fail => Fallback::Fail,
        }
    }
}

#[derive(Subcommand, Debug)]
pub enum RunCmd {
    /// Run a job on a runner, falling back locally per spec §9.
    Run(RunArgs),
    /// List recent jobs.
    Ls,
    /// Show one job's result.
    Show(JobArgs),
    /// Print a job's log.
    Logs(LogsArgs),
    /// Re-attach to a detached job.
    Attach(JobArgs),
    /// Cancel a running job.
    Cancel(JobArgs),
    /// Fetch a job's artifact (parked on report #057).
    Fetch(FetchArgs),
}

#[derive(Args, Debug)]
pub struct RunArgs {
    /// Run on this runner: `host:port` (direct) or a peer name/fingerprint.
    #[arg(long)]
    on: Option<String>,
    /// Use this named profile from the matched `[[project]]`.
    #[arg(long)]
    profile: Option<String>,
    /// Override `[use] fallback` for this call.
    #[arg(long, value_enum)]
    fallback: Option<FallbackArg>,
    /// Detach and resume later.
    #[arg(long)]
    detach: bool,
    /// Artifact glob to fetch after the job (parked on report #057).
    #[arg(long)]
    fetch: Vec<String>,
    /// The ad-hoc command to run (`softfig run -- <cmd…>`).
    #[arg(last = true)]
    cmd: Vec<String>,
    /// The keeperd socket path.
    #[arg(long)]
    daemon_socket: Option<PathBuf>,
}

#[derive(Args, Debug)]
pub struct JobArgs {
    /// The job id to inspect.
    job: String,
    /// Show the signed attestation (with `show`).
    #[arg(long)]
    attestation: bool,
}

#[derive(Args, Debug)]
pub struct LogsArgs {
    /// The job id whose log to print.
    job: String,
    /// Follow the log live.
    #[arg(short = 'f', long)]
    follow: bool,
}

#[derive(Args, Debug)]
pub struct FetchArgs {
    /// The job id whose artifact to fetch.
    job: String,
    /// The artifact path within the job.
    path: String,
    /// Write the artifact here instead of next to cwd.
    #[arg(short = 'o', long)]
    output: Option<PathBuf>,
}

pub fn run(cmd: RunCmd) -> Result<()> {
    match cmd {
        RunCmd::Run(args) => or_requester_failure(run_job(args)),
        RunCmd::Ls => job_ls(),
        RunCmd::Show(args) => job_show(&args),
        RunCmd::Logs(args) => job_log(&args),
        RunCmd::Attach(args) => or_requester_failure(job_attach(&args)),
        RunCmd::Cancel(args) => job_cancel(&args),
        RunCmd::Fetch(_) => Err(anyhow!(
            "artifact fetch is parked on report #057 (the artifact glob base)"
        )),
    }
}

/// `run` and `attach` exit with the job's own code, so a requester-side error
/// (config, snapshot, signing, the daemon down) must not exit 1 — the job's
/// commonest failure code. Print it and exit [`REQUESTER_FAILURE_EXIT`].
fn or_requester_failure(result: Result<()>) -> Result<()> {
    if let Err(e) = result {
        eprintln!("error: {e:#}");
        std::process::exit(softfig_net::REQUESTER_FAILURE_EXIT);
    }
    Ok(())
}

fn daemon_socket(explicit: &Option<PathBuf>) -> Result<PathBuf> {
    match explicit.clone() {
        Some(p) => Ok(p),
        None => runtime_socket_path().map_err(|e| anyhow!("{e}")),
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
    let resp = softfig_ipc::call(&mut stream, &softfig_ipc::Request::new(op, args))?;
    match resp.into_result() {
        Ok(v) => Ok(v),
        Err((kind, message)) => {
            Err(anyhow!("{message}").context(format!("daemon error ({kind:?})")))
        }
    }
}

fn run_job(args: RunArgs) -> Result<()> {
    if !args.fetch.is_empty() {
        return Err(anyhow!(
            "--fetch is parked on report #057 (the artifact glob base)"
        ));
    }
    let socket = daemon_socket(&args.daemon_socket)?;
    let config = load_config(&socket)?;

    let cwd = std::env::current_dir().map_err(|e| anyhow!("cwd: {e}"))?;
    let ad_hoc = if args.cmd.is_empty() {
        None
    } else {
        Some(args.cmd.clone())
    };
    let resolved = config.resolve(&cwd, args.profile.as_deref(), ad_hoc)?;

    // Detached (spec §6): start on the runner, record a `running` row, print the
    // job id, and exit 0 — no local fallback (a detached job is remote by
    // definition, so a runner-side failure exits 254).
    if args.detach {
        match start_detached_job(
            &socket,
            &cwd,
            &resolved,
            &config.use_.peers,
            args.on.as_deref(),
        ) {
            Ok(job_id) => {
                println!("{job_id}");
                return Ok(());
            }
            Err(AttemptFailure::Fatal(e)) => return Err(e),
            Err(AttemptFailure::Runner(f)) => {
                eprintln!("runner: {}", f.reason());
                std::process::exit(softfig_net::RUNNER_FAILURE_EXIT);
            }
        }
    }

    let cli_fallback = args.fallback.map(Fallback::from);

    // Synchronous run (spec §9): surface the job id up front and stream each
    // log frame live (review 041 M10); Ctrl-C cancels the running job and exits
    // 130. The `running` row is recorded in `run_remote_job` before the dial.
    let job_id_slot: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
    install_cancel_on_ctrl_c(&socket, Arc::clone(&job_id_slot));

    match attempt(
        &socket,
        &cwd,
        &resolved,
        &config.use_.peers,
        args.on.as_deref(),
        &job_id_slot,
        |job_id| println!("job {job_id}"),
    ) {
        Ok(completed) => exit_with(&completed),
        Err(AttemptFailure::Fatal(e)) => Err(e),
        Err(AttemptFailure::Runner(failure)) => {
            match fallback_action(config.use_.fallback, cli_fallback, &failure) {
                Some(FallbackAction::RunLocal) => run_local(&socket, &resolved, &failure),
                Some(FallbackAction::Wait) => wait_and_retry(
                    &socket,
                    &cwd,
                    &resolved,
                    &config.use_,
                    args.on.as_deref(),
                    &failure,
                    &job_id_slot,
                ),
                Some(FallbackAction::Fail) => {
                    eprintln!("runner: {}", failure.reason());
                    std::process::exit(softfig_net::RUNNER_FAILURE_EXIT);
                }
                None => {
                    eprintln!("runner: {}", failure.reason());
                    std::process::exit(softfig_net::RUNNER_FAILURE_EXIT);
                }
            }
        }
    }
}

/// One synchronous attempt: stream the job's log as it arrives and keep
/// `job_id_slot` bound to the job that is actually in flight, so Ctrl-C cancels
/// this attempt and not an earlier one.
fn attempt(
    socket: &Path,
    cwd: &Path,
    resolved: &ResolvedRun,
    peers: &[String],
    on: Option<&str>,
    job_id_slot: &Mutex<Option<String>>,
    announce: impl FnOnce(&str),
) -> Result<CompletedRun, AttemptFailure> {
    let result = run_remote_job(
        socket,
        cwd,
        resolved,
        peers,
        on,
        |log: &JobLog| {
            use std::io::Write as _;
            let mut out = std::io::stdout().lock();
            let _ = out.write_all(&strip_control_sequences(&log.bytes));
            let _ = out.flush();
        },
        |job_id| {
            *job_id_slot.lock().unwrap() = Some(job_id.to_string());
            announce(job_id);
        },
    );
    // A job that never started is no longer anything Ctrl-C could cancel.
    if let Err(AttemptFailure::Runner(f)) = &result
        && !f.job_may_have_run()
    {
        *job_id_slot.lock().unwrap() = None;
    }
    result
}

/// Report a finished remote job and exit with its code. Never returns.
fn exit_with(completed: &CompletedRun) -> ! {
    let code = outcome_exit_code(&completed.outcome);
    eprintln!("job {} ran remotely (exit {code})", completed.job_id);
    std::process::exit(code);
}

/// Install the synchronous run's Ctrl-C handler (review 041 M10): on SIGINT,
/// cancel the running job (by the id `run_remote_job` published via its start
/// callback) and exit 130 — the code a shell reports for an interrupted
/// foreground job. A Ctrl-C before the id is known just exits 130.
fn install_cancel_on_ctrl_c(socket: &Path, job_id_slot: Arc<Mutex<Option<String>>>) {
    use signal_hook::consts::SIGINT;
    use signal_hook::iterator::Signals;

    let socket = socket.to_path_buf();
    let installed = Signals::new([SIGINT]).map(|mut signals| {
        std::thread::spawn(move || {
            for sig in signals.forever() {
                if sig == SIGINT {
                    if let Some(id) = job_id_slot.lock().ok().and_then(|g| (*g).clone()) {
                        match cancel_job(&socket, &id) {
                            Ok(CancelOutcome::Cancelled) => eprintln!("cancelled {id}"),
                            Ok(CancelOutcome::Finished { exit_code }) => {
                                eprintln!("job {id} already finished (exit {exit_code})");
                            }
                            Ok(_) | Err(_) => eprintln!("job {id} not cancelled"),
                        }
                    }
                    std::process::exit(130);
                }
            }
        });
    });
    if let Err(e) = installed {
        eprintln!("warning: could not install the Ctrl-C cancel handler: {e}");
    }
}

/// `softfig run ls` — list the bounded job table (newest first).
fn job_ls() -> Result<()> {
    let socket = daemon_socket(&None)?;
    let reply: RunnerJobLsReply = serde_json::from_value(daemon_call(
        &socket,
        op::RUNNER_JOB_LS,
        serde_json::json!({}),
    )?)?;
    if reply.jobs.is_empty() {
        println!("(no jobs recorded)");
        return Ok(());
    }
    for j in &reply.jobs {
        let id = &j.job_id[..j.job_id.len().min(12)];
        let exit = j
            .exit
            .map(|e| e.to_string())
            .unwrap_or_else(|| "-".to_string());
        println!(
            "{id}  {:<7}  {:<8}  exit {exit:>3}  {}",
            j.where_,
            j.state,
            j.cmd.join(" ")
        );
    }
    Ok(())
}

/// `softfig run show <job>` — the full row for one job.
fn job_show(args: &JobArgs) -> Result<()> {
    let socket = daemon_socket(&None)?;
    let reply: RunnerJobShowReply = serde_json::from_value(daemon_call(
        &socket,
        op::RUNNER_JOB_SHOW,
        serde_json::json!({ "job_id": args.job }),
    )?)?;
    println!("job:         {}", reply.job_id);
    println!("requester:   {}", reply.requester_device);
    println!("repo_key:    {}", reply.repo_key);
    println!("source_id:   {}", reply.source_id);
    println!("snapshot:    {}", reply.snapshot_commit);
    println!("profile:     {}", reply.profile);
    println!("cmd:         {}", reply.cmd.join(" "));
    println!("env:         {}", reply.env_names.join(", "));
    println!("toolchain:   {}", reply.toolchain);
    println!("cache:       {}", reply.cache);
    println!("where:       {}", reply.where_);
    println!("state:       {}", reply.state);
    println!("started_at:  {}", reply.started_at);
    if let Some(t) = reply.finished_at {
        println!("finished_at: {t}");
    }
    if let Some(e) = reply.exit {
        println!("exit:        {e}");
    }
    match reply.attestation_hash {
        Some(h) if args.attestation => {
            println!("attestation: {h} (canonical hash of the signed attestation)");
            if let Some(a) = &reply.attestation {
                println!("{a}");
            }
        }
        Some(_) => {} // shown only with --attestation
        None if args.attestation => println!("attestation: (none — local run)"),
        None => {}
    }
    println!("log:         {} bytes", reply.log_bytes);
    Ok(())
}

/// `softfig run logs <job>` — the job's log ring, control sequences stripped
/// (spec §6 Logs). Always sanitizes: logs are untrusted bytes.
fn job_log(args: &LogsArgs) -> Result<()> {
    let socket = daemon_socket(&None)?;
    let bytes = read_job_log(&socket, &args.job)?;
    let mut stdout = std::io::stdout().lock();
    use std::io::Write as _;
    stdout.write_all(&bytes)?;
    if args.follow {
        eprintln!("note: `-f` (live follow) is parsed but not wired yet — printing the log once");
    }
    Ok(())
}

/// `softfig run attach <job>` (spec §6): resume a detached job — replay the
/// retained log tail, record the terminal row, and exit with the job's code.
fn job_attach(args: &JobArgs) -> Result<()> {
    use std::io::Write as _;

    let socket = daemon_socket(&None)?;
    match attach_job(&socket, &args.job) {
        Ok(completed) => {
            let mut stdout = std::io::stdout().lock();
            stdout.write_all(&log_bytes(&completed.logs))?;
            stdout.flush()?;
            let code = outcome_exit_code(&completed.outcome);
            eprintln!("job {} exit {code}", completed.job_id);
            std::process::exit(code);
        }
        // The runner side failed (a lost connection to a job that may still be
        // running, a reject): 254 with the reason, which names the job id.
        Err(AttemptFailure::Runner(f)) => {
            eprintln!("attach: {}", f.reason());
            std::process::exit(softfig_net::RUNNER_FAILURE_EXIT);
        }
        Err(AttemptFailure::Fatal(e)) => Err(e),
    }
}

/// `softfig run cancel <job>` (spec §6): re-dial and send `JobCancel`; the
/// runner marks the job cancelled and stops its unit. Records a `cancelled` row.
fn job_cancel(args: &JobArgs) -> Result<()> {
    let socket = daemon_socket(&None)?;
    match cancel_job(&socket, &args.job) {
        Ok(CancelOutcome::Cancelled) => {
            println!("cancelled {}", args.job);
            Ok(())
        }
        Ok(CancelOutcome::Finished { exit_code }) => {
            println!(
                "job {} had already finished (exit {exit_code}); nothing to cancel",
                args.job
            );
            Ok(())
        }
        Ok(CancelOutcome::Lost) => {
            eprintln!(
                "job {} is no longer held by the runner (expired past the TTL)",
                args.job
            );
            std::process::exit(softfig_net::RUNNER_FAILURE_EXIT);
        }
        Ok(CancelOutcome::Rejected(reason)) => {
            eprintln!("runner: {}", reason.as_str());
            std::process::exit(softfig_net::RUNNER_FAILURE_EXIT);
        }
        Err(e) => Err(e),
    }
}

/// Retry the remote path until `wait_timeout` elapses (`fallback = wait`, spec
/// §9). A non-trigger failure is permanent and stops the retry immediately.
/// Never returns.
fn wait_and_retry(
    socket: &Path,
    cwd: &Path,
    resolved: &ResolvedRun,
    use_: &UseConfig,
    on: Option<&str>,
    first: &RunFailure,
    job_id_slot: &Mutex<Option<String>>,
) -> ! {
    eprintln!("runner: {}", first.reason());
    let wait_secs = softfig_net::parse_runner_duration(&use_.wait_timeout).unwrap_or(1200);
    let deadline = Instant::now() + Duration::from_secs(wait_secs);
    let mut last = first.clone();
    loop {
        if Instant::now() >= deadline {
            eprintln!(
                "runner: gave up after wait_timeout (last: {})",
                last.reason()
            );
            std::process::exit(softfig_net::RUNNER_FAILURE_EXIT);
        }
        std::thread::sleep(Duration::from_secs(2));
        // No `job <id>` line per retry: it would print every two seconds.
        match attempt(socket, cwd, resolved, &use_.peers, on, job_id_slot, |_| {}) {
            Ok(completed) => exit_with(&completed),
            Err(AttemptFailure::Fatal(e)) => {
                eprintln!("runner: {e:#}");
                std::process::exit(softfig_net::RUNNER_FAILURE_EXIT);
            }
            Err(AttemptFailure::Runner(f)) => {
                last = f.clone();
                if !is_fallback_trigger(&f) {
                    eprintln!("runner: {}", f.reason());
                    std::process::exit(softfig_net::RUNNER_FAILURE_EXIT);
                }
            }
        }
    }
}

/// Run the resolved command locally in the repo (spec §9 local fallback): not
/// sandboxed (same as running locally today), at the repo root (review 041 m10),
/// propagating the command's own exit code and recording a `where: local` row.
/// Never returns.
fn run_local(socket: &Path, resolved: &ResolvedRun, reason: &RunFailure) -> ! {
    eprintln!("ran LOCALLY: {}", reason.reason());
    let (program, rest) = resolved
        .cmd
        .split_first()
        .expect("resolved cmd is non-empty");
    let started_at = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let status = Command::new(program)
        .args(rest)
        .envs(&resolved.env)
        .current_dir(&resolved.repo)
        .status()
        .unwrap_or_else(|e| {
            eprintln!("failed to run {program:?}: {e}");
            std::process::exit(softfig_net::RUNNER_FAILURE_EXIT);
        });
    // A signal-killed command exits 128+signal, the same as a remote one.
    use std::os::unix::process::ExitStatusExt as _;
    let code = status
        .code()
        .or_else(|| status.signal().map(softfig_net::signal_exit_code))
        .unwrap_or(1);
    record_local(socket, resolved, started_at, code);
    std::process::exit(code);
}
