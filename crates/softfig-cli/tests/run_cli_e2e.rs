//! slice 007 chunk 5 — the binary-spawn CLI end-to-end test (spec remote-runner
//! §9): the built `softfig` executable spawned over argv against a real keeperd
//! on a temp garden + a real runnerd `WireServer` on loopback + a seeded ring,
//! asserting the full §9 fallback/exit-code coverage — the job's own exit code
//! passed through (including a non-zero "ran and failed" code), 254 + reason on
//! a runner-side failure, and the fallback triggers (no-runner, a `disabled`
//! reject) with `--fallback fail` vs the decided `local` fallback.
//!
//! The fallback *trigger set* itself (no-runner, invalid/revoked cert, and the
//! `disabled`/`draining`/`on-battery`/`busy-timeout` rejects) is already
//! unit-tested in `softfig-net::run_plan` (`triggers_match_spec_9_exactly`) and
//! its wire-level mapping in `softfig-runnerd/tests/wire_loopback.rs`; this
//! suite covers the **process seam** on top — real arg parsing, real keeperd
//! IPC (config load + `runner_local_device` + `runner_sign_offer` + `pair_list`),
//! a real git snapshot → bundle → ingest → materialize → sandboxed run, a real
//! Noise handshake + cert verification against the seeded ring identity, and the
//! real exit code flowing back out of the process.

#![allow(dead_code)]

#[path = "../../../test-support/sandbox_skip.rs"]
mod sandbox_skip;
use sandbox_skip::loud_skip;

use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::Arc;
use std::time::Duration;

use ed25519_dalek::{Signer, SigningKey};
use serde_json::json;
use softfig_ipc::{
    Request, Response, connect,
    verbs::{ReplaceFileArgs, RunnerJobLsReply, RunnerLocalDeviceReply, op},
};
use softfig_keeperd::{Daemon, KeeperConfig};
use softfig_net::{Ring, RingEntry, static_attestation_message};
use softfig_runnerd::{
    SandboxBinaries,
    cert::StoredCert,
    config::{AcceptConfig, AcceptedPeer, ServeConfig},
    keys::RunnerKeys,
    state::StateRoot,
    wire::WireServer,
};
use softfig_vault::{Vault, params::VaultParams};
use softfig_vcs::Repo;

const PASS: &str = "pw-test-12345";

/// The runner's delegated-certificate signer (its device identity) — a fixed
/// seed, so the forged ring entry and the certificate always agree.
fn runner_signer() -> SigningKey {
    SigningKey::from_bytes(&[0x42; 32])
}

/// Minimum-cost Argon2 so the fixture boots fast (the keeperd suite's
/// convention).
fn fast_params() -> VaultParams {
    let mut p = VaultParams::default();
    p.argon2.m_cost = 8;
    p.argon2.t_cost = 1;
    p.argon2.p_cost = 1;
    p
}

/// One keeperd request over a fresh connection; panics on any keeperd error.
fn rpc(socket: &Path, op: &str, args: serde_json::Value) -> serde_json::Value {
    let mut stream = connect(socket).expect("connect keeperd");
    let req = Request::new(op, args);
    match softfig_ipc::call(&mut stream, &req).expect("keeperd call") {
        Response::Ok { data, .. } => data,
        Response::Err { kind, error, .. } => panic!("keeperd {op}: {kind:?}: {error}"),
    }
}

/// The sandbox helper binaries, `<target>/<profile>/<name>`, found from the
/// built binary cargo names (the test executable's own path depends on cargo's
/// build-dir layout).
fn sandbox_bins() -> SandboxBinaries {
    let profile_dir = std::path::Path::new(env!("CARGO_BIN_EXE_softfig"))
        .parent()
        .unwrap();
    SandboxBinaries::new(
        profile_dir.join("softfig-sandbox-init"),
        profile_dir.join("softfig-sandbox-forward"),
        profile_dir.join("softfig-sandbox-collect"),
        profile_dir.join("softfig-runnerd"),
    )
}

/// `true` when the sandbox helper binaries (built under `cargo test
/// --workspace`, not by a bare `-p softfig-cli`) are absent, after a loud skip.
fn sandbox_bins_missing() -> bool {
    let profile_dir = std::path::Path::new(env!("CARGO_BIN_EXE_softfig"))
        .parent()
        .unwrap();
    !profile_dir.join("softfig-sandbox-init").exists()
}

/// `true` when the execution e2e test cannot run a real sandboxed command
/// (no bwrap, or the sandbox helper bins are absent) AND the caller opted out via
/// `SOFTFIG_SANDBOX_SKIP=1`; without the opt-out an unmet precondition fails loud.
fn execution_skip() -> bool {
    if !Command::new("bwrap")
        .arg("--version")
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
    {
        return loud_skip("bwrap unavailable; cannot run the execution e2e test");
    }
    if sandbox_bins_missing() {
        return loud_skip(
            "sandbox helper binaries absent (build --workspace); cannot run the execution e2e test",
        );
    }
    false
}

struct Fixture {
    _tmp: tempfile::TempDir,
    _handle: softfig_keeperd::DaemonHandle,
    /// The per-process runtime dir (`XDG_RUNTIME_DIR` for spawned binaries) —
    /// keeperd's socket lives here as `softfig-keeperd.sock`, matching
    /// `softfig_ipc::runtime_socket_path()`.
    xdg: PathBuf,
    runner: Arc<WireServer>,
    addr: String,
    repo: PathBuf,
}

/// Boot keeperd (unlocked) on a temp garden + socket, seed the ring with a
/// forged runner peer (the runner cert's signer), stand up a runnerd WireServer
/// on loopback, and create a git repo to run jobs from.
fn boot(serve_enabled: bool, grant: bool) -> Fixture {
    let tmp = tempfile::tempdir().unwrap();
    let xdg = tmp.path().to_path_buf();
    let garden = xdg.join("garden");
    let socket = xdg.join("softfig-keeperd.sock");
    std::fs::create_dir_all(&garden).unwrap();

    let (_v, session, _r) =
        Vault::init_with_params(&garden, PASS.as_bytes(), fast_params()).unwrap();
    Repo::init(&garden, &session).unwrap();
    drop(session);

    let config = KeeperConfig::new(&garden)
        .with_socket(&socket)
        .without_watcher()
        .without_net()
        .without_fuse();
    let handle = Daemon::new(config).start().expect("keeperd boots");
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while !socket.exists() {
        assert!(
            std::time::Instant::now() < deadline,
            "socket never appeared"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    rpc(&socket, op::UNLOCK, json!({ "passphrase": PASS }));

    // The requester config: the job dir as a [[project]], one runner peer, and
    // the decided `local` fallback (individual tests override per-call).
    let repo = xdg.join("repo");
    std::fs::create_dir_all(&repo).unwrap();
    let cfg = format!(
        "version = 1\n\n[use]\npeers = [\"testrunner\"]\nfallback = \"local\"\nconnect_timeout = \"3s\"\n\n[[project]]\nname = \"e2e\"\nrepo = \"{}\"\ntoolchain = \"rust\"\nfetch = \"none\"\n",
        xdg.display()
    );
    rpc(
        &socket,
        op::REPLACE_FILE,
        serde_json::to_value(ReplaceFileArgs {
            path: "config/runner.toml".into(),
            content: cfg,
            expected_version: None,
        })
        .unwrap(),
    );

    // The requester identity (keeperd's) — read back to grant into accept.toml.
    let ld: RunnerLocalDeviceReply =
        serde_json::from_value(rpc(&socket, op::RUNNER_LOCAL_DEVICE, json!({}))).unwrap();
    let device_id: [u8; 32] = hex::decode(&ld.device_id).unwrap().try_into().unwrap();
    let transport_secret: [u8; 32] = hex::decode(&ld.transport_secret)
        .unwrap()
        .try_into()
        .unwrap();
    let transport_pubkey =
        x25519_dalek::x25519(transport_secret, x25519_dalek::X25519_BASEPOINT_BYTES);

    // Seed the ring: a peer whose device_id is the runner cert's signer, with a
    // valid self-attestation (Ring::load re-verifies). `--on host:port` resolves
    // the runner's identity from the first `[use] peers` entry via `pair_list`.
    let signer = runner_signer();
    let ring_transport = [0xAB; 32];
    let mut ring = Ring::default();
    ring.upsert(RingEntry {
        device_id: signer.verifying_key().to_bytes(),
        name: "testrunner".into(),
        transport_pubkey: ring_transport,
        endpoints: vec![],
        attestation: signer
            .sign(&static_attestation_message(&ring_transport))
            .to_bytes(),
        paired_at: 1,
    });
    ring.save(&softfig_net::ring_path(&garden))
        .expect("seed ring");

    // The runner: state root + keys + a signed cert + serve/accept configs.
    let state_dir = xdg.join("runner-state");
    let root = StateRoot::new(&state_dir);
    root.ensure_dirs().unwrap();
    let keys = RunnerKeys::generate();
    keys.persist(&root.keys_dir()).unwrap();

    // The cert must be valid at the real clock (m6 refuses a far-future
    // `issued_at`), so issue it relative to now rather than a fixed epoch.
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let cert = softfig_net::RunnerCert {
        device_id: signer.verifying_key().to_bytes(),
        runner_transport_pubkey: keys.transport_pubkey(),
        runner_attest_pubkey: keys.attest_pubkey(),
        serial: [0xAA; softfig_net::RUNNER_SERIAL_LEN],
        issued_at: now - 100,
        expires_at: now - 100 + softfig_net::RUNNER_MAX_LIFETIME_SECS,
    };
    let cert_sig = signer.sign(&cert.signing_message()).to_bytes();
    StoredCert {
        device_id: hex::encode(cert.device_id),
        runner_transport_pubkey: hex::encode(cert.runner_transport_pubkey),
        runner_attest_pubkey: hex::encode(cert.runner_attest_pubkey),
        serial: hex::encode(cert.serial),
        issued_at: cert.issued_at,
        expires_at: cert.expires_at,
        signature: hex::encode(cert_sig),
    }
    .save(&root.cert_toml())
    .unwrap();

    let serve = ServeConfig {
        enabled: serve_enabled,
        toolchains: vec!["rust".into()],
        egress: vec![
            "index.crates.io".into(),
            "static.crates.io".into(),
            "crates.io".into(),
        ],
        ..ServeConfig::default()
    };
    serve.save(&root.serve_toml()).unwrap();

    if grant {
        let mut accept = AcceptConfig::load(&root.accept_toml()).unwrap();
        accept.grant(AcceptedPeer {
            device_id: hex::encode(device_id),
            transport_pubkey: hex::encode(transport_pubkey),
            name: "requester".into(),
        });
        accept.save(&root.accept_toml()).unwrap();
    }

    // The rustup home must exist for bwrap's read-only `/opt/toolchain` bind.
    std::fs::create_dir_all(root.rustup_home()).unwrap();

    let server = Arc::new(
        WireServer::bind_with_bins(root, "127.0.0.1:0", sandbox_bins()).expect("runner binds"),
    );
    let addr = server.local_addr().unwrap().to_string();

    // A git repo to run jobs from (the CLI snapshots its cwd).
    let g = |args: &[&str]| {
        let ok = Command::new("git")
            .arg("-C")
            .arg(&repo)
            .args(args)
            .status()
            .expect("run git");
        assert!(ok.success(), "git {args:?} failed");
    };
    g(&["init", "-q"]);
    g(&["config", "user.email", "t@t"]);
    g(&["config", "user.name", "t"]);
    g(&["config", "commit.gpgsign", "false"]);
    std::fs::write(repo.join("f.txt"), "hello\n").unwrap();
    g(&["add", "-A"]);
    g(&["commit", "-q", "-m", "c1"]);

    Fixture {
        _tmp: tmp,
        _handle: handle,
        xdg,
        runner: server,
        addr,
        repo,
    }
}

/// Spawn a thread that accepts one runner connection and serves it.
fn serve_one(fx: &Fixture) {
    let s = Arc::clone(&fx.runner);
    std::thread::spawn(move || {
        let stream = softfig_net::testing::accept_within(s.listener(), "runner");
        let _ = s.serve_connection(stream);
    });
}

/// One `softfig run run --on <on> [extra…]` invocation, with `XDG_RUNTIME_DIR`
/// pointed at the fixture so the CLI resolves the keeperd socket. (`run` is a
/// subcommand group: the outer `run` is `Cmd::Run`, the inner `run` is
/// `RunCmd::Run(RunArgs)` — see the slice doc's note on the spec §9 wording.)
fn run_on(fx: &Fixture, on: &str, extra: &[&str]) -> Output {
    let mut argv: Vec<String> = vec!["run".into(), "run".into(), "--on".into(), on.to_string()];
    argv.extend(extra.iter().map(|s| s.to_string()));
    Command::new(env!("CARGO_BIN_EXE_softfig"))
        .args(&argv)
        .env("XDG_RUNTIME_DIR", &fx.xdg)
        .current_dir(&fx.repo)
        .output()
        .expect("softfig runs")
}

fn code(out: &Output) -> Option<i32> {
    out.status.code()
}

fn stdout(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

/// The happy path: a granted job's own exit code passes straight through the
/// process — including a non-zero "ran and failed" code, which is a real
/// result, never a fallback trigger (spec §9).
///
/// `--fallback fail` is deliberate (review 041 M14): with the fixture's default
/// `fallback = "local"`, a post-accept loss would silently re-run the command
/// locally and still exit 0/7, so the test would pass without ever reaching the
/// runner. With `fail`, any fallback trigger exits 254, so a passing assertion
/// proves the code really came from the runner's exit — and the extra `ran
/// LOCALLY` guard makes that explicit.
#[test]
fn run_returns_the_jobs_own_exit_code() {
    if execution_skip() {
        return;
    }
    let fx = boot(true, true);

    // exit 0 passes through.
    serve_one(&fx);
    let out = run_on(
        &fx,
        &fx.addr,
        &["--fallback", "fail", "--", "sh", "-c", "exit 0"],
    );
    assert_eq!(
        code(&out),
        Some(0),
        "stdout: {}\nstderr: {}",
        stdout(&out),
        stderr(&out)
    );
    assert!(
        !stderr(&out).contains("ran LOCALLY"),
        "exit 0 must come from the runner, not a local re-run: {}",
        stderr(&out)
    );

    // A non-zero "ran and failed" code passes through unchanged (NOT a fallback).
    serve_one(&fx);
    let out = run_on(
        &fx,
        &fx.addr,
        &["--fallback", "fail", "--", "sh", "-c", "exit 7"],
    );
    assert_eq!(
        code(&out),
        Some(7),
        "stdout: {}\nstderr: {}",
        stdout(&out),
        stderr(&out)
    );
    assert!(
        !stderr(&out).contains("ran LOCALLY"),
        "exit 7 must come from the runner, not a local re-run: {}",
        stderr(&out)
    );
}

/// A runner-side failure that is NOT a fallback trigger (an ungranted requester
/// → `not-granted`) exits 254 with the reason — no local fallback (spec §9).
#[test]
fn run_returns_254_and_reason_on_a_not_granted_reject() {
    let fx = boot(true, false); // enabled, but the requester is not granted

    serve_one(&fx);
    let out = run_on(&fx, &fx.addr, &["--", "sh", "-c", "exit 0"]);
    assert_eq!(
        code(&out),
        Some(254),
        "stdout: {}\nstderr: {}",
        stdout(&out),
        stderr(&out)
    );
    assert!(
        stderr(&out).contains("runner rejected: not-granted"),
        "stderr: {}",
        stderr(&out)
    );
}

/// A fallback-trigger reject (`disabled`) with `--fallback fail` exits 254 with
/// the reason, without running the command (spec §9).
#[test]
fn run_returns_254_on_a_disabled_reject_with_fallback_fail() {
    let fx = boot(false, false); // runner disabled

    serve_one(&fx);
    let out = run_on(
        &fx,
        &fx.addr,
        &["--fallback", "fail", "--", "sh", "-c", "exit 0"],
    );
    assert_eq!(
        code(&out),
        Some(254),
        "stdout: {}\nstderr: {}",
        stdout(&out),
        stderr(&out)
    );
    assert!(
        stderr(&out).contains("runner rejected: disabled"),
        "stderr: {}",
        stderr(&out)
    );
}

/// A `no-runner` fallback trigger with `--fallback fail` exits 254 (spec §9).
#[test]
fn run_returns_254_on_no_runner_with_fallback_fail() {
    let fx = boot(true, true);

    // A guaranteed-dead loopback port: bind, learn the addr, then drop.
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let dead = listener.local_addr().unwrap().to_string();
    drop(listener);

    let out = run_on(
        &fx,
        &dead,
        &["--fallback", "fail", "--", "sh", "-c", "exit 0"],
    );
    assert_eq!(
        code(&out),
        Some(254),
        "stdout: {}\nstderr: {}",
        stdout(&out),
        stderr(&out)
    );
    assert!(
        stderr(&out).contains("no runner reachable"),
        "stderr: {}",
        stderr(&out)
    );
}

/// D8: an attempt that never started on the runner leaves no `running` row
/// behind — neither on a dead endpoint nor on a reject.
#[test]
fn run_leaves_no_running_row_for_a_job_that_never_started() {
    let fx = boot(true, false); // enabled, but the requester is not granted

    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let dead = listener.local_addr().unwrap().to_string();
    drop(listener);
    let out = run_on(&fx, &dead, &["--fallback", "fail", "--", "true"]);
    assert_eq!(code(&out), Some(254), "stderr: {}", stderr(&out));
    assert!(
        jobs(&fx).jobs.is_empty(),
        "no-runner left {:?}",
        jobs(&fx).jobs
    );

    serve_one(&fx);
    let out = run_on(&fx, &fx.addr, &["--", "true"]);
    assert!(
        stderr(&out).contains("not-granted"),
        "stderr: {}",
        stderr(&out)
    );
    assert!(
        jobs(&fx).jobs.is_empty(),
        "a reject left {:?}",
        jobs(&fx).jobs
    );
}

/// D8: under `--fallback wait` the attempt that finally runs streams its log,
/// is the only row in the table, and is the job Ctrl-C cancels.
#[test]
fn run_wait_retry_streams_and_cancels_the_attempt_in_flight() {
    if execution_skip() {
        return;
    }
    let fx = boot(true, true);
    let child = spawn_run(
        &fx,
        &fx.addr,
        &[
            "--fallback",
            "wait",
            "--",
            "sh",
            "-c",
            "echo retry-marker; sleep 30",
        ],
    );

    // Hold the first dial open long enough to read its row, then drop it: the
    // attempt fails as no-runner and the CLI retries.
    let first = softfig_net::testing::accept_within(fx.runner.listener(), "first dial");
    let first_id = jobs(&fx).jobs[0].job_id.clone();
    drop(first);
    let runner = Arc::clone(&fx.runner);
    std::thread::spawn(move || {
        let _ = runner.run();
    });

    let deadline = std::time::Instant::now() + Duration::from_secs(20);
    let second_id = loop {
        if let Some(j) = jobs(&fx).jobs.iter().find(|j| j.job_id != first_id) {
            break j.job_id.clone();
        }
        assert!(
            std::time::Instant::now() < deadline,
            "no retry row appeared"
        );
        std::thread::sleep(Duration::from_millis(50));
    };
    // Give the job time to be accepted and print its marker.
    std::thread::sleep(Duration::from_secs(5));
    let ids: Vec<String> = jobs(&fx).jobs.into_iter().map(|j| j.job_id).collect();

    let pid = child.id().to_string();
    let killed = Command::new("kill")
        .args(["-INT", &pid])
        .status()
        .expect("kill");
    assert!(killed.success(), "kill -INT failed");
    let out = child.wait_with_output().expect("softfig exits");

    assert_eq!(
        ids,
        vec![second_id.clone()],
        "the failed first attempt must leave no row"
    );
    assert_eq!(code(&out), Some(130), "stderr: {}", stderr(&out));
    assert!(
        stderr(&out).contains(&format!("cancelled {second_id}")),
        "stderr: {}",
        stderr(&out)
    );
    assert!(
        stdout(&out).contains("retry-marker"),
        "stdout: {}",
        stdout(&out)
    );
}

/// M2: `attach` holds the attestation against the job row, so a result that
/// describes something else than what was started is refused.
#[test]
fn attach_refuses_a_result_that_is_not_the_recorded_job() {
    if execution_skip() {
        return;
    }
    let fx = boot(true, true);
    let runner = Arc::clone(&fx.runner);
    std::thread::spawn(move || {
        let _ = runner.run();
    });
    let out = run_on(&fx, &fx.addr, &["--detach", "--", "sh", "-c", "echo m2"]);
    assert_eq!(code(&out), Some(0), "stderr: {}", stderr(&out));
    let id = stdout(&out).trim().to_string();
    let socket = fx.xdg.join("softfig-keeperd.sock");
    let attach = || {
        Command::new(env!("CARGO_BIN_EXE_softfig"))
            .args(["run", "attach", &id])
            .env("XDG_RUNTIME_DIR", &fx.xdg)
            .output()
            .expect("softfig runs")
    };

    // The row as recorded, then the same row claiming another command (the
    // table upserts by id, so it is dropped and written again).
    let row = rpc(&socket, op::RUNNER_JOB_SHOW, json!({ "job_id": id }));
    let mut forged = row.clone();
    forged["cmd"] = json!(["sh", "-c", "exit 0"]);
    let record = |v: &serde_json::Value| {
        rpc(&socket, op::RUNNER_JOB_RECORD, v.clone());
    };
    record(&json!({ "job_id": id, "started_at": 0, "discard": true }));
    record(&forged);
    let out = attach();
    assert_eq!(code(&out), Some(254), "stderr: {}", stderr(&out));
    assert!(
        stderr(&out).contains("does not match the recorded job: cmd"),
        "stderr: {}",
        stderr(&out)
    );

    record(&json!({ "job_id": id, "started_at": 0, "discard": true }));
    record(&row);
    let out = attach();
    assert_eq!(code(&out), Some(0), "stderr: {}", stderr(&out));
    assert!(stdout(&out).contains("m2"), "stdout: {}", stdout(&out));
}

/// B2: a connection that breaks after the runner accepted the job exits 254
/// and, although the configured fallback is `local`, never runs it again here.
#[test]
fn run_returns_254_on_a_lost_job_and_does_not_rerun_it_locally() {
    use std::io::{BufRead as _, Read as _};
    use std::net::{Shutdown, TcpListener, TcpStream};

    if execution_skip() {
        return;
    }
    let fx = boot(true, true);
    serve_one(&fx);

    // A relay in front of the runner, so the test can cut the session.
    let relay = TcpListener::bind("127.0.0.1:0").unwrap();
    let via = relay.local_addr().unwrap().to_string();
    let runner_addr = fx.addr.clone();
    let (cut_tx, cut_rx) = std::sync::mpsc::channel::<()>();
    std::thread::spawn(move || {
        let client = softfig_net::testing::accept_within(&relay, "relay");
        let server = TcpStream::connect(runner_addr).unwrap();
        for (mut from, mut to) in [
            (client.try_clone().unwrap(), server.try_clone().unwrap()),
            (server.try_clone().unwrap(), client.try_clone().unwrap()),
        ] {
            std::thread::spawn(move || std::io::copy(&mut from, &mut to));
        }
        let _ = cut_rx.recv();
        let _ = client.shutdown(Shutdown::Both);
        let _ = server.shutdown(Shutdown::Both);
    });

    let mut child = spawn_run(&fx, &via, &["--", "sh", "-c", "echo lost-marker; sleep 5"]);
    let mut lines = std::io::BufReader::new(child.stdout.take().unwrap()).lines();
    assert!(
        lines.any(|l| l.unwrap().contains("lost-marker")),
        "the job never started"
    );
    cut_tx.send(()).unwrap();

    let mut err = String::new();
    child
        .stderr
        .take()
        .unwrap()
        .read_to_string(&mut err)
        .unwrap();
    assert_eq!(child.wait().unwrap().code(), Some(254), "stderr: {err}");
    assert!(
        !err.contains("ran LOCALLY"),
        "a lost job was run again: {err}"
    );
    assert!(jobs(&fx).jobs.iter().all(|j| j.where_ == "remote"));
    assert_eq!(
        jobs(&fx).jobs.len(),
        1,
        "the lost job keeps its row for attach"
    );
}

/// The decided `local` fallback (spec §9): a `no-runner` trigger runs the same
/// command locally in the repo, prints a loud `ran LOCALLY: <reason>` line, and
/// propagates the local command's own exit code.
#[test]
fn run_falls_back_locally_on_no_runner() {
    let fx = boot(true, true);

    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let dead = listener.local_addr().unwrap().to_string();
    drop(listener);

    let out = run_on(&fx, &dead, &["--", "sh", "-c", "exit 0"]);
    assert_eq!(
        code(&out),
        Some(0),
        "stdout: {}\nstderr: {}",
        stdout(&out),
        stderr(&out)
    );
    assert!(
        stderr(&out).contains("ran LOCALLY: no runner reachable"),
        "stderr: {}",
        stderr(&out)
    );
}

/// Spawn `softfig run run --on <on> [extra…]` without waiting, for tests that
/// drive the process (SIGINT). stdout/stderr are piped so `wait_with_output`
/// can read them.
fn spawn_run(fx: &Fixture, on: &str, extra: &[&str]) -> std::process::Child {
    let mut argv: Vec<String> = vec!["run".into(), "run".into(), "--on".into(), on.to_string()];
    argv.extend(extra.iter().map(|s| s.to_string()));
    Command::new(env!("CARGO_BIN_EXE_softfig"))
        .args(&argv)
        .env("XDG_RUNTIME_DIR", &fx.xdg)
        .current_dir(&fx.repo)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("softfig spawns")
}

/// The keeperd job table (newest first), read over the fixture's socket.
fn jobs(fx: &Fixture) -> RunnerJobLsReply {
    let socket = fx.xdg.join("softfig-keeperd.sock");
    serde_json::from_value(rpc(&socket, op::RUNNER_JOB_LS, json!({}))).unwrap()
}

/// A synchronous run prints its job id up front and streams the job's log live
/// (review 041 M10): the echoed marker reaches stdout even though the job is not
/// detached, and a `job <32-hex>` line precedes it.
#[test]
fn run_prints_the_job_id_and_streams_the_log_live() {
    if execution_skip() {
        return;
    }
    let fx = boot(true, true);
    serve_one(&fx);
    let out = run_on(&fx, &fx.addr, &["--", "sh", "-c", "echo m10-live-marker"]);
    assert_eq!(
        code(&out),
        Some(0),
        "stdout: {}\nstderr: {}",
        stdout(&out),
        stderr(&out)
    );
    let out_stdout = stdout(&out);
    assert!(
        out_stdout.contains("m10-live-marker"),
        "stdout: {out_stdout}"
    );
    let job_line = out_stdout
        .lines()
        .find(|l| {
            let rest = l.strip_prefix("job ").unwrap_or("");
            rest.len() == 32 && rest.chars().all(|c| c.is_ascii_hexdigit())
        })
        .unwrap_or_else(|| panic!("no `job <32-hex>` line in stdout: {out_stdout}"));
    assert!(job_line.starts_with("job "));
}

/// The `local` fallback runs the command at the repo root (not the caller's cwd)
/// and records a `where: local` row (review 041 m10).
#[test]
fn run_falls_back_locally_at_the_repo_root_recording_a_local_row() {
    let fx = boot(true, true);

    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let dead = listener.local_addr().unwrap().to_string();
    drop(listener);

    // `pwd > cwd.txt` writes the command's cwd beside the resolved repo root.
    let out = run_on(&fx, &dead, &["--", "sh", "-c", "pwd > cwd.txt"]);
    assert_eq!(
        code(&out),
        Some(0),
        "stdout: {}\nstderr: {}",
        stdout(&out),
        stderr(&out)
    );
    assert!(
        stderr(&out).contains("ran LOCALLY: no runner reachable"),
        "stderr: {}",
        stderr(&out)
    );

    // The file landed at the repo ROOT (fx.xdg), not the caller's cwd (fx.repo).
    let written = fx.xdg.join("cwd.txt");
    assert!(
        written.exists(),
        "cwd.txt should be written at the repo root ({})",
        fx.xdg.display()
    );
    assert!(
        !fx.repo.join("cwd.txt").exists(),
        "must NOT write at the caller cwd ({})",
        fx.repo.display()
    );

    // A `where: local` row is recorded.
    let ls = jobs(&fx);
    assert!(
        ls.jobs.iter().any(|j| j.where_ == "local"),
        "expected a `where: local` row: {:?}",
        ls.jobs
            .iter()
            .map(|j| (&j.where_, &j.state))
            .collect::<Vec<_>>()
    );
}

/// Ctrl-C on a synchronous run cancels the remote job and exits 130 (review 041
/// M10): the `running` row is recorded pre-dial, so the cancel handler has a job
/// id to cancel even though the run had not completed.
#[test]
fn run_sigint_cancels_the_job_and_exits_130() {
    if execution_skip() {
        return;
    }
    let fx = boot(true, true);

    // Serve every connection (the run + the cancel re-dial) on their own thread.
    let runner = Arc::clone(&fx.runner);
    std::thread::spawn(move || {
        let _ = runner.run();
    });

    let child = spawn_run(&fx, &fx.addr, &["--", "sh", "-c", "sleep 30"]);

    // Wait for the `running` row (recorded before the dial).
    let deadline = std::time::Instant::now() + Duration::from_secs(15);
    while !jobs(&fx).jobs.iter().any(|j| j.state == "running") {
        assert!(
            std::time::Instant::now() < deadline,
            "no running row appeared"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
    // Give the runner a moment to accept the job so the cancel finds it.
    std::thread::sleep(Duration::from_secs(3));

    let pid = child.id() as i32;
    let killed = Command::new("kill")
        .args(["-INT", &pid.to_string()])
        .status()
        .expect("kill");
    assert!(killed.success(), "kill -INT failed");

    let out = child.wait_with_output().expect("softfig exits");
    assert_eq!(
        code(&out),
        Some(130),
        "stdout: {}\nstderr: {}",
        stdout(&out),
        stderr(&out)
    );
}
