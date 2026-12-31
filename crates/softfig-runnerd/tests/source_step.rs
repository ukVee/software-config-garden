//! The runner-side source step runs inside `softfig-sandbox` profiles (spec
//! remote-runner §4.4, pre-merge review M1): a valid bundle ingests and
//! materializes through bwrap, a tampered offer is still rejected, and the
//! ingest profile cannot see runnerd's `keys/` or `accept.toml`.
//!
//! Needs bwrap + unprivileged user namespaces + git; without them each test
//! prints a loud `SKIPPED:` line instead of passing silently.

use std::path::{Path, PathBuf};
use std::process::Command;

use softfig_runnerd::executor::run_sandboxed;
use softfig_runnerd::source_step::{
    BUNDLE_FILE, SourceFail, SourceSpec, SourceStep, ingest_policy, run_source_step,
};
use softfig_runnerd::{SandboxBinaries, StateRoot};
use softfig_sandbox::JobContext;
use softfig_source::{SourceId, SubmodulePolicy, create_bundle, snapshot_repo};

fn sandbox_bins() -> SandboxBinaries {
    let profile_dir = std::path::Path::new(env!("CARGO_BIN_EXE_softfig-runnerd"))
        .parent()
        .unwrap();
    SandboxBinaries::new(
        profile_dir.join("softfig-sandbox-init"),
        profile_dir.join("softfig-sandbox-forward"),
        profile_dir.join("softfig-sandbox-collect"),
        PathBuf::from(env!("CARGO_BIN_EXE_softfig-runnerd")),
    )
}

#[path = "../../../test-support/sandbox_skip.rs"]
mod sandbox_skip;
use sandbox_skip::loud_skip;

/// `true` (after a loud skip line) when bwrap, user namespaces or git are
/// missing, or the sandbox helper binaries have not been built. Unlike the
/// loopback executor test this needs no network and no cargo.
fn sandbox_skip() -> bool {
    let works = |cmd: &mut Command| cmd.output().map(|o| o.status.success()).unwrap_or(false);
    if !works(Command::new("bwrap").arg("--version"))
        || !works(Command::new("unshare").args(["-Ur", "true"]))
    {
        return loud_skip(
            "bwrap or user namespaces unavailable; cannot run the sandboxed source step",
        );
    }
    if !works(Command::new("git").arg("--version")) {
        return loud_skip("git unavailable; cannot run the sandboxed source step");
    }
    if !sandbox_bins().init.exists() {
        return loud_skip("softfig-sandbox-init not built (cargo build -p softfig-sandbox --bins)");
    }
    false
}

/// A runner state root with `keys/` + `accept.toml`, and a job context built
/// the way `prepare_source` builds one (everything under the state root).
struct Runner {
    _dir: tempfile::TempDir,
    root: StateRoot,
    ctx: JobContext,
    mirror: PathBuf,
}

impl Runner {
    fn new() -> Self {
        Self::in_dir(tempfile::tempdir().unwrap())
    }

    fn in_dir(dir: tempfile::TempDir) -> Self {
        let root = StateRoot::new(dir.path().join("state"));
        std::fs::create_dir_all(root.keys_dir()).unwrap();
        std::fs::write(
            root.keys_dir().join("transport.key"),
            "SECRET-TRANSPORT-KEY",
        )
        .unwrap();
        std::fs::write(root.accept_toml(), "# the allowlist\n").unwrap();

        let job_dir = root.root().join("jobs").join("j1");
        let etc = job_dir.join("etc");
        softfig_runnerd::etc::build_minimal_etc(&etc, Path::new("/etc"), false).unwrap();
        let ctx = JobContext {
            src: job_dir.join("src"),
            target_cache: root.cache_dir().join("t"),
            toolchain: root.rustup_home(),
            cargo_home: root.cargo_home_dir(),
            etc,
            scratch_size: 64 * 1024 * 1024,
        };
        for d in [&ctx.src, &ctx.target_cache, &ctx.toolchain, &ctx.cargo_home] {
            std::fs::create_dir_all(d).unwrap();
        }
        let mirror = root.repos_dir().join("mirror.git");
        Self {
            _dir: dir,
            root,
            ctx,
            mirror,
        }
    }
}

/// A requester-side repo with one snapshot and the bundle for it.
struct Snapshot {
    _repo: tempfile::TempDir,
    source_id: SourceId,
    commit: Vec<u8>,
    bundle_dir: tempfile::TempDir,
}

impl Snapshot {
    fn new() -> Self {
        let repo = tempfile::tempdir().unwrap();
        let g = |args: &[&str]| {
            let ok = Command::new("git")
                .arg("-C")
                .arg(repo.path())
                .args(args)
                .status()
                .unwrap();
            assert!(ok.success(), "git {args:?} failed");
        };
        g(&["init", "-q"]);
        g(&["config", "user.email", "t@t"]);
        g(&["config", "user.name", "t"]);
        g(&["config", "commit.gpgsign", "false"]);
        std::fs::write(repo.path().join("f.txt"), "hello\n").unwrap();
        std::fs::write(
            repo.path().join("rust-toolchain.toml"),
            "[toolchain]\nchannel = \"1.85.0\"\n",
        )
        .unwrap();
        std::fs::create_dir(repo.path().join("sub")).unwrap();
        std::fs::write(repo.path().join("sub/g.txt"), "nested\n").unwrap();
        g(&["add", "-A"]);
        g(&["commit", "-q", "-m", "c1"]);

        let snap = snapshot_repo(repo.path(), SubmodulePolicy::Refuse).unwrap();
        let bundle = create_bundle(repo.path(), &snap.source_id, &snap.commit, &[]).unwrap();
        let bundle_dir = tempfile::tempdir().unwrap();
        std::fs::write(bundle_dir.path().join(BUNDLE_FILE), bundle).unwrap();
        Self {
            _repo: repo,
            source_id: snap.source_id,
            commit: snap.commit,
            bundle_dir,
        }
    }

    fn ingest_spec(&self, runner: &Runner, commit: &[u8]) -> SourceSpec {
        SourceSpec {
            step: SourceStep::Ingest,
            ctx: runner.ctx.clone(),
            mirror: runner.mirror.clone(),
            source_id: hex::encode(self.source_id.encode()),
            snapshot_commit: hex::encode(commit),
            bundle_dir: Some(self.bundle_dir.path().to_path_buf()),
        }
    }
}

fn negotiate_spec(runner: &Runner) -> SourceSpec {
    SourceSpec {
        step: SourceStep::Negotiate,
        ctx: runner.ctx.clone(),
        mirror: runner.mirror.clone(),
        source_id: String::new(),
        snapshot_commit: String::new(),
        bundle_dir: None,
    }
}

#[test]
fn a_valid_bundle_ingests_and_materializes_through_the_sandbox() {
    if sandbox_skip() {
        return;
    }
    let bins = sandbox_bins();
    let runner = Runner::new();
    let snap = Snapshot::new();

    // First contact: no mirror, so nothing to advertise.
    let first = run_source_step(&negotiate_spec(&runner), &bins);
    assert_eq!(first.error, None);
    assert!(first.tips.is_empty() && first.commits.is_empty());

    let done = run_source_step(&snap.ingest_spec(&runner, &snap.commit), &bins);
    assert_eq!(done.error, None, "ingest through the sandbox failed");
    assert_eq!(
        std::fs::read_to_string(runner.ctx.src.join("f.txt")).unwrap(),
        "hello\n"
    );
    assert_eq!(
        std::fs::read_to_string(runner.ctx.src.join("sub/g.txt")).unwrap(),
        "nested\n"
    );
    assert!(
        runner.ctx.src.join("rust-toolchain.toml").is_file(),
        "the toolchain pin must materialize"
    );
    assert!(
        !runner.ctx.src.join(".git").exists(),
        "materialize must not leave git metadata"
    );

    // The mirror now advertises the ingested tip.
    let again = run_source_step(&negotiate_spec(&runner), &bins);
    assert_eq!(again.error, None);
    assert_eq!(again.tips, [hex::encode(&snap.commit)]);
}

#[test]
fn a_tampered_offer_is_still_a_source_mismatch() {
    if sandbox_skip() {
        return;
    }
    let bins = sandbox_bins();
    let runner = Runner::new();
    let snap = Snapshot::new();

    // The offer names a snapshot commit the bundle does not carry at that ref.
    let wrong = vec![0xaa; snap.commit.len()];
    let report = run_source_step(&snap.ingest_spec(&runner, &wrong), &bins);
    assert!(
        matches!(report.error, Some(SourceFail::Mismatch(_))),
        "a tampered offer must be a mismatch, got {:?}",
        report.error
    );
    assert!(
        !runner.ctx.src.join("f.txt").exists(),
        "a rejected snapshot must not materialize"
    );
}

#[test]
fn garbage_in_the_bundle_slot_is_a_failure_not_a_materialized_tree() {
    if sandbox_skip() {
        return;
    }
    let bins = sandbox_bins();
    let runner = Runner::new();
    let snap = Snapshot::new();
    std::fs::write(
        snap.bundle_dir.path().join(BUNDLE_FILE),
        b"not a git bundle",
    )
    .unwrap();

    let report = run_source_step(&snap.ingest_spec(&runner, &snap.commit), &bins);
    assert!(
        report.error.is_some(),
        "a corrupt bundle must fail the step"
    );
    assert!(!runner.ctx.src.join("f.txt").exists());
}

#[test]
fn the_ingest_profile_cannot_see_runnerds_keys_or_allowlist() {
    if sandbox_skip() {
        return;
    }
    let bins = sandbox_bins();
    // Outside `/tmp`: the sandbox mounts its own tmpfs there, which would hide a
    // state root under it whatever the policy bound.
    let runner = Runner::in_dir(tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap());
    std::fs::create_dir_all(&runner.mirror).unwrap();
    let bundle_dir = tempfile::tempdir().unwrap();
    let policy = ingest_policy(&runner.ctx, &runner.mirror, Some(bundle_dir.path()));

    let probe = |script: &str| {
        let cmd = ["sh".to_string(), "-c".to_string(), script.to_string()];
        run_sandboxed(&policy, &cmd, &bins, false, false).expect("spawn bwrap")
    };

    // A positive control first, so a broken sandbox cannot pass vacuously.
    let control = probe("test -d /repo");
    assert!(
        control.status.success(),
        "the probe must reach the mirror at /repo: {}",
        String::from_utf8_lossy(&control.stderr)
    );

    let keys = runner.root.keys_dir().join("transport.key");
    let accept = runner.root.accept_toml();
    for path in [
        keys.as_path(),
        accept.as_path(),
        runner.root.keys_dir().as_path(),
        runner.root.root(),
    ] {
        let out = probe(&format!("test -e '{}'", path.display()));
        assert!(
            !out.status.success(),
            "{} is visible inside the ingest profile",
            path.display()
        );
    }
    // And reading the key by its host path yields nothing.
    let out = probe(&format!("cat '{}'", keys.display()));
    assert!(!out.status.success());
    assert!(!String::from_utf8_lossy(&out.stdout).contains("SECRET-TRANSPORT-KEY"));
}

/// M1: the ingest step's git runs inside the sandbox even when the mirror
/// already exists — without the shim it cannot run at all.
#[test]
fn ingest_into_a_ready_mirror_runs_only_under_the_sandbox() {
    if sandbox_skip() {
        return;
    }
    let runner = Runner::new();
    let snap = Snapshot::new();
    assert_eq!(
        run_source_step(&negotiate_spec(&runner), &sandbox_bins()).error,
        None
    );
    let broken = SandboxBinaries {
        init: "/nonexistent/shim".into(),
        ..sandbox_bins()
    };

    let done = run_source_step(&snap.ingest_spec(&runner, &snap.commit), &broken);

    assert!(
        done.error.is_some(),
        "git must not have run outside the sandbox"
    );
    assert!(!runner.ctx.src.join("f.txt").exists());
}

#[test]
fn a_half_initialized_mirror_is_rebuilt() {
    if sandbox_skip() {
        return;
    }
    let bins = sandbox_bins();
    let runner = Runner::new();
    let snap = Snapshot::new();
    // What an interrupted first job left behind.
    std::fs::create_dir_all(&runner.mirror).unwrap();

    let first = run_source_step(&negotiate_spec(&runner), &bins);
    assert_eq!(first.error, None);
    assert!(first.tips.is_empty());
    let done = run_source_step(&snap.ingest_spec(&runner, &snap.commit), &bins);
    assert_eq!(done.error, None, "the mirror must be rebuilt");
}

#[test]
fn a_failed_mirror_init_leaves_nothing_at_the_mirror_path() {
    if sandbox_skip() {
        return;
    }
    let bins = sandbox_bins();
    let broken = SandboxBinaries {
        init: "/nonexistent/shim".into(),
        ..bins
    };
    let runner = Runner::new();
    let snap = Snapshot::new();

    let done = run_source_step(&snap.ingest_spec(&runner, &snap.commit), &broken);
    assert!(done.error.is_some());
    let parent = runner.mirror.parent().unwrap();
    let left: Vec<_> = std::fs::read_dir(parent)
        .map(|d| d.map(|e| e.unwrap().file_name()).collect())
        .unwrap_or_default();
    assert!(left.is_empty(), "left behind: {left:?}");
}
