//! The skeleton extraction and the `rustc -vV` toolchain probe run inside
//! `softfig-sandbox` profiles (spec remote-runner §7.1/§7.2, pre-merge review
//! M1): the walk over the untrusted tree happens in bwrap, the host reads back
//! only the helper's summary, and neither profile can see runnerd's `keys/` or
//! `accept.toml`.
//!
//! Needs bwrap + unprivileged user namespaces; without them each test prints a
//! loud `SKIPPED:` line instead of passing silently.

use std::path::{Path, PathBuf};
use std::process::Command;

use softfig_runnerd::executor::run_sandboxed;
use softfig_runnerd::skeleton_step::extract_in_sandbox;
use softfig_runnerd::{SandboxBinaries, StateRoot};
use softfig_sandbox::{profile_probe, profile_skeleton, JobContext};

fn sandbox_bins() -> SandboxBinaries {
    let exe = std::env::current_exe().unwrap();
    let profile_dir = exe.parent().unwrap().parent().unwrap();
    SandboxBinaries::new(
        profile_dir.join("softfig-sandbox-init"),
        profile_dir.join("softfig-sandbox-forward"),
        profile_dir.join("softfig-sandbox-collect"),
        PathBuf::from(env!("CARGO_BIN_EXE_softfig-runnerd")),
    )
}

/// The opt-out env var: when set, a test whose sandbox preconditions are unmet
/// skips (returns early) instead of failing. Without it, an unmet precondition
/// FAILS — a skipped sandbox property must be loud in the gate, never a silent
/// `ok` (review 041 M14).
fn skip_allowed() -> bool {
    std::env::var_os("SOFTFIG_SANDBOX_SKIP").is_some()
}

/// Returns `true` when the test should skip: the preconditions are unmet AND the
/// caller opted out. With no opt-out, an unmet precondition panics (fails loud).
fn loud_skip(reason: &str) -> bool {
    if skip_allowed() {
        eprintln!("SKIPPED: {reason} (SOFTFIG_SANDBOX_SKIP set)");
        true
    } else {
        panic!("{reason}: sandbox property untested — set SOFTFIG_SANDBOX_SKIP=1 to skip explicitly");
    }
}

/// `true` (after a loud skip line) when bwrap, user namespaces or the sandbox
/// helper binaries are unavailable.
fn sandbox_skip() -> bool {
    let works = |cmd: &mut Command| cmd.output().map(|o| o.status.success()).unwrap_or(false);
    if !works(Command::new("bwrap").arg("--version"))
        || !works(Command::new("unshare").args(["-Ur", "true"]))
    {
                return loud_skip("bwrap or user namespaces unavailable; cannot run the sandboxed skeleton step");
    }
    if !sandbox_bins().init.exists() {
                return loud_skip("softfig-sandbox-init not built (cargo build -p softfig-sandbox --bins)");
    }
    false
}

struct Runner {
    _dir: tempfile::TempDir,
    root: StateRoot,
    ctx: JobContext,
}

impl Runner {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let root = StateRoot::new(dir.path().join("state"));
        std::fs::create_dir_all(root.keys_dir()).unwrap();
        std::fs::write(root.keys_dir().join("transport.key"), "SECRET-TRANSPORT-KEY").unwrap();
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
        Self { _dir: dir, root, ctx }
    }

    /// A one-package tree: manifest, lockfile, pinned toolchain, source, a
    /// `build.rs` and a `.cargo/config.toml` the skeleton must leave out.
    fn write_tree(&self) {
        let src = &self.ctx.src;
        std::fs::create_dir_all(src.join("src")).unwrap();
        std::fs::create_dir_all(src.join(".cargo")).unwrap();
        std::fs::write(
            src.join("Cargo.toml"),
            "[package]\nname = \"fixture\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        std::fs::write(src.join("Cargo.lock"), "version = 3\n").unwrap();
        std::fs::write(src.join("rust-toolchain.toml"), "[toolchain]\nchannel = \"1.80.0\"\n").unwrap();
        std::fs::write(src.join("src/main.rs"), "fn main() { println!(\"REPO-SOURCE\"); }\n").unwrap();
        std::fs::write(src.join("build.rs"), "fn main() {}\n").unwrap();
        std::fs::write(src.join(".cargo/config.toml"), "# runs programs\n").unwrap();
    }
}

#[test]
fn the_skeleton_is_extracted_inside_the_sandbox() {
    if sandbox_skip() {
        return;
    }
    let runner = Runner::new();
    runner.write_tree();

    let skel = extract_in_sandbox(&runner.ctx, &sandbox_bins()).expect("extract in sandbox");
    assert_eq!(skel.summary.manifests, 1);
    assert_eq!(skel.summary.lockfiles, 1);
    assert!(skel.summary.stubs >= 1, "the package's target gets an empty stub");
    assert_eq!(skel.summary.toolchain.as_deref(), Some("1.80.0"));

    let root = skel.root();
    assert!(root.join("Cargo.toml").is_file());
    assert!(root.join("Cargo.lock").is_file());
    // Repo-authored code and cargo config stay out of the fetch step's view.
    assert!(!root.join("build.rs").exists());
    assert!(!root.join(".cargo").exists());
    let main = std::fs::read_to_string(root.join("src/main.rs")).unwrap_or_default();
    assert!(!main.contains("REPO-SOURCE"), "the stub must be empty, not the real source");
}

#[test]
fn a_failing_extraction_is_an_error_not_an_empty_skeleton() {
    if sandbox_skip() {
        return;
    }
    let runner = Runner::new();
    // A malformed manifest-adjacent toolchain file makes the helper fail.
    runner.write_tree();
    std::fs::write(runner.ctx.src.join("rust-toolchain.toml"), "[toolchain\n").unwrap();
    let err = match extract_in_sandbox(&runner.ctx, &sandbox_bins()) {
        Ok(_) => panic!("a malformed toolchain file must fail the extraction"),
        Err(e) => e.to_string(),
    };
    assert!(err.contains("skeleton extraction failed"), "{err}");
}

/// Run `script` under `policy`, after a positive control so a broken sandbox
/// cannot pass the "invisible" assertions vacuously.
fn assert_blind_to_state_root(policy: &softfig_sandbox::Policy, control: &str, runner: &Runner) {
    let bins = sandbox_bins();
    let probe = |script: &str| {
        let cmd = ["sh".to_string(), "-c".to_string(), script.to_string()];
        run_sandboxed(policy, &cmd, &bins, false, false).expect("spawn bwrap")
    };
    let ok = probe(control);
    assert!(ok.status.success(), "control `{control}` failed: {}", String::from_utf8_lossy(&ok.stderr));

    let keys = runner.root.keys_dir().join("transport.key");
    let accept = runner.root.accept_toml();
    for path in [keys.as_path(), accept.as_path(), runner.root.keys_dir().as_path(), runner.root.root()] {
        let out = probe(&format!("test -e '{}'", path.display()));
        assert!(!out.status.success(), "{} is visible inside the sandbox", path.display());
    }
    let out = probe(&format!("cat '{}'", keys.display()));
    assert!(!String::from_utf8_lossy(&out.stdout).contains("SECRET-TRANSPORT-KEY"));
}

#[test]
fn the_skeleton_profile_cannot_see_runnerds_keys_and_cannot_write_src() {
    if sandbox_skip() {
        return;
    }
    let runner = Runner::new();
    runner.write_tree();
    let out = tempfile::tempdir().unwrap();
    let policy = profile_skeleton(&runner.ctx, out.path().to_path_buf());
    assert_blind_to_state_root(&policy, "test -f /src/Cargo.toml && touch /skeleton-out/x", &runner);

    // The tree is read-only here: the walk can never modify what it walks.
    let cmd = ["sh".to_string(), "-c".to_string(), "touch /src/pwned".to_string()];
    let w = run_sandboxed(&policy, &cmd, &sandbox_bins(), false, false).unwrap();
    assert!(!w.status.success());
    assert!(!runner.ctx.src.join("pwned").exists());
}

#[test]
fn the_probe_profile_sees_the_toolchain_but_not_the_tree_or_state_root() {
    if sandbox_skip() {
        return;
    }
    let runner = Runner::new();
    runner.write_tree();
    let policy = profile_probe(&runner.ctx);
    assert_blind_to_state_root(&policy, "test -d /opt/toolchain", &runner);

    // No source tree and no cargo home in the probe's view.
    let bins = sandbox_bins();
    for p in ["/src", "/opt/cargo-home"] {
        let cmd = ["sh".to_string(), "-c".to_string(), format!("test -e {p}")];
        let out = run_sandboxed(&policy, &cmd, &bins, false, false).unwrap();
        assert!(!out.status.success(), "{p} is visible to the probe");
    }
}
