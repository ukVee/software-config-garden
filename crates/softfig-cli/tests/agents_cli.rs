//! review 064 D7 and D8, exercised as the **binary** sends them: `softfig depth
//! guard` and `softfig agents scaffold --check` are the two seams install,
//! upgrade and every opencode session rest on, so the process's exit code is
//! part of the contract, not an implementation detail.
//!
//! - D7: a guard that cannot judge its call must answer with a refusal and a
//!   non-zero exit. It used to print `{}` and exit 0, which the plugin reads as
//!   "no refusal" — the one failure the guard exists to decide, inverted.
//! - D8: `agents scaffold --check` must not exit 0 having verified nothing. With
//!   no daemon the garden half is `UNVERIFIED` and the check fails.
//! - D12: a `[depth]` table that does not parse refuses before anything is
//!   written (the garden half's own refusal is covered by the keeperd unit test
//!   `a_malformed_depth_table_writes_nothing_and_commits_nothing`).
//!
//! Everything runs on a tempdir: `$HOME`, `$XDG_*` and `$PATH` are passed to the
//! child with `Command::env`, never set in this process, and no daemon is
//! started (the "daemon is down" arm is the point).

use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

/// A tempdir shaped like a device: a home, a garden and an empty runtime.
struct Fx {
    root: tempfile::TempDir,
}

impl Fx {
    fn new() -> Self {
        let root = tempfile::tempdir().unwrap();
        fs::create_dir_all(root.path().join("home")).unwrap();
        fs::create_dir_all(root.path().join("garden")).unwrap();
        fs::create_dir_all(root.path().join("run")).unwrap();
        // A PATH with no `opencode` in it, so the device half is deterministic.
        fs::create_dir_all(root.path().join("bin")).unwrap();
        Fx { root }
    }

    fn home(&self) -> PathBuf {
        self.root.path().join("home")
    }

    fn garden(&self) -> PathBuf {
        self.root.path().join("garden")
    }

    /// Run `softfig <args>` the way a device does: temp home, temp runtime, no
    /// opencode on `PATH`, no session-kind marker inherited from the harness.
    fn run(&self, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_softfig"))
            .args(args)
            .env("HOME", self.home())
            .env("XDG_CONFIG_HOME", self.home().join(".config"))
            .env("XDG_DATA_HOME", self.home().join(".local/share"))
            .env("XDG_STATE_HOME", self.home().join(".local/state"))
            .env("XDG_RUNTIME_DIR", self.root.path().join("run"))
            .env("PATH", self.root.path().join("bin"))
            .env_remove("SOFTFIG_SESSION_KIND")
            .env_remove("SOFTFIG_MEMBER")
            .stdin(Stdio::null())
            .output()
            .expect("softfig runs")
    }

    /// `softfig depth guard --garden-root <garden>` with `stdin` on its pipe.
    fn guard(&self, stdin: &[u8]) -> Output {
        let garden = self.garden();
        let mut child = Command::new(env!("CARGO_BIN_EXE_softfig"))
            .args(["depth", "guard", "--garden-root"])
            .arg(&garden)
            .env("HOME", self.home())
            .env("XDG_RUNTIME_DIR", self.root.path().join("run"))
            .env_remove("SOFTFIG_SESSION_KIND")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("softfig depth guard spawns");
        child
            .stdin
            .as_mut()
            .expect("stdin is piped")
            .write_all(stdin)
            .expect("write stdin");
        child.wait_with_output().expect("guard exits")
    }

    /// Every file under `dir`, path → bytes, for "nothing was written".
    fn snapshot(&self, dir: &Path) -> Vec<(PathBuf, Vec<u8>)> {
        let mut out = Vec::new();
        let mut stack = vec![dir.to_path_buf()];
        while let Some(d) = stack.pop() {
            let Ok(entries) = fs::read_dir(&d) else {
                continue;
            };
            for e in entries {
                let p = e.unwrap().path();
                let m = fs::symlink_metadata(&p).unwrap();
                if m.file_type().is_symlink() {
                    out.push((
                        p.clone(),
                        fs::read_link(&p)
                            .unwrap()
                            .into_os_string()
                            .into_encoded_bytes(),
                    ));
                } else if m.is_dir() {
                    stack.push(p);
                } else {
                    out.push((p.clone(), fs::read(&p).unwrap()));
                }
            }
        }
        out.sort();
        out
    }
}

fn stdout(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

fn garden_config(fx: &Fx, text: &str) {
    fs::create_dir_all(fx.garden().join("config")).unwrap();
    fs::write(fx.garden().join("config/growlight.toml"), text).unwrap();
}

#[test]
fn a_guard_that_cannot_read_its_call_refuses_and_exits_non_zero() {
    // review 064 D7: this used to be `{}` and exit 0 — indistinguishable from
    // "no refusal", so the plugin's fail-closed path was unreachable for the
    // realistic failure.
    let fx = Fx::new();
    let out = fx.guard(b"not json");
    assert!(
        !out.status.success(),
        "the guard must exit non-zero when it could not run\nstdout: {}",
        stdout(&out)
    );
    let v: serde_json::Value = serde_json::from_str(stdout(&out).trim()).expect("a JSON verdict");
    let msg = v["refuse"].as_str().unwrap_or_default();
    assert!(
        msg.starts_with("REFUSED: the softfig write guard could not run"),
        "the body is a refusal, not `{{}}`: {msg:?}"
    );
    assert!(msg.contains("parsing the guard's stdin JSON"), "{msg}");

    // A call it can read keeps the real semantics: a clean verdict exits 0 with
    // `{}`, a garden write exits 0 with the refusal the plugin passes through.
    let clean = fx.guard(br#"{"tool":"read","cwd":"/","input":{"path":"x"}}"#);
    assert!(clean.status.success(), "{}", stderr(&clean));
    assert_eq!(stdout(&clean).trim(), "{}");

    let write = fx.guard(
        format!(
            r#"{{"tool":"edit","cwd":"{}","input":{{"path":"growlight/queue.toml"}}}}"#,
            fx.garden().display()
        )
        .as_bytes(),
    );
    assert!(write.status.success(), "{}", stderr(&write));
    let v: serde_json::Value = serde_json::from_str(stdout(&write).trim()).unwrap();
    assert!(
        v["refuse"].as_str().is_some_and(|m| !m.is_empty()),
        "a garden write is refused: {v}"
    );
}

#[test]
fn a_check_with_no_daemon_is_unverified_and_exits_non_zero() {
    // review 064 D8: `--check` reported `skipped` for the garden half whenever
    // no daemon was up, so install/upgrade/CI could not tell "verified current"
    // from "not checked".
    let fx = Fx::new();
    let garden = fx.garden();
    let out = fx.run(&[
        "agents",
        "scaffold",
        "--check",
        "--garden-root",
        garden.to_str().unwrap(),
    ]);
    assert!(
        !out.status.success(),
        "a check that verified nothing must fail\nstdout: {}\nstderr: {}",
        stdout(&out),
        stderr(&out)
    );
    let out_text = stdout(&out);
    assert!(
        out_text.contains("UNVERIFIED") && out_text.contains("garden"),
        "the garden half is UNVERIFIED: {out_text}"
    );
    assert!(
        out_text.contains("no daemon running"),
        "the reason is named: {out_text}"
    );
    assert!(
        out_text.contains("softfig agents scaffold"),
        "one next-step line names the command: {out_text}"
    );
    assert!(
        stderr(&out).contains("could not be verified"),
        "the refusal says why: {}",
        stderr(&out)
    );
    // Nothing was written: not the device half, not the garden half.
    assert!(!fx.home().join(".config/opencode").exists());
    assert!(!fx.home().join(".claude").exists());
    assert!(!garden.join("opencode.json").exists());
}

#[test]
fn a_malformed_depth_table_writes_nothing_and_exits_non_zero() {
    // review 064 D12: the compiled defaults used to be written (and committed by
    // the daemon) under a stderr warning, so a typo installed a guard nobody set.
    let fx = Fx::new();
    garden_config(&fx, "[depth]\nwrite_gaurd = false\n");
    let before = fx.snapshot(&fx.home());

    for args in [
        vec!["agents", "scaffold"],
        vec!["agents", "scaffold", "--check"],
    ] {
        let garden = fx.garden();
        let mut argv = args.clone();
        argv.extend(["--garden-root", garden.to_str().unwrap()]);
        let out = fx.run(&argv);
        assert!(
            !out.status.success(),
            "{args:?} must refuse a [depth] table that does not parse\nstdout: {}",
            stdout(&out)
        );
        assert!(
            stderr(&out).contains("write_gaurd"),
            "{args:?} names the bad switch: {}",
            stderr(&out)
        );
        assert!(
            stderr(&out).contains("does not parse"),
            "{args:?}: {}",
            stderr(&out)
        );
        assert_eq!(
            fx.snapshot(&fx.home()),
            before,
            "{args:?} wrote a device file from the compiled defaults"
        );
        assert!(
            !fx.garden().join("opencode.json").exists(),
            "{args:?} wrote the garden config"
        );
    }
}
