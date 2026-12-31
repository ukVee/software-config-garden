//! The runner-side source step (spec remote-runner §4.4, §7.1; pre-merge review
//! M1): negotiate, ingest, verify and materialize, each `git` call run inside a
//! `softfig-sandbox` profile and never as a direct child of runnerd.
//!
//! The bundle is attacker-supplied and git's pack/object parser is the widest
//! attack surface the runner exposes, so it must not run in runnerd's own
//! context (the long-lived service holds `keys/`, `accept.toml` and the admin
//! socket). [`SandboxGit`] is the [`GitExec`] that makes `softfig-source`'s
//! `*_with` functions run there: every call becomes one `bwrap` invocation under
//! [`profile_ingest`] (rw mirror at `/repo`) or [`profile_materialize`] (ro
//! mirror, rw `/src`), neither of which can see the state root.
//!
//! [`run_source_step`] is the whole step as a function of a [`SourceSpec`]; the
//! wire layer runs it in a short-lived `<job-unit>-src` transient unit through
//! the `--source-step` payload mode (the service itself cannot exec bwrap), or
//! in-process for the `Direct` test seam.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use softfig_sandbox::{Bind, JobContext, Policy, profile_ingest, profile_materialize};
use softfig_source::{
    GitCall, GitExec, SourceId, git_result, ingest_bundle_with, init_mirror_with, materialize_with,
    negotiate_tips_with, verify_snapshot_with,
};

use crate::executor::{SandboxBinaries, run_sandboxed};

/// The mirror's mount point inside the sandbox.
const MIRROR_MOUNT: &str = "/repo";
/// The directory holding the bundle file inside the ingest sandbox.
const BUNDLE_MOUNT: &str = "/bundle-in";
/// The bundle's file name inside [`BUNDLE_MOUNT`] (and in the host bundle dir).
pub const BUNDLE_FILE: &str = "bundle";
/// Where the materialize sandbox mounts the host scratch dir that holds the
/// temporary index. Every `git` call is its own sandbox with a fresh `/tmp`, so
/// the index `read-tree` fills must live on a bind for `checkout-index` to see.
const INDEX_MOUNT: &str = "/index";
const INDEX_FILE: &str = "softfig-index";

/// Which half of the source step to run. Negotiate precedes the bundle
/// transfer; ingest (with verify + materialize) follows it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SourceStep {
    Negotiate,
    Ingest,
}

impl SourceStep {
    pub fn as_str(self) -> &'static str {
        match self {
            SourceStep::Negotiate => "negotiate",
            SourceStep::Ingest => "ingest",
        }
    }
}

/// Everything a source step needs, serialized for the `--source-step` payload.
/// All paths are host paths.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SourceSpec {
    pub step: SourceStep,
    pub ctx: JobContext,
    /// The repo key's bare mirror (created on first ingest).
    pub mirror: PathBuf,
    /// Hex of the encoded source id (ingest only; empty for negotiate).
    #[serde(default)]
    pub source_id: String,
    /// Hex of the offered snapshot commit (ingest only).
    #[serde(default)]
    pub snapshot_commit: String,
    /// The host directory holding [`BUNDLE_FILE`] (ingest only).
    #[serde(default)]
    pub bundle_dir: Option<PathBuf>,
}

/// Why a source step failed: a tree/ref that does not match the offer (the wire
/// answers `source-mismatch`), or anything else (a lost job).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SourceFail {
    Mismatch(String),
    Other(String),
}

/// A source step's result, written to the payload's result file.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceReport {
    /// Hex snapshot-tip ids the mirror holds (negotiate).
    #[serde(default)]
    pub tips: Vec<String>,
    /// Hex of the tips' first parents (negotiate).
    #[serde(default)]
    pub commits: Vec<String>,
    #[serde(default)]
    pub error: Option<SourceFail>,
}

impl SourceReport {
    fn fail(error: SourceFail) -> Self {
        Self {
            error: Some(error),
            ..Self::default()
        }
    }
}

/// `git` run through `bwrap` under a fixed sandbox policy. Each call is one
/// sandbox; the call's env rides on the policy and its paths are the
/// sandbox's own (`/repo`, `/src`, [`BUNDLE_MOUNT`]).
pub struct SandboxGit<'a> {
    policy: Policy,
    bins: &'a SandboxBinaries,
}

impl<'a> SandboxGit<'a> {
    pub fn new(mut policy: Policy, bins: &'a SandboxBinaries) -> Self {
        // No system or global git config: only the call's own `-c` pairs apply.
        policy.env.insert("GIT_CONFIG_NOSYSTEM".into(), "1".into());
        policy
            .env
            .insert("GIT_CONFIG_GLOBAL".into(), "/dev/null".into());
        policy.chdir = Some(PathBuf::from("/tmp"));
        Self { policy, bins }
    }
}

/// The in-sandbox argv for a [`GitCall`]: `git [-C dir] [-c k=v]… args…`.
fn git_argv(call: &GitCall<'_>) -> Vec<String> {
    let mut argv = vec!["git".to_string()];
    if let Some(dir) = call.dir {
        argv.push("-C".into());
        argv.push(dir.display().to_string());
    }
    for (k, v) in call.config {
        argv.push("-c".into());
        argv.push(format!("{k}={v}"));
    }
    argv.extend(call.args.iter().map(|a| a.to_string()));
    argv
}

impl GitExec for SandboxGit<'_> {
    fn run(&self, call: &GitCall<'_>) -> softfig_source::Result<Vec<u8>> {
        let mut policy = self.policy.clone();
        for (k, v) in call.env {
            policy.env.insert((*k).to_string(), (*v).to_string());
        }
        let out = run_sandboxed(&policy, &git_argv(call), self.bins, false, false)?;
        git_result(call.args, out)
    }
}

/// The ingest profile: the mirror rw at `/repo`, plus the bundle directory ro at
/// [`BUNDLE_MOUNT`] when there is one.
///
/// Public only so the containment test probes the policy the ingest step really
/// runs under (M1).
#[doc(hidden)]
pub fn ingest_policy(ctx: &JobContext, mirror: &Path, bundle_dir: Option<&Path>) -> Policy {
    let mut p = profile_ingest(ctx, mirror.to_path_buf());
    if let Some(dir) = bundle_dir {
        p.ro_binds.push(Bind::ro(dir, BUNDLE_MOUNT));
    }
    p
}

/// The host scratch dir for the temporary index: beside `ctx.src` in the job
/// dir, so it goes with the job's scratch.
fn index_dir(ctx: &JobContext) -> PathBuf {
    ctx.src.with_file_name("src-index")
}

/// Run one source step. Never returns an error: a failure is the report's
/// `error`, so the caller can tell a mismatch from a runner fault.
pub fn run_source_step(spec: &SourceSpec, bins: &SandboxBinaries) -> SourceReport {
    match spec.step {
        SourceStep::Negotiate => negotiate(spec, bins),
        SourceStep::Ingest => ingest(spec, bins),
    }
}

/// Whether there is a mirror to use. A directory without `HEAD` is the remains
/// of an interrupted creation or removal, and counts as absent.
fn mirror_ready(mirror: &Path) -> bool {
    mirror.join("HEAD").is_file()
}

/// Put an empty bare repository at `spec.mirror`. It is initialized beside it
/// and renamed into place, so the mirror's path never holds a half-made one
/// (D13).
fn create_mirror(spec: &SourceSpec, bins: &SandboxBinaries) -> Result<(), SourceFail> {
    let other = |what: &str, e: &dyn std::fmt::Display| SourceFail::Other(format!("{what}: {e}"));
    // Named for this job: two jobs on one repo must not share the staging dir.
    let job = spec
        .ctx
        .src
        .parent()
        .and_then(Path::file_name)
        .unwrap_or_default();
    let mut name = spec.mirror.file_name().unwrap_or_default().to_os_string();
    name.push(".init-");
    name.push(job);
    let staging = spec.mirror.with_file_name(name);

    // `HEAD`-less leftovers would block the rename.
    if spec.mirror.exists() {
        std::fs::remove_dir_all(&spec.mirror).map_err(|e| other("remove broken mirror", &e))?;
    }
    // The bind target must exist; git initializes it *inside* the sandbox.
    std::fs::create_dir_all(&staging).map_err(|e| other("create mirror", &e))?;
    let exec = SandboxGit::new(ingest_policy(&spec.ctx, &staging, None), bins);
    let made = init_mirror_with(&exec, Path::new(MIRROR_MOUNT))
        .map_err(|e| other("init mirror", &e))
        .and_then(|()| match std::fs::rename(&staging, &spec.mirror) {
            Ok(()) => Ok(()),
            // Another job made it first.
            Err(_) if mirror_ready(&spec.mirror) => Ok(()),
            Err(e) => Err(other("install mirror", &e)),
        });
    // Gone already when the rename took it.
    let _ = std::fs::remove_dir_all(&staging);
    made
}

fn negotiate(spec: &SourceSpec, bins: &SandboxBinaries) -> SourceReport {
    // A first job: no mirror yet, so nothing to enumerate (and nothing to bind).
    if !mirror_ready(&spec.mirror) {
        return SourceReport::default();
    }
    let exec = SandboxGit::new(ingest_policy(&spec.ctx, &spec.mirror, None), bins);
    match negotiate_tips_with(&exec, Path::new(MIRROR_MOUNT)) {
        Ok(have) => SourceReport {
            tips: have.tips.iter().map(hex::encode).collect(),
            commits: have.commits.iter().map(hex::encode).collect(),
            error: None,
        },
        Err(e) => SourceReport::fail(SourceFail::Other(format!("negotiate failed: {e}"))),
    }
}

fn ingest(spec: &SourceSpec, bins: &SandboxBinaries) -> SourceReport {
    match try_ingest(spec, bins) {
        Ok(()) => SourceReport::default(),
        Err(fail) => SourceReport::fail(fail),
    }
}

fn try_ingest(spec: &SourceSpec, bins: &SandboxBinaries) -> Result<(), SourceFail> {
    let other = |what: &str, e: &dyn std::fmt::Display| SourceFail::Other(format!("{what}: {e}"));
    let source_id = hex::decode(&spec.source_id)
        .ok()
        .and_then(|b| SourceId::decode(&b))
        .ok_or_else(|| SourceFail::Other("malformed source id in the source spec".into()))?;
    let commit =
        hex::decode(&spec.snapshot_commit).map_err(|e| other("malformed snapshot commit", &e))?;
    let bundle_dir = spec
        .bundle_dir
        .as_deref()
        .ok_or_else(|| SourceFail::Other("the ingest step needs a bundle dir".into()))?;

    if !mirror_ready(&spec.mirror) {
        create_mirror(spec, bins)?;
    }
    let mirror = Path::new(MIRROR_MOUNT);
    let exec = SandboxGit::new(
        ingest_policy(&spec.ctx, &spec.mirror, Some(bundle_dir)),
        bins,
    );
    let bundle = Path::new(BUNDLE_MOUNT).join(BUNDLE_FILE);
    ingest_bundle_with(&exec, mirror, false, &source_id, &bundle)
        .map_err(|e| other("ingest failed", &e))?;
    verify_snapshot_with(&exec, mirror, &source_id, &commit).map_err(|e| match e {
        softfig_source::Error::SourceMismatch(why) => SourceFail::Mismatch(why),
        e => other("verify failed", &e),
    })?;

    // Materialize under the ro-mirror profile: `/src` and the index scratch are
    // the only writable trees.
    std::fs::create_dir_all(&spec.ctx.src).map_err(|e| other("create src", &e))?;
    let index_dir = index_dir(&spec.ctx);
    std::fs::create_dir_all(&index_dir).map_err(|e| other("create index dir", &e))?;
    let mut policy = profile_materialize(&spec.ctx, spec.mirror.clone());
    policy.rw_binds.push(Bind::rw(&index_dir, INDEX_MOUNT));
    let exec = SandboxGit::new(policy, bins);
    materialize_with(
        &exec,
        mirror,
        &source_id,
        &commit,
        Path::new("/src"),
        &Path::new(INDEX_MOUNT).join(INDEX_FILE),
        false,
    )
    .map_err(|e| other("materialize failed", &e))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn git_argv_orders_dir_config_then_args() {
        let call = GitCall {
            dir: Some(Path::new("/repo")),
            env: &[("GIT_DIR", "/repo")],
            config: &[
                ("core.hooksPath", "/dev/null"),
                ("fetch.fsckObjects", "true"),
            ],
            args: &["fetch", "/bundle-in/bundle"],
        };
        assert_eq!(
            git_argv(&call),
            [
                "git",
                "-C",
                "/repo",
                "-c",
                "core.hooksPath=/dev/null",
                "-c",
                "fetch.fsckObjects=true",
                "fetch",
                "/bundle-in/bundle"
            ]
        );
    }

    #[test]
    fn git_argv_without_dir_or_config_is_git_plus_args() {
        let call = GitCall {
            dir: None,
            env: &[],
            config: &[],
            args: &["init", "--bare", "/repo"],
        };
        assert_eq!(git_argv(&call), ["git", "init", "--bare", "/repo"]);
    }

    #[test]
    fn spec_and_report_round_trip_as_json() {
        let report = SourceReport {
            tips: vec!["aa".into()],
            commits: vec!["bb".into()],
            error: Some(SourceFail::Mismatch("tree differs".into())),
        };
        let back: SourceReport =
            serde_json::from_slice(&serde_json::to_vec(&report).unwrap()).unwrap();
        assert_eq!(back, report);
        // A report with only an error (the payload's failure path) still parses.
        let bare: SourceReport = serde_json::from_str(r#"{"error":{"other":"boom"}}"#).unwrap();
        assert_eq!(bare.error, Some(SourceFail::Other("boom".into())));
    }
}
