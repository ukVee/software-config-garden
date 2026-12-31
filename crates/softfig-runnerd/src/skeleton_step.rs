//! The runner-side skeleton extraction (spec remote-runner §7.2; pre-merge
//! review M1), run inside a `softfig-sandbox` profile.
//!
//! The materialized tree is attacker-supplied: walking it (symlinks, deep or
//! enormous directories, odd manifests) must not happen in the executor's own
//! context. [`extract_in_sandbox`] runs the runnerd binary in its
//! `--sandbox-skeleton` helper mode ([`helper_main`]) under [`profile_skeleton`]
//! — the tree read-only at `/src`, one writable output directory, no network,
//! no state root — and the host reads back only a tiny summary
//! ([`SkeletonSummary`]); the skeleton it hands the fetch step is the helper's
//! output directory, bound read-only there exactly as before.

use std::io::Read;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use softfig_sandbox::{Bind, JobContext, SKELETON_OUT, profile_skeleton};
use softfig_source::extract_skeleton;

use crate::error::{Error, Result};
use crate::executor::{
    RUNNERD_MOUNT, SKELETON_DIR, SKELETON_SUMMARY, SandboxBinaries, run_sandboxed,
};

/// The summary is a few counters and one toolchain string; a bigger file is a
/// helper gone wrong (or hostile), not a summary.
const MAX_SUMMARY_BYTES: u64 = 64 * 1024;

/// What the executor needs to know about the extracted skeleton (the
/// serializable half of `softfig_source::Skeleton`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SkeletonSummary {
    /// The toolchain the tree pins, if a `rust-toolchain(.toml)` was present.
    pub toolchain: Option<String>,
    pub manifests: usize,
    pub lockfiles: usize,
    pub stubs: usize,
}

/// An extracted skeleton: the work dir (kept alive by this value) holding the
/// skeleton tree, plus its summary.
pub struct ExtractedSkeleton {
    work: tempfile::TempDir,
    pub summary: SkeletonSummary,
}

impl ExtractedSkeleton {
    /// The skeleton tree the fetch step binds read-only at `/skeleton`.
    pub fn root(&self) -> PathBuf {
        self.work.path().join(SKELETON_DIR)
    }
}

/// The helper mode: `softfig-runnerd --sandbox-skeleton <src> <out>`. Runs
/// *inside* the sandbox; writes `<out>/skeleton/` and `<out>/summary.json`.
pub fn helper_main(src: &Path, out: &Path) -> std::result::Result<(), String> {
    let skel = extract_skeleton(src, &out.join(SKELETON_DIR)).map_err(|e| e.to_string())?;
    let summary = SkeletonSummary {
        toolchain: skel.toolchain,
        manifests: skel.manifests,
        lockfiles: skel.lockfiles,
        stubs: skel.stubs,
    };
    let json = serde_json::to_vec(&summary).map_err(|e| format!("encode summary: {e}"))?;
    std::fs::write(out.join(SKELETON_SUMMARY), json).map_err(|e| format!("write summary: {e}"))
}

/// Extract the skeleton of `ctx.src` inside the sandbox.
pub fn extract_in_sandbox(ctx: &JobContext, bins: &SandboxBinaries) -> Result<ExtractedSkeleton> {
    let work = tempfile::tempdir()?;
    let mut policy = profile_skeleton(ctx, work.path().to_path_buf());
    policy.ro_binds.push(Bind::ro(&bins.runnerd, RUNNERD_MOUNT));
    let cmd: Vec<String> = [RUNNERD_MOUNT, "--sandbox-skeleton", "/src", SKELETON_OUT]
        .map(String::from)
        .into();
    let out = run_sandboxed(&policy, &cmd, bins, false, false)?;
    if !out.status.success() {
        return Err(Error::Protocol(format!(
            "skeleton extraction failed ({}): {}",
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    let summary = read_summary(&work.path().join(SKELETON_SUMMARY))?;
    Ok(ExtractedSkeleton { work, summary })
}

fn read_summary(path: &Path) -> Result<SkeletonSummary> {
    let mut bytes = Vec::new();
    std::fs::File::open(path)?
        .take(MAX_SUMMARY_BYTES + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_SUMMARY_BYTES {
        return Err(Error::Protocol("skeleton summary is oversized".into()));
    }
    serde_json::from_slice(&bytes)
        .map_err(|e| Error::Protocol(format!("skeleton summary is malformed: {e}")))
}
