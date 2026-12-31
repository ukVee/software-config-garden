//! `softfig-source` — the remote runner's source step (spec remote-runner §4):
//! snapshot a git worktree into an immutable tree, transfer only the missing
//! objects over a have/want bundle, and ingest/verify/materialize it on the
//! runner behind the [`SourceBackend`] trait.
//!
//! Git is implementation #1; the trait and the typed [`SourceId`] /
//! [`repo_key`] carry the format + genesis so a softfig project-VCS backend
//! slots in later without a wire change.
//!
//! The fetch step (spec §7.2, slice 005) adds [`extract_skeleton`]: reduce the
//! materialized tree to its manifests + lockfile + toolchain file with empty
//! target stubs, so `cargo fetch --locked` resolves the dependency graph with
//! no repo-authored code present.
//!
//! This crate holds **no signing secrets** and knows nothing about the Noise
//! transport: it produces and consumes bundle bytes, and the caller
//! (`softfig-net` on the requester, `softfig-runnerd` on the runner) moves them
//! as `SourceHave`/`SourceChunk` frames.

#![forbid(unsafe_code)]

pub mod backend;
pub mod error;
pub mod git;
pub mod repo_key;
pub mod skeleton;
pub mod source_id;

pub use backend::{GitBackend, SourceBackend, bundle, ref_name, snapshot};
pub use error::{Error, Result};
pub use git::{
    GitCall, GitExec, HaveTips, HostGit, RUNNER_GIT_CONFIG, SNAPSHOT_AUTHOR_EMAIL,
    SNAPSHOT_AUTHOR_NAME, SNAPSHOT_MESSAGE, Snapshot, SubmodulePolicy, TIP_LIMIT, create_bundle,
    git_result, ingest_bundle, ingest_bundle_with, init_mirror_with, materialize, materialize_with,
    negotiate_tips, negotiate_tips_with, object_format, root_commits, snapshot_ref, snapshot_repo,
    verify_snapshot, verify_snapshot_with,
};
pub use repo_key::{REPO_KEY_DOMAIN, repo_key};
pub use skeleton::{Skeleton, extract_skeleton};
pub use source_id::{SourceFormat, SourceId};
