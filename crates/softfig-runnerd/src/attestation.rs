//! The signed canonical-JSON job attestation (spec remote-runner §8).
//!
//! The types live in `softfig-net` ([`softfig_net::job_attest`]) so the
//! requester verifies the very bytes the runner signs, with one canonical
//! `hash()` on both sides (task 087 / review 041 M2). This module re-exports
//! them so existing `softfig_runnerd::attestation::*` paths keep working.

pub use softfig_net::job_attest::{
    ArtifactEntry, EnvBinding, ExitInfo, JobAttestation, SignedAttestation, SourceRef,
    ToolchainInfo, ATTEST_DOMAIN,
};
