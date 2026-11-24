//! The trusted fetch step (spec remote-runner §7.2, slice 005): `cargo fetch
//! --locked` against an extracted skeleton, inside the `profile_fetch` sandbox,
//! behind the allowlisting egress proxy. No repo-authored code runs here.
//!
//! Slice 005 lands the *mechanism* and its proof: the skeleton extraction and
//! the proxy primitives (chunk 1), and the Unix-socket proxy listener, the
//! in-namespace forwarder, the `profile_run_egress` variant and the
//! fetch-harness integration test (chunk 2). The actual job-lifecycle wiring —
//! invoking the fetch step inside [`crate::wire::WireServer::serve_source`] and
//! mapping its `toolchain-missing` failure to a `JobReject` — lands in slice
//! 006, when the run step runs.

/// The exact command the owner runs to install a toolchain the runner lacks
/// (spec §7.2: "the owner runs `softfig runner toolchain add <spec>`").
pub fn toolchain_add_command(spec: &str) -> String {
    format!("softfig runner toolchain add {spec}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn toolchain_add_command_names_the_spec() {
        assert_eq!(
            toolchain_add_command("1.85.0"),
            "softfig runner toolchain add 1.85.0"
        );
    }
}
