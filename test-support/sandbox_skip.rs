//! The loud-skip policy shared by every sandbox-dependent integration test
//! (`#[path]`-included, so one definition serves all crates' test binaries).
//!
//! A test whose sandbox preconditions are unmet FAILS unless the caller opted out
//! with exactly `SOFTFIG_SANDBOX_SKIP=1`. Any other value — `0`, empty, `false` —
//! is not an opt-out: a skipped sandbox property must be loud in the gate, never
//! a silent `ok` (review 041 M14, 063 D14). CI installs the preconditions and
//! leaves the variable unset; see `.github/workflows/ci.yml`.

/// `true` only for the literal value `1`.
pub fn opt_out(raw: Option<&str>) -> bool {
    raw == Some("1")
}

/// The opt-out env var: when `1`, a test whose sandbox preconditions are unmet
/// skips (returns early) instead of failing.
pub fn skip_allowed() -> bool {
    opt_out(std::env::var("SOFTFIG_SANDBOX_SKIP").ok().as_deref())
}

/// Returns `true` when the test should skip: the preconditions are unmet AND the
/// caller opted out. With no opt-out, an unmet precondition panics (fails loud).
pub fn loud_skip(reason: &str) -> bool {
    if skip_allowed() {
        eprintln!("SKIPPED: {reason} (SOFTFIG_SANDBOX_SKIP=1)");
        true
    } else {
        panic!(
            "{reason}: sandbox property untested — set SOFTFIG_SANDBOX_SKIP=1 to skip explicitly"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::opt_out;

    #[test]
    fn only_the_literal_one_opts_out() {
        assert!(opt_out(Some("1")));
        for not_an_opt_out in [
            None,
            Some(""),
            Some("0"),
            Some("false"),
            Some("no"),
            Some("true"),
            Some("11"),
        ] {
            assert!(
                !opt_out(not_an_opt_out),
                "{not_an_opt_out:?} must not opt out"
            );
        }
    }
}
