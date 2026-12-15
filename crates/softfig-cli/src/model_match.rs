//! The pure incremental prefix matcher behind the picker's type-to-narrow UX
//! (growlight-model-picker slice 002). No terminal I/O here — the raw-mode
//! picker (slice 003) feeds it the candidate list plus the typed prefix and
//! renders whatever comes back.
//!
//! Matching is by display name only, case-insensitively, and follows one rule
//! the picker leans on for correctness: an exact match beats a prefix match.
//! Without that, the router's `qwen3.6` alias (which resolves to
//! `qwen3.6-128k-ub2048`) would never auto-select, because the longer id also
//! starts with `qwen3.6`.

// growlight-model-picker slice 002: `match_models` is wired into the picker in
// slice 003; until then it (and `MatchState`) is reachable only from the tests.
#![allow(dead_code)]

use crate::model_sources::ModelCandidate;

/// The result of matching a typed prefix against the candidate list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MatchState {
    /// The candidates whose `display` matches `prefix`, in input order (stable,
    /// so the picker renders predictably).
    pub matches: Vec<ModelCandidate>,
    /// True exactly when one candidate remains — the picker auto-selects it
    /// with no Enter.
    pub unique: bool,
}

/// Match `prefix` against `candidates`' `display` names, case-insensitively.
///
/// Exact matches win over prefix matches: when `prefix` equals one display
/// (ignoring case) that candidate is the match even if other entries share it
/// as a prefix — `qwen3.6` is the unique match over `qwen3.6-128k-ub2048`, so
/// typing the full alias doesn't leave two ids ambiguous.
///
/// With an empty `prefix` every candidate matches, so `unique` is true only when
/// the whole list is a single candidate. The picker (slice 003) must not
/// auto-select on an empty prefix — that is a rendering decision, not this
/// function's.
pub fn match_models(candidates: &[ModelCandidate], prefix: &str) -> MatchState {
    let needle = prefix.to_lowercase();
    let exact: Vec<ModelCandidate> = candidates
        .iter()
        .filter(|c| c.display.to_lowercase() == needle)
        .cloned()
        .collect();
    let matches = if exact.is_empty() {
        candidates
            .iter()
            .filter(|c| c.display.to_lowercase().starts_with(&needle))
            .cloned()
            .collect()
    } else {
        exact
    };
    MatchState {
        unique: matches.len() == 1,
        matches,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A candidate whose `kind` is irrelevant to the matcher (it filters on
    /// `display` only).
    fn cand(display: &str) -> ModelCandidate {
        ModelCandidate {
            display: display.to_string(),
            spec: display.to_string(),
            kind: crate::model_sources::ModelKind::Router,
        }
    }

    fn displays(state: &MatchState) -> Vec<&str> {
        state.matches.iter().map(|c| c.display.as_str()).collect()
    }

    #[test]
    fn empty_prefix_matches_everything_and_is_not_unique() {
        let cands = [
            cand("claude"),
            cand("reasoning"),
            cand("qwen3.6-128k-ub2048"),
        ];
        let state = match_models(&cands, "");
        assert_eq!(
            displays(&state),
            ["claude", "reasoning", "qwen3.6-128k-ub2048"]
        );
        assert!(!state.unique);
    }

    #[test]
    fn a_single_candidate_list_is_unique_even_on_an_empty_prefix() {
        // "unique == true exactly when one candidate remains" is the literal
        // contract; the picker suppresses auto-select on an empty prefix.
        let state = match_models(&[cand("reasoning")], "");
        assert!(state.unique);
        assert_eq!(displays(&state), ["reasoning"]);
    }

    #[test]
    fn a_single_letter_narrows_but_does_not_auto_select() {
        let cands = [
            cand("qwen3.6-128k-ub2048"),
            cand("qwen4-128k"),
            cand("reasoning"),
        ];
        let state = match_models(&cands, "q");
        assert_eq!(displays(&state), ["qwen3.6-128k-ub2048", "qwen4-128k"]);
        assert!(!state.unique);
    }

    #[test]
    fn narrowing_to_a_unique_prefix_auto_selects() {
        let cands = [
            cand("qwen3.6-128k-ub2048"),
            cand("qwen3.6-mtp-96k-ub1024"),
            cand("qwen4-128k"),
        ];
        // `qwen4` disambiguates to exactly one candidate.
        let state = match_models(&cands, "qwen4");
        assert_eq!(displays(&state), ["qwen4-128k"]);
        assert!(state.unique);
        // `qwen3` is still ambiguous: two presets share the prefix.
        assert!(!match_models(&cands, "qwen3").unique);
        assert_eq!(displays(&match_models(&cands, "qwen3")).len(), 2);
        // One more character collapses it to the MTP preset.
        let state = match_models(&cands, "qwen3.6-m");
        assert_eq!(displays(&state), ["qwen3.6-mtp-96k-ub1024"]);
        assert!(state.unique);
    }

    #[test]
    fn exact_match_beats_prefix() {
        // `qwen3.6` is an alias (candidate) AND a prefix of the longer id. An
        // exact match must resolve to the alias alone, not leave both.
        let cands = [
            cand("qwen3.6-128k-ub2048"),
            cand("qwen3.6"),
            cand("qwen3.6-mtp-96k-ub1024"),
        ];
        let state = match_models(&cands, "qwen3.6");
        assert_eq!(displays(&state), ["qwen3.6"]);
        assert!(state.unique);
    }

    #[test]
    fn matching_is_case_insensitive() {
        let cands = [cand("claude:opus"), cand("qwen4-128k")];
        assert_eq!(displays(&match_models(&cands, "CLAUDE")), ["claude:opus"]);
        assert_eq!(
            displays(&match_models(&cands, "Qwen4-128K")),
            ["qwen4-128k"]
        );
        // Exact match still wins when the case differs from the display.
        let state = match_models(&[cand("qwen3.6"), cand("qwen3.6-128k-ub2048")], "QWEN3.6");
        assert_eq!(displays(&state), ["qwen3.6"]);
        assert!(state.unique);
    }

    #[test]
    fn no_match_is_an_empty_non_unique_state() {
        let cands = [cand("claude"), cand("reasoning")];
        let state = match_models(&cands, "zzz");
        assert!(state.matches.is_empty());
        assert!(!state.unique);
    }
}
