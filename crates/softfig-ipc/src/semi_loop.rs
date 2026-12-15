//! Semi-auto loops on disk (report 203): each loop is `<runtime>/semi/<id>/`,
//! and its `baton.md` is the loop's only registration. The frontmatter
//! `session: <id>` is the single-writer lease that keeperd checks a roll verb's
//! stamp against (owner ruling 2). Because the check reads the disk, it still
//! holds after a daemon restart.
//!
//! Two notions, kept apart (ruling 8):
//! - **open**: the loop's dir and baton exist and the baton names the loop.
//!   `growlight loop close` archives the dir, which closes the loop. A stamp that
//!   names no open loop (stale, closed, or forged) is refused `not_a_semi_loop`.
//! - **claiming**: an open loop's `item:` is its claim only while the baton
//!   status is non-terminal. `ITEM_COMPLETE`, `ITEM_DEFERRED` (the deferred park)
//!   and `QUEUE_EMPTY` release it. There is no timeout. A roll naming an item
//!   another loop claims is refused `entry_claimed_by_semi` (ruling 6).
//!
//! Pure over a runtime path: no daemon, no socket. Callers resolve the runtime
//! dir themselves ([`default_runtime_dir`] is the shared default).

use std::fmt;
use std::path::{Path, PathBuf};

use crate::baton::parse_baton;
use crate::member::is_semi_loop_id;

/// The subdir of the growlight runtime dir that holds one dir per loop.
pub const SEMI_DIR: &str = "semi";

/// The growlight runtime dir: `$XDG_CONFIG_HOME/softfig/growlight`, falling
/// back to `$HOME/.config/softfig/growlight`. `None` when neither is set.
pub fn default_runtime_dir() -> Option<PathBuf> {
    let base = match std::env::var_os("XDG_CONFIG_HOME") {
        Some(v) if !v.is_empty() => PathBuf::from(v),
        _ => PathBuf::from(std::env::var_os("HOME").filter(|v| !v.is_empty())?).join(".config"),
    };
    Some(base.join("softfig").join("growlight"))
}

/// A loop's own dir, `<runtime>/semi/<id>/`.
pub fn loop_dir(runtime: &Path, id: &str) -> PathBuf {
    runtime.join(SEMI_DIR).join(id)
}

/// A loop's baton, `<runtime>/semi/<id>/baton.md`.
pub fn loop_baton(runtime: &Path, id: &str) -> PathBuf {
    loop_dir(runtime, id).join("baton.md")
}

/// The frontmatter `session:` of a baton, if any.
pub fn baton_session(baton: &str) -> Option<&str> {
    let mut lines = baton.lines();
    if lines.next().map(str::trim) != Some("---") {
        return None;
    }
    lines
        .map(str::trim)
        .take_while(|l| *l != "---")
        .find_map(|l| l.strip_prefix("session:"))
        .map(|v| v.trim().trim_matches(|c| c == '"' || c == '\''))
        .filter(|v| !v.is_empty())
}

/// Whether a loop baton with this status still claims its item (ruling 8).
/// Only the two item boundaries and `QUEUE_EMPTY` release it. A blocked,
/// halted, stuck or unknown loop keeps its item.
pub fn status_claims(status: Option<&str>) -> bool {
    !matches!(
        status,
        Some("ITEM_COMPLETE" | "ITEM_DEFERRED" | "QUEUE_EMPTY")
    )
}

/// One open loop, read from its baton.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SemiLoop {
    pub id: String,
    pub status: Option<String>,
    pub item: Option<String>,
    pub slice: Option<String>,
}

impl SemiLoop {
    /// The item this loop claims, if it claims one now.
    pub fn claim(&self) -> Option<&str> {
        self.item
            .as_deref()
            .filter(|_| status_claims(self.status.as_deref()))
    }
}

/// Read loop `id` if it is open: a well-formed id, a readable baton, and a
/// `session:` naming the same id.
pub fn read_loop(runtime: &Path, id: &str) -> Option<SemiLoop> {
    if !is_semi_loop_id(id) {
        return None;
    }
    let text = std::fs::read_to_string(loop_baton(runtime, id)).ok()?;
    if baton_session(&text) != Some(id) {
        return None;
    }
    let view = parse_baton(&text);
    Some(SemiLoop {
        id: id.to_string(),
        status: view.status,
        item: view.item,
        slice: view.slice,
    })
}

/// Every open loop under `<runtime>/semi/`, sorted by id. Dirs that are not
/// open loops (a junk name, no baton, a mismatched session) are skipped.
pub fn open_loops(runtime: &Path) -> Vec<SemiLoop> {
    let Ok(dirs) = std::fs::read_dir(runtime.join(SEMI_DIR)) else {
        return Vec::new();
    };
    let mut loops: Vec<SemiLoop> = dirs
        .filter_map(Result::ok)
        .filter_map(|d| read_loop(runtime, d.file_name().to_str()?))
        .collect();
    loops.sort_by(|a, b| a.id.cmp(&b.id));
    loops
}

/// The queue entry an item names: its top segment (a sub-milestone's slice
/// holds `<parent>/<sub>`, and the queue row is the parent's).
pub fn entry_of(item: &str) -> &str {
    item.split('/').next().unwrap_or(item)
}

/// `(entry, loop id)` for each entry an open loop claims now, sorted by loop
/// id. An unreadable runtime dir reads as no claims.
pub fn claimed_entries(runtime: &Path) -> Vec<(String, String)> {
    open_loops(runtime)
        .into_iter()
        .filter_map(|l| Some((entry_of(l.claim()?).to_string(), l.id.clone())))
        .collect()
}

/// The baton statuses a loop waits on the owner in. `growlight_block` hands
/// one on, and the owner's answer on the bus lifts it (ruling 7).
pub const BLOCKED_STATUSES: &[&str] = &["BLOCKED_ON_HUMAN", "STUCK"];

/// A blocked loop baton, answered by the owner on bus message `number`
/// (ruling 7). The frontmatter `status:` becomes `IN_PROGRESS`, and the answer
/// is appended as an `## Owner answer` section, so the loop's next session
/// reads it at boot. The rest of the baton stays as written. `None` when the
/// baton has no closed frontmatter or its status is not a blocked one.
pub fn answer_baton(baton: &str, number: u32, answer: &str) -> Option<String> {
    let mut lines = baton.split_inclusive('\n');
    let first = lines.next()?;
    if first.trim() != "---" {
        return None;
    }
    let mut out = String::with_capacity(baton.len() + answer.len() + 48);
    out.push_str(first);
    let (mut swapped, mut closed) = (false, false);
    for line in lines.by_ref() {
        let t = line.trim();
        if t == "---" {
            out.push_str(line);
            closed = true;
            break;
        }
        if !swapped && let Some(v) = t.strip_prefix("status:") {
            if !BLOCKED_STATUSES.contains(&v.trim().trim_matches(['"', '\''])) {
                return None;
            }
            out.push_str("status: IN_PROGRESS\n");
            swapped = true;
            continue;
        }
        out.push_str(line);
    }
    if !(closed && swapped) {
        return None;
    }
    out.extend(lines);
    if !out.ends_with('\n') {
        out.push('\n');
    }
    out.push_str(&format!(
        "\n## Owner answer (bus #{number})\n\n{}\n",
        answer.trim()
    ));
    Some(out)
}

/// Why a semi loop's roll verb was refused before it touched anything.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SemiRollRefusal {
    /// The stamp names no open loop: malformed, closed, never minted, or a
    /// baton whose `session:` is another loop's.
    NotASemiLoop { id: String },
    /// The handed-on baton names an item another open loop claims.
    EntryClaimedBySemi { item: String, holder: String },
}

impl SemiRollRefusal {
    /// The refusal code, in the same snake_case family as growlightd's.
    pub fn code(&self) -> &'static str {
        match self {
            Self::NotASemiLoop { .. } => "not_a_semi_loop",
            Self::EntryClaimedBySemi { .. } => "entry_claimed_by_semi",
        }
    }
}

impl fmt::Display for SemiRollRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotASemiLoop { id } => write!(
                f,
                "not_a_semi_loop: {id:?} names no open semi loop (no semi/<id>/baton.md \
                 with session: {id}); `softfig growlight status` lists the open loops"
            ),
            Self::EntryClaimedBySemi { item, holder } => write!(
                f,
                "entry_claimed_by_semi: {item:?} is claimed by open loop {holder}; \
                 pick another item, or the owner closes that loop \
                 (`softfig growlight loop close {holder}`)"
            ),
        }
    }
}

/// The open loop a roll verb's stamp names, or `not_a_semi_loop`.
pub fn authorize(runtime: &Path, stamp: &str) -> Result<SemiLoop, SemiRollRefusal> {
    read_loop(runtime, stamp).ok_or_else(|| SemiRollRefusal::NotASemiLoop {
        id: stamp.to_string(),
    })
}

/// Refuse when an open loop other than `me` claims `item`.
pub fn check_claim(runtime: &Path, me: &str, item: &str) -> Result<(), SemiRollRefusal> {
    match open_loops(runtime)
        .into_iter()
        .find(|l| l.id != me && l.claim() == Some(item))
    {
        Some(holder) => Err(SemiRollRefusal::EntryClaimedBySemi {
            item: item.to_string(),
            holder: holder.id,
        }),
        None => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: &str = "semi-0f8e2c4a-1b2c-4d3e-8f9a-0123456789ab";
    const B: &str = "semi-1f8e2c4a-1b2c-4d3e-8f9a-0123456789ab";

    fn baton(session: &str, status: &str, item: &str) -> String {
        format!(
            "---\nmode: semi\nsession: {session}\nstatus: {status}\nitem: {item}\nslice: 002\n---\n\n# NEXT ACTION\nx\n"
        )
    }

    fn put(rt: &Path, id: &str, text: &str) {
        std::fs::create_dir_all(loop_dir(rt, id)).unwrap();
        std::fs::write(loop_baton(rt, id), text).unwrap();
    }

    #[test]
    fn session_is_read_from_the_frontmatter_only() {
        assert_eq!(baton_session(&baton(A, "IN_PROGRESS", "x")), Some(A));
        assert_eq!(
            baton_session("---\nsession: \"semi-x\"\n---\n"),
            Some("semi-x")
        );
        assert_eq!(
            baton_session("---\nstatus: X\n---\nsession: semi-x\n"),
            None
        );
        assert_eq!(baton_session("session: semi-x\n"), None);
    }

    #[test]
    fn only_item_boundaries_and_queue_empty_release_a_claim() {
        for s in ["ITEM_COMPLETE", "ITEM_DEFERRED", "QUEUE_EMPTY"] {
            assert!(!status_claims(Some(s)), "{s}");
        }
        for s in [
            "IN_PROGRESS",
            "BLOCKED_ON_HUMAN",
            "HALTED_RATE_LIMIT",
            "STUCK",
            "WAT",
        ] {
            assert!(status_claims(Some(s)), "{s}");
        }
        assert!(status_claims(None));
    }

    #[test]
    fn a_stamp_must_name_an_open_loop_whose_baton_names_it() {
        let rt = tempfile::tempdir().unwrap();
        let rt = rt.path();
        // Never minted.
        assert_eq!(authorize(rt, A).unwrap_err().code(), "not_a_semi_loop");
        // Malformed: refused before any path is built from it.
        assert!(authorize(rt, "semi-../../etc").is_err());
        // A baton carrying another loop's session (a copied or forged dir).
        put(rt, A, &baton(B, "IN_PROGRESS", "x"));
        assert!(authorize(rt, A).is_err());
        // Open, even at QUEUE_EMPTY (a freshly seeded loop must be able to roll).
        put(rt, A, &baton(A, "QUEUE_EMPTY", "null"));
        let l = authorize(rt, A).unwrap();
        assert_eq!((l.id.as_str(), l.item), (A, None));
        // Closed: the dir was archived away.
        std::fs::remove_dir_all(loop_dir(rt, A)).unwrap();
        assert!(authorize(rt, A).is_err());
    }

    #[test]
    fn another_open_loops_live_item_is_claimed_but_mine_and_released_ones_are_not() {
        let rt = tempfile::tempdir().unwrap();
        let rt = rt.path();
        put(rt, A, &baton(A, "BLOCKED_ON_HUMAN", "acv-m2"));
        put(rt, B, &baton(B, "IN_PROGRESS", "other"));
        std::fs::create_dir_all(rt.join(SEMI_DIR).join("junk")).unwrap();
        assert_eq!(open_loops(rt).len(), 2);

        let r = check_claim(rt, B, "acv-m2").unwrap_err();
        assert_eq!(r.code(), "entry_claimed_by_semi");
        assert!(r.to_string().contains(A));
        // A loop never blocks itself.
        assert!(check_claim(rt, A, "acv-m2").is_ok());
        // A deferred park releases the item.
        put(rt, A, &baton(A, "ITEM_DEFERRED", "acv-m2"));
        assert!(check_claim(rt, B, "acv-m2").is_ok());
    }

    #[test]
    fn an_answer_lifts_only_a_blocked_baton_and_carries_the_answer() {
        for status in BLOCKED_STATUSES {
            let out = answer_baton(&baton(A, status, "acv-m2"), 41, "  use plan B \n").unwrap();
            let view = parse_baton(&out);
            assert_eq!(view.status.as_deref(), Some("IN_PROGRESS"));
            assert_eq!(view.item.as_deref(), Some("acv-m2"));
            assert_eq!(baton_session(&out), Some(A));
            assert!(out.contains("# NEXT ACTION\nx\n"), "{out}");
            assert!(
                out.ends_with("\n## Owner answer (bus #41)\n\nuse plan B\n"),
                "{out}"
            );
        }
        for status in ["IN_PROGRESS", "ITEM_COMPLETE", "QUEUE_EMPTY"] {
            assert_eq!(answer_baton(&baton(A, status, "acv-m2"), 1, "a"), None);
        }
        // A `status:` below the frontmatter is body text, not the head.
        assert_eq!(
            answer_baton("---\nsession: x\n---\nstatus: STUCK\n", 1, "a"),
            None
        );
        assert_eq!(answer_baton("status: STUCK\n", 1, "a"), None);
        assert_eq!(answer_baton("---\nstatus: STUCK\n", 1, "a"), None);
    }
}
