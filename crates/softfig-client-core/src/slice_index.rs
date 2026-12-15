//! Slice-index parsing and derived slice status: the managed index in a
//! milestone `CLAUDE.md`, and the display status worked out from it.
//!
//! This `SliceStatus` is a derived display enum, not `queue_v2::SliceStatus`.

/// One slice parsed from a milestone `CLAUDE.md`'s managed slice index. `path`
/// is the link target verbatim (milestone-relative, e.g.
/// `slices/001-backlog-tree.md`) — the caller resolves it against the milestone
/// dir. `reviewed` is the index's Reviewed cell (`None` when blank = not yet
/// reviewed).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SliceRow {
    pub num: String,
    pub title: String,
    pub path: String,
    pub reviewed: Option<String>,
}

const SLICE_INDEX_OPEN: &str = "<!-- softfig:index slices -->";
const SLICE_INDEX_CLOSE: &str = "<!-- /softfig:index slices -->";

/// Parse the slice rows out of a milestone `CLAUDE.md`'s managed slice index
/// (`<!-- softfig:index slices -->` … `<!-- /softfig:index slices -->`). Each
/// data row is `| NNN | [title](slices/NNN-slug.md) | Reviewed |`; the header,
/// separator, and malformed rows are skipped. Pure — no IO.
pub fn parse_slice_index(md: &str) -> Vec<SliceRow> {
    let mut out = Vec::new();
    let mut in_region = false;
    for line in md.lines() {
        let trimmed = line.trim();
        if trimmed.contains(SLICE_INDEX_CLOSE) {
            break;
        }
        if trimmed.contains(SLICE_INDEX_OPEN) {
            in_region = true;
            continue;
        }
        if !in_region || !trimmed.starts_with('|') {
            continue;
        }
        let cells = split_table_row(trimmed);
        if cells.len() != 3 {
            continue;
        }
        if cells[0].eq_ignore_ascii_case("#") {
            continue; // header
        }
        if cells
            .iter()
            .all(|c| !c.is_empty() && c.chars().all(|ch| ch == '-' || ch == ':'))
        {
            continue; // separator
        }
        let Some((title, path)) = parse_md_link(&cells[1]) else {
            continue;
        };
        let reviewed = match cells[2].trim() {
            "" => None,
            r => Some(r.to_string()),
        };
        out.push(SliceRow {
            num: cells[0].clone(),
            title,
            path,
            reviewed,
        });
    }
    out
}

/// Split a `|`-delimited markdown table row into trimmed cell strings,
/// honouring `\|` as a literal pipe (the managed-table escape) and dropping the
/// border pipes.
fn split_table_row(line: &str) -> Vec<String> {
    let inner = line.trim().trim_start_matches('|').trim_end_matches('|');
    let mut cells = Vec::new();
    let mut cur = String::new();
    let mut chars = inner.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\\' if chars.peek() == Some(&'|') => {
                cur.push('|');
                chars.next();
            }
            '|' => {
                cells.push(cur.trim().to_string());
                cur.clear();
            }
            _ => cur.push(c),
        }
    }
    cells.push(cur.trim().to_string());
    cells
}

/// Extract `(title, target)` from a `[title](target)` markdown link, or `None`.
fn parse_md_link(cell: &str) -> Option<(String, String)> {
    let rest = cell.trim().strip_prefix('[')?;
    let close = rest.find("](")?;
    let title = rest[..close].to_string();
    let target = rest[close + 2..].strip_suffix(')')?;
    Some((title, target.to_string()))
}

/// A slice's status, derived (no backlog schema change) rather than stored.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SliceStatus {
    Active,
    AwaitingSmoke,
    Done,
    Queued,
}

impl SliceStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            SliceStatus::Active => "active",
            SliceStatus::AwaitingSmoke => "awaiting-smoke",
            SliceStatus::Done => "done",
            SliceStatus::Queued => "queued",
        }
    }
}

/// Derive a slice's **file-derived** status:
/// * `awaiting-smoke` — reviewed **and** its file has a `## Deferred
///   verification` section (a manual smoke still owed);
/// * `done` — reviewed, no pending smoke;
/// * `queued` — not yet reviewed.
///
/// The fourth status, `active` (the slice the live baton is working right now),
/// is **not** derived here: it is a live overlay applied by `BacklogTree::visible`
/// from `BacklogTree::set_active` (both in `softfig-tui::tree`), because it moves as the loop advances and must
/// not clobber the stored file-derived base status.
///
/// `body` is the slice file's contents when loaded (`None` until the right-pane
/// viewer reads it in slice 002, so the awaiting-smoke refinement lights up
/// then).
pub fn derive_slice_status(reviewed: Option<&str>, body: Option<&str>) -> SliceStatus {
    match reviewed {
        None => SliceStatus::Queued,
        Some(_) if matches!(body, Some(b) if b.contains("## Deferred verification")) => {
            SliceStatus::AwaitingSmoke
        }
        Some(_) => SliceStatus::Done,
    }
}

/// Clamp a slice's file-derived status to its parent milestone's **authoritative**
/// queue-table status (task 045).
///
/// [`derive_slice_status`] reads the slice's "Reviewed" cell, but that is a
/// documentation-freshness stamp set when the slice *spec* was authored — it says
/// nothing about whether the code was built. So a milestone that was spec-reviewed
/// during planning but never started has every slice carrying a Reviewed date, and
/// the raw file-derived status would render them all `done`. There is no
/// machine-readable per-slice completion flag in the backlog; completion is tracked
/// only at the milestone level (the queue table). So the honest display status is
/// the file-derived one clamped to the milestone:
///
/// * milestone `done` ⇒ every slice `done`;
/// * milestone `active` ⇒ keep the file-derived status (the only case where
///   per-slice differentiation is real; the live-baton `active` overlay is applied
///   on top by `BacklogTree::visible` in `softfig-tui::tree`);
/// * milestone not-started (`queued`/`deferred`/`blocked`/anything else) ⇒ nothing
///   is built yet, so every slice reads `queued` regardless of its Reviewed cell.
pub fn clamp_slice_status(milestone_status: &str, derived: SliceStatus) -> SliceStatus {
    match milestone_status {
        "done" => SliceStatus::Done,
        "active" => derived,
        _ => SliceStatus::Queued,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE_INDEX: &str = "\
# backlog: some milestone

<!-- softfig:index slices -->

| # | Note | Reviewed |
|---|------|----------|
| 001 | [Left pane \\| navigable tree](slices/001-backlog-tree.md) | 2026-07-14 |
| 002 | [Right-pane md viewer](slices/002-right-pane-md-viewer.md) |  |

<!-- /softfig:index slices -->

## Not the index
| 999 | [ignored](slices/999-nope.md) | 2020-01-01 |
";

    #[test]
    fn parse_slice_index_extracts_link_and_reviewed() {
        let rows = parse_slice_index(SAMPLE_INDEX);
        assert_eq!(rows.len(), 2, "only the two in-region rows");
        assert_eq!(rows[0].num, "001");
        // the `\|` escape in the title round-trips to a literal pipe
        assert_eq!(rows[0].title, "Left pane | navigable tree");
        assert_eq!(rows[0].path, "slices/001-backlog-tree.md");
        assert_eq!(rows[0].reviewed.as_deref(), Some("2026-07-14"));
        // a blank Reviewed cell → not-yet-reviewed
        assert_eq!(rows[1].num, "002");
        assert_eq!(rows[1].path, "slices/002-right-pane-md-viewer.md");
        assert_eq!(rows[1].reviewed, None);
    }

    #[test]
    fn parse_slice_index_absent_region_is_empty() {
        assert!(parse_slice_index("# just a doc\n\nno index here").is_empty());
    }

    #[test]
    fn derive_slice_status_each_state() {
        // reviewed + a Deferred verification section → awaiting-smoke
        let smoke = "## Finish criteria\n...\n## Deferred verification\nrun on-device";
        assert_eq!(
            derive_slice_status(Some("2026-07-14"), Some(smoke)),
            SliceStatus::AwaitingSmoke
        );
        // reviewed, no pending smoke → done
        assert_eq!(
            derive_slice_status(Some("2026-07-14"), Some("## Finish criteria\nall unit")),
            SliceStatus::Done
        );
        // reviewed but body not yet loaded → done (no smoke signal)
        assert_eq!(
            derive_slice_status(Some("2026-07-14"), None),
            SliceStatus::Done
        );
        // not reviewed → queued
        assert_eq!(derive_slice_status(None, None), SliceStatus::Queued);
    }

    #[test]
    fn clamp_slice_status_by_milestone() {
        use SliceStatus::*;
        // Milestone in flight → the file-derived status passes through unchanged.
        assert_eq!(clamp_slice_status("active", Done), Done);
        assert_eq!(clamp_slice_status("active", AwaitingSmoke), AwaitingSmoke);
        assert_eq!(clamp_slice_status("active", Queued), Queued);
        // Milestone finished → every slice is done.
        assert_eq!(clamp_slice_status("done", Queued), Done);
        assert_eq!(clamp_slice_status("done", AwaitingSmoke), Done);
        // Not started (any non-active/done status) → queued, Reviewed cell or not.
        for st in ["queued", "deferred", "blocked", "unknown"] {
            assert_eq!(clamp_slice_status(st, Done), Queued, "{st}");
            assert_eq!(clamp_slice_status(st, AwaitingSmoke), Queued, "{st}");
        }
    }
}
