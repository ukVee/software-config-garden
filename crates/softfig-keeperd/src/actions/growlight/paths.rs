//! growlight pillar path templates, doc templates, and validators.
//!
//! The single source of truth for where every growlight artifact lives and
//! what its daemon-stamped skeleton looks like. The Phase-1 MCP verbs
//! (`log_baton`, `add_backlog_item`, `add_slice`, `set_item_status`) write
//! through here, and the Phase-2 scaffolder (`softfig growlight init`) is
//! meant to reuse the same helpers — spec-growlight.md §11 ("via the same
//! internal machinery as the MCP verbs"). Generalized + lowercase per the
//! garden filename rule; ids are ordinary `[a-z0-9-]` slugs.

use softfig_ipc::ErrorKind;

/// The garden-relative pillar root.
pub const PILLAR: &str = "growlight";

/// Managed-region tag for the authoritative backlog queue table (hosted in
/// `growlight/backlog/CLAUDE.md`). Status + order live only here. This is the
/// implicit **default** queue's region; named queues get `queue:<name>`
/// regions in the same doc (see [`super::queues`]).
pub const QUEUE_TAG: &str = "queue";

/// Managed-region tag for the multi-queue *registry* (queue name → bound repo),
/// also hosted in `growlight/backlog/CLAUDE.md`. Absent until the first
/// `add_queue`, so a default-only garden is unchanged.
pub const QUEUES_TAG: &str = "queues";

/// The two backlog item kinds.
pub const ITEM_TYPES: [&str; 2] = ["milestone", "task"];
/// The status lattice an item moves through. `deferred` is non-terminal: the
/// loop parks an item there when its only remaining finish criteria are manual
/// smoketests the agent physically can't run (a second device, a live TTY,
/// multicast, hardware), then drains on to the next item — distinct from
/// `blocked`, the genuine stop for "the agent can't proceed without a human."
pub const STATUSES: [&str; 5] = ["queued", "active", "done", "blocked", "deferred"];
/// The four move targets `reorder_backlog_item` accepts.
pub const POSITIONS: [&str; 4] = ["top", "bottom", "before", "after"];

// ---- path templates ----------------------------------------------------

/// Backlog root. Part of the path vocabulary the Phase-2 `growlight init`
/// scaffolder creates; not yet read by the verbs, which target leaf docs.
#[allow(dead_code)]
pub fn backlog_dir() -> String {
    format!("{PILLAR}/backlog")
}

/// The pillar's top routing/map doc. Created by the Phase-2 scaffolder.
pub fn pillar_claude(keyfile: &str) -> String {
    format!("{PILLAR}/{keyfile}")
}

/// The injected operating contract (embedded-template-sourced) — the
/// single-agent self-pull variant (step 7 self-pulls the next item), injected by
/// the semi-auto interactive `growlight start` loop (autonomous runs use the
/// fleet variant — [`protocol_fleet_md`]).
pub fn protocol_md() -> String {
    format!("{PILLAR}/protocol.md")
}

/// The fleet-member operating contract (embedded-template-sourced) — identical
/// to [`protocol_md`] through step 6, but step 7 does NOT self-pull: the
/// orchestrator owns the queue and claims each member's next part
/// (fleet-member-model slice 002). growlightd injects THIS variant into every
/// fleet member's SessionStart hook; the single-agent loop keeps [`protocol_md`].
pub fn protocol_fleet_md() -> String {
    format!("{PILLAR}/protocol-fleet.md")
}

/// The queue-v2 fleet-member operating contract (embedded-template-sourced) —
/// the legacy [`protocol_fleet_md`] plus the §10 v2 changes (the roll verbs, the
/// cap, planning, declared lines). growlightd injects THIS variant instead of
/// [`protocol_fleet_md`] when `queue = "v2"` (queue-v2-git slice 005); the
/// legacy file stays unchanged until the migration session retires it.
pub fn protocol_fleet_v2_md() -> String {
    format!("{PILLAR}/protocol-fleet-v2.md")
}

/// The claude-memory rules, read half (embedded-template-sourced): injected into
/// every opencode session after the garden map (opencode-v2-repin slice 005). The
/// path is [`softfig_ipc::opencode::MEMORY_READ_RULES`], the one the generators
/// reference; a test pins the two together.
pub fn memory_read_md() -> String {
    format!("{PILLAR}/memory-read.md")
}

/// The claude-memory rules, write half (embedded-template-sourced): injected only
/// into opencode sessions that may write memory
/// ([`softfig_ipc::opencode::MEMORY_WRITE_RULES`]).
pub fn memory_write_md() -> String {
    format!("{PILLAR}/memory-write.md")
}

/// The editable two-budget policy (embedded-template-sourced).
pub fn session_policy_md() -> String {
    format!("{PILLAR}/session-policy.md")
}

/// Routing doc that hosts the queue table.
pub fn backlog_claude(keyfile: &str) -> String {
    format!("{PILLAR}/backlog/{keyfile}")
}

/// Routing doc for the append-only baton-log folder.
pub fn baton_log_claude(keyfile: &str) -> String {
    format!("{PILLAR}/baton-log/{keyfile}")
}

/// A milestone's dir. The verbs target [`milestone_claude`] /
/// [`slices_dir`] within it; kept for the Phase-2 scaffolder's reuse.
#[allow(dead_code)]
pub fn milestone_dir(id: &str) -> String {
    format!("{PILLAR}/backlog/milestones/{id}")
}

/// The milestone's mission/finish-criteria doc + slices index host.
pub fn milestone_claude(keyfile: &str, id: &str) -> String {
    format!("{PILLAR}/backlog/milestones/{id}/{keyfile}")
}

/// The milestone's numbered-slices accretive folder.
pub fn slices_dir(id: &str) -> String {
    format!("{PILLAR}/backlog/milestones/{id}/slices")
}

/// Standalone tasks live as numbered notes in one folder.
pub fn tasks_dir() -> String {
    format!("{PILLAR}/backlog/tasks")
}

/// Append-only iteration audit log (numbered notes; never injected).
pub fn baton_log_dir() -> String {
    format!("{PILLAR}/baton-log")
}

/// The coordination-bus channel's numbered message log (phase 2). Audit-tracked
/// and committed like `baton-log/`, but — unlike it — **injectable** (the
/// SessionStart hook reads an agent's inbox from here) and likewise **excluded
/// from the `[[…]]` backlink graph** (see `actions::backlinks`). Numbered
/// `NNN-<slug>.md` with a `.seq`, reusing [`super::super::numbering`].
pub fn chat_messages_dir() -> String {
    format!("{PILLAR}/chat/messages")
}

/// A single agent's unread cursor: a daemon-owned file holding the last message
/// number that agent has consumed (like `.seq`, never read by Claude). Lives
/// beside the messages so a cursor and the log it indexes migrate together.
pub fn chat_cursor(agent: &str) -> String {
    format!("{PILLAR}/chat/cursors/{agent}")
}

// ---- validators --------------------------------------------------------

/// `milestone | task`.
pub fn validate_item_type(ty: &str) -> Result<(), (ErrorKind, String)> {
    if ITEM_TYPES.contains(&ty) {
        Ok(())
    } else {
        Err((
            ErrorKind::BadArgs,
            format!(
                "item_type {ty:?}: must be one of {}",
                ITEM_TYPES.join(" / ")
            ),
        ))
    }
}

/// `queued | active | done | blocked | deferred`.
pub fn validate_status(status: &str) -> Result<(), (ErrorKind, String)> {
    if STATUSES.contains(&status) {
        Ok(())
    } else {
        Err((
            ErrorKind::BadArgs,
            format!("status {status:?}: must be one of {}", STATUSES.join(" / ")),
        ))
    }
}

/// Parse a `reorder_backlog_item` `position` + optional `ref_id` into a
/// [`super::queue::Position`]. `before`/`after` require a non-empty `ref_id`;
/// `top`/`bottom` reject one (a stray ref there is a caller mistake, not
/// silently dropped).
pub fn parse_position(
    position: &str,
    ref_id: Option<&str>,
) -> Result<super::queue::Position, (ErrorKind, String)> {
    use super::queue::Position;
    let ref_id = ref_id.map(str::trim).filter(|s| !s.is_empty());
    match position {
        "top" | "bottom" => {
            if ref_id.is_some() {
                return Err((
                    ErrorKind::BadArgs,
                    format!("position {position:?} takes no ref_id"),
                ));
            }
            Ok(if position == "top" {
                Position::Top
            } else {
                Position::Bottom
            })
        }
        "before" | "after" => {
            let r = ref_id.ok_or((
                ErrorKind::BadArgs,
                format!("position {position:?} requires ref_id"),
            ))?;
            Ok(if position == "before" {
                Position::Before(r.to_string())
            } else {
                Position::After(r.to_string())
            })
        }
        _ => Err((
            ErrorKind::BadArgs,
            format!(
                "position {position:?}: must be one of {}",
                POSITIONS.join(" / ")
            ),
        )),
    }
}

// ---- doc templates -----------------------------------------------------

/// The backlog routing doc, seeded with an empty queue region so the table
/// always renders under `## Queue`. Created on demand by `add_backlog_item`
/// and idempotently reusable by the Phase-2 scaffolder.
pub fn backlog_claude_stub() -> String {
    let empty = super::queue::render(&[]);
    format!(
        "# {PILLAR}/backlog/\n\n\
         The growlight work queue. Each row is a backlog item the loop drains — a \
         milestone (with ordered slices) or a standalone task. One item is `active` \
         at a time; the loop pulls the next `queued` item by order.\n\n\
         Item docs live in `milestones/<id>/` and `tasks/NNN-<slug>.md`. Status + \
         order are owned by the daemon-managed queue table below — change it only via \
         `add_backlog_item` / `set_item_status`, never by hand.\n\n\
         ## Queue\n\n\
         {}\n\n\
         {}\n\n\
         {}\n",
        super::super::managed::open_marker(QUEUE_TAG),
        empty,
        super::super::managed::close_marker(QUEUE_TAG),
    )
}

/// The pillar's top routing doc — maps the four children and states the
/// MCP-only mutation rule. Created by `growlight init`; navigator, no
/// `Last reviewed:` stamp.
pub fn pillar_claude_stub() -> String {
    format!(
        "# {PILLAR}/\n\n\
         The autonomous work-loop pillar — how soft-fig makes progress \"while it's \
         dark\" (the human away). A curated **baton** carried between fresh sessions \
         beats a lossy `/compact`: the loop never compacts, it `/clear`-reseeds from a \
         small pointer index. Durable state lives here (via softfig-mcp) and in the code \
         repos (git); the churny runtime (baton, usage, questions) lives *outside* the \
         garden, in the app config namespace (`$XDG_CONFIG_HOME/softfig/growlight/`).\n\n\
         This pillar is set up by `softfig growlight init` and driven by \
         `softfig growlight start`. Normal `claude` is untouched — growlight hooks load \
         only via the launcher's generated settings.\n\n\
         ## Children\n\n\
         - `protocol.md` — the fixed operating contract, injected into every \
         semi-auto loop session (boot, budgets, work, handoff, stuck, pick). It \
         shares steps 1–4 and 6 with `protocol-fleet-v2.md` and ends on the same \
         roll verbs, served by keeperd against the loop's own baton. Don't edit \
         casually.\n\
         - `protocol-fleet.md` — the legacy fleet-member variant: identical to \
         `protocol-fleet-v2.md` through step 2b; step 7 does NOT self-pull (the \
         orchestrator owns the queue and claims each member's next part). Injected \
         into fleet members under the legacy queue.\n\
         - `protocol-fleet-v2.md` — the queue-v2 fleet-member variant (queue-v2-git \
         slice 005): `protocol-fleet.md` plus the §10 v2 changes. Injected into fleet \
         members only when `queue = \"v2\"`; the legacy file stays unchanged.\n\
         - `memory-read.md` / `memory-write.md` — the claude-memory rules opencode \
         sessions get (Claude Code has its own): the read half always, the write half \
         only where memory is writable (interactive, not fleet members).\n\
         - `session-policy.md` — the two budget numbers + value-max strategy. Tune here.\n\
         - `backlog/` — the work queue: milestones (→ ordered slices) and standalone \
         tasks. Status + order live in the managed queue table in `backlog/CLAUDE.md`.\n\
         - `baton-log/` — append-only, numbered iteration entries (audit only; never \
         injected). Added via `log_baton`.\n\
         - `reports/` — semantically tagged reports agents and the human file about \
         bugs, flakes, security gaps, doc drift, findings, questions, blockers, and \
         ideas. Filed with `file_report`, moved with `update_report`, queried with \
         `list_reports`.\n\n\
         ## How to behave here\n\n\
         - Mutate this pillar only through the softfig-mcp growlight verbs (`log_baton`, \
         `add_backlog_item`, `add_slice`, `set_item_status`, `file_report`, \
         `update_report`) — never by hand.\n\
         - The runtime baton/usage/questions are NOT in the garden; find them under \
         `$XDG_CONFIG_HOME/softfig/growlight/`.\n\
         - Status + queue order are owned by the queue table; change them with \
         `set_item_status`, not by editing the doc.\n"
    )
}

/// The baton-log folder's routing doc. Navigator, no `Last reviewed:` stamp.
pub fn baton_log_claude_stub() -> String {
    format!(
        "# {PILLAR}/baton-log/\n\n\
         Append-only, numbered iteration entries — one per handoff. The loop's audit \
         trail: what shipped, pointers, and the budgets at handoff. **Never injected** \
         into a session (the baton carries forward state, not this log) and **excluded \
         from the `[[…]]` backlink graph**.\n\n\
         Entries are added by the `log_baton` softfig-mcp verb, numbered `NNN-<slug>.md` \
         like notes. Don't add or edit entries by hand.\n"
    )
}

/// A milestone's mission/finish-criteria doc. No status line — status lives
/// in the queue table. `add_slice` maintains the `## Slices` index here.
pub fn milestone_doc(id: &str, title: &str, mission: &str, finish: &str) -> String {
    format!(
        "# backlog: {title}\n\n\
         > Milestone `{id}`. Status + queue order live in the backlog queue table \
         (`../../CLAUDE.md`); slices run in order and this item is done only when all \
         are done and integration is verified.\n\n\
         ## Mission\n\n{}\n\n\
         ## Finish criteria\n\n{}\n",
        mission.trim_end_matches('\n'),
        finish.trim_end_matches('\n'),
    )
}

/// A standalone task doc (notes-style: `# title` + reviewed stamp).
pub fn task_doc(title: &str, date_hyphen: &str, mission: &str, finish: &str) -> String {
    format!(
        "# {title}\n\n> Last reviewed: {date_hyphen}\n\n\
         ## Mission\n\n{}\n\n\
         ## Finish criteria\n\n{}\n",
        mission.trim_end_matches('\n'),
        finish.trim_end_matches('\n'),
    )
}

/// One baton-log iteration entry: a `# baton <item> #<iter>` heading, a
/// reviewed stamp, the daemon-stamped metadata block, then the summary body.
#[allow(clippy::too_many_arguments)]
pub fn baton_entry_doc(
    item: &str,
    item_type: &str,
    slice: Option<&str>,
    iteration: u32,
    status: Option<&str>,
    ctx_pct: Option<u32>,
    session_5h_pct: Option<u32>,
    date_hyphen: &str,
    summary: &str,
) -> String {
    let fmt_opt = |o: Option<&str>| o.unwrap_or("—").to_string();
    let fmt_pct = |o: Option<u32>| o.map(|n| format!("{n}%")).unwrap_or_else(|| "—".into());
    format!(
        "# baton {item} #{iteration}\n\n> Last reviewed: {date_hyphen}\n\n\
         - item: `{item}` ({item_type})\n\
         - slice: {}\n\
         - iteration: {iteration}\n\
         - status: {}\n\
         - context: {} · 5h-session: {}\n\n\
         {}\n",
        slice
            .map(|s| format!("`{s}`"))
            .unwrap_or_else(|| "—".into()),
        fmt_opt(status),
        fmt_pct(ctx_pct),
        fmt_pct(session_5h_pct),
        summary.trim_end_matches('\n'),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::actions::conventions;

    #[test]
    fn paths_are_lowercase_pillar_relative() {
        assert_eq!(pillar_claude("CLAUDE.md"), "growlight/CLAUDE.md");
        assert_eq!(protocol_md(), "growlight/protocol.md");
        assert_eq!(protocol_fleet_md(), "growlight/protocol-fleet.md");
        assert_eq!(protocol_fleet_v2_md(), "growlight/protocol-fleet-v2.md");
        assert_eq!(session_policy_md(), "growlight/session-policy.md");
        assert_eq!(backlog_claude("CLAUDE.md"), "growlight/backlog/CLAUDE.md");
        assert_eq!(baton_log_claude("CLAUDE.md"), "growlight/baton-log/CLAUDE.md");
        assert_eq!(milestone_dir("m5b"), "growlight/backlog/milestones/m5b");
        assert_eq!(slices_dir("m5b"), "growlight/backlog/milestones/m5b/slices");
        assert_eq!(tasks_dir(), "growlight/backlog/tasks");
        assert_eq!(baton_log_dir(), "growlight/baton-log");
        // The opencode generators reference these by the ipc constants; init
        // scaffolds them here. One path, or the injection silently skips them.
        assert_eq!(memory_read_md(), softfig_ipc::opencode::MEMORY_READ_RULES);
        assert_eq!(memory_write_md(), softfig_ipc::opencode::MEMORY_WRITE_RULES);
    }

    #[test]
    fn routing_stubs_map_their_children() {
        let pillar = pillar_claude_stub();
        assert!(pillar.starts_with("# growlight/\n"));
        for child in [
            "protocol.md",
            "protocol-fleet.md",
            "protocol-fleet-v2.md",
            "memory-read.md",
            "memory-write.md",
            "session-policy.md",
            "backlog/",
            "baton-log/",
            "reports/",
        ] {
            assert!(pillar.contains(child), "pillar map missing {child}");
        }
        // Navigators carry no reviewed stamp.
        assert!(!pillar.contains("Last reviewed:"));
        assert!(baton_log_claude_stub().contains("Never injected"));
    }

    #[test]
    fn validators_gate_the_closed_sets() {
        assert!(validate_item_type("milestone").is_ok());
        assert!(validate_item_type("task").is_ok());
        assert!(validate_item_type("epic").is_err());
        assert!(validate_status("active").is_ok());
        assert!(validate_status("deferred").is_ok());
        assert!(validate_status("paused").is_err());
    }

    #[test]
    fn parse_position_maps_keywords_and_gates_ref_id() {
        use super::super::queue::Position;
        assert_eq!(parse_position("top", None).unwrap(), Position::Top);
        assert_eq!(parse_position("bottom", None).unwrap(), Position::Bottom);
        assert_eq!(
            parse_position("before", Some("005")).unwrap(),
            Position::Before("005".into())
        );
        assert_eq!(
            parse_position("after", Some("005")).unwrap(),
            Position::After("005".into())
        );
        // Blank ref_id is treated as absent.
        assert_eq!(parse_position("top", Some("  ")).unwrap(), Position::Top);
        // before/after require a ref; top/bottom forbid one; unknown keyword rejected.
        assert!(parse_position("before", None).is_err());
        assert!(parse_position("top", Some("005")).is_err());
        assert!(parse_position("sideways", None).is_err());
    }

    #[test]
    fn backlog_stub_hosts_an_empty_queue_region() {
        let stub = backlog_claude_stub();
        assert!(stub.contains(&super::super::super::managed::open_marker(QUEUE_TAG)));
        assert!(stub.contains("| # | id | type | title | status |"));
        assert!(stub.contains("## Queue"));
    }

    #[test]
    fn milestone_doc_has_no_status_line() {
        let doc = milestone_doc("m5b", "Zero-knowledge backup", "why", "criteria");
        assert!(doc.starts_with("# backlog: Zero-knowledge backup\n"));
        assert!(doc.contains("## Mission\n\nwhy"));
        assert!(doc.contains("## Finish criteria\n\ncriteria"));
        // Status is owned by the queue table, not the item doc.
        assert!(!doc.contains("status: queued"));
    }

    #[test]
    fn task_doc_is_notes_style() {
        let doc = task_doc("SIGTERM unmount", "2026-06-14", "why", "done when");
        assert!(doc.starts_with("# SIGTERM unmount\n"));
        assert!(doc.contains("> Last reviewed: 2026-06-14\n"));
    }

    #[test]
    fn baton_entry_renders_metadata_and_dashes_for_blanks() {
        let doc = baton_entry_doc(
            "m5b",
            "milestone",
            Some("m5b-1"),
            7,
            Some("IN_PROGRESS"),
            Some(41),
            Some(63),
            "2026-06-14",
            "shipped the secure pipe; see [[journal/decisions/decision-foo]]",
        );
        assert!(doc.starts_with("# baton m5b #7\n"));
        assert!(doc.contains("- slice: `m5b-1`"));
        assert!(doc.contains("- status: IN_PROGRESS"));
        assert!(doc.contains("- context: 41% · 5h-session: 63%"));

        let bare = baton_entry_doc("001", "task", None, 1, None, None, None, "2026-06-14", "x");
        assert!(bare.contains("- slice: —"));
        assert!(bare.contains("- status: —"));
        assert!(bare.contains("- context: — · 5h-session: —"));
    }

    // Keep validators wired to the shared slug rule (ids are lowercase slugs).
    #[test]
    fn ids_reuse_the_slug_charset() {
        assert!(conventions::validate_slug("m5b").is_ok());
        assert!(conventions::validate_slug("M5b").is_err());
    }
}
