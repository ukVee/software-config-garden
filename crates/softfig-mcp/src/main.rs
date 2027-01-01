//! softfig-mcp — stateless stdio bridge translating MCP JSON-RPC tool
//! calls into IPC requests against a running `softfig-keeperd`.
//!
//! Spawned per Claude Code session. Exposes the typed garden-write verbs
//! (including the surgical `patch_file` / section / `batch` forms), the
//! read verbs (`read_inbox`, `read_versions`, `file_provenance`,
//! `list_reports`), the growlight fleet-member verbs routed to growlightd,
//! and the `replace_file` break-glass escape hatch. No vault verbs.
//!
//! MCP wire shape (subset of JSON-RPC 2.0): one request per stdin line,
//! one response per stdout line. We implement the minimum the Claude
//! Code MCP client invokes: `initialize`, `tools/list`, `tools/call`.
//!
//! The caller's identity is read once, at startup, from `SOFTFIG_MEMBER` in
//! this process's launch env (spec-growlight-queue §6; growlightd writes it into
//! every fleet member's generated MCP config) — never from a tool argument.
//! Unset means a human-directed or semi-auto session, served as before.

use std::io::{self, BufRead, Write};

use anyhow::Result;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use softfig_ipc::MemberIdentity;
use softfig_protocol_growlightd::{
    AddFollowUpSessionArgs, AddSubMilestoneArgs, BlockArgs, CompleteEntryArgs, CompleteSliceArgs,
    MEMBER_VERB_OK, MEMBER_VERB_REFUSED, MemberCall, MemberVerbReply, NOT_A_MEMBER_MESSAGE,
    RefusalCode, ReleaseLeaseArgs, RequestLeaseArgs,
};
use softfig_protocol_keeperd::{
    Request, Response,
    verbs::{
        AddBacklogItemArgs, AddCodeReviewArgs, AddCommandArgs, AddHandoffArgs, AddNoteArgs,
        AddProjectArgs, AddQueueArgs, AddSectionArgs, AddSliceArgs, AppendToSectionArgs,
        ArchiveArgs, BatchArgs, EditSectionArgs, FileProvenanceArgs, FileReportArgs,
        ListReportsArgs, LogBatonArgs, LogDecisionArgs, LogIncidentArgs, PatchFileArgs,
        PostMessageArgs, PromoteHandoffArgs, QueueAddEntryArgs, QueueAddProjectArgs, QueueDropArgs,
        QueueSetProjectRepoArgs, QueueUpdateEntryArgs, ReadInboxArgs, ReadVersionsArgs,
        RefreshSnapshotArgs, RemoveSectionArgs, ReorderBacklogItemArgs, ReplaceFileArgs,
        ReviseHandoffArgs, ReviseNoteArgs, SetItemStatusArgs, SetReviewedArgs, SliceInsertArgs,
        SliceUpdateArgs, UnlinkArgs, UpdateCommandArgs, UpdateReportArgs, op,
    },
};
use softfig_run::{
    AttemptFailure, CancelOutcome, attestation_hash, cancel_job, exit_code, load_config, log_tail,
    read_job_log, run_remote_job,
};
use std::path::PathBuf;

const PROTOCOL: &str = "2024-11-05";

#[derive(Debug, Deserialize)]
struct Rpc {
    #[allow(dead_code)]
    jsonrpc: Option<String>,
    id: Option<Value>,
    method: String,
    #[serde(default)]
    params: Value,
}

#[derive(Debug, Serialize)]
struct RpcOk<'a> {
    jsonrpc: &'a str,
    id: Value,
    result: Value,
}

#[derive(Debug, Serialize)]
struct RpcErr<'a> {
    jsonrpc: &'a str,
    id: Value,
    error: RpcErrBody,
}

#[derive(Debug, Serialize)]
struct RpcErrBody {
    code: i32,
    message: String,
}

fn ok(id: Value, result: Value) -> Value {
    serde_json::to_value(RpcOk {
        jsonrpc: "2.0",
        id,
        result,
    })
    .unwrap()
}

fn err(id: Value, code: i32, message: impl Into<String>) -> Value {
    serde_json::to_value(RpcErr {
        jsonrpc: "2.0",
        id,
        error: RpcErrBody {
            code,
            message: message.into(),
        },
    })
    .unwrap()
}

/// The semi-auto loop this server serves (report 203), from `SOFTFIG_SEMI_LOOP`
/// at startup. Unset in tests and for every non-loop session.
static SEMI_LOOP: std::sync::OnceLock<Option<String>> = std::sync::OnceLock::new();

fn main() -> Result<()> {
    if matches!(std::env::args().nth(1).as_deref(), Some("--version" | "-V")) {
        println!("softfig-mcp {}", softfig_ipc::compat::binary_version());
        return Ok(());
    }
    let caller = MemberIdentity::from_process_env();
    let agent = softfig_ipc::member::agent_from_env();
    // Report 203: a semi-auto loop's identity, stamped on every keeperd
    // request. Read once; a malformed id, or one beside a member id, stops the
    // server here rather than serving a session under an identity it can't use.
    let semi_loop = softfig_ipc::semi_loop_from_env().map_err(|e| anyhow::anyhow!(e))?;
    if semi_loop.is_some() && !matches!(caller, MemberIdentity::NotAMember) {
        anyhow::bail!(
            "{} and {} are both set: a session is a fleet member or a semi-auto loop, not both",
            softfig_ipc::MEMBER_ENV,
            softfig_ipc::SEMI_LOOP_ENV
        );
    }
    SEMI_LOOP
        .set(semi_loop)
        .expect("SEMI_LOOP is set once, at startup");
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut out = stdout.lock();

    for line in stdin.lock().lines() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        let resp = handle_line(&caller, agent, &line);
        let mut bytes = serde_json::to_vec(&resp)?;
        bytes.push(b'\n');
        out.write_all(&bytes)?;
        out.flush()?;
    }
    Ok(())
}

fn handle_line(caller: &MemberIdentity, agent: bool, line: &str) -> Value {
    let rpc: Rpc = match serde_json::from_str(line) {
        Ok(r) => r,
        Err(e) => return err(Value::Null, -32700, format!("parse: {e}")),
    };
    let id = rpc.id.clone().unwrap_or(Value::Null);

    match rpc.method.as_str() {
        "initialize" => ok(
            id,
            json!({
                "protocolVersion": PROTOCOL,
                "capabilities": { "tools": {} },
                "serverInfo": { "name": "softfig-mcp", "version": env!("CARGO_PKG_VERSION") },
            }),
        ),
        "notifications/initialized" => Value::Null, // notification; no reply
        "tools/list" => ok(id, json!({ "tools": tool_defs() })),
        "tools/call" => match call_tool(caller, agent, &rpc.params) {
            Ok(v) => ok(id, v),
            Err(e) => err(id, -32000, e.to_string()),
        },
        other => err(id, -32601, format!("unknown method {other:?}")),
    }
}

fn tool_defs() -> Vec<Value> {
    vec![
        json!({
            "name": "log_decision",
            "description": "Record a garden decision. The keeper daemon writes \
                            journal/decisions/decision-<slug>.md with a stamped \
                            '# decision: <title>' + Date header and your body below, then \
                            commits decision_logged. You supply only slug + body.",
            "inputSchema": {
                "type": "object",
                "required": ["slug", "body"],
                "properties": {
                    "slug": { "type": "string", "description": "[a-z0-9-]+, 1-64 chars" },
                    "summary": { "type": "string", "description": "title; defaults to slug" },
                    "body": { "type": "string", "description": "markdown body below the header" },
                },
            },
        }),
        json!({
            "name": "log_incident",
            "description": "Record an incident. The daemon writes \
                            journal/incidents/incident-<date>-<slug>.md with a stamped \
                            '# <YYYY-MM-DD> — <summary>' header and commits incident_logged.",
            "inputSchema": {
                "type": "object",
                "required": ["slug", "summary", "body"],
                "properties": {
                    "slug": { "type": "string", "description": "[a-z0-9-]+, 1-64 chars" },
                    "summary": { "type": "string", "description": "one-line incident summary" },
                    "body": { "type": "string", "description": "what happened / tried / fixed" },
                    "date": { "type": "string", "description": "YYYYMMDD; defaults to today" },
                },
            },
        }),
        json!({
            "name": "add_note",
            "description": "Append a numbered note to an accretive folder (a notes/, \
                            troubleshooting/ or rules/ dir). In rules/, a note is ONE rule that \
                            agents are shown when they enter the folder: the title is the rule \
                            as one imperative line, the body names the verb or command to use \
                            (an optional first line `> Verbs: a, b`) and points at the reason; \
                            under 600 bytes, 1 KB at most. The daemon assigns the next number from the \
                            folder's hidden .seq counter, writes dir/NNN-slug.md, and stamps the \
                            '# <title>' header + '> Last reviewed:' line — you supply only dir, \
                            slug, and body (title defaults to slug). Prefer this over \
                            replace_file for adding a note: it costs you only the new \
                            content, never the whole file.",
            "inputSchema": {
                "type": "object",
                "required": ["dir", "slug", "body"],
                "properties": {
                    "dir": { "type": "string", "description": "garden-relative accretive folder, e.g. services/waydroid/notes" },
                    "slug": { "type": "string", "description": "[a-z0-9-]+, 1-64; the terse filename address (immutable)" },
                    "title": { "type": "string", "description": "header title; defaults to slug" },
                    "body": { "type": "string", "description": "markdown body below the header" },
                },
            },
        }),
        json!({
            "name": "revise_note",
            "description": "Replace the body of an existing numbered note in place, re-stamping \
                            its '> Last reviewed:' date. Title, slug, and number are immutable — \
                            to 'rename' a note, archive it and add_note a new one. Identify the \
                            note by its folder + number. Refused on a note carrying inline \
                            <vault> regions (you only ever read them as [encrypted], so a \
                            wholesale swap would destroy them) — edit around them with \
                            patch_file / edit_section instead.",
            "inputSchema": {
                "type": "object",
                "required": ["dir", "id", "body"],
                "properties": {
                    "dir": { "type": "string", "description": "the note's accretive folder" },
                    "id": { "type": "integer", "description": "the note's number (the NNN in its filename)" },
                    "body": { "type": "string", "description": "the replacement markdown body" },
                },
            },
        }),
        json!({
            "name": "add_code_review",
            "description": "Record a code review as a durable numbered record in a code-reviews/ \
                            folder (primary home projects/<project>/code-reviews/). Same machinery \
                            as add_note: the daemon assigns NNN from the folder's .seq counter, \
                            writes dir/NNN-slug.md, and stamps the '# <title>' header + '> Last \
                            reviewed:' line. The body should follow the review template \
                            (journal/decisions/decision-softfig-code-review-records.md): a \
                            reviewer+scope line, then '## Verdict', '## Garden-standards \
                            adherence', '## Spec adherence', '## Gaps (not defects)', \
                            '## Deferred verification'.",
            "inputSchema": {
                "type": "object",
                "required": ["dir", "slug", "body"],
                "properties": {
                    "dir": { "type": "string", "description": "garden-relative code-reviews/ folder, e.g. projects/software-config_garden/code-reviews" },
                    "slug": { "type": "string", "description": "[a-z0-9-]+, 1-64; the terse filename address (immutable). Don't repeat a 'code-review-' prefix — the folder carries that semantic" },
                    "title": { "type": "string", "description": "header title; defaults to slug" },
                    "body": { "type": "string", "description": "markdown review body below the header, following the review template" },
                },
            },
        }),
        json!({
            "name": "add_command",
            "description": "Append a numbered command doc to a commands/ accretive folder \
                            (primary home os/commands/, the hub is os/instructions.md). A \
                            command doc is a short, copy-pasteable how-to, parallel to a note. \
                            The daemon assigns the next number from the folder's hidden .seq \
                            counter, writes dir/NNN-slug.md, and stamps the '# <title>' header + \
                            '> Last reviewed:' line — you supply only dir, slug, and body (title \
                            defaults to slug). Prefer this over replace_file for adding a command \
                            doc.",
            "inputSchema": {
                "type": "object",
                "required": ["dir", "slug", "body"],
                "properties": {
                    "dir": { "type": "string", "description": "garden-relative commands/ folder, e.g. os/commands" },
                    "slug": { "type": "string", "description": "[a-z0-9-]+, 1-64; the terse filename address (immutable)" },
                    "title": { "type": "string", "description": "header title; defaults to slug" },
                    "body": { "type": "string", "description": "markdown body below the header" },
                },
            },
        }),
        json!({
            "name": "update_command",
            "description": "Replace the body of an existing numbered command doc in place, \
                            re-stamping its '> Last reviewed:' date. The command-doc sibling of \
                            revise_note: title, slug, and number are immutable — to 'rename' a \
                            command doc, archive it and add_command a new one. Identify it by its \
                            folder + number. Refused on a doc carrying inline <vault> regions \
                            (you only ever read them as [encrypted], so a wholesale swap would \
                            destroy them) — edit around them with patch_file / edit_section \
                            instead.",
            "inputSchema": {
                "type": "object",
                "required": ["dir", "id", "body"],
                "properties": {
                    "dir": { "type": "string", "description": "the command doc's commands/ folder" },
                    "id": { "type": "integer", "description": "the command doc's number (the NNN in its filename)" },
                    "body": { "type": "string", "description": "the replacement markdown body" },
                },
            },
        }),
        json!({
            "name": "add_handoff",
            "description": "Append a numbered handoff to a handoffs/ accretive folder — an \
                            ephemeral context-passing note ('here is exactly where I stopped and \
                            what the next session must read') with a last-activity TTL (default \
                            30 days). Same shape as a note: the daemon assigns the next number \
                            from the folder's hidden .seq counter, writes dir/NNN-slug.md, \
                            stamps the '# <title>' header + '> Last reviewed:' line (the \
                            last-activity stamp), refreshes the parent index and the [[...]] \
                            backlinks. Promoting it to a durable note before expiry is \
                            promote_handoff; archiving by hand is the generic archive.",
            "inputSchema": {
                "type": "object",
                "required": ["dir", "slug", "body"],
                "properties": {
                    "dir": { "type": "string", "description": "garden-relative handoffs/ folder, e.g. projects/demo/handoffs" },
                    "slug": { "type": "string", "description": "[a-z0-9-]+, 1-64; the terse filename address (immutable)" },
                    "title": { "type": "string", "description": "header title; defaults to slug" },
                    "body": { "type": "string", "description": "markdown body below the header" },
                },
            },
        }),
        json!({
            "name": "revise_handoff",
            "description": "Replace the body of an existing numbered handoff in place, \
                            re-stamping its '> Last reviewed:' (last-activity) date so the TTL \
                            clock restarts. The handoff sibling of revise_note: title, slug, and \
                            number are immutable — to 'rename' a handoff, archive it and \
                            add_handoff a new one. Identify it by its folder + number. Refused \
                            on a handoff carrying inline <vault> regions — edit around them \
                            with patch_file / edit_section instead.",
            "inputSchema": {
                "type": "object",
                "required": ["dir", "id", "body"],
                "properties": {
                    "dir": { "type": "string", "description": "the handoff's handoffs/ folder" },
                    "id": { "type": "integer", "description": "the handoff's number (the NNN in its filename)" },
                    "body": { "type": "string", "description": "the replacement markdown body" },
                },
            },
        }),
        json!({
            "name": "promote_handoff",
            "description": "Promote a still-relevant handoff into a durable note: writes it as a \
                            notes/ entry in the SAME category (the sibling notes/ folder — slug \
                            travels, number comes from that folder's .seq) and archives the \
                            handoff to journal/archive/<NNN-slug>/ in one commit. Use this before \
                            the handoff's TTL sweep archives it; nothing is deleted.",
            "inputSchema": {
                "type": "object",
                "required": ["dir", "id"],
                "properties": {
                    "dir": { "type": "string", "description": "the handoff's handoffs/ folder" },
                    "id": { "type": "integer", "description": "the handoff's number (the NNN in its filename)" },
                },
            },
        }),
        json!({
            "name": "edit_section",
            "description": "Replace the body of an existing heading-addressed section in ANY \
                            markdown doc (note, CLAUDE.md, decision), keeping the heading line. \
                            You emit only the new body — never the rest of the file, and never the \
                            heading itself (a body that opens with it again has it stripped). \
                            Address the section by its heading text (case-sensitive, \
                            level-agnostic): 'Cross-refs' or '## Cross-refs' both match; the match \
                            must be unique. SCOPE: a body with no headings replaces only the \
                            section's own text, up to its first subsection — subsections are kept, \
                            so editing a '# Title' intro is safe. A body that contains headings \
                            replaces the whole section including its subsections (a restructure). \
                            Daemon-managed <!-- softfig:… --> regions (index tables, backlinks, \
                            queue tables) inside the replaced text are kept in place — leave them \
                            out of the body; changing one is refused. A trailing '---' separator \
                            is kept too. Refused on vault-protected targets. Prefer this over \
                            replace_file for editing one section.",
            "inputSchema": {
                "type": "object",
                "required": ["path", "heading", "body"],
                "properties": {
                    "path": { "type": "string", "description": "garden-relative markdown doc" },
                    "heading": { "type": "string", "description": "section heading text; '#' prefix optional" },
                    "body": { "type": "string", "description": "replacement markdown body (heading kept by daemon)" },
                    "expected_version": { "type": "string", "description": "optional CAS guard: the section version you read (from read_file / a prior edit reply). The edit applies only if the section is unchanged, else Conflict. Omit for last-writer-wins." },
                    "editor": { "type": "string", "description": "optional per-agent identity for the contention detector (multi-agent fleets); an A↔B ping-pong on one section nudges the bus. Omit in single-agent mode." },
                },
            },
        }),
        json!({
            "name": "append_to_section",
            "description": "Add a row/bullet/line to the end of an existing section's body (before \
                            the next heading) in any markdown doc — the cheap 'add one item' op. \
                            You emit only the new line(s); they land after the section's last \
                            content line, above any trailing managed region or '---' separator. \
                            Same heading addressing + vault refusal as edit_section.",
            "inputSchema": {
                "type": "object",
                "required": ["path", "heading", "text"],
                "properties": {
                    "path": { "type": "string", "description": "garden-relative markdown doc" },
                    "heading": { "type": "string", "description": "target section heading text; '#' prefix optional" },
                    "text": { "type": "string", "description": "new content to append (e.g. a list row)" },
                    "expected_version": { "type": "string", "description": "optional CAS guard: the section version you read; applies only if unchanged, else Conflict. Omit for last-writer-wins." },
                    "editor": { "type": "string", "description": "optional per-agent identity for the contention detector (multi-agent fleets); see edit_section. Omit in single-agent mode." },
                },
            },
        }),
        json!({
            "name": "add_section",
            "description": "Append a brand-new section to the end of any markdown doc. The daemon \
                            stamps the heading line; you emit the heading text + body (don't repeat \
                            the heading in the body — a repeated first line is stripped). Include \
                            leading '#'s to set the level ('## Foo' → level 2), else it defaults to \
                            '##'. The heading must not already exist. Refused on vault-protected \
                            targets, and when the body would introduce a managed region.",
            "inputSchema": {
                "type": "object",
                "required": ["path", "heading", "body"],
                "properties": {
                    "path": { "type": "string", "description": "garden-relative markdown doc" },
                    "heading": { "type": "string", "description": "new section heading text; '#' prefix sets level" },
                    "body": { "type": "string", "description": "markdown body below the new heading" },
                },
            },
        }),
        json!({
            "name": "set_reviewed",
            "description": "Bump a doc's 'Last reviewed:' line (optionally '> '-quoted) to today's \
                            date. Zero content — you pass only the path; the daemon owns the date. \
                            Errors if the doc has no such line.",
            "inputSchema": {
                "type": "object",
                "required": ["path"],
                "properties": {
                    "path": { "type": "string", "description": "garden-relative doc with a 'Last reviewed:' line" },
                },
            },
        }),
        json!({
            "name": "archive",
            "description": "Move a garden path under journal/archive/<name>/ and commit \
                            archive_move. archive_name defaults to the basename of src. \
                            Archive preserves + rewrites references; deliberate DELETION of an \
                            unreferenced leaf is unlink's job.",
            "inputSchema": {
                "type": "object",
                "required": ["src"],
                "properties": {
                    "src": { "type": "string", "description": "garden-relative path to archive" },
                    "archive_name": { "type": "string", "description": "bucket dir; default = basename(src)" },
                },
            },
        }),
        json!({
            "name": "add_project",
            "description": "Scaffold projects/<name>/ with the four reserved-name stubs \
                            (CLAUDE.md, instructions.md, an empty notes/ folder, refs.md) \
                            in one project_added commit.",
            "inputSchema": {
                "type": "object",
                "required": ["name"],
                "properties": {
                    "name": { "type": "string", "description": "[a-z0-9]([a-z0-9-]*[a-z0-9])?, 1-64" },
                    "repo_path": { "type": "string", "description": "absolute path of the real code repo" },
                    "summary": { "type": "string", "description": "one-line project description" },
                },
            },
        }),
        json!({
            "name": "refresh_snapshot",
            "description": "Write caller-supplied content to a path under snapshots/ and \
                            commit snapshot_refresh. Run the data-gathering command yourself \
                            (Bash) and pass the result as content — the daemon never executes \
                            user code. The parent dir under snapshots/ must already exist.",
            "inputSchema": {
                "type": "object",
                "required": ["path", "content"],
                "properties": {
                    "path": { "type": "string", "description": "must be under snapshots/" },
                    "content": { "type": "string" },
                },
            },
        }),
        json!({
            "name": "log_baton",
            "description": "growlight: append a numbered iteration entry to growlight/baton-log/ \
                            (the work-loop audit log). The daemon assigns the number from the \
                            folder's .seq counter, derives the filename, and stamps the \
                            iteration-metadata block (item/slice/iteration/status/budgets) above \
                            your summary. Append-only audit; never injected into a session and \
                            excluded from the backlink graph.",
            "inputSchema": {
                "type": "object",
                "required": ["item", "iteration", "summary"],
                "properties": {
                    "item": { "type": "string", "description": "backlog item id worked this iteration (milestone id or task NNN)" },
                    "iteration": { "type": "integer", "description": "the baton's iteration counter" },
                    "summary": { "type": "string", "description": "what shipped this iteration + pointers (the entry body)" },
                    "item_type": { "type": "string", "description": "milestone | task; defaults to milestone" },
                    "slice": { "type": "string", "description": "active slice id (milestones only)" },
                    "status": { "type": "string", "description": "loop status at handoff, e.g. IN_PROGRESS / HALTED_RATE_LIMIT" },
                    "ctx_pct": { "type": "integer", "description": "last observed context-window used %" },
                    "session_5h_pct": { "type": "integer", "description": "last observed 5h-session rate used %" },
                    "slug": { "type": "string", "description": "[a-z0-9-]+ filename slug; defaults to <item>-iter-<iteration>" },
                },
            },
        }),
        json!({
            "name": "add_backlog_item",
            "description": "growlight: seed a backlog item and enqueue it (status queued). A \
                            milestone creates growlight/backlog/milestones/<slug>/ (mission + \
                            finish criteria + an empty slices folder); a task creates a numbered \
                            growlight/backlog/tasks/NNN-<slug>.md. Status + order live only in the \
                            managed queue table in backlog/CLAUDE.md — change them with \
                            set_item_status, never by hand. slug is [a-z0-9-]+ (lowercase).",
            "inputSchema": {
                "type": "object",
                "required": ["item_type", "slug", "title", "mission", "finish_criteria"],
                "properties": {
                    "item_type": { "type": "string", "description": "milestone | task" },
                    "slug": { "type": "string", "description": "[a-z0-9-]+, 1-64; milestone id / dir name, or the task filename slug" },
                    "title": { "type": "string", "description": "human title for the queue table + item heading" },
                    "mission": { "type": "string", "description": "why this item exists (## Mission)" },
                    "finish_criteria": { "type": "string", "description": "checkable completion criteria (## Finish criteria)" },
                    "queue": { "type": "string", "description": "named work-stream queue to enqueue into; omit for the default queue. A named queue must be registered first via add_queue" },
                },
            },
        }),
        json!({
            "name": "add_queue",
            "description": "growlight: register a named work-stream queue with a bound repo path \
                            (the fleet scheduler's multi-queue model). Seeds the registry + an empty \
                            per-queue backlog table in growlight/backlog/CLAUDE.md, so several agents \
                            can drain different queues (projects). The default queue is implicit — \
                            don't register it. name is [a-z0-9-]+ (lowercase), not `default`.",
            "inputSchema": {
                "type": "object",
                "required": ["name", "repo"],
                "properties": {
                    "name": { "type": "string", "description": "[a-z0-9-]+, 1-64; the queue name (not `default`)" },
                    "repo": { "type": "string", "description": "the repo path the queue's parts build against (non-empty)" },
                },
            },
        }),
        json!({
            "name": "queue_add_project",
            "description": "growlight queue v2: append a [[project]] row to queue.toml (name, repo, \
                            merge branch). On a fresh garden this creates the first v2 file, so the \
                            softfig:queue-v2 view renders into growlight/backlog/queue.md from then \
                            on. A HUMAN verb: a fleet member \
                            is refused member_not_allowed (§6.7). Refusal codes surface as-is from \
                            keeperd.",
            "inputSchema": {
                "type": "object",
                "required": ["name", "repo"],
                "properties": {
                    "name": { "type": "string", "description": "[a-z0-9-]+; the project name entries reference (refused bad_name; exists when already present)" },
                    "repo": { "type": "string", "description": "local path (~ allowed) or host:path; non-empty" },
                    "main": { "type": "string", "description": "the branch merges land on, a valid git branch name; defaults to main" },
                    "dry_run": { "type": "boolean", "description": "compute + validate + render the would-be state, write nothing" },
                },
            },
        }),
        json!({
            "name": "queue_set_project_repo",
            "description": "growlight queue v2: correct an existing [[project]] row's repo (and \
                            optionally its merge branch) — the repair queue_add_project cannot make, \
                            since a repeat add is refused exists. Same validation as the add \
                            (non-empty repo, ambiguous_repo, a valid branch name); unknown_project \
                            for a name with no row; refused running only while a live session holds one of the \
                            project's active entries (or growlightd cannot say). A HUMAN verb: a fleet member is refused \
                            member_not_allowed (§6.7). Refusal codes surface as-is from keeperd.",
            "inputSchema": {
                "type": "object",
                "required": ["name", "repo"],
                "properties": {
                    "name": { "type": "string", "description": "the existing project's name" },
                    "repo": { "type": "string", "description": "local path (~ allowed) or host:path; non-empty" },
                    "main": { "type": "string", "description": "the branch merges land on, a valid git branch name; omitted keeps the project's current one" },
                    "dry_run": { "type": "boolean", "description": "compute + validate + render the would-be state, write nothing" },
                },
            },
        }),
        json!({
            "name": "queue_add_entry",
            "description": "growlight queue v2: create a backlog entry and its docs in one commit. \
                            milestone kind writes milestones/<slug>/ (CLAUDE.md, slices/, slices.toml, \
                            the slices.md view, plus the generated 001-plan slice when no slices are \
                            given); task kind \
                            writes tasks/NNN-<slug>.md (branch fix/<NNN>); restack kind writes a \
                            generated doc into the urgent lane (project only — every other arg is \
                            refused BadArgs). A fleet member may call it for found work only \
                            (§6.7): a milestone or task in the normal lane, appended at the back, \
                            `after` allowed, no `fleet` or `not_before`, and no `> Model:` line in any text \
                            (field_not_allowed); urgent work goes to @human. Anything else is member_not_allowed. Refusal \
                            codes surface as-is from keeperd.",
            "inputSchema": {
                "type": "object",
                "required": ["kind", "project"],
                "properties": {
                    "kind": { "type": "string", "description": "milestone | task | restack" },
                    "slug": { "type": "string", "description": "[a-z0-9-]+; the entry id / dir name. Required for milestone and task; forbidden for restack (its slug is restack-<project>)" },
                    "title": { "type": "string", "description": "human title shown in the queue view + the doc heading" },
                    "mission": { "type": "string", "description": "why this entry exists (## Mission)" },
                    "finish_criteria": { "type": "string", "description": "checkable completion criteria (## Finish criteria)" },
                    "project": { "type": "string", "description": "the owning project's name — must already exist (queue_add_project)" },
                    "lane": { "type": "string", "description": "urgent | normal; defaults to normal" },
                    "after": { "type": "array", "items": { "type": "string" }, "description": "entry ids that must finish first; each live or a done archive row" },
                    "position": { "type": "string", "description": "front | back | before | after (with ref for the last two), inside the entry's lane; defaults to back" },
                    "ref": { "type": "string", "description": "the reference entry id for before/after placement" },
                    "slices": { "type": "array", "items": { "type": "object" }, "description": "slices to seed slices.toml with, each {slug, title?, body}; empty generates the 001-plan slice. Refused for the task kind" },
                    "fleet": { "type": "boolean", "description": "false makes the entry human-only: the fleet never claims it. Defaults to true. Refused for the restack kind, and for a fleet member (member_not_allowed)" },
                    "not_before": { "type": "string", "description": "the earliest time the fleet may start the entry, `YYYY-MM-DD HH:MM ±HH:MM` (offset required; `T` and `Z` allowed), kept as written. A value that does not parse is refused bad_start_time. Refused for the restack kind, and for a fleet member (member_not_allowed)" },
                    "dry_run": { "type": "boolean", "description": "compute + validate + render the would-be state, write nothing" },
                },
            },
        }),
        json!({
            "name": "queue_update_entry",
            "description": "growlight queue v2: one atomic edit of a live entry, applied in the order \
                            lane → move → after → fleet → not_before → branch/base/project → status — patch-style, pass only the fields you \
                            change. status takes the human statuses queued | blocked | deferred | \
                            done (done archives the row; refused running only while a live session holds the entry); \
                            active/paused/split are daemon-owned and refused, except that a semi loop session \
                            picks its entry with status = active (and slice). A HUMAN verb: a fleet \
                            member is refused member_not_allowed (§6.7). Refusal codes surface as-is \
                            from keeperd.",
            "inputSchema": {
                "type": "object",
                "required": ["id"],
                "properties": {
                    "id": { "type": "string", "description": "the live entry id to edit" },
                    "lane": { "type": "string", "description": "urgent | normal. To urgent appends at the urgent lane's back; to normal puts it at the normal lane's front" },
                    "move": { "type": "object", "description": "{to: front|back|before|after, ref?: id} — a within-lane move; refused started once the entry is claimed" },
                    "after": { "type": "array", "items": { "type": "string" }, "description": "replaces the whole link list ([] clears it); every id must resolve and the links stay acyclic" },
                    "status": { "type": "string", "description": "queued | blocked | deferred | done. queued also unblocks and un-defers" },
                    "fleet": { "type": "boolean", "description": "false holds the entry for the human (the fleet never claims it), true releases it. A live-held active entry keeps running" },
                    "not_before": { "type": "string", "description": "sets the start time, `YYYY-MM-DD HH:MM ±HH:MM`; \"\" clears it. Holds a queued entry only. A value that does not parse is refused bad_start_time" },
                    "auto_restack": { "type": "boolean", "description": "true opts a resumed branch (one the first claim found already existing) into the loop's automatic restack, which rewrites it; false holds a branch out of it. Refused on a restack row" },
                    "slice": { "type": "string", "description": "A semi loop's pick only (with status = active): the slice the loop starts on, written to its baton. A human edit is refused it" },
                    "branch": { "type": "string", "description": "repairs the row's branch (a valid git branch name; refused on a restack). Refused running only while a live session holds the entry" },
                    "base": { "type": "string", "description": "repairs the row's base, the commit or parent branch it was cut from; \"\" clears it. Refused running only while a live session holds the entry" },
                    "project": { "type": "string", "description": "moves the entry to another existing project (unknown_project otherwise). Refused running only while a live session holds the entry" },
                    "dry_run": { "type": "boolean", "description": "compute + validate + render the would-be state, write nothing" },
                },
            },
        }),
        json!({
            "name": "queue_drop",
            "description": "growlight queue v2: drop a live entry — its row moves to queue-archive.toml \
                            as dropped with the reason. Refused linked_from while a live entry's after \
                            names it, running while a live session holds it; if a stacked branch was cut from \
                            it, one restack is enqueued per child repo, or merged into that \
                            repo's live one, and the drop is refused started while a session holds \
                            that restack. A HUMAN verb: a fleet \
                            member is refused member_not_allowed (§6.7). Refusal codes surface as-is \
                            from keeperd.",
            "inputSchema": {
                "type": "object",
                "required": ["id", "reason"],
                "properties": {
                    "id": { "type": "string", "description": "the live entry id to drop" },
                    "reason": { "type": "string", "description": "why the work is abandoned — recorded on the archived row; non-empty" },
                    "dry_run": { "type": "boolean", "description": "compute + validate + render the would-be state, write nothing" },
                },
            },
        }),
        json!({
            "name": "slice_insert",
            "description": "growlight queue v2: append a numbered slice under a milestone — writes \
                            slices/NNN-<slug>.md (NNN from the milestone's slices/.seq) and inserts \
                            the queued item into its slices.toml at the given position in file order. \
                            milestone is a top-level id or <parent>/<sub> (≤ 2 deep). A fleet \
                            member may insert only within its own current entry (its milestone and \
                            subs; member_not_allowed otherwise), and a body's `> Model:` line may \
                            declare only a subset of what the new slice inherits (model_not_allowed; \
                            nothing inherited means declare nothing) (§6.7). Refusal codes surface \
                            as-is from keeperd.",
            "inputSchema": {
                "type": "object",
                "required": ["milestone", "slug", "body"],
                "properties": {
                    "milestone": { "type": "string", "description": "the owning milestone: a top-level id, or <parent>/<sub> for a sub-milestone (must resolve to an existing slices.toml)" },
                    "slug": { "type": "string", "description": "[a-z0-9-]+; the slice's terse filename address (NNN-<slug>.md)" },
                    "title": { "type": "string", "description": "slice heading; defaults to slug" },
                    "body": { "type": "string", "description": "the slice's plan/spec markdown body; non-empty" },
                    "position": { "type": "string", "description": "front | back | before | after (with ref for the last two), in slices.toml file order; defaults to back" },
                    "ref": { "type": "string", "description": "the reference item for before/after placement" },
                    "dry_run": { "type": "boolean", "description": "compute + validate + render the would-be state, write nothing" },
                },
            },
        }),
        json!({
            "name": "slice_update",
            "description": "growlight queue v2: one atomic edit of a slice item, applied in the order \
                            move → status — patch-style, pass only the fields you change. move is \
                            refused started for active/done/split items (the slice order is the run \
                            order); status takes queued | blocked | deferred | done (done resets \
                            follow_ups; active/split are daemon-owned and refused). A fleet member \
                            may only `move`, within its own current entry, and never its own active \
                            slice (member_not_allowed, §6.7). Refusal codes surface as-is from \
                            keeperd.",
            "inputSchema": {
                "type": "object",
                "required": ["milestone", "id"],
                "properties": {
                    "milestone": { "type": "string", "description": "the owning milestone identity (a top-level id, or <parent>/<sub>)" },
                    "id": { "type": "string", "description": "the [[item]] id to edit (the NNN, or a sub-milestone slug)" },
                    "move": { "type": "object", "description": "{to: front|back|before|after, ref?: id} — a move within slices.toml file order" },
                    "status": { "type": "string", "description": "queued | blocked | deferred | done" },
                    "dry_run": { "type": "boolean", "description": "compute + validate + render the would-be state, write nothing" },
                },
            },
        }),
        json!({
            "name": "add_slice",
            "description": "growlight: append a numbered slice doc under an existing milestone \
                            (growlight/backlog/milestones/<id>/slices/NNN-<slug>.md) and refresh the \
                            milestone's slices index. The daemon assigns the slice number from the \
                            folder's .seq counter and stamps the header + reviewed date.",
            "inputSchema": {
                "type": "object",
                "required": ["milestone", "slug", "body"],
                "properties": {
                    "milestone": { "type": "string", "description": "the owning milestone's id (its milestones/<id>/ dir)" },
                    "slug": { "type": "string", "description": "[a-z0-9-]+, 1-64; the slice's terse filename address" },
                    "title": { "type": "string", "description": "slice heading; defaults to slug" },
                    "body": { "type": "string", "description": "the slice's plan/spec markdown body" },
                },
            },
        }),
        json!({
            "name": "set_item_status",
            "description": "growlight: set a backlog item's status (queued|active|done|blocked|deferred) \
                            by flipping its cell in the authoritative queue table in \
                            growlight/backlog/CLAUDE.md. At most one item may be active — setting \
                            active is refused while another item is active. `deferred` parks an item \
                            whose only gap is a manual smoketest the loop can't run (non-terminal; the \
                            loop drains on). Identify the item by its queue id (milestone slug or task NNN).",
            "inputSchema": {
                "type": "object",
                "required": ["id", "status"],
                "properties": {
                    "id": { "type": "string", "description": "the item's queue id (milestone slug or task NNN)" },
                    "status": { "type": "string", "description": "queued | active | done | blocked | deferred" },
                    "queue": { "type": "string", "description": "which queue the item lives in; omit to locate it across all queues (pass only to disambiguate a cross-queue id collision)" },
                },
            },
        }),
        json!({
            "name": "reorder_backlog_item",
            "description": "growlight: move a backlog item's row in the authoritative queue table \
                            in growlight/backlog/CLAUDE.md WITHOUT changing its status — the \
                            first-class way to reprioritize the drain order (don't abuse `deferred`). \
                            position is top|bottom|before|after; ref_id names the item to move \
                            before/after (required for before/after, omit for top/bottom). The # \
                            column re-renders to the new order. Idempotent: a move that doesn't \
                            change the order makes no commit. Identify items by queue id (milestone \
                            slug or task NNN).",
            "inputSchema": {
                "type": "object",
                "required": ["id", "position"],
                "properties": {
                    "id": { "type": "string", "description": "the item to move (milestone slug or task NNN)" },
                    "position": { "type": "string", "description": "top | bottom | before | after" },
                    "ref_id": { "type": "string", "description": "the item to move before/after (required for before/after; omit for top/bottom)" },
                    "queue": { "type": "string", "description": "which queue the item lives in (reorder is per-queue); omit to locate it across all queues" },
                },
            },
        }),
        json!({
            "name": "post_message",
            "description": "growlight: post a message to the coordination bus (the fleet's \
                            human-visible groupchat). Appends a numbered message under \
                            growlight/chat/messages/ addressed to an agent slug, @all (every \
                            agent's lane), or @human. kind is one of info | coord-request | \
                            lease-request | question | alert | restart-request | answer. The daemon assigns \
                            the number and stamps the timestamp. Async turn-boundary: post at \
                            handoff, not mid-iteration.",
            "inputSchema": {
                "type": "object",
                "required": ["from", "to", "kind", "body"],
                "properties": {
                    "from": { "type": "string", "description": "sender: this agent's slug, or @human" },
                    "to": { "type": "string", "description": "addressee: an agent slug, @all, or @human" },
                    "kind": { "type": "string", "description": "info | coord-request | lease-request | question | alert | restart-request | answer" },
                    "body": { "type": "string", "description": "the message text (non-empty)" },
                },
            },
        }),
        json!({
            "name": "file_report",
            "description": "growlight: flag something you noticed but should not silently fix or \
                            bury in the baton — a verb misbehaving, a flaky test, a security gap, \
                            docs that drifted, a question or blocker for the human, an idea. Files \
                            a numbered report under growlight/reports/ whose facts are SEMANTIC \
                            TAGS ('namespace:value' or a bare word, lowercase). Exactly one type: \
                            tag — bug (broken: wrong output, crash, lost data), regression (worked \
                            before), flake (intermittent), security (exposure, leak, trust gap), \
                            doc-drift (docs/spec disagree with code or device), finding (worth \
                            keeping, not yet a defect), question (needs a human answer), blocker \
                            (work can't proceed without a human/external action), idea \
                            (improvement). Optional severity: critical | high | medium | low. Add \
                            any free tags that help find it later: area:<component> (e.g. \
                            area:softfig-mcp), verb:<name>, repo:<name>, a bare 'regression'. The \
                            daemon stamps status:open and by:<from>, writes the header, and \
                            re-derives the reports index. A blocker, a security report, or \
                            anything severity:critical also alerts @human on the bus. Search \
                            list_reports first to avoid duplicates.",
            "inputSchema": {
                "type": "object",
                "required": ["title", "body", "tags"],
                "properties": {
                    "title": { "type": "string", "description": "one-line summary of the defect/finding" },
                    "body": { "type": "string", "description": "markdown: what happened vs. expected, how to reproduce, evidence (paths, commits, test names, exact errors)" },
                    "tags": { "type": "array", "items": { "type": "string" }, "description": "semantic tags: exactly one type:<…>, optional severity:<…>, plus free tags like area:<component>" },
                    "item": { "type": "string", "description": "the backlog item this concerns (stamped as item:<id>)" },
                    "from": { "type": "string", "description": "your agent slug, or 'human' (stamped as by:<from>)" },
                    "slug": { "type": "string", "description": "filename slug; defaults to one derived from the title" },
                },
            },
        }),
        json!({
            "name": "update_report",
            "description": "growlight: move a report along — change its status (open → triaged \
                            when it has a home such as a backlog item → resolved | wontfix | \
                            duplicate), add or remove tags (adding a type: or severity: tag \
                            replaces the current one), and/or append a dated line to its ## Log. \
                            Closing (resolved/wontfix/duplicate) requires a note: the fixing \
                            commit, the task it moved to, or the report it duplicates.",
            "inputSchema": {
                "type": "object",
                "required": ["number"],
                "properties": {
                    "number": { "type": "integer", "description": "the report's number (NNN in its filename)" },
                    "status": { "type": "string", "description": "open | triaged | resolved | wontfix | duplicate" },
                    "add_tags": { "type": "array", "items": { "type": "string" }, "description": "tags to add (type:/severity: replace the current value)" },
                    "remove_tags": { "type": "array", "items": { "type": "string" }, "description": "free or severity: tags to remove" },
                    "note": { "type": "string", "description": "one line for the report's log; required when closing" },
                    "from": { "type": "string", "description": "your agent slug, or 'human'" },
                },
            },
        }),
        json!({
            "name": "list_reports",
            "description": "growlight: list filed reports carrying ALL of the given tags, \
                            ascending by number; 'ns:*' matches any value in a namespace \
                            (e.g. ['type:bug', 'status:open', 'area:*']). No tags lists every \
                            report. Read-only. Use it before file_report to avoid filing a \
                            duplicate, and at boot to see open blockers/questions in your area.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "tags": { "type": "array", "items": { "type": "string" }, "description": "tag filters, all must match" },
                },
            },
        }),
        json!({
            "name": "read_inbox",
            "description": "growlight: read an agent's unread coordination-bus inbox — its lane \
                            messages (direct + @all, minus its own posts) numbered above its cursor, \
                            oldest first — and advance the cursor past them so the next read returns \
                            only newer messages. Read your inbox at boot. Returns a list of \
                            {number, from, to, kind, body, ts}.",
            "inputSchema": {
                "type": "object",
                "required": ["agent"],
                "properties": {
                    "agent": { "type": "string", "description": "the reading agent's slug" },
                },
            },
        }),
        json!({
            "name": "request_lease",
            "description": "growlight: request a supervisor-arbitrated lease over a shared \
                            resource/action (spec §4c). Dangerous shared work — a whole-file \
                            rewrite, restarting another agent, a build touching a shared dep — \
                            does NOT go through chat: you REQUEST a lease by an opaque key (for a \
                            contended garden section, the thrash target label 'path §heading'), \
                            and growlightd grants it, queues you behind the holder, or denies it. \
                            Agents never act on each other directly. Re-requesting is idempotent. \
                            Returns {key, state: granted|waiting|denied, holder, position}. \
                            Requires growlightd running (the fleet orchestrator).",
            "inputSchema": {
                "type": "object",
                "required": ["agent", "key"],
                "properties": {
                    "agent": { "type": "string", "description": "this agent's (work-stream) id" },
                    "key": { "type": "string", "description": "the lease key naming the shared resource/action (e.g. 'dock.rs §Layout')" },
                },
            },
        }),
        json!({
            "name": "release_lease",
            "description": "growlight: release a lease you hold (spec §4c), promoting the head \
                            waiter (if any) to holder so the resource is handed on. A release by a \
                            non-holder is refused (state: denied) and changes nothing. Returns \
                            {key, state: released|denied, holder} where holder is the promoted \
                            waiter, or null if the key is now free. Release as soon as the \
                            dangerous action completes.",
            "inputSchema": {
                "type": "object",
                "required": ["agent", "key"],
                "properties": {
                    "agent": { "type": "string", "description": "this agent's id (must be the current holder)" },
                    "key": { "type": "string", "description": "the lease key to release" },
                },
            },
        }),
        json!({
            "name": "growlight_add_follow_up_session",
            "description": "growlight queue v2, FLEET MEMBER SESSIONS ONLY (refused not_a_member \
                            otherwise): end this session early and run a fresh one for the same \
                            unit (spec §6.1). Call it LAST, after persisting garden + code. \
                            `reason` is one of: context_full | mcp_updated | daemon_restarted | \
                            session_fault | model_change | new_scope | preempted. new_scope needs \
                            `new_slice` (it runs next, then this slice resumes); model_change \
                            needs `model` (one of the unit's allowed models). preempted is only \
                            for a session growlightd told that urgent work is waiting; every \
                            reason counts toward the 5-follow-up cap except a preempted that \
                            growlightd asked for. The baton carries \
                            status IN_PROGRESS. A refusal leaves this session running: read the \
                            code and correct the call.",
            "inputSchema": {
                "type": "object",
                "required": ["reason", "baton"],
                "properties": {
                    "reason": { "type": "string", "description": "context_full | mcp_updated | daemon_restarted | session_fault | model_change | new_scope | preempted" },
                    "baton": { "type": "string", "description": "the full next baton (frontmatter with status: IN_PROGRESS and item: <this entry>)" },
                    "model": { "type": "string", "description": "optional next-session model spec (claude | reasoning | flash | provider/model, optional variant=); required for model_change; omit to keep the current model" },
                    "variant": { "type": "string", "description": "optional reasoning level, e.g. none | low | high | max" },
                    "new_slice": {
                        "type": "object",
                        "description": "required iff reason = new_scope; refused otherwise",
                        "required": ["slug", "title", "body"],
                        "properties": {
                            "slug": { "type": "string" },
                            "title": { "type": "string" },
                            "body": { "type": "string", "description": "may declare `> Model:` only as a subset of what the slice would inherit" },
                        },
                    },
                },
            },
        }),
        json!({
            "name": "growlight_complete_slice",
            "description": "growlight queue v2, FLEET MEMBER SESSIONS ONLY: this session's slice \
                            is done (spec §6.2). Call it LAST, after persisting garden + code. \
                            Refused on a task, restack or close-out (task_has_no_slices) — use \
                            growlight_complete_entry there. The baton (status IN_PROGRESS) is \
                            for whatever runs next. A refusal leaves this session running.",
            "inputSchema": {
                "type": "object",
                "required": ["summary", "baton"],
                "properties": {
                    "summary": { "type": "string", "description": "one line on what the slice finished (goes to the session log)" },
                    "baton": { "type": "string", "description": "the baton for whatever runs next (status: IN_PROGRESS)" },
                },
            },
        }),
        json!({
            "name": "growlight_complete_entry",
            "description": "growlight queue v2, FLEET MEMBER SESSIONS ONLY: close out this \
                            milestone, task or restack (spec §6.5) — done (built + verified; the \
                            loop never merges) or deferred (manual tests pending). A milestone is \
                            refused open_items unless every slice is done, split or deferred. \
                            On a sub-milestone's close-out it completes the SUB and the entry \
                            runs on, so the baton hands on IN_PROGRESS for the parent's next \
                            unit. Call it LAST. A refusal leaves this session running.",
            "inputSchema": {
                "type": "object",
                "required": ["outcome", "summary", "baton"],
                "properties": {
                    "outcome": { "type": "string", "enum": ["done", "deferred"] },
                    "summary": { "type": "string", "description": "one line (goes to the session log)" },
                    "deferred_tests": {
                        "type": "array",
                        "description": "required iff outcome = deferred: each pending manual test",
                        "items": {
                            "type": "object",
                            "required": ["what", "expected"],
                            "properties": {
                                "what": { "type": "string", "description": "what to run" },
                                "expected": { "type": "string", "description": "the expected result" },
                            },
                        },
                    },
                    "baton": { "type": "string", "description": "a short terminal baton: status ITEM_COMPLETE (done) or ITEM_DEFERRED (deferred) — or IN_PROGRESS on a sub-milestone's close-out, whose entry runs on" },
                },
            },
        }),
        json!({
            "name": "growlight_block",
            "description": "growlight queue v2, FLEET MEMBER SESSIONS ONLY: park this entry \
                            (spec §6.6). kind = human for a decision only the human can make \
                            (protocol step 4/3b), stuck for no progress or a capped unit with \
                            nowhere to split (step 6). The unit keeps its follow-up count; the \
                            human unblocks and the baton resumes. Call it LAST. A refusal leaves \
                            this session running.",
            "inputSchema": {
                "type": "object",
                "required": ["kind", "reason", "baton"],
                "properties": {
                    "kind": { "type": "string", "enum": ["human", "stuck"] },
                    "reason": { "type": "string", "description": "what blocks (goes to the session log and to @human)" },
                    "baton": { "type": "string", "description": "the baton to resume from once unblocked (status BLOCKED_ON_HUMAN for human, STUCK for stuck)" },
                },
            },
        }),
        json!({
            "name": "growlight_add_sub_milestone",
            "description": "growlight queue v2, FLEET MEMBER SESSIONS ONLY: file this slice's \
                            remaining work as a sub-milestone (spec §7) — the answer to \
                            cap_reached on a milestone slice. The current slice becomes split; \
                            the sub runs next (front of the parent's list) unless \
                            do_not_prioritize. At 2 levels deep it is refused depth_limit: end \
                            with growlight_block kind = stuck. keeperd writes the sub's docs \
                            from these fields, so no `> Model:` / `> Grants:` / `> Worktree:` \
                            line in mission, finish_criteria or a slice title, and no \
                            `> Grants:` / `> Worktree:` in a slice body (field_not_allowed). \
                            Call it LAST. A refusal leaves this session running.",
            "inputSchema": {
                "type": "object",
                "required": ["slug", "title", "mission", "finish_criteria", "slices", "baton"],
                "properties": {
                    "slug": { "type": "string", "description": "[a-z0-9-], 1–64; the sub's folder, and an id no item of the parent's list uses" },
                    "title": { "type": "string" },
                    "mission": { "type": "string" },
                    "finish_criteria": { "type": "string" },
                    "slices": {
                        "type": "array",
                        "description": "at least one; each sized to one session",
                        "items": {
                            "type": "object",
                            "required": ["slug", "title", "body"],
                            "properties": {
                                "slug": { "type": "string", "description": "[a-z0-9-], 1–64" },
                                "title": { "type": "string" },
                                "body": { "type": "string", "description": "may declare `> Model:` only as a subset of what the slice would inherit; no `> Grants:` / `> Worktree:`" },
                            },
                        },
                    },
                    "do_not_prioritize": { "type": "boolean", "description": "true appends the sub at the END of the parent's list instead of running it next (only if the parent's next slices don't depend on it)" },
                    "baton": { "type": "string", "description": "the baton for whatever runs next (status: IN_PROGRESS)" },
                },
            },
        }),
        json!({
            "name": "replace_file",
            "description": "BREAK-GLASS: overwrite a garden file with verbatim bytes — no \
                            convention stamping, so you hand-write the ENTIRE file (frontmatter, \
                            dates, headers, and all). Expensive and discouraged. Prefer the \
                            structural verbs, which stamp conventions and cost you only the new \
                            content: add_note/revise_note (notes), \
                            add_code_review (code reviews), \
                            add_section/edit_section/append_to_section (any markdown doc), \
                            set_reviewed (date bumps), log_decision/log_incident/archive/\
                            add_project/refresh_snapshot (their kinds). Reach for replace_file \
                            only when no structural verb fits — e.g. creating or rewriting a \
                            monolithic CLAUDE.md/instructions.md/refs.md. Commits memory_edit. \
                            Derived managed regions (index tables) are re-derived after the write, \
                            so the bytes on disk can differ from yours there: the reply's version \
                            hashes what is on disk, and `rederived` lists any region the daemon \
                            rewrote — re-read before another whole-file edit.",
            "inputSchema": {
                "type": "object",
                "required": ["path", "content"],
                "properties": {
                    "path": { "type": "string", "description": "garden-relative path to overwrite" },
                    "content": { "type": "string", "description": "verbatim file bytes (you write the whole file)" },
                    "expected_version": { "type": "string", "description": "optional CAS guard: the whole-file version you read; the write applies only if the file is unchanged (and still exists), else Conflict. Omit for last-writer-wins / create." },
                },
            },
        }),
        json!({
            "name": "file_provenance",
            "description": "Who & when last edited a garden path, plus its recent edit history — \
                            the contention-awareness query (spec §4d). Read-only, derived from \
                            commit history: each entry is {hash, author_device, timestamp, intent} \
                            for a commit that changed the path, most-recent-first (edits[0] is the \
                            last editor). Use before editing a hot file to see if another writer \
                            is active on it.",
            "inputSchema": {
                "type": "object",
                "required": ["path"],
                "properties": {
                    "path": { "type": "string", "description": "garden-relative path to trace" },
                    "limit": { "type": "integer", "description": "max recent edits to return (default 20)" },
                },
            },
        }),
        json!({
            "name": "read_versions",
            "description": "A garden file's current CAS version tokens, WITHOUT its content — a \
                            coordination primitive, not a content read (content reads stay native). \
                            Returns the whole-file version plus per-section versions computed over \
                            the daemon-redacted content, so you can seed an `expected_version` guard \
                            on the very first edit in a session (edit replies only hand back the \
                            NEW version, so without this verb the first version can only be learned \
                            by making an edit). Also flags whole-file-sealed paths, which the write \
                            verbs refuse. Read-only.",
            "inputSchema": {
                "type": "object",
                "required": ["path"],
                "properties": {
                    "path": { "type": "string", "description": "garden-relative file to project versions for" },
                },
            },
        }),
        json!({
            "name": "patch_file",
            "description": "Surgical old→new exact string replacement in a garden file — the \
                            opencode-Edit-tool model, keeperd-mediated. `old` must occur exactly \
                            once within the search window (the whole file, or the `anchor`'s line \
                            range when given): zero matches → TextNotFound, several → TextAmbiguous \
                            (narrow it with `anchor`). Exact match only, no whitespace \
                            normalization. `new` may be empty to delete the matched text. \
                            Whole-file CAS via `expected_version` (seed it from read_versions / a \
                            prior reply). Refused on vault-protected targets, and when the patch \
                            would change a daemon-managed <!-- softfig:… --> region (index tables \
                            are derived — change the note they come from; queue tables move only \
                            through the growlight verbs). The reply's version hashes the bytes on \
                            disk after the daemon's region upkeep, so chaining it is safe. \
                            Whole-section deletion is remove_section's job; whole-file deletion \
                            is unlink's.",
            "inputSchema": {
                "type": "object",
                "required": ["path", "old", "new"],
                "properties": {
                    "path": { "type": "string", "description": "garden-relative file to patch" },
                    "old": { "type": "string", "description": "exact text to replace (may be multi-line); must occur exactly once within the search window" },
                    "new": { "type": "string", "description": "replacement text; may be empty to delete the matched text" },
                    "expected_version": { "type": "string", "description": "optional whole-file CAS guard: the version you read (from read_versions / a prior reply). Applies only if the file is unchanged, else Conflict. Omit for last-writer-wins." },
                    "anchor": { "type": "string", "description": "optional disambiguator: a string occurring exactly once in the file; its line range becomes the search window for `old`" },
                    "editor": { "type": "string", "description": "optional per-agent identity for the contention detector (multi-agent fleets); see edit_section. Omit in single-agent mode." },
                },
            },
        }),
        json!({
            "name": "remove_section",
            "description": "Delete one section of a garden file by heading address — the delete \
                            counterpart to add_section/edit_section. The heading text must match \
                            exactly one heading (case-sensitive, level-agnostic; a '#' prefix is \
                            optional); the whole section goes (heading line + body, subsections \
                            included) — you emit no content, the daemon owns the deletion window. \
                            Section-level CAS via `expected_version` (seed it from read_versions \
                            / a prior edit reply): the guard proves you're deleting what you read. \
                            Refused when the section is the file's last remaining heading (unlink \
                            the file instead), when the deletion would touch a daemon-managed \
                            `<!-- softfig:index -->` region, and on vault-sealed targets.",
            "inputSchema": {
                "type": "object",
                "required": ["path", "heading"],
                "properties": {
                    "path": { "type": "string", "description": "garden-relative file to delete a section from" },
                    "heading": { "type": "string", "description": "the section to delete, addressed like edit_section ('#' prefix optional, case-sensitive, level-agnostic); must be unique" },
                    "expected_version": { "type": "string", "description": "optional section-level CAS guard: the version you read for this heading (from read_versions / a prior reply). Deletes only if the section is unchanged, else Conflict. Omit for last-writer-wins." },
                    "editor": { "type": "string", "description": "optional per-agent identity for the contention detector (multi-agent fleets); see edit_section. Omit in single-agent mode." },
                },
            },
        }),
        json!({
            "name": "unlink",
            "description": "Delete one garden FILE — the deliberate, guarded exception to the \
                            garden's don't-delete-archive rule. Files only (no directories, no \
                            recursion). Refused (ReferencedElsewhere) when the file is listed in a \
                            daemon-managed <!-- softfig:index --> region or has inbound [[…]] \
                            backlinks — unlink can only cut an unreferenced leaf; for anything \
                            referenced use `archive`, which preserves it and rewrites the \
                            references. Vault-sealed targets ARE deletable; the deleted bytes stay \
                            recoverable from history (softfig show <hash> / rollback). Optional \
                            whole-file CAS via `expected_version` (seed it from read_versions).",
            "inputSchema": {
                "type": "object",
                "required": ["path"],
                "properties": {
                    "path": { "type": "string", "description": "garden-relative FILE to delete (a leaf nothing points at)" },
                    "expected_version": { "type": "string", "description": "optional whole-file CAS guard: the version you read (from read_versions / a prior reply). Deletes only if the file is unchanged, else Conflict. Omit for last-writer-wins." },
                    "editor": { "type": "string", "description": "optional per-agent identity for the contention detector (multi-agent fleets); see edit_section. Omit in single-agent mode." },
                },
            },
        }),
        json!({
            "name": "batch",
            "description": "Atomic multi-op commit: apply several file-mutation sub-ops as ONE commit — \
                            all-or-nothing. `ops` runs in order against one working state (op N sees \
                            op N−1's result, so two ops on the same file compose). EVERY op is validated \
                            (args shape, path, vault refusal, CAS, uniqueness) BEFORE anything is \
                            written; any failure aborts the whole batch with nothing changed and the \
                            error names the failing op index + kind. WHITELIST (v1): patch_file, \
                            edit_section, append_to_section, add_section, remove_section, set_reviewed, \
                            add_note, revise_note, add_command, update_command. Refused sub-ops: batch \
                            itself (no nesting), unlink, \
                            archive, add_project, log_decision, log_incident, and every growlight verb. \
                            Each sub-op may carry its own expected_version (whole-file or section, per \
                            that verb's contract). One batch_applied commit; the reply is the commit \
                            hash + the deduped mutated paths.",
            "inputSchema": {
                "type": "object",
                "required": ["ops"],
                "properties": {
                    "ops": {
                        "type": "array",
                        "description": "ordered sub-ops; each is {op: <whitelisted name>, args: <that verb's typed args>}",
                        "items": {
                            "type": "object",
                            "required": ["op", "args"],
                            "properties": {
                                "op": { "type": "string", "description": "patch_file | edit_section | append_to_section | add_section | remove_section | set_reviewed | add_note | revise_note | add_command | update_command" },
                                "args": { "type": "object", "description": "that verb's own args shape (see its tool description)" },
                            },
                        },
                    },
                    "editor": { "type": "string", "description": "optional per-agent identity for the contention detector (multi-agent fleets); propagated to every sub-op. Omit in single-agent mode." },
                },
            },
        }),
        json!({
            "name": "run_job",
            "description": "Run one job on a remote runner (spec remote-runner §9): snapshot the \
                            repo, sign the offer through keeperd, transfer the source, and run the \
                            command. Synchronous to completion. Returns the job id, state, exit \
                            code, where it ran, the last 60 log lines, and the BLAKE3 attestation \
                            hash (absent for a run with no attestation). No local fallback: a \
                            runner-side failure is an error naming the reason. `repo` is an \
                            absolute path to the repo to snapshot.",
            "inputSchema": {
                "type": "object",
                "required": ["repo"],
                "properties": {
                    "repo": { "type": "string", "description": "absolute path of the repo to run" },
                    "profile": { "type": "string", "description": "named [[project]] profile; omit it and give `cmd` for an ad-hoc run (there is no default profile)" },
                    "cmd": { "type": "array", "items": { "type": "string" }, "description": "ad-hoc command (instead of a profile); the `softfig run -- <cmd…>` form" },
                    "wait_secs": { "type": "integer", "description": "accepted for the §9 shape; the run is synchronous this build (bounded by the runner's time_max + connect_timeout)" },
                },
            },
        }),
        json!({
            "name": "job_log",
            "description": "Read a job's stored log ring (spec remote-runner §9), control \
                            sequences stripped. A windowed read: only the last `max_bytes` (default \
                            8192) are returned, never the whole log by default. `from_seq` is the \
                            live-follow cursor for a running detached job — not yet supported.",
            "inputSchema": {
                "type": "object",
                "required": ["job_id"],
                "properties": {
                    "job_id": { "type": "string", "description": "the job id (hex) to read" },
                    "from_seq": { "type": "integer", "description": "live-follow cursor (a later chunk); ignored here" },
                    "max_bytes": { "type": "integer", "description": "return only the last N log bytes (default 8192)" },
                },
            },
        }),
        json!({
            "name": "job_cancel",
            "description": "Cancel a running job (spec remote-runner §9): re-dial the runner and \
                            send JobCancel; the runner stops its unit and the row is marked \
                            `cancelled`. Returns the final state.",
            "inputSchema": {
                "type": "object",
                "required": ["job_id"],
                "properties": {
                    "job_id": { "type": "string", "description": "the job id (hex) to cancel" },
                },
            },
        }),
    ]
}

/// Where a member verb goes (spec-growlight-queue §6): refused here, before any
/// socket, or forwarded with the caller's identity in the envelope.
#[derive(Debug)]
enum MemberRoute {
    /// The caller is not a member session: refused `not_a_member` locally —
    /// identical to growlightd's own refusal text.
    Refused(MemberVerbReply),
    /// The op + the [`MemberCall`] envelope: `member` from the launch env, the
    /// model's arguments (shape-checked) beside it.
    Forward(&'static str, Value),
}

/// Route one of the five member verbs, or `None` for any other tool. The
/// identity comes from `caller` — the startup-read `SOFTFIG_MEMBER` — and
/// never from the arguments: the typed args refuse any extra key, so a model
/// cannot name a member. Pure (no socket), so it's unit-testable.
///
/// Report 203: a semi loop (`semi_loop`, no member) forwards the four roll
/// verbs with no member on the envelope; keeperd checks the request's loop
/// stamp against the loop's baton and serves them itself. A sub-milestone
/// stays fleet-only.
fn route_member_verb(
    caller: &MemberIdentity,
    semi_loop: Option<&str>,
    name: &str,
    args: Value,
) -> Result<Option<MemberRoute>> {
    fn wrap<A: serde::de::DeserializeOwned + Serialize>(
        member: Option<&str>,
        args: Value,
    ) -> Result<Value> {
        let args: A = serde_json::from_value(args)?;
        Ok(serde_json::to_value(MemberCall {
            member: member.map(str::to_string),
            args,
        })?)
    }
    let Some(&op_name) = softfig_protocol_growlightd::op::MEMBER_VERBS
        .iter()
        .find(|&&v| v == name)
    else {
        return Ok(None);
    };
    let member = caller.member();
    let semi_roll =
        member.is_none() && semi_loop.is_some() && op_name != op::GROWLIGHT_ADD_SUB_MILESTONE;
    if member.is_none() && !semi_roll {
        return Ok(Some(MemberRoute::Refused(MemberVerbReply::refused(
            op_name,
            RefusalCode::NotAMember,
            NOT_A_MEMBER_MESSAGE,
        ))));
    }
    let envelope = match op_name {
        op::GROWLIGHT_ADD_FOLLOW_UP_SESSION => wrap::<AddFollowUpSessionArgs>(member, args)?,
        op::GROWLIGHT_COMPLETE_SLICE => wrap::<CompleteSliceArgs>(member, args)?,
        op::GROWLIGHT_COMPLETE_ENTRY => wrap::<CompleteEntryArgs>(member, args)?,
        op::GROWLIGHT_BLOCK => wrap::<BlockArgs>(member, args)?,
        op::GROWLIGHT_ADD_SUB_MILESTONE => wrap::<AddSubMilestoneArgs>(member, args)?,
        other => anyhow::bail!("unrouted member verb {other:?}"),
    };
    Ok(Some(MemberRoute::Forward(op_name, envelope)))
}

/// §6.7's member gating of the §6.8 human verbs, before any socket: `Some`
/// is the `member_not_allowed` refusal for a fleet member calling a human
/// verb, or a verb argument, reserved to humans. A member may call
/// `queue_add_entry` for found work — normal lane, appended at the back,
/// `after` allowed — and `slice_insert` / `slice_update` with `move` only;
/// growlightd then holds those slice verbs to the member's own current entry
/// (keeperd relays them there). Every other §6.8 verb is refused here, and
/// every non-§6.8 tool passes (keeperd holds its writes to the `> Model:`
/// guard). Human and semi-auto callers are unrestricted. Arguments that
/// don't parse pass through to [`resolve_tool`]'s shape error. Pure.
fn gate_member_human_verb(caller: &MemberIdentity, name: &str, args: &Value) -> Option<String> {
    caller.member()?;
    let refused = |verb: &str, why: &str| {
        format!(
            "{} — {why} (spec-growlight-queue §6.7). This session keeps running.",
            softfig_ipc::queue_v2::QueueRefusal::MemberNotAllowed {
                verb: verb.to_string()
            }
        )
    };
    match name {
        _ if softfig_ipc::member::HUMAN_QUEUE_VERBS.contains(&name) => {
            Some(refused(name, softfig_ipc::member::HUMAN_QUEUE_VERB_WHY))
        }
        "queue_add_entry" => {
            let a: QueueAddEntryArgs = serde_json::from_value(args.clone()).ok()?;
            let urgent = "urgent work goes to the human instead: post_message to @human";
            if a.kind == softfig_protocol_keeperd::queue_v2::EntryKind::Restack {
                Some(refused(
                    "queue_add_entry kind=restack",
                    &format!("a restack is always urgent, and {urgent}"),
                ))
            } else if a.lane == Some(softfig_protocol_keeperd::queue_v2::Lane::Urgent) {
                Some(refused(
                    "queue_add_entry lane=urgent",
                    &format!("a member's found work joins the normal lane, and {urgent}"),
                ))
            } else if a.fleet.is_some() {
                Some(refused(
                    "queue_add_entry fleet",
                    "a member's found work is the fleet's, and holding an entry for the human is \
                     the human's call",
                ))
            } else if a.not_before.is_some() {
                Some(refused(
                    "queue_add_entry not_before",
                    "a member's found work is the fleet's, and scheduling an entry is the \
                     human's call",
                ))
            } else if a.position.as_deref().is_some_and(|p| p != "back") || a.ref_id.is_some() {
                Some(refused(
                    "queue_add_entry position",
                    "a member's found work is appended at the back of the normal lane (`after` \
                     links are allowed)",
                ))
            } else {
                None
            }
        }
        "slice_update" => {
            let a: SliceUpdateArgs = serde_json::from_value(args.clone()).ok()?;
            a.status.is_some().then(|| {
                refused(
                    "slice_update status",
                    "a fleet member's slice_update may only `move` a slice in its own entry",
                )
            })
        }
        _ => None,
    }
}

/// Render a member verb's reply. A refusal says so loudly and that the session
/// keeps running (§6.3), so the agent corrects the call instead of exiting.
fn summarize_member_verb(data: &Value) -> String {
    let reply: MemberVerbReply = match serde_json::from_value(data.clone()) {
        Ok(reply) => reply,
        Err(e) => return format!("member verb: undecodable reply ({e}): {data}"),
    };
    let verb = &reply.verb;
    if reply.state == MEMBER_VERB_REFUSED {
        let code = reply.code.map(|c| c.as_str()).unwrap_or("?");
        let message = reply.message.as_deref().unwrap_or("");
        return format!(
            "{verb}: REFUSED ({code}) — {message}. This session keeps running: correct the \
             call, or end with another verb."
        );
    }
    let entry = reply.entry.as_deref().unwrap_or("?");
    let unit = reply.unit.as_deref().unwrap_or("?");
    if reply.state == MEMBER_VERB_OK {
        // §6.3 steps 3–4: committed; the agent's part is to stop.
        let next = match &reply.next {
            Some(next) => format!("next for this entry: {} / {}", next.entry, next.unit),
            None => "the entry has left active work".to_string(),
        };
        let mut out = format!(
            "{verb}: handed off {entry} / {unit} — committed, and your baton is stored as the \
             entry's ({next}). This session is over: end your turn now; growlightd ends the \
             session and picks this member's next work."
        );
        for w in &reply.warnings {
            out.push_str(&format!("\nwarning: {w}"));
        }
        return out;
    }
    // A state this build doesn't know (a newer growlightd): say so rather than
    // guess whether the handoff committed.
    format!(
        "{verb}: growlightd replied `{}` for {entry} / {unit}, a state this softfig-mcp \
         doesn't know — check `softfig growlight status` before ending the session.",
        reply.state
    )
}

/// Map an MCP tool name + arguments onto the IPC op + validated args.
/// Pure (no socket) so it's unit-testable; the typed `*Args` round-trip
/// rejects malformed arguments before we ever open the socket.
fn resolve_tool(name: &str, args: Value) -> Result<(&'static str, Value)> {
    let pair = match name {
        "replace_file" => {
            let a: ReplaceFileArgs = serde_json::from_value(args)?;
            (op::REPLACE_FILE, serde_json::to_value(a)?)
        }
        "log_decision" => {
            let a: LogDecisionArgs = serde_json::from_value(args)?;
            (op::LOG_DECISION, serde_json::to_value(a)?)
        }
        "log_incident" => {
            let a: LogIncidentArgs = serde_json::from_value(args)?;
            (op::LOG_INCIDENT, serde_json::to_value(a)?)
        }
        "add_note" => {
            let a: AddNoteArgs = serde_json::from_value(args)?;
            (op::ADD_NOTE, serde_json::to_value(a)?)
        }
        "revise_note" => {
            let a: ReviseNoteArgs = serde_json::from_value(args)?;
            (op::REVISE_NOTE, serde_json::to_value(a)?)
        }
        "add_code_review" => {
            let a: AddCodeReviewArgs = serde_json::from_value(args)?;
            (op::ADD_CODE_REVIEW, serde_json::to_value(a)?)
        }
        "add_command" => {
            let a: AddCommandArgs = serde_json::from_value(args)?;
            (op::ADD_COMMAND, serde_json::to_value(a)?)
        }
        "update_command" => {
            let a: UpdateCommandArgs = serde_json::from_value(args)?;
            (op::UPDATE_COMMAND, serde_json::to_value(a)?)
        }
        "add_handoff" => {
            let a: AddHandoffArgs = serde_json::from_value(args)?;
            (op::ADD_HANDOFF, serde_json::to_value(a)?)
        }
        "revise_handoff" => {
            let a: ReviseHandoffArgs = serde_json::from_value(args)?;
            (op::REVISE_HANDOFF, serde_json::to_value(a)?)
        }
        "promote_handoff" => {
            let a: PromoteHandoffArgs = serde_json::from_value(args)?;
            (op::PROMOTE_HANDOFF, serde_json::to_value(a)?)
        }
        "edit_section" => {
            let a: EditSectionArgs = serde_json::from_value(args)?;
            (op::EDIT_SECTION, serde_json::to_value(a)?)
        }
        "append_to_section" => {
            let a: AppendToSectionArgs = serde_json::from_value(args)?;
            (op::APPEND_TO_SECTION, serde_json::to_value(a)?)
        }
        "add_section" => {
            let a: AddSectionArgs = serde_json::from_value(args)?;
            (op::ADD_SECTION, serde_json::to_value(a)?)
        }
        "set_reviewed" => {
            let a: SetReviewedArgs = serde_json::from_value(args)?;
            (op::SET_REVIEWED, serde_json::to_value(a)?)
        }
        "archive" => {
            let a: ArchiveArgs = serde_json::from_value(args)?;
            (op::ARCHIVE, serde_json::to_value(a)?)
        }
        "add_project" => {
            let a: AddProjectArgs = serde_json::from_value(args)?;
            (op::ADD_PROJECT, serde_json::to_value(a)?)
        }
        "refresh_snapshot" => {
            let a: RefreshSnapshotArgs = serde_json::from_value(args)?;
            (op::REFRESH_SNAPSHOT, serde_json::to_value(a)?)
        }
        "log_baton" => {
            let a: LogBatonArgs = serde_json::from_value(args)?;
            (op::LOG_BATON, serde_json::to_value(a)?)
        }
        "add_backlog_item" => {
            let a: AddBacklogItemArgs = serde_json::from_value(args)?;
            (op::ADD_BACKLOG_ITEM, serde_json::to_value(a)?)
        }
        "add_queue" => {
            let a: AddQueueArgs = serde_json::from_value(args)?;
            (op::ADD_QUEUE, serde_json::to_value(a)?)
        }
        "queue_add_project" => {
            let a: QueueAddProjectArgs = serde_json::from_value(args)?;
            (op::QUEUE_ADD_PROJECT, serde_json::to_value(a)?)
        }
        "queue_set_project_repo" => {
            let a: QueueSetProjectRepoArgs = serde_json::from_value(args)?;
            (op::QUEUE_SET_PROJECT_REPO, serde_json::to_value(a)?)
        }
        "queue_add_entry" => {
            let a: QueueAddEntryArgs = serde_json::from_value(args)?;
            (op::QUEUE_ADD_ENTRY, serde_json::to_value(a)?)
        }
        "queue_update_entry" => {
            let a: QueueUpdateEntryArgs = serde_json::from_value(args)?;
            (op::QUEUE_UPDATE_ENTRY, serde_json::to_value(a)?)
        }
        "queue_drop" => {
            let a: QueueDropArgs = serde_json::from_value(args)?;
            (op::QUEUE_DROP, serde_json::to_value(a)?)
        }
        "slice_insert" => {
            let a: SliceInsertArgs = serde_json::from_value(args)?;
            (op::SLICE_INSERT, serde_json::to_value(a)?)
        }
        "slice_update" => {
            let a: SliceUpdateArgs = serde_json::from_value(args)?;
            (op::SLICE_UPDATE, serde_json::to_value(a)?)
        }
        "add_slice" => {
            let a: AddSliceArgs = serde_json::from_value(args)?;
            (op::ADD_SLICE, serde_json::to_value(a)?)
        }
        "set_item_status" => {
            let a: SetItemStatusArgs = serde_json::from_value(args)?;
            (op::SET_ITEM_STATUS, serde_json::to_value(a)?)
        }
        "reorder_backlog_item" => {
            let a: ReorderBacklogItemArgs = serde_json::from_value(args)?;
            (op::REORDER_BACKLOG_ITEM, serde_json::to_value(a)?)
        }
        "post_message" => {
            let a: PostMessageArgs = serde_json::from_value(args)?;
            (op::POST_MESSAGE, serde_json::to_value(a)?)
        }
        "read_inbox" => {
            let a: ReadInboxArgs = serde_json::from_value(args)?;
            (op::READ_INBOX, serde_json::to_value(a)?)
        }
        "file_report" => {
            let a: FileReportArgs = serde_json::from_value(args)?;
            (op::FILE_REPORT, serde_json::to_value(a)?)
        }
        "update_report" => {
            let a: UpdateReportArgs = serde_json::from_value(args)?;
            (op::UPDATE_REPORT, serde_json::to_value(a)?)
        }
        "list_reports" => {
            let a: ListReportsArgs = serde_json::from_value(args)?;
            (op::LIST_REPORTS, serde_json::to_value(a)?)
        }
        "file_provenance" => {
            let a: FileProvenanceArgs = serde_json::from_value(args)?;
            (op::FILE_PROVENANCE, serde_json::to_value(a)?)
        }
        "read_versions" => {
            let a: ReadVersionsArgs = serde_json::from_value(args)?;
            (op::READ_VERSIONS, serde_json::to_value(a)?)
        }
        "patch_file" => {
            let a: PatchFileArgs = serde_json::from_value(args)?;
            (op::PATCH_FILE, serde_json::to_value(a)?)
        }
        "remove_section" => {
            let a: RemoveSectionArgs = serde_json::from_value(args)?;
            (op::REMOVE_SECTION, serde_json::to_value(a)?)
        }
        "unlink" => {
            let a: UnlinkArgs = serde_json::from_value(args)?;
            (op::UNLINK, serde_json::to_value(a)?)
        }
        "batch" => {
            let a: BatchArgs = serde_json::from_value(args)?;
            (op::BATCH, serde_json::to_value(a)?)
        }
        "request_lease" => {
            let a: RequestLeaseArgs = serde_json::from_value(args)?;
            (op::REQUEST_LEASE, serde_json::to_value(a)?)
        }
        "release_lease" => {
            let a: ReleaseLeaseArgs = serde_json::from_value(args)?;
            (op::RELEASE_LEASE, serde_json::to_value(a)?)
        }
        other => anyhow::bail!("unknown tool {other:?}"),
    };
    Ok(pair)
}

/// Render a human summary of a verb's success `data`. Handles every reply
/// shape in the tool surface (path / from+to / the `read_inbox` message list).
/// The MCP forwards only this text to the caller, so `read_inbox` must render
/// its messages here — that IS how an agent reads its inbox.
fn summarize(name: &str, data: &Value) -> String {
    if name == "read_inbox" {
        let msgs = data.get("messages").and_then(|v| v.as_array());
        return match msgs {
            Some(ms) if !ms.is_empty() => {
                let lines: Vec<String> = ms
                    .iter()
                    .map(|m| {
                        let g = |k: &str| m.get(k).and_then(|v| v.as_str()).unwrap_or("?");
                        let n = m.get("number").and_then(|v| v.as_u64()).unwrap_or(0);
                        format!(
                            "#{n} [{}] {} -> {}: {}",
                            g("kind"),
                            g("from"),
                            g("to"),
                            g("body")
                        )
                    })
                    .collect();
                format!("read_inbox: {} unread\n{}", ms.len(), lines.join("\n"))
            }
            _ => "read_inbox: inbox empty".to_string(),
        };
    }
    if name == "list_reports" {
        let rows = data.get("reports").and_then(|v| v.as_array());
        return match rows {
            Some(rs) if !rs.is_empty() => {
                let lines: Vec<String> = rs
                    .iter()
                    .map(|r| {
                        let n = r.get("number").and_then(|v| v.as_u64()).unwrap_or(0);
                        let title = r.get("title").and_then(|v| v.as_str()).unwrap_or("?");
                        let path = r.get("path").and_then(|v| v.as_str()).unwrap_or("?");
                        let tags: Vec<&str> = r
                            .get("tags")
                            .and_then(|v| v.as_array())
                            .map(|ts| ts.iter().filter_map(|t| t.as_str()).collect())
                            .unwrap_or_default();
                        format!("#{n:03} {title} [{}] {path}", tags.join(" "))
                    })
                    .collect();
                format!("list_reports: {} report(s)\n{}", rs.len(), lines.join("\n"))
            }
            _ => "list_reports: no matching reports".to_string(),
        };
    }
    if name == "file_report" || name == "update_report" {
        let g = |k: &str| data.get(k).and_then(|v| v.as_str()).unwrap_or("?");
        let tags: Vec<&str> = data
            .get("tags")
            .and_then(|v| v.as_array())
            .map(|ts| ts.iter().filter_map(|t| t.as_str()).collect())
            .unwrap_or_default();
        let alerted = data.get("alerted").and_then(|v| v.as_bool()) == Some(true);
        return format!(
            "{name}: {} [{}]; commit {}{}",
            g("path"),
            tags.join(" "),
            g("hash"),
            if alerted {
                "; @human alerted on the bus"
            } else {
                ""
            }
        );
    }
    if name == "file_provenance" {
        let path = data.get("path").and_then(|v| v.as_str()).unwrap_or("?");
        let edits = data.get("edits").and_then(|v| v.as_array());
        return match edits {
            Some(es) if !es.is_empty() => {
                let lines: Vec<String> = es
                    .iter()
                    .map(|e| {
                        let g = |k: &str| e.get(k).and_then(|v| v.as_str()).unwrap_or("?");
                        let ts = e.get("timestamp").and_then(|v| v.as_i64()).unwrap_or(0);
                        let h = g("hash");
                        let short = &h[..h.len().min(8)];
                        format!("{short} [{}] {} @ {ts}", g("intent"), g("author_device"))
                    })
                    .collect();
                format!(
                    "file_provenance {path}: {} edit(s)\n{}",
                    es.len(),
                    lines.join("\n")
                )
            }
            _ => format!("file_provenance {path}: no recorded edits"),
        };
    }
    if name == "read_versions" {
        // A coordination primitive: render the version tokens (the whole point),
        // not content. Callers feed these straight into `expected_version` guards.
        let path = data.get("path").and_then(|v| v.as_str()).unwrap_or("?");
        let version = data.get("version").and_then(|v| v.as_str()).unwrap_or("?");
        let sealed = data
            .get("sealed")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let flag = if sealed { " (sealed)" } else { "" };
        let sections = data.get("sections").and_then(|v| v.as_array());
        let sec_lines: Vec<String> = sections
            .map(|ss| {
                ss.iter()
                    .map(|s| {
                        let g = |k: &str| s.get(k).and_then(|v| v.as_str()).unwrap_or("?");
                        format!("  {}: {}", g("heading"), g("version"))
                    })
                    .collect()
            })
            .unwrap_or_default();
        if sec_lines.is_empty() {
            return format!("read_versions {path}: {version}{flag}");
        }
        return format!(
            "read_versions {path}: {version}{flag}\n{}",
            sec_lines.join("\n")
        );
    }
    if softfig_protocol_growlightd::op::MEMBER_VERBS.contains(&name) {
        return summarize_member_verb(data);
    }
    if name == "request_lease" || name == "release_lease" {
        let g = |k: &str| data.get(k).and_then(|v| v.as_str()).unwrap_or("?");
        let key = g("key");
        let state = g("state");
        let mut detail = String::new();
        if let Some(h) = data.get("holder").and_then(|v| v.as_str()) {
            detail.push_str(&format!(" (holder {h})"));
        } else if state == "released" {
            detail.push_str(" (free)");
        }
        if let Some(p) = data.get("position").and_then(|v| v.as_u64()) {
            detail.push_str(&format!(" [position {p}]"));
        }
        if let Some(r) = data.get("reason").and_then(|v| v.as_str()) {
            detail.push_str(&format!(" — {r}"));
        }
        return format!("{name} {key}: {state}{detail}");
    }
    if name == "remove_section" {
        // A deletion, not a "wrote": the generic write summary would mislead.
        let p = data.get("path").and_then(|v| v.as_str()).unwrap_or("?");
        let hash = data.get("hash").and_then(|v| v.as_str()).unwrap_or("?");
        return match data.get("version").and_then(|v| v.as_str()) {
            Some(v) if !v.is_empty() => {
                format!("remove_section: removed the section from {p}; commit {hash}; version {v}")
            }
            _ => format!("remove_section: removed the section from {p}; commit {hash}"),
        };
    }
    if name == "unlink" {
        // A deletion, not a "wrote"; there is no post-delete version to chain.
        let p = data.get("path").and_then(|v| v.as_str()).unwrap_or("?");
        let hash = data.get("hash").and_then(|v| v.as_str()).unwrap_or("?");
        return format!("unlink: deleted {p}; commit {hash}");
    }
    if name == "promote_handoff" {
        // Two paths (the note it became, the handoff it archived) — the generic
        // `path` summary would name only one and drop the other.
        let g = |k: &str| data.get(k).and_then(|v| v.as_str()).unwrap_or("?");
        return format!(
            "promote_handoff: {} -> {}; handoff archived at {}; commit {}",
            g("archived_from"),
            g("note_path"),
            g("archived_to"),
            g("hash")
        );
    }
    if name == "batch" {
        // An atomic multi-op commit: the op count + the deduped paths it
        // touched (one commit hash — that's the whole point).
        let hash = data.get("hash").and_then(|v| v.as_str()).unwrap_or("?");
        let ops = data.get("ops").and_then(|v| v.as_u64()).unwrap_or(0);
        let paths = data
            .get("paths")
            .and_then(|v| v.as_array())
            .map(|ps| {
                ps.iter()
                    .map(|p| p.as_str().unwrap_or("?").to_string())
                    .collect::<Vec<_>>()
                    .join(", ")
            })
            .unwrap_or_default();
        return format!("batch: {ops} op(s) applied to {paths}; commit {hash}");
    }
    if matches!(
        name,
        "queue_add_project"
            | "queue_set_project_repo"
            | "queue_add_entry"
            | "queue_update_entry"
            | "queue_drop"
            | "slice_insert"
            | "slice_update"
    ) {
        // The v2 verbs' payload is the re-rendered list — the view is the point,
        // not the commit. Surface it in full (the §6.9 CLI prints the same body).
        let g = |k: &str| data.get(k).and_then(|v| v.as_str()).unwrap_or("");
        let hash = g("hash");
        let path = g("path");
        let id = if g("id").is_empty() {
            g("name")
        } else {
            g("id")
        };
        let mut head = name.to_string();
        if !id.is_empty() {
            head.push_str(&format!(" {id}"));
        }
        if !path.is_empty() {
            head.push_str(&format!(" -> {path}"));
        }
        head.push_str(&format!(
            "; commit {}",
            if hash.is_empty() { "?" } else { hash }
        ));
        // What the edit kept but does not do (F2), after the list as the CLI
        // prints it.
        let notes: String = data
            .get("notes")
            .and_then(|v| v.as_array())
            .into_iter()
            .flatten()
            .filter_map(|n| n.as_str())
            .map(|n| format!("\nnote: {n}"))
            .collect();
        let view = g("view");
        if view.is_empty() {
            return format!("{head}{notes}");
        }
        if notes.is_empty() {
            return format!("{head}\n{view}");
        }
        return format!("{head}\n{}{notes}", view.trim_end_matches('\n'));
    }
    let hash = data.get("hash").and_then(|v| v.as_str()).unwrap_or("?");
    if let (Some(from), Some(to)) = (
        data.get("from").and_then(|v| v.as_str()),
        data.get("to").and_then(|v| v.as_str()),
    ) {
        return format!("{name}: {from} -> {to}; commit {hash}");
    }
    if let Some(p) = data.get("path").and_then(|v| v.as_str()) {
        // CAS verbs also hand back the post-edit content version (feed it as the
        // next `expected_version`); surface it when present.
        let mut out = match data.get("version").and_then(|v| v.as_str()) {
            Some(v) if !v.is_empty() => format!("{name}: wrote {p}; commit {hash}; version {v}"),
            _ => format!("{name}: wrote {p}; commit {hash}"),
        };
        // The bytes on disk differ from what was sent in these managed
        // regions (the daemon re-derived them) — the caller's copy is stale.
        if let Some(tags) = data.get("rederived").and_then(|v| v.as_array()) {
            let tags: Vec<&str> = tags.iter().filter_map(|t| t.as_str()).collect();
            if !tags.is_empty() {
                out.push_str(&format!(
                    "; daemon re-derived region(s) {} — re-read before a whole-file edit",
                    tags.join(", ")
                ));
            }
        }
        return out;
    }
    format!("{name}: commit {hash}")
}

/// The default `job_log` window in bytes when the caller gives no `max_bytes`.
const JOB_LOG_DEFAULT_BYTES: usize = 8192;
/// The hard cap on a `job_log` window (spec §6, review 041 M8): a caller cannot
/// ask for, and the MCP server cannot ship, more than this many log bytes.
const JOB_LOG_MAX_BYTES: usize = 64 * 1024;
/// The byte cap on the `run_job` tail (spec §6, review 041 M8): the tail is
/// byte-bounded, not only line-bounded.
const RUN_TAIL_MAX_BYTES: usize = 64 * 1024;

/// The effective `job_log` byte window: the caller's `max_bytes`, clamped to
/// [`JOB_LOG_MAX_BYTES`] (default [`JOB_LOG_DEFAULT_BYTES`]).
fn job_log_cap(requested: Option<usize>) -> usize {
    requested
        .unwrap_or(JOB_LOG_DEFAULT_BYTES)
        .min(JOB_LOG_MAX_BYTES)
}

/// The remote-runner MCP verbs (spec §9): `run_job` / `job_log` / `job_cancel`.
/// These orchestrate over [`softfig_run`] and several keeperd verbs in THIS
/// process (snapshot/sign/connect/run block on git + the network for the job's
/// duration), so they bypass the single-op `resolve_tool`/socket path. The
/// caller's identity is irrelevant here: a run is the requester's own compute
/// decision, gated by the runner's consent and config — not a garden write.
fn run_runner_verb(name: &str, args: &Value) -> Result<Value> {
    let socket = softfig_client::runtime_socket_path()?;
    match name {
        "run_job" => {
            #[derive(Deserialize)]
            struct Args {
                repo: String,
                #[serde(default)]
                profile: Option<String>,
                #[serde(default)]
                cmd: Vec<String>,
                #[serde(default)]
                wait_secs: Option<i64>,
            }
            let a: Args = serde_json::from_value(args.clone())
                .map_err(|e| anyhow::anyhow!("run_job args: {e}"))?;
            // `wait_secs` is accepted for the §9 shape; the run is synchronous to
            // completion this chunk, bounded by the runner's `time_max` + the
            // requester's `connect_timeout` (spec §6) rather than a client timer.
            let _ = a.wait_secs;

            let config = load_config(&socket)?;
            let repo = PathBuf::from(&a.repo);
            let ad_hoc = if a.cmd.is_empty() {
                None
            } else {
                Some(a.cmd.clone())
            };
            let resolved = config.resolve(&repo, a.profile.as_deref(), ad_hoc)?;
            let completed = run_remote_job(
                &socket,
                &repo,
                &resolved,
                &config.use_.peers,
                None,
                |_| {},
                |_| {},
            )
            .map_err(|f| match f {
                AttemptFailure::Fatal(e) => e,
                AttemptFailure::Runner(r) => anyhow::anyhow!("runner: {}", r.reason()),
            })?;

            let exit = exit_code(&completed.outcome);
            let state = match exit {
                Some(0) => "done",
                _ => "failed",
            };
            let attestation =
                attestation_hash(&completed.outcome).unwrap_or_else(|| "(none)".to_string());
            let exit_s = exit
                .map(|e| e.to_string())
                .unwrap_or_else(|| "?".to_string());
            let tail = log_tail(&completed.logs, 60, RUN_TAIL_MAX_BYTES);
            let text = format!(
                "run_job {}: {state} (exit {exit_s}) on remote\nattestation: {attestation}\ntail (last 60 lines, <= 64 KiB):\n{tail}",
                completed.job_id
            );
            Ok(json!({ "content": [{ "type": "text", "text": text }] }))
        }
        "job_log" => {
            #[derive(Deserialize)]
            struct Args {
                job_id: String,
                #[serde(default)]
                from_seq: Option<u64>,
                #[serde(default)]
                max_bytes: Option<usize>,
            }
            let a: Args = serde_json::from_value(args.clone())
                .map_err(|e| anyhow::anyhow!("job_log args: {e}"))?;
            // `from_seq` is the live-follow cursor for a running detached job (a
            // later chunk); the stored table log has no frame sequence.
            let _ = a.from_seq;

            let bytes = read_job_log(&socket, &a.job_id)?;
            let max = job_log_cap(a.max_bytes);
            let window = if bytes.len() > max {
                &bytes[bytes.len() - max..]
            } else {
                &bytes[..]
            };
            let text = String::from_utf8_lossy(window).into_owned();
            Ok(json!({ "content": [{ "type": "text", "text": text }] }))
        }
        "job_cancel" => {
            #[derive(Deserialize)]
            struct Args {
                job_id: String,
            }
            let a: Args = serde_json::from_value(args.clone())
                .map_err(|e| anyhow::anyhow!("job_cancel args: {e}"))?;
            let text = match cancel_job(&socket, &a.job_id)? {
                CancelOutcome::Cancelled => format!("job_cancel {}: cancelled", a.job_id),
                CancelOutcome::Finished { exit_code } => format!(
                    "job_cancel {}: already finished (exit {exit_code}); nothing to cancel",
                    a.job_id
                ),
                CancelOutcome::Lost => {
                    format!("job_cancel {}: lost (expired past the TTL)", a.job_id)
                }
                CancelOutcome::Rejected(reason) => {
                    anyhow::bail!(
                        "job_cancel {}: runner rejected ({})",
                        a.job_id,
                        reason.as_str()
                    )
                }
            };
            Ok(json!({ "content": [{ "type": "text", "text": text }] }))
        }
        _ => unreachable!("run_runner_verb called for {name:?}"),
    }
}

fn call_tool(caller: &MemberIdentity, agent: bool, params: &Value) -> Result<Value> {
    // Fail closed on a garbled identity: a member whose `SOFTFIG_MEMBER` can't
    // be read must not be served with a human's reach. growlightd never writes
    // one (it validates the id with the same rule before generating), so this
    // fires only on a hand-made launch env.
    if let MemberIdentity::Invalid(why) = caller {
        anyhow::bail!("softfig-mcp refuses every verb: {why}");
    }
    let name = params
        .get("name")
        .and_then(|v| v.as_str())
        .ok_or_else(|| anyhow::anyhow!("missing tool name"))?;
    let args = params.get("arguments").cloned().unwrap_or(Value::Null);

    // The remote-runner verbs (spec §9) orchestrate snapshot → sign → connect →
    // run/attach/cancel over softfig-run + several keeperd verbs, in THIS
    // process (they block on git + the network for the job's duration), so they
    // bypass the single-op resolve_tool/socket path.
    if matches!(name, "run_job" | "job_log" | "job_cancel") {
        return run_runner_verb(name, &args);
    }

    let (op_name, ipc_args) = match route_member_verb(
        caller,
        SEMI_LOOP.get().and_then(Option::as_deref),
        name,
        args.clone(),
    )? {
        Some(MemberRoute::Refused(reply)) => {
            return Ok(json!({
                "content": [{ "type": "text", "text": summarize_member_verb(&serde_json::to_value(reply)?) }],
            }));
        }
        Some(MemberRoute::Forward(op_name, envelope)) => (op_name, envelope),
        None => {
            if let Some(refusal) = gate_member_human_verb(caller, name, &args) {
                anyhow::bail!("{refusal}");
            }
            resolve_tool(name, args)?
        }
    };

    // softfig-mcp holds no persistent keeperd connection — it connects per
    // request. A verb issued during a keeperd restart window (daemon
    // cycle/stop/start or a crash-respawn) would otherwise bubble up the
    // momentary socket outage as a hard error. `call_reconnecting` rides out a
    // transient restart with bounded backoff, retrying ONLY pre-send failures
    // (connect/write — provably not applied) and surfacing a post-send drop
    // distinctly so a committing verb is never blindly double-applied.
    // A member session's every request carries its identity, so keeperd holds
    // its writes to §6.7 (the `> Model:` guard) and relays its slice verbs to
    // growlightd; a human's carries none and is served as before.
    let socket = softfig_client::runtime_socket_path()?;
    let req = Request::new(op_name, ipc_args)
        .with_member(caller.member())
        .with_agent(agent)
        .with_semi_loop(SEMI_LOOP.get().and_then(Option::as_deref));
    let resp =
        softfig_client::call_reconnecting(&socket, &req, softfig_client::RetryPolicy::default())?;
    match resp {
        Response::Ok { data, .. } => Ok(json!({
            "content": [{ "type": "text", "text": summarize(name, &data) }],
        })),
        Response::Err { error, kind, .. } => {
            anyhow::bail!("keeperd ({:?}): {}", kind, error)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tools_list_has_fifty_two() {
        let defs = tool_defs();
        assert_eq!(defs.len(), 52);
        let names: Vec<&str> = defs.iter().map(|d| d["name"].as_str().unwrap()).collect();
        for n in [
            "replace_file",
            "log_decision",
            "log_incident",
            "add_note",
            "revise_note",
            "add_code_review",
            "add_command",
            "update_command",
            "add_handoff",
            "revise_handoff",
            "promote_handoff",
            "edit_section",
            "append_to_section",
            "add_section",
            "set_reviewed",
            "archive",
            "add_project",
            "refresh_snapshot",
            "log_baton",
            "add_backlog_item",
            "add_queue",
            "queue_add_project",
            "queue_set_project_repo",
            "queue_add_entry",
            "queue_update_entry",
            "queue_drop",
            "slice_insert",
            "slice_update",
            "add_slice",
            "set_item_status",
            "reorder_backlog_item",
            "post_message",
            "read_inbox",
            "file_provenance",
            "read_versions",
            "patch_file",
            "remove_section",
            "unlink",
            "batch",
            "request_lease",
            "release_lease",
            "growlight_add_follow_up_session",
            "growlight_complete_slice",
            "growlight_complete_entry",
            "growlight_block",
            "growlight_add_sub_milestone",
            "file_report",
            "update_report",
            "list_reports",
            "run_job",
            "job_log",
            "job_cancel",
        ] {
            assert!(names.contains(&n), "missing tool {n}");
        }
    }

    /// M8: `job_log` clamps `max_bytes` to a hard cap instead of trusting the
    /// caller — an agent cannot ask for (and the MCP server cannot ship) an
    /// unbounded log window.
    #[test]
    fn job_log_max_bytes_is_clamped() {
        assert_eq!(job_log_cap(None), 8192);
        assert_eq!(job_log_cap(Some(100)), 100);
        assert_eq!(job_log_cap(Some(64 * 1024)), 64 * 1024);
        assert_eq!(job_log_cap(Some(100_000_000)), 64 * 1024);
        assert_eq!(job_log_cap(Some(usize::MAX)), 64 * 1024);
    }

    #[test]
    fn tools_list_via_handle_line() {
        let resp = handle_line(
            &MemberIdentity::NotAMember,
            false,
            r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#,
        );
        let tools = resp["result"]["tools"].as_array().unwrap();
        assert_eq!(tools.len(), 52);
    }

    /// A `tools/call` for a tool that doesn't exist: dispatch refuses it before
    /// any socket is touched, so a test can see how far a caller gets.
    fn call_unknown_tool(caller: &MemberIdentity) -> String {
        let resp = handle_line(
            caller,
            false,
            r#"{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"no_such_tool","arguments":{}}}"#,
        );
        assert_eq!(resp["error"]["code"], -32000, "{resp}");
        resp["error"]["message"].as_str().unwrap().to_string()
    }

    /// A member verb from a non-member session is refused `not_a_member` HERE,
    /// before any socket (so it works with growlightd down), as an ok reply the
    /// agent reads — the session isn't errored out. One test per verb name.
    #[test]
    fn a_non_member_is_refused_every_member_verb_before_any_socket() {
        for verb in softfig_protocol_growlightd::op::MEMBER_VERBS {
            let line = json!({
                "jsonrpc": "2.0", "id": 3, "method": "tools/call",
                "params": { "name": verb, "arguments": {} },
            })
            .to_string();
            let resp = handle_line(&MemberIdentity::NotAMember, false, &line);
            let text = resp["result"]["content"][0]["text"]
                .as_str()
                .unwrap_or_else(|| panic!("{resp}"));
            assert!(
                text.starts_with(&format!("{verb}: REFUSED (not_a_member)")),
                "{verb}: {text}"
            );
            assert!(text.contains("keeps running"), "{text}");
        }
    }

    /// A member's call is forwarded under the verb's op with the identity from
    /// the launch env in the envelope — never from the arguments: an argument
    /// named `member` is refused at parse, not honoured.
    #[test]
    fn a_member_verb_forwards_the_launch_identity_beside_the_arguments() {
        let caller = MemberIdentity::Member("oc".into());
        let route = route_member_verb(
            &caller,
            None,
            "growlight_block",
            json!({ "kind": "stuck", "reason": "r", "baton": "b" }),
        )
        .unwrap();
        match route {
            Some(MemberRoute::Forward(op_name, envelope)) => {
                assert_eq!(op_name, op::GROWLIGHT_BLOCK);
                assert_eq!(
                    envelope,
                    json!({ "member": "oc", "args": { "kind": "stuck", "reason": "r", "baton": "b" } })
                );
            }
            other => panic!("expected a forward, got {other:?}"),
        }
        let forged = route_member_verb(
            &caller,
            None,
            "growlight_complete_slice",
            json!({ "summary": "s", "baton": "b", "member": "someone-else" }),
        );
        assert!(
            forged.is_err(),
            "a `member` argument must be refused: {forged:?}"
        );
        // Not a member verb: no route, the garden verbs' dispatch handles it.
        assert!(
            route_member_verb(&caller, None, "log_decision", json!({}))
                .unwrap()
                .is_none()
        );
    }

    /// Report 203: a semi loop (no member) forwards the four roll verbs with no
    /// member on the envelope, for keeperd to check against the loop's baton.
    /// A sub-milestone stays fleet-only, and with no loop either, every member
    /// verb is still `not_a_member` before any socket.
    #[test]
    fn a_semi_loop_forwards_the_roll_verbs_without_a_member() {
        const LOOP: &str = "semi-0f8e2c4a-1b2c-4d3e-8f9a-0123456789ab";
        let human = MemberIdentity::NotAMember;
        let args = json!({ "summary": "s", "baton": "b" });
        match route_member_verb(&human, Some(LOOP), "growlight_complete_slice", args.clone()) {
            Ok(Some(MemberRoute::Forward(op_name, envelope))) => {
                assert_eq!(op_name, op::GROWLIGHT_COMPLETE_SLICE);
                assert_eq!(envelope, json!({ "args": args }));
            }
            other => panic!("expected a forward, got {other:?}"),
        }
        let sub = json!({ "slug": "x", "title": "t", "mission": "m", "finish": "f", "baton": "b" });
        for (semi, verb, a) in [
            (Some(LOOP), "growlight_add_sub_milestone", sub),
            (None, "growlight_complete_slice", args),
        ] {
            match route_member_verb(&human, semi, verb, a) {
                Ok(Some(MemberRoute::Refused(r))) => {
                    assert_eq!(r.code, Some(RefusalCode::NotAMember), "{verb}");
                }
                other => panic!("{verb}: expected not_a_member, got {other:?}"),
            }
        }
    }

    /// §6.7's reach over the six §6.8 human verbs: a member may add found work
    /// (normal lane, at the back, `after` links allowed), insert a slice, and
    /// move one; every other §6.8 verb, and every reserved argument, is
    /// `member_not_allowed`. A human is unrestricted, and a non-§6.8 tool
    /// passes the gate for both (keeperd holds its writes to the Model guard).
    #[test]
    fn a_members_reach_over_the_human_verbs() {
        let member = MemberIdentity::Member("c".into());
        let human = MemberIdentity::NotAMember;
        let entry = |extra: Value| {
            let mut a = json!({
                "kind": "milestone", "slug": "found", "title": "Found", "mission": "m",
                "finish_criteria": "f", "project": "softfig",
            });
            for (k, v) in extra.as_object().unwrap() {
                a[k] = v.clone();
            }
            a
        };
        let allowed = [
            ("queue_add_entry", entry(json!({}))),
            (
                "queue_add_entry",
                entry(json!({ "lane": "normal", "position": "back", "after": ["x"] })),
            ),
            (
                "queue_add_entry",
                json!({ "kind": "task", "slug": "t", "title": "T", "mission": "m", "finish_criteria": "f", "project": "softfig" }),
            ),
            (
                "slice_insert",
                json!({ "milestone": "m", "slug": "s", "body": "b", "position": "front" }),
            ),
            (
                "slice_update",
                json!({ "milestone": "m", "id": "002", "move": { "to": "front" } }),
            ),
            (
                "patch_file",
                json!({ "path": "growlight/backlog/x.md", "old": "a", "new": "b" }),
            ),
        ];
        for (verb, args) in &allowed {
            assert_eq!(
                gate_member_human_verb(&member, verb, args),
                None,
                "{verb} {args}"
            );
        }
        let refused = [
            ("queue_add_project", json!({ "name": "p", "repo": "~/p" })),
            (
                "queue_set_project_repo",
                json!({ "name": "p", "repo": "~/p" }),
            ),
            ("queue_update_entry", json!({ "id": "m", "lane": "urgent" })),
            (
                "queue_update_entry",
                json!({ "id": "m", "branch": "feat/x", "base": "abc", "project": "p" }),
            ),
            ("queue_drop", json!({ "id": "m", "reason": "r" })),
            ("queue_add_entry", entry(json!({ "lane": "urgent" }))),
            ("queue_add_entry", entry(json!({ "position": "front" }))),
            (
                "queue_add_entry",
                entry(json!({ "position": "after", "ref": "x" })),
            ),
            (
                "queue_add_entry",
                json!({ "kind": "restack", "project": "softfig" }),
            ),
            ("queue_add_entry", entry(json!({ "fleet": false }))),
            ("queue_add_entry", entry(json!({ "fleet": true }))),
            ("queue_update_entry", json!({ "id": "m", "fleet": true })),
            (
                "queue_add_entry",
                entry(json!({ "not_before": "2026-11-01 02:00 -04:00" })),
            ),
            ("queue_add_entry", entry(json!({ "not_before": "" }))),
            ("queue_update_entry", json!({ "id": "m", "not_before": "" })),
            (
                "slice_update",
                json!({ "milestone": "m", "id": "002", "status": "done" }),
            ),
        ];
        for (verb, args) in &refused {
            let refusal = gate_member_human_verb(&member, verb, args)
                .unwrap_or_else(|| panic!("{verb} {args} should be refused"));
            assert!(refusal.starts_with("member_not_allowed:"), "{refusal}");
            assert!(refusal.contains("keeps running"), "{refusal}");
            assert_eq!(
                gate_member_human_verb(&human, verb, args),
                None,
                "a human may: {verb}"
            );
            resolve_tool(verb, args.clone()).expect("the refused call is well-formed");
        }

        // Through tools/call, the refusal lands before any socket is opened.
        let resp = handle_line(
            &member,
            false,
            r#"{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"queue_drop","arguments":{"id":"m","reason":"r"}}}"#,
        );
        assert_eq!(resp["error"]["code"], -32000, "{resp}");
        let msg = resp["error"]["message"].as_str().unwrap();
        assert!(msg.starts_with("member_not_allowed: 'queue_drop'"), "{msg}");
    }

    #[test]
    fn member_verb_replies_render_refusal_handoff_and_unknown_states() {
        let refused = serde_json::to_value(MemberVerbReply::refused(
            "growlight_add_follow_up_session",
            RefusalCode::CapReached,
            "slice 003 of m has had 5 consecutive follow-ups, the cap",
        ))
        .unwrap();
        let text = summarize("growlight_add_follow_up_session", &refused);
        assert!(
            text.starts_with("growlight_add_follow_up_session: REFUSED (cap_reached) — slice 003"),
            "{text}"
        );
        // A state this build doesn't know is reported, never guessed at.
        let mut unknown =
            MemberVerbReply::refused("growlight_complete_slice", RefusalCode::BadBaton, "x");
        unknown.state = "later".into();
        unknown.entry = Some("m".into());
        unknown.unit = Some("003".into());
        let text = summarize(
            "growlight_complete_slice",
            &serde_json::to_value(unknown).unwrap(),
        );
        assert!(
            text.starts_with("growlight_complete_slice: growlightd replied `later` for m / 003"),
            "{text}"
        );
        // The handoff (slice 009): committed, what runs next, stop now.
        let ok = serde_json::to_value(MemberVerbReply::ok(
            "growlight_complete_slice",
            "m",
            "003",
            Some(softfig_protocol_growlightd::NextUnit {
                entry: "m".into(),
                unit: "004".into(),
            }),
            vec!["queue_v2_follow_ups failed".into()],
        ))
        .unwrap();
        let text = summarize("growlight_complete_slice", &ok);
        assert!(
            text.starts_with("growlight_complete_slice: handed off m / 003"),
            "{text}"
        );
        assert!(text.contains("next for this entry: m / 004"), "{text}");
        assert!(text.contains("end your turn now"), "{text}");
        assert!(
            text.ends_with("warning: queue_v2_follow_ups failed"),
            "{text}"
        );
    }

    #[test]
    fn a_member_or_a_human_reaches_dispatch_unchanged() {
        // Outside the member verbs, the identity changes nothing: both reach the
        // same dispatch as before.
        for caller in [
            MemberIdentity::NotAMember,
            MemberIdentity::Member("a".into()),
        ] {
            let msg = call_unknown_tool(&caller);
            assert!(
                msg.contains("unknown tool \"no_such_tool\""),
                "{caller:?}: {msg}"
            );
        }
    }

    #[test]
    fn a_garbled_identity_refuses_every_verb_before_dispatch() {
        let caller = MemberIdentity::from_env_value(Some(std::ffi::OsStr::new("../x")));
        let msg = call_unknown_tool(&caller);
        assert!(
            msg.starts_with("softfig-mcp refuses every verb: SOFTFIG_MEMBER="),
            "{msg}"
        );
        // Listing the tools stays harmless.
        let resp = handle_line(
            &caller,
            false,
            r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#,
        );
        assert_eq!(resp["result"]["tools"].as_array().unwrap().len(), 52);
    }

    #[test]
    fn resolve_tool_maps_each_name() {
        let cases = [
            (
                "log_decision",
                json!({ "slug": "x", "body": "b" }),
                op::LOG_DECISION,
            ),
            (
                "log_incident",
                json!({ "slug": "x", "summary": "s", "body": "b" }),
                op::LOG_INCIDENT,
            ),
            (
                "add_note",
                json!({ "dir": "services/waydroid/notes", "slug": "x", "body": "b" }),
                op::ADD_NOTE,
            ),
            (
                "revise_note",
                json!({ "dir": "services/waydroid/notes", "id": 3, "body": "b" }),
                op::REVISE_NOTE,
            ),
            (
                "add_code_review",
                json!({ "dir": "projects/demo/code-reviews", "slug": "fleet-loop-spin", "body": "b" }),
                op::ADD_CODE_REVIEW,
            ),
            (
                "add_command",
                json!({ "dir": "os/commands", "slug": "rebuild-activations", "body": "b" }),
                op::ADD_COMMAND,
            ),
            (
                "update_command",
                json!({ "dir": "os/commands", "id": 2, "body": "b" }),
                op::UPDATE_COMMAND,
            ),
            (
                "add_handoff",
                json!({ "dir": "projects/demo/handoffs", "slug": "resume-here", "body": "b" }),
                op::ADD_HANDOFF,
            ),
            (
                "revise_handoff",
                json!({ "dir": "projects/demo/handoffs", "id": 1, "body": "b" }),
                op::REVISE_HANDOFF,
            ),
            (
                "promote_handoff",
                json!({ "dir": "projects/demo/handoffs", "id": 1 }),
                op::PROMOTE_HANDOFF,
            ),
            (
                "edit_section",
                json!({ "path": "services/x/notes/001-a.md", "heading": "Foo", "body": "b" }),
                op::EDIT_SECTION,
            ),
            (
                "append_to_section",
                json!({ "path": "refs.md", "heading": "Cross-refs", "text": "- row" }),
                op::APPEND_TO_SECTION,
            ),
            (
                "add_section",
                json!({ "path": "CLAUDE.md", "heading": "## New", "body": "b" }),
                op::ADD_SECTION,
            ),
            (
                "set_reviewed",
                json!({ "path": "notes.md" }),
                op::SET_REVIEWED,
            ),
            ("archive", json!({ "src": "a/b" }), op::ARCHIVE),
            ("add_project", json!({ "name": "x" }), op::ADD_PROJECT),
            (
                "refresh_snapshot",
                json!({ "path": "snapshots/x", "content": "c" }),
                op::REFRESH_SNAPSHOT,
            ),
            (
                "log_baton",
                json!({ "item": "m5b", "iteration": 7, "summary": "shipped the pipe" }),
                op::LOG_BATON,
            ),
            (
                "add_backlog_item",
                json!({ "item_type": "task", "slug": "sigterm-unmount", "title": "t", "mission": "m", "finish_criteria": "f" }),
                op::ADD_BACKLOG_ITEM,
            ),
            (
                "add_queue",
                json!({ "name": "softfig", "repo": "~/projects/software-config_garden" }),
                op::ADD_QUEUE,
            ),
            (
                "queue_add_project",
                json!({ "name": "p", "repo": "~/r", "main": "main" }),
                op::QUEUE_ADD_PROJECT,
            ),
            (
                "queue_set_project_repo",
                json!({ "name": "p", "repo": "~/r", "main": "main" }),
                op::QUEUE_SET_PROJECT_REPO,
            ),
            (
                "queue_add_entry",
                json!({ "kind": "milestone", "slug": "m9", "project": "p" }),
                op::QUEUE_ADD_ENTRY,
            ),
            (
                "queue_update_entry",
                json!({ "id": "m9", "status": "blocked" }),
                op::QUEUE_UPDATE_ENTRY,
            ),
            (
                "queue_drop",
                json!({ "id": "m9", "reason": "obsolete" }),
                op::QUEUE_DROP,
            ),
            (
                "slice_insert",
                json!({ "milestone": "m9", "slug": "wire", "body": "b" }),
                op::SLICE_INSERT,
            ),
            (
                "slice_update",
                json!({ "milestone": "m9", "id": "001", "status": "done" }),
                op::SLICE_UPDATE,
            ),
            (
                "add_slice",
                json!({ "milestone": "m5b", "slug": "secure-pipe", "body": "b" }),
                op::ADD_SLICE,
            ),
            (
                "set_item_status",
                json!({ "id": "m5b", "status": "active" }),
                op::SET_ITEM_STATUS,
            ),
            (
                "reorder_backlog_item",
                json!({ "id": "010", "position": "before", "ref_id": "005" }),
                op::REORDER_BACKLOG_ITEM,
            ),
            (
                "post_message",
                json!({ "from": "roudy", "to": "@all", "kind": "info", "body": "hi" }),
                op::POST_MESSAGE,
            ),
            ("read_inbox", json!({ "agent": "roudy" }), op::READ_INBOX),
            (
                "file_report",
                json!({ "title": "t", "body": "b", "tags": ["type:bug"], "from": "a" }),
                op::FILE_REPORT,
            ),
            (
                "update_report",
                json!({ "number": 3, "status": "resolved", "note": "fixed in abc" }),
                op::UPDATE_REPORT,
            ),
            (
                "list_reports",
                json!({ "tags": ["type:bug"] }),
                op::LIST_REPORTS,
            ),
            (
                "file_provenance",
                json!({ "path": "meta/conventions.md" }),
                op::FILE_PROVENANCE,
            ),
            (
                "read_versions",
                json!({ "path": "meta/conventions.md" }),
                op::READ_VERSIONS,
            ),
            (
                "patch_file",
                json!({ "path": "doc.md", "old": "was", "new": "now", "anchor": "## S", "expected_version": "abc", "editor": "a" }),
                op::PATCH_FILE,
            ),
            (
                "remove_section",
                json!({ "path": "doc.md", "heading": "Old", "expected_version": "abc", "editor": "a" }),
                op::REMOVE_SECTION,
            ),
            (
                "unlink",
                json!({ "path": "junk.md", "expected_version": "abc", "editor": "a" }),
                op::UNLINK,
            ),
            (
                "batch",
                json!({ "ops": [
                    { "op": "patch_file", "args": { "path": "a.md", "old": "x", "new": "y" } },
                    { "op": "set_reviewed", "args": { "path": "b.md" } },
                ], "editor": "a" }),
                op::BATCH,
            ),
            (
                "request_lease",
                json!({ "agent": "roudy", "key": "dock.rs §Layout" }),
                op::REQUEST_LEASE,
            ),
            (
                "release_lease",
                json!({ "agent": "roudy", "key": "dock.rs §Layout" }),
                op::RELEASE_LEASE,
            ),
            (
                "replace_file",
                json!({ "path": "p", "content": "c" }),
                op::REPLACE_FILE,
            ),
        ];
        for (name, args, want) in cases {
            let (got, _) = resolve_tool(name, args).expect(name);
            assert_eq!(got, want, "tool {name}");
        }
    }

    #[test]
    fn resolve_tool_rejects_unknown() {
        assert!(resolve_tool("nope", Value::Null).is_err());
    }

    #[test]
    fn summarize_renders_reports() {
        let s = summarize(
            "list_reports",
            &json!({ "reports": [{ "number": 7, "title": "T", "path": "growlight/reports/007-t.md", "tags": ["type:bug", "status:open"] }] }),
        );
        assert!(
            s.contains("1 report(s)") && s.contains("#007 T [type:bug status:open]"),
            "{s}"
        );
        assert_eq!(
            summarize("list_reports", &json!({ "reports": [] })),
            "list_reports: no matching reports"
        );
        let s = summarize(
            "file_report",
            &json!({ "path": "p", "number": 1, "hash": "h", "tags": ["type:blocker"], "alerted": true }),
        );
        assert!(
            s.contains("[type:blocker]") && s.contains("@human alerted"),
            "{s}"
        );
    }

    #[test]
    fn summarize_names_rederived_regions() {
        let s = summarize(
            "replace_file",
            &json!({ "path": "a/CLAUDE.md", "hash": "h", "version": "v", "rederived": ["index notes"] }),
        );
        assert!(s.contains("version v"), "{s}");
        assert!(s.contains("re-derived region(s) index notes"), "{s}");
        let s = summarize(
            "patch_file",
            &json!({ "path": "p", "hash": "h", "version": "v" }),
        );
        assert!(!s.contains("re-derived"), "{s}");
    }

    #[test]
    fn summarize_shapes() {
        assert!(
            summarize("log_decision", &json!({ "path": "p", "hash": "h" })).contains("wrote p")
        );
        assert!(
            summarize("archive", &json!({ "from": "a", "to": "b", "hash": "h" }))
                .contains("a -> b")
        );
        assert!(
            summarize("replace_file", &json!({ "path": "p", "hash": "h" })).contains("wrote p")
        );
        // post_message reports the written message doc.
        assert!(summarize(
            "post_message",
            &json!({ "number": 3, "path": "growlight/chat/messages/003-a-to-all.md", "hash": "h" })
        )
        .contains("wrote growlight/chat/messages/003-a-to-all.md"));
        // read_inbox renders the messages themselves (the MCP forwards only text).
        let inbox = summarize(
            "read_inbox",
            &json!({ "messages": [
                { "number": 2, "from": "roudy", "to": "@all", "kind": "info", "body": "rebased" },
            ] }),
        );
        assert!(inbox.contains("1 unread"));
        assert!(inbox.contains("#2 [info] roudy -> @all: rebased"));
        assert!(summarize("read_inbox", &json!({ "messages": [] })).contains("inbox empty"));
        // CAS verbs surface the post-edit version alongside the commit.
        assert!(
            summarize(
                "edit_section",
                &json!({ "path": "p", "hash": "h", "version": "deadbeef" })
            )
            .contains("version deadbeef")
        );
        assert!(
            summarize(
                "patch_file",
                &json!({ "path": "p", "hash": "h", "version": "cafe" })
            )
            .contains("wrote p")
                && summarize(
                    "patch_file",
                    &json!({ "path": "p", "hash": "h", "version": "cafe" })
                )
                .contains("version cafe")
        );
        // remove_section renders a deletion, not a "wrote".
        let rm = summarize(
            "remove_section",
            &json!({ "path": "p", "hash": "h", "version": "cafe" }),
        );
        assert!(rm.contains("removed the section from p") && rm.contains("version cafe"));
        // unlink renders a deletion, not a "wrote"; no version to chain.
        assert_eq!(
            summarize("unlink", &json!({ "path": "p", "hash": "h" })),
            "unlink: deleted p; commit h"
        );
        // batch renders the atomic multi-op shape: op count + paths + hash.
        assert_eq!(
            summarize(
                "batch",
                &json!({ "hash": "h", "ops": 2, "paths": ["a.md", "b.md"] })
            ),
            "batch: 2 op(s) applied to a.md, b.md; commit h"
        );
        // file_provenance renders its edit list (the MCP forwards only text).
        let prov = summarize(
            "file_provenance",
            &json!({ "path": "meta/x.md", "edits": [
                { "hash": "abcdef1234", "author_device": "tablet", "timestamp": 1782000000, "intent": "section_edited" },
            ] }),
        );
        assert!(prov.contains("1 edit(s)"));
        assert!(prov.contains("abcdef12 [section_edited] tablet"));
        assert!(
            summarize("file_provenance", &json!({ "path": "p", "edits": [] }))
                .contains("no recorded edits")
        );
        // read_versions renders the version tokens (the whole point) — and must
        // NOT fall through to the generic "wrote …; commit ?" shape.
        let rv = summarize(
            "read_versions",
            &json!({ "path": "meta/x.md", "version": "abc123", "sections": [
                { "heading": "Child", "version": "def456" },
                { "heading": "Cross-refs", "version": "789aaa" },
            ], "sealed": false }),
        );
        assert!(rv.contains("read_versions meta/x.md: abc123"));
        assert!(rv.contains("  Child: def456"));
        assert!(rv.contains("  Cross-refs: 789aaa"));
        assert!(
            !rv.contains("wrote"),
            "read_versions must not use the write summary: {rv}"
        );
        assert_eq!(
            summarize(
                "read_versions",
                &json!({ "path": "s", "version": "v", "sections": [], "sealed": true })
            ),
            "read_versions s: v (sealed)"
        );
        // lease replies render key + state + holder/position/reason (no commit hash).
        assert_eq!(
            summarize(
                "request_lease",
                &json!({ "key": "dock.rs §Layout", "state": "granted", "holder": "a" })
            ),
            "request_lease dock.rs §Layout: granted (holder a)"
        );
        assert_eq!(
            summarize(
                "request_lease",
                &json!({ "key": "k", "state": "waiting", "holder": "a", "position": 2 })
            ),
            "request_lease k: waiting (holder a) [position 2]"
        );
        assert_eq!(
            summarize("release_lease", &json!({ "key": "k", "state": "released" })),
            "release_lease k: released (free)"
        );
        assert_eq!(
            summarize(
                "release_lease",
                &json!({ "key": "k", "state": "released", "holder": "b" })
            ),
            "release_lease k: released (holder b)"
        );
        assert_eq!(
            summarize(
                "release_lease",
                &json!({ "key": "k", "state": "denied", "reason": "only the lease holder may release it" })
            ),
            "release_lease k: denied — only the lease holder may release it"
        );
    }

    #[test]
    fn summarize_shows_queue_v2_views() {
        // The v2 verbs' payload is the re-rendered list; the summary must carry
        // it in full (it is what the §6.9 CLI prints), not a bare "commit ?".
        let s = summarize(
            "queue_update_entry",
            &json!({ "id": "m9", "view": "## urgent\n(empty)\n## normal\n- m9", "hash": "abc" }),
        );
        assert!(s.contains("queue_update_entry m9; commit abc"), "{s}");
        assert!(s.contains("## urgent") && s.contains("- m9"), "{s}");
        assert!(!s.contains("note:"), "{s}");
        // F2: the reply's notes follow the list, one line each.
        let s = summarize(
            "queue_update_entry",
            &json!({ "id": "m9", "view": "- m9\n", "hash": "abc", "notes": ["m9 is paused"] }),
        );
        assert!(s.ends_with("- m9\nnote: m9 is paused"), "{s}");
        // queue_add_project has no id — the project name stands in.
        let s = summarize(
            "queue_add_project",
            &json!({ "name": "softfig", "view": "- softfig", "hash": "abc" }),
        );
        assert_eq!(s, "queue_add_project softfig; commit abc\n- softfig");
        // A view-less reply (shouldn't happen) degrades to the head line only.
        assert_eq!(
            summarize("queue_drop", &json!({ "id": "m9", "hash": "abc" })),
            "queue_drop m9; commit abc"
        );
    }
}
