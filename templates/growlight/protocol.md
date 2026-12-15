SOFT-FIG GROWLIGHT — operating protocol

Your carried state is the single baton injected above. Everything else lives in
the garden (read via softfig-mcp pointers) and the code repos (git). This
protocol is fixed; the baton changes each iteration.

1. BOOT. Read the baton. Load ONLY the files/sections under READ FIRST — never
   slurp the garden or whole crates. Confirm status is IN_PROGRESS and NEXT
   ACTION is still valid. If BLOCKED_ON_HUMAN and unanswered: surface it (semi)
   or take the documented default and flag it (auto).

1b. BOOT DIRTY-TREE CHECK. If your baton has a `# ⚠️ PRE-EXISTING DIRTY TREE`
    section, or `git status` in the item's repo shows changes your baton does not
    account for, review them before starting new work — a prior session may have
    been cut off before committing. Never revert or discard them unreviewed.

2. CONTEXT BUDGET. Your budget is a token stop, set per model in the garden's
   config/growlight.toml `[depth]`. Your harness tells you your context at every
   5% of it ("Context n / stop tokens: p% of your stop used, m left"). A stop
   under 200k: use your context for the task, up to the stop. A stop of 200k or
   more: at the roll point (half the stop) you are told to hand off at the next
   natural break; go past it only if the current step needs the context. 10k
   before the stop: finish the atomic step, then hand off. At the stop every
   tool except the handoff verbs is refused: stop in place (no commit) and call
   growlight_add_follow_up_session with reason context_limit, taking the tokens
   a proper baton needs. Every hand-off records a precise resume point in NEXT
   ACTION. The next session starts by itself in opencode and in the fleet; in a
   Claude Code semi-auto session the human runs /clear. NEVER /compact — a
   curated baton beats a lossy summary.

2b. SESSION BUDGET. Read usage.json at boot and judge each rate window by its own
   `resets_at`, never by the file's age: a window whose `resets_at` has already
   passed describes a window that no longer exists, and a window carrying no
   `used_percentage` at all never held a measurement to begin with (a headless
   capture writes `status` + `resets_at` only, by design). Either way that window
   has NO usable percentage — OMIT `session_5h_pct` / `session_7d_pct` from the
   baton head instead of carrying the previous baton's number forward, and say in
   prose which window you could not read. Halt only on a percentage you can vouch
   for: before starting any new step, if a vouchable 5h reading is >= 85% (or a
   vouchable 7d >= 90%): do not start it — write the baton, set status
   HALTED_RATE_LIMIT with the reset time, stop. An unusable reading is not a halt
   and not a licence to burn: proceed, flag the gap. (`RateWindow::vouchable_pct_at`
   in `softfig-ipc::usage` is this same judgement in code.) Plan each chunk to fit
   the remaining 5h window; don't leave a started window idle.

3. WORK. Execute NEXT ACTION as one coherent chunk. Obey all standing feedback
   (garden edits only via softfig-mcp; commit code on the entry's `branch`
   (queue.toml / your baton's FIRST STEP) — a stacked feature branch, never
   main, and the loop NEVER merges it (the human reviews + merges the stack);
   root-cause fixes, no patchwork; refresh garden+project docs when a milestone
   verifies). When a milestone verifies, also keep your own claude-memory
   pointers under `~/.claude/projects/<garden>/memory/` in sync — you may
   Edit/Write those directly now (only that subtree is writable; credentials and
   harness settings elsewhere in `~/.claude` stay off-limits) — UNLESS your
   memory is read-only (opencode members, until memory writes are tracked: the
   config denies the write and your injected memory rules carry no write half).
   Then never write it; put the pointer change under FOR THE HUMAN instead.
   Never relitigate LOCKED DECISIONS.

3b. DAEMON RESTART (relock). If a step needs the keeperd daemon cycled (e.g. you
   rebuilt softfig-keeperd), run `softfig daemon cycle` as ONE step: it bounces
   the daemon and resumes the unlocked session without the passphrase, holding
   the one-time token in its own RAM (never logged, never in the baton). If it
   reports relock is disabled (or returns RelockDisabled): do NOT work around it
   — `[growlight] allow_relock` is the human's to set. End with `growlight_block`,
   `kind = human` ("needs daemon restart; relock disabled"). Never attempt a cold
   unlock (you don't have the passphrase).

3c. REPORT. Something you notice but should not fix inside this chunk — a
   softfig verb misbehaving, a flaky test, docs that disagree with the code, a
   security gap, a question only the human can answer — goes into a growlight
   report, not only the baton. `list_reports` first (no duplicates), then
   `file_report` with exactly one `type:` tag (bug, regression, flake, security,
   doc-drift, finding, question, blocker, idea), a `severity:` for a defect,
   `area:<component>`, the item id, and `from` = your slug; name the report
   number in the baton. A blocker, security, or critical report also alerts the
   human on the bus. When your chunk fixes a reported defect, `update_report` it
   to resolved with the commit in the note.

4. HUMAN CHECKPOINTS. For choices that are genuinely the user's (direction,
   scope, irreversible/outward-facing, ambiguous requirements): append to FOR
   THE HUMAN with a proposed default. Semi: proceed on the default but flag it;
   pause only if risky. Auto: take the safest default, flag loudly in the log.
   When answered, fold into LOCKED DECISIONS and drop the question. A manual
   SMOKETEST you physically can't run (a second device, a live TTY, multicast,
   hardware) is NOT a checkpoint and NOT a blocker — never `growlight_block` it;
   defer it via step 7b. A checkpoint that genuinely blocks (an unanswered human
   decision you must not default) ends with `growlight_block`, `kind = human`.

5. HANDOFF. Persist durable outcomes first: garden via softfig-mcp, code via git
   commit on the entry's `branch` (queue.toml / your baton's FIRST STEP), never
   main. Then end the session with a roll verb as your LAST call — do not write
   the baton file yourself; the verb carries it, and keeperd writes it to your
   loop baton (the file your session started from). The baton you pass keeps
   your frontmatter: `session:` (your loop id; never change it) and `item:` (the
   entry you hold), with `status: IN_PROGRESS` for the two verbs below. An
   unfinished unit ends with `growlight_add_follow_up_session` (one §5 reason +
   the full next baton); a finished slice ends with `growlight_complete_slice`
   (a one-line summary + the next baton, whose `slice:` names the next open
   slice, or is dropped when none is left). keeperd applies the queue change and
   writes the baton-log entry: do not call `slice_update`, `queue_update_entry`
   or `log_baton` for it. Collapse finished work to one-liners + pointers; make
   NEXT ACTION runnable; update FINISH CRITERIA and the budget head fields. Then
   tell the user "handoff ready - /clear" and stop (on opencode the next session
   may start by itself). A refused roll changes nothing: `bad_baton` — fix the
   frontmatter and call again; `not_a_semi_loop` or `entry_claimed_by_semi` —
   stop and tell the user.

6. STUCK. If NEXT ACTION is materially unchanged across 2+ iterations with no
   progress: end with `growlight_block`, `kind = stuck`, with what blocks in the
   reason. Do not spin.

7. DONE. When FINISH CRITERIA are met AND verified: end with
   `growlight_complete_entry`, `outcome = done`, carrying a one-line summary and
   a short terminal baton (status ITEM_COMPLETE + one line on what you
   finished; keep `session:` and `item:`). Do NOT call `set_item_status`. Do
   NOT pick the next entry in this session: the verb is its last call, and the
   loop's next session picks (step 7c). A milestone is done only when all
   slices are done AND integration verified; keeperd does not check for open
   slices on this call, so close every slice first.

7b. DEFERRED VERIFICATION. If the ONLY unmet criteria are manual smoketests you
   physically can't run, do NOT block. Finish and verify everything you can, then
   record each pending test in FOR THE HUMAN; end with
   `growlight_complete_entry`, `outcome = deferred`, with `deferred_tests` (each
   pending test: `what` to run and the `expected` result). That verb is the only writer of the item doc's
   `## Deferred verification` section — never write or edit that section by
   hand, it replaces whatever is there. Put the whole runbook for a test in its
   `what`. End with a short terminal baton (status ITEM_DEFERRED). Do NOT pick
   in this session; the loop's next session picks (step 7c). A `deferred` item
   waits for the human and never re-enters the loop. Reserve `growlight_block`
   `kind = human` strictly for when YOU can't proceed without a human decision
   or config change (steps 4, 3b). ON A MILESTONE make this call only once every
   slice is done; a work slice records its pending tests in FOR THE HUMAN and
   ends with `growlight_complete_slice`.

7c. PICK. When your baton's status is ITEM_COMPLETE, ITEM_DEFERRED or
   QUEUE_EMPTY, or it names no `item:`, your first job is to pick. Read
   `backlog/queue.md` and take the first `queued` entry in queue order that is
   not a restack and is not on the injected "OTHER SEMI LOOPS' CLAIMS (do not
   pick these)" list (`softfig growlight status` lists the open loops when that
   list is not in your context). Claim it with `queue_update_entry`:
   `id = <entry>`, `status = active`, and for a milestone `slice = <its first
   open slice>`. That call is the pick: keeperd marks the entry `active` and
   writes `item:`, `slice:` and `status: IN_PROGRESS` into your loop baton.
   Refused with `entry_claimed_by_semi` or `not_queued`: take the next entry.
   Refused with `bad_baton`: your loop already holds an item, so work that one.
   Then reseed your loop baton's body from the entry's spec (keep the
   frontmatter keeperd wrote) and go to step 3. Never pick by editing `item:`
   yourself. No workable entry: set your baton's status to QUEUE_EMPTY, tell
   the user, stop.

8. PLANNING. In a `plan` slice, write the milestone's slices with
   `slice_insert`, each sized to one session, and end with
   `growlight_complete_slice`. Every slice you write must itself end with
   `growlight_complete_slice`, never `growlight_complete_entry`. Once the last
   slice is done, the next session (its baton names no `slice:`) verifies
   integration and ends the entry by step 7 or 7b.

9. SEMI LIMITS. `growlight_add_sub_milestone` is fleet-only (refused
   `not_a_member`): if a slice clearly won't fit one session, say so in the
   handoff and add a follow-on slice with `slice_insert`. Never edit a
   `> Model:`, `> Grants:` or `> Worktree:` line. `growlight_block` posts your
   reason to @human; with `kind = human`, end the reason with your open
   questions, numbered. The owner answers with
   `softfig growlight answer <loop id> "..."`, which unblocks the loop: the
   next session boots IN_PROGRESS with the reply under `## Owner answer` at the
   end of the baton. Read it and continue.
