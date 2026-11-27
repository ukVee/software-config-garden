// softfig depth guard for opencode (garden `meta/spec-depth.md` §6, §7, §8, §8a).
//
// Installed by `softfig agents scaffold` from the template embedded in the
// softfig binary. Do not edit: `softfig agents scaffold --check` hash-checks
// this file, and a mismatch refuses a loop launch. Rerun the scaffold instead.
//
// Scoped to sessions under the garden root; a no-op everywhere else. A plain
// default-export object (no `@opencode/plugin` import) loads on opencode 2.3
// and 2.4 alike (spec §13). Every decision that needs the garden (the
// switches, the stop, a folder's rules and verbs) is asked of `softfig`, so
// this file holds only the harness glue:
//
// - depth: after each tool call, `softfig depth hook` returns the rules and
//   routing of the folders the call entered for the first time. They reach
//   the model as a session instruction entry, which opencode appends as one
//   system message, so the prompt prefix (and its cache) never changes.
// - write guard: a built-in write into the garden is refused, naming the verb
//   to use (`softfig depth guard`).
// - token stop: the gauge is the last step's `input + cache.read +
//   cache.write`. Each tool result ends with `Context n / stop`; past the warn
//   mark the model is told once; at the stop every tool is refused except the
//   handoff set, and the session stops in place (spec §7.2).
// - roll: a semi-auto session that rolled, or a plain session that handed off
//   at its stop, is followed by a new session the plugin starts itself. A
//   fleet member's next session is growlightd's to start.
// - secret redaction of known secret values in tool output, and a nudge after
//   three identical failing calls.

import { spawn } from "node:child_process";
import { readFileSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";

const GARDEN_ROOT = @@GARDEN_ROOT@@;
const SOFTFIG_BIN = @@SOFTFIG_BIN@@;
const DEFAULT_POLICY = @@DEFAULT_POLICY@@;
const SESSION_KIND_ENV = @@SESSION_KIND_ENV@@;
const ROLL_PROMPT_ENV = @@ROLL_PROMPT_ENV@@;

const CALL_TIMEOUT_MS = 10_000;
const MCP_PREFIX = "softfig-mcp_";
const REPEAT_LIMIT = 3;
const MIN_SECRET_LEN = 12;
const SECRET_NAME = /(API_?KEY|ACCESS_?KEY|PRIVATE_?KEY|SECRET|TOKEN|PASSWORD|PASSPHRASE|CREDENTIAL)/i;
const FALLBACK_KICK =
  "Begin your next iteration: read your baton and follow the operating protocol in your instructions.";

// ---- pure logic (unit-tested by softfig-depth.test.mjs) ---------------------

function inGarden(dir) {
  return typeof dir === "string" && (dir === GARDEN_ROOT || dir.startsWith(GARDEN_ROOT + "/"));
}

/** `fleet`, `semi` or `plain`, from the env a softfig launcher set. */
function sessionKind(env) {
  const v = env?.[SESSION_KIND_ENV];
  return v === "fleet" || v === "semi" ? v : "plain";
}

/** `provider/model` for the policy lookup, from opencode's model ref. */
function modelKey(model) {
  return model && model.providerID && model.id ? `${model.providerID}/${model.id}` : null;
}

/** The softfig-mcp verb a tool id names (listed or Code Mode), else null. */
function verbOf(tool) {
  return typeof tool === "string" && tool.startsWith(MCP_PREFIX) ? tool.slice(MCP_PREFIX.length) : null;
}

/** The context gauge from one step's tokens: everything the prompt held. */
function gaugeOf(tokens) {
  if (!tokens) return null;
  const n = (tokens.input ?? 0) + (tokens.cache?.read ?? 0) + (tokens.cache?.write ?? 0);
  return Number.isFinite(n) ? n : null;
}

/**
 * Whether `tool` may run past the stop. Loop sessions keep the handoff verbs
 * (and Code Mode's `execute`, whose inner calls each pass this gate on their
 * own); a plain session hands off in prose, so it keeps nothing.
 */
function allowedAtStop(tool, kind, policy) {
  if (kind === "plain") return false;
  if (tool === "execute") return true;
  const verb = verbOf(tool);
  return verb !== null && (policy.handoff_verbs ?? []).includes(verb);
}

function contextLine(n, stop) {
  return `Context ${n} / ${stop}`;
}

function warnMessage(n, policy, kind) {
  const head = `Context ${n} / ${policy.stop} tokens: past the warn mark (${policy.warn}). Finish the current atomic step, then hand off.`;
  if (kind === "plain") {
    return `${head} At ${policy.stop} every tool is refused and you write a handoff note as your reply, so wrap up and start nothing large.`;
  }
  return `${head} Use \`growlight_add_follow_up_session\` with a NEXT ACTION precise enough to resume from. At ${policy.stop} every tool except the handoff verbs is refused.`;
}

function stopMessage(n, policy, kind) {
  const head = `CONTEXT STOP (${n} / ${policy.stop} tokens). Stop in place: do not finish the step and do not commit.`;
  if (kind === "plain") {
    const next = policy.auto_roll
      ? "softfig then opens a new session that starts from your note."
      : "The human then starts a new session from your note.";
    return `${head} Every tool is refused from here on. Write your handoff as your reply: the task, what is done, exactly where you stopped, any uncommitted changes (repo and files), and the next step. Then end your turn. ${next}`;
  }
  const next =
    kind === "fleet"
      ? "Then end your turn; growlightd starts the next session on your baton."
      : policy.auto_roll
        ? "Then end your turn; softfig starts the next session on your baton."
        : "Then end your turn; the human starts the next session.";
  return `${head} Your next call is \`growlight_add_follow_up_session\` with reason \`context_limit\` and a baton whose NEXT ACTION says exactly where you stopped, including any uncommitted changes (repo, branch, files). If the item is finished, call \`growlight_complete_slice\` or \`growlight_complete_entry\` instead; if it is blocked, \`growlight_block\`. Every other tool is refused. ${next}`;
}

function nudgeMessage(tool, count) {
  return `The same call (\`${tool}\` with the same arguments) has failed ${count} times in a row. Do not send it again. Read the error, then change the arguments or the approach; if you are stuck, file a report with \`file_report\` or ask the human.`;
}

/** JSON with object keys sorted, so equal inputs give equal signatures. */
function stableStringify(v) {
  if (Array.isArray(v)) return `[${v.map(stableStringify).join(",")}]`;
  if (v && typeof v === "object") {
    return `{${Object.keys(v)
      .sort()
      .map((k) => `${JSON.stringify(k)}:${stableStringify(v[k])}`)
      .join(",")}}`;
  }
  return JSON.stringify(v) ?? "null";
}

function callSignature(tool, input) {
  return `${tool} ${stableStringify(input ?? null)}`;
}

/** A tool result that failed: an error, or a Code Mode run whose inner call failed. */
function isFailure(ev) {
  return ev.status === "error" || (ev.status === "completed" && ev.result?.output?.error === true);
}

/**
 * Track consecutive identical failures. Returns the streak length after
 * recording this call (0 after a success).
 */
function recordCall(tracker, sig, failed) {
  if (!failed) {
    tracker.sig = null;
    tracker.count = 0;
    return 0;
  }
  tracker.count = tracker.sig === sig ? tracker.count + 1 : 1;
  tracker.sig = sig;
  return tracker.count;
}

/**
 * The secret values to redact: env vars whose names look like credentials,
 * and the keys in opencode's own `auth.json`. Longest first, so a value that
 * contains another is replaced whole.
 */
function secretValues(env, authText) {
  const found = new Map();
  const add = (name, value) => {
    if (typeof value === "string" && value.length >= MIN_SECRET_LEN && !found.has(value)) found.set(value, name);
  };
  for (const [name, value] of Object.entries(env ?? {})) {
    if (SECRET_NAME.test(name)) add(name, value);
  }
  if (authText) {
    try {
      const auth = JSON.parse(authText);
      for (const [provider, entry] of Object.entries(auth ?? {})) {
        if (!entry || typeof entry !== "object") continue;
        for (const key of ["key", "apiKey", "access", "refresh", "token"]) add(`auth:${provider}`, entry[key]);
      }
    } catch {
      // An unreadable auth file holds nothing we can name.
    }
  }
  return [...found.entries()]
    .map(([value, name]) => ({ name, value }))
    .sort((a, b) => b.value.length - a.value.length);
}

function redactText(text, secrets) {
  let out = text;
  let hits = 0;
  for (const { name, value } of secrets) {
    if (!out.includes(value)) continue;
    const parts = out.split(value);
    hits += parts.length - 1;
    out = parts.join(`[redacted:${name}]`);
  }
  return { text: out, hits };
}

function redactValue(v, secrets, depth = 0) {
  if (typeof v === "string") return redactText(v, secrets);
  if (depth > 6 || !v || typeof v !== "object") return { text: v, hits: 0 };
  let hits = 0;
  for (const k of Object.keys(v)) {
    const r = redactValue(v[k], secrets, depth + 1);
    if (r.hits) {
      v[k] = r.text;
      hits += r.hits;
    }
  }
  return { text: v, hits };
}

/** Redact a completed tool result in place: its content parts and its output. */
function redactResult(result, secrets) {
  if (!result || secrets.length === 0) return 0;
  let hits = 0;
  if (Array.isArray(result.content)) {
    result.content = result.content.map((p) => {
      if (p?.type !== "text" || typeof p.text !== "string") return p;
      const r = redactText(p.text, secrets);
      hits += r.hits;
      return r.hits ? { ...p, text: r.text } : p;
    });
  }
  if (result.output !== undefined) {
    const r = redactValue(result.output, secrets);
    if (r.hits) {
      result.output = r.text;
      hits += r.hits;
    }
  }
  return hits;
}

/** The text of the last assistant message in a session transcript. */
function lastAssistantText(messages) {
  if (!Array.isArray(messages)) return "";
  for (let i = messages.length - 1; i >= 0; i--) {
    const m = messages[i];
    if (m?.type !== "assistant" || !Array.isArray(m.content)) continue;
    const text = m.content
      .filter((p) => p?.type === "text" && typeof p.text === "string")
      .map((p) => p.text)
      .join("\n")
      .trim();
    if (text) return text;
  }
  return "";
}

function continuationPrompt(from, title, n, stop, note) {
  const name = title ? ` ("${title}")` : "";
  return `This session continues session ${from}${name}, which reached its context stop (${n} / ${stop} tokens) and handed off. Before you change anything, run \`git status\` in each repo the note names and review any uncommitted work: it may be half done. Never revert it unreviewed. The handoff note:\n\n${note}`;
}

/**
 * What to start when a session's turn ends: `{ prompt, title }`, or null.
 * Fleet sessions never roll here (growlightd does). Semi-auto rolls after a
 * roll verb succeeded; a plain session rolls after it handed off at its stop.
 */
function rollPlan(kind, policy, s, env, note, title) {
  if (kind === "fleet" || !policy.auto_roll || s.rolledTo) return null;
  if (kind === "semi" && s.rolled) {
    return { prompt: env?.[ROLL_PROMPT_ENV] || FALLBACK_KICK, title: undefined };
  }
  if (kind === "plain" && s.stopped && note) {
    return {
      prompt: continuationPrompt(s.id, title, s.gauge, policy.stop, note),
      title: title ? `${title} (continued)` : undefined,
    };
  }
  return null;
}

/**
 * An instruction entry's key. opencode 2.4 accepts only
 * `^[a-z0-9][a-z0-9._-]*$` (probed: a key carrying a tool call id, which has
 * capitals, is refused), so keys are fixed words and counters. One key per
 * kind of entry; `context` is replaced in place as the warning becomes the stop.
 */
function entryKey(kind, n) {
  return n === undefined ? `softfig-${kind}` : `softfig-${kind}-${n}`;
}

/** The old session's title once it hands off or stops: `<title> (<why>)`. */
function retitle(title, why) {
  return `${title || "session"} (${why})`;
}

function newSessionState(id) {
  return {
    id,
    model: null,
    agent: null,
    policy: null,
    policyKey: undefined,
    gauge: null,
    warned: false,
    stopped: false,
    rolled: false,
    rolledTo: null,
    gen: 0,
    injected: 0,
    nudges: 0,
    repeat: { sig: null, count: 0 },
  };
}

export const __test = {
  inGarden,
  sessionKind,
  modelKey,
  verbOf,
  gaugeOf,
  allowedAtStop,
  contextLine,
  warnMessage,
  stopMessage,
  nudgeMessage,
  stableStringify,
  callSignature,
  isFailure,
  recordCall,
  secretValues,
  redactText,
  redactResult,
  lastAssistantText,
  continuationPrompt,
  rollPlan,
  retitle,
  entryKey,
  newSessionState,
  DEFAULT_POLICY,
};

// ---- glue ---------------------------------------------------------------------

/** Run softfig with `stdin`; resolves `{ ok, out, err }`, never rejects. */
function runSoftfig(args, stdin) {
  return new Promise((resolve) => {
    let child;
    try {
      child = spawn(SOFTFIG_BIN, args, { stdio: ["pipe", "pipe", "pipe"] });
    } catch (e) {
      resolve({ ok: false, out: "", err: String(e) });
      return;
    }
    let out = "";
    let err = "";
    const timer = setTimeout(() => child.kill("SIGKILL"), CALL_TIMEOUT_MS);
    child.stdout.on("data", (d) => (out += d));
    child.stderr.on("data", (d) => (err += d));
    child.on("error", (e) => {
      clearTimeout(timer);
      resolve({ ok: false, out, err: err || String(e) });
    });
    child.on("close", (code) => {
      clearTimeout(timer);
      resolve({ ok: code === 0, out, err });
    });
    child.stdin.on("error", () => {});
    child.stdin.end(stdin ?? "");
  });
}

function readAuth() {
  const base = process.env.XDG_DATA_HOME || join(homedir(), ".local", "share");
  try {
    return readFileSync(join(base, "opencode", "auth.json"), "utf8");
  } catch {
    return "";
  }
}

export default {
  id: "softfig-depth",
  async setup(ctx) {
    const directory = ctx?.location?.directory;
    if (!inGarden(directory)) return;

    const env = process.env;
    const kind = sessionKind(env);
    const version = ctx?.app?.version ?? "";
    const secrets = secretValues(env, readAuth());
    const sessions = new Map();
    const state = (id) => {
      let s = sessions.get(id);
      if (!s) {
        s = newSessionState(id);
        sessions.set(id, s);
      }
      return s;
    };
    const policyOf = (s) => s.policy ?? DEFAULT_POLICY;

    const loadPolicy = async (s) => {
      const key = modelKey(s.model);
      if (s.policyKey === key && s.policy) return;
      const args = ["depth", "policy", "--harness", "opencode", "--garden-root", GARDEN_ROOT];
      if (key) args.push("--model", key);
      const r = await runSoftfig(args, "");
      try {
        s.policy = r.ok ? JSON.parse(r.out) : DEFAULT_POLICY;
      } catch {
        s.policy = DEFAULT_POLICY;
      }
      s.policyKey = key;
    };

    const putEntry = async (sessionID, key, value) => {
      try {
        await ctx.session.instructions.entry.put({ sessionID, key, value });
      } catch {
        // A lost instruction must never fail the tool call it rides on.
      }
    };

    const inject = async (s, ev) => {
      const p = policyOf(s);
      if (!p.inject) return;
      const args = ["depth", "hook", "--harness", "opencode", "--format", "text", "--garden-root", GARDEN_ROOT];
      const key = modelKey(s.model);
      if (key) args.push("--model", key);
      if (version) args.push("--harness-version", version);
      const r = await runSoftfig(
        args,
        JSON.stringify({ sessionID: ev.sessionID, tool: ev.tool, input: ev.input ?? null, cwd: directory }),
      );
      const text = r.out.trim();
      if (text) {
        s.injected += 1;
        await putEntry(ev.sessionID, entryKey("depth", s.injected), text);
      }
    };

    // A refusal from the guard below: the message, plus the nudge on a streak.
    const refuse = (s, ev, message) => {
      const p = policyOf(s);
      const n = p.repeat_nudge ? recordCall(s.repeat, callSignature(ev.tool, ev.input), true) : 0;
      return new Error(n >= REPEAT_LIMIT ? `${message}\n\n${nudgeMessage(ev.tool, n)}` : message);
    };

    await ctx.session.hook("context", async (ev) => {
      try {
        const s = state(ev.sessionID);
        if (ev.model) s.model = ev.model;
        if (ev.agent) s.agent = ev.agent;
        await loadPolicy(s);
      } catch {
        // The fallback policy stays in force.
      }
    });

    await ctx.tool.hook("execute.before", async (ev) => {
      let refusal = null;
      try {
        const s = state(ev.sessionID);
        const p = policyOf(s);
        if (p.stop != null && s.stopped && !allowedAtStop(ev.tool, kind, p)) {
          refusal = new Error(stopMessage(s.gauge, p, kind));
        } else if (p.write_guard && (p.write_tools ?? []).includes(String(ev.tool).toLowerCase())) {
          const call = JSON.stringify({ tool: ev.tool, input: ev.input ?? null, cwd: directory });
          const r = await runSoftfig(["depth", "guard", "--garden-root", GARDEN_ROOT], call);
          let verdict = null;
          try {
            verdict = r.ok ? JSON.parse(r.out) : null;
          } catch {
            verdict = null;
          }
          if (verdict?.refuse) {
            await inject(s, ev);
            refusal = refuse(s, ev, verdict.refuse);
          } else if (verdict === null) {
            // Fail closed for anything that may land in the garden: a relative
            // path resolves under this garden-rooted session.
            const text = JSON.stringify(ev.input ?? {});
            const path = ev.input?.path ?? ev.input?.filePath ?? "";
            if (text.includes(GARDEN_ROOT) || (typeof path === "string" && path && !path.startsWith("/"))) {
              refusal = refuse(
                s,
                ev,
                `REFUSED: the softfig write guard could not run (${(r.err || "no verdict").trim().slice(0, 200)}), so built-in writes that may reach the garden are refused. Use the softfig-mcp verbs for garden files.`,
              );
            }
          }
        }
      } catch {
        refusal = null;
      }
      if (refusal) throw refusal;
    });

    await ctx.tool.hook("execute.after", async (ev) => {
      try {
        const s = state(ev.sessionID);
        const p = policyOf(s);
        if (p.secret_guard && ev.status === "completed") redactResult(ev.result, secrets);
        const failed = isFailure(ev);
        if (p.repeat_nudge) {
          const n = recordCall(s.repeat, callSignature(ev.tool, ev.input), failed);
          if (n === REPEAT_LIMIT) {
            s.nudges += 1;
            await putEntry(ev.sessionID, entryKey("nudge", s.nudges), nudgeMessage(ev.tool, n));
          }
        }
        const verb = verbOf(ev.tool);
        if (verb && (p.roll_verbs ?? []).includes(verb) && !failed) s.rolled = true;
        await inject(s, ev);
        if (p.stop != null && s.gauge != null && ev.status === "completed" && !ev.codemode && Array.isArray(ev.result?.content)) {
          ev.result.content.push({ type: "text", text: contextLine(s.gauge, p.stop) });
        }
      } catch {
        // Never fail a tool call over the guard's own trouble.
      }
    });

    const onStep = async (data) => {
      const s = state(data.sessionID);
      const n = gaugeOf(data.tokens);
      if (n === null) return;
      s.gauge = n;
      const p = policyOf(s);
      if (p.stop == null) return;
      if (!s.stopped && n >= p.stop) {
        s.stopped = true;
        await putEntry(data.sessionID, entryKey("context"), stopMessage(n, p, kind));
      } else if (!s.warned && p.warn != null && n >= p.warn) {
        s.warned = true;
        await putEntry(data.sessionID, entryKey("context"), warnMessage(n, p, kind));
      }
    };

    const onTurnEnd = async (sessionID) => {
      const s = state(sessionID);
      const p = policyOf(s);
      if (kind === "fleet" || !p.auto_roll || s.rolledTo) return;
      if (!(kind === "semi" && s.rolled) && !(kind === "plain" && s.stopped)) return;
      let title;
      let note = "";
      try {
        title = (await ctx.session.get({ sessionID }))?.title;
      } catch {
        title = undefined;
      }
      if (kind === "plain") {
        try {
          note = lastAssistantText(await ctx.session.context({ sessionID }));
        } catch {
          note = "";
        }
      }
      const plan = rollPlan(kind, p, s, env, note, title);
      // The outcome goes in the old session's title, which the session list
      // shows. Not a message: a synthetic message after the turn ends keeps an
      // `opencode run` process from exiting (probed on 2.4.1).
      const mark = (why) =>
        ctx.session.update({ sessionID, title: retitle(title, why) }).catch(() => {});
      if (!plan) {
        if (kind === "plain") await mark("stopped, no handoff note");
        return;
      }
      if (s.gen + 1 > (p.max_auto_rolls ?? 0)) {
        await mark(`stopped, ${s.gen} automatic rolls is the limit`);
        return;
      }
      const create = { agent: s.agent ?? undefined, model: s.model ?? undefined };
      if (plan.title) create.title = plan.title;
      const next = await ctx.session.create(create);
      const nextID = next?.id ?? next?.data?.id;
      if (!nextID) return;
      s.rolledTo = nextID;
      const ns = state(nextID);
      ns.gen = s.gen + 1;
      ns.model = s.model;
      ns.agent = s.agent;
      await ctx.session.prompt({ sessionID: nextID, text: plan.prompt });
      await mark(`handed off to ${nextID}`);
    };

    const events = await ctx.event.subscribe({ types: ["session.step.ended", "session.execution.succeeded"] });
    (async () => {
      for await (const e of events) {
        try {
          if (e?.type === "session.step.ended") await onStep(e.data ?? {});
          else if (e?.type === "session.execution.succeeded" && e.data?.sessionID) await onTurnEnd(e.data.sessionID);
        } catch {
          // One bad event must not end the subscription.
        }
      }
    })();
  },
};
