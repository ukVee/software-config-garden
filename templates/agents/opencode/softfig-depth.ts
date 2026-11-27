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
//   to use (`softfig depth guard`). A guard that cannot run refuses as well:
//   "no verdict" is never read as permission.
// - token stop: the gauge is the last step's `input + cache.read +
//   cache.write`. The session is told its context at every 5 % of its stop,
//   at its roll point (half a stop of 200k or more), and at the warn mark; at
//   the stop every tool is refused except the handoff set, and the session
//   stops in place (spec §7.2). The texts come from softfig's policy, the same
//   ones Claude Code's hooks send.
// - roll: a semi-auto session that rolled, or a plain session that handed off
//   at its stop, is followed by a new session the plugin starts itself. A
//   fleet member's next session is growlightd's to start.
// - secret redaction of known secret values in tool output, and a nudge after
//   three identical failing calls.

import { spawn } from "node:child_process";
import { readFileSync, realpathSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";

const GARDEN_ROOT = @@GARDEN_ROOT@@;
const SOFTFIG_BIN = @@SOFTFIG_BIN@@;
const DEFAULT_POLICY = @@DEFAULT_POLICY@@;
const SESSION_KIND_ENV = @@SESSION_KIND_ENV@@;
const ROLL_PROMPT_ENV = @@ROLL_PROMPT_ENV@@;

const CALL_TIMEOUT_MS = 10_000;
const MCP_PREFIX = "softfig-mcp_";
// Tools that write through a shell rather than an edit verb. The write guard is
// asked about the policy's write set; these are added to the *fail-closed* set
// only, so a guard that cannot answer never lets a shell through either
// (review 064 D7).
const SHELL_TOOLS = ["bash", "shell"];
const REPEAT_LIMIT = 3;
// The shortest value worth redacting. Best effort, not a boundary: a short
// secret is more likely to appear as a substring of ordinary output, so the
// floor trades those false hits (and the noise they make) against a token too
// short to redact cheaply. Eight keeps a real credential — an 8-character API
// key, an `sk-…` fragment — covered while a `true` or a two-letter flag is not
// (review 064 D31).
const MIN_SECRET_LEN = 8;
const SECRET_NAME = /(API_?KEY|ACCESS_?KEY|PRIVATE_?KEY|SECRET|TOKEN|PASSWORD|PASSPHRASE|CREDENTIAL)/i;
const FALLBACK_KICK =
  "Begin your next iteration: read your baton and follow the operating protocol in your instructions.";

// ---- pure logic (unit-tested by softfig-depth.test.mjs) ---------------------

/** Strip trailing path separators, leaving a bare `/` root intact. */
function normalizeRoot(root) {
  let r = String(root);
  while (r.length > 1 && (r.endsWith("/") || r.endsWith("\\"))) r = r.slice(0, -1);
  return r;
}

// The root softfig canonicalises before rendering; this strips any trailing
// separator the same way so a `/g/` render still scopes the guard (review 064
// D5).
const NORMALIZED_ROOT = normalizeRoot(GARDEN_ROOT);

/**
 * Whether a session directory is under the garden root. `dir` is resolved with
 * `realpath`, so a session opened through a symlink into the garden is still
 * guarded; the result is compared to the canonicalised root, keeping the
 * separator so a sibling whose name merely starts with the root's (`/g-other`)
 * is not the garden (review 064 D5).
 */
function inGarden(dir) {
  if (typeof dir !== "string") return false;
  let resolved;
  try {
    resolved = realpathSync(dir);
  } catch {
    // A directory that cannot be resolved (a not-yet-created path) falls back
    // to its lexical spelling.
    resolved = dir;
  }
  return resolved === NORMALIZED_ROOT || resolved.startsWith(NORMALIZED_ROOT + "/");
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

/** The policy's message templates for `kind` (one text with Claude Code's, rendered by softfig). */
function messagesFor(policy, kind) {
  return policy.messages?.[kind] ?? DEFAULT_POLICY.messages[kind];
}

/** Fill a budget template: `{n}`, `{stop}`, `{pct}`, `{left}`, `{roll}`, `{warn}`. */
function fill(template, policy, n) {
  const stop = policy.stop ?? 0;
  const pct = stop > 0 ? Math.floor((n * 100) / stop) : 0;
  const num = (v) => (v == null ? "-" : String(v));
  return template
    .replaceAll("{n}", String(n))
    .replaceAll("{stop}", String(stop))
    .replaceAll("{pct}", String(pct))
    .replaceAll("{left}", String(Math.max(0, stop - n)))
    .replaceAll("{roll}", num(policy.roll))
    .replaceAll("{warn}", num(policy.warn));
}

/** Which notification step `n` falls in (e.g. 45 for 47 % at 5 %), or null. */
function notifyBand(policy, n) {
  const step = policy.notify_percent ?? 0;
  if (!policy.stop || step <= 0) return null;
  return Math.floor(Math.floor((n * 100) / policy.stop) / step) * step;
}

/**
 * The budget notice for a gauge of `n`: the progress line whenever `n` enters
 * a new step or crosses a mark, plus the highest mark newly crossed (stop,
 * else warn, else roll). Null when nothing is new. Updates `marks`. The same
 * rule as softfig's `agents::budget_notice` for Claude Code.
 */
function budgetNotice(policy, kind, n, marks) {
  if (policy.stop == null || !policy.enabled) return null;
  const t = messagesFor(policy, kind);
  const band = notifyBand(policy, n);
  const newBand = band !== null && (marks.band === null || band > marks.band);
  if (newBand) marks.band = band;
  let mark = null;
  if (n >= policy.stop && !marks.stop) {
    marks.stop = marks.warn = marks.roll = true;
    mark = t.stop;
  } else if (policy.warn != null && n >= policy.warn && !marks.warn && !marks.stop) {
    marks.warn = marks.roll = true;
    mark = t.warn;
  } else if (policy.roll != null && n >= policy.roll && !marks.roll && !marks.warn) {
    marks.roll = true;
    mark = t.roll;
  }
  if (!newBand && mark === null) return null;
  const line = fill(t.progress, policy, n);
  return mark === null ? line : `${line} ${fill(mark, policy, n)}`;
}

/** Whether a plain session's reply is a voluntary handoff: its first line starts with the marker. */
function isHandoffNote(note, marker) {
  const first = (note ?? "").split("\n").find((l) => l.trim() !== "") ?? "";
  return first.replace(/^[\s#*>_`-]+/, "").toUpperCase().startsWith(marker ?? "HANDOFF");
}

function nudgeMessage(tool, count) {
  return `The same call (\`${tool}\` with the same arguments) has failed ${count} times in a row. Do not send it again. Read the error, then change the arguments or the approach; if you are stuck, file a report with \`file_report\` or ask the human.`;
}

/**
 * The tools the write guard judges: the policy's write set, lowercased so
 * `Edit` and `edit` are the same tool (opencode lowercases its tool ids too).
 */
function guardTools(policy) {
  return (policy?.write_tools ?? []).map((t) => String(t).toLowerCase());
}

/**
 * A guard that could not run and `detail`, as the refusal the model sees. The
 * write guard's verdict is a permission, so "the guard did not answer" must
 * never read as "no refusal" (review 064 D7).
 */
function guardUnavailable(detail) {
  const why = String(detail ?? "").trim() || "no verdict";
  return `REFUSED: the softfig write guard could not run (${why.slice(0, 200)}), so a write that may reach the garden is refused. Use the softfig-mcp verbs for garden files.`;
}

/**
 * What the write guard said about one call: `{ refuse }` when the call must be
 * refused (with softfig's own message, or the fail-closed one), `{ unavailable }`
 * when the guard could not run at all, `null` when it judged the call and found
 * nothing (review 064 D7).
 *
 * A body carrying `refuse` is a refusal whatever the exit code, so the command's
 * own "the guard could not run" text reaches the model verbatim. `null` needs a
 * zero exit *and* a clean JSON object: a non-zero exit, no output, output that
 * is not a JSON object, or `{}` alongside a failure are all `unavailable`. The
 * old `{}`-on-error arm made a broken guard indistinguishable from permission,
 * which is the one case the guard exists to decide.
 */
function guardVerdict(r) {
  const out = typeof r?.out === "string" ? r.out.trim() : "";
  let body = null;
  if (out) {
    try {
      body = JSON.parse(out);
    } catch {
      body = null;
    }
  }
  const object = body && typeof body === "object" && !Array.isArray(body) ? body : null;
  if (object && typeof object.refuse === "string" && object.refuse) return { refuse: object.refuse };
  if (r?.ok && object && object.refuse == null) return null;
  const detail = r?.err || (object ? "the guard exited non-zero" : out ? "the guard printed no verdict" : "no verdict");
  return { unavailable: String(detail).trim() };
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

/**
 * Redact a failed tool call in place: its error, and whatever result came with
 * it. A failure is exactly where a secret tends to surface — a shell echoing
 * `env`, a request echoing its own `Authorization` header back in a 4xx body —
 * so the secret guard covers it too, not only a completed result (review 064
 * D31). `ev.error` is a string, or an Error-like object whose `message` is the
 * text the harness shows; a frozen error keeps its text rather than throwing.
 */
function redactFailure(ev, secrets) {
  if (!ev || secrets.length === 0) return 0;
  let hits = 0;
  if (typeof ev.error === "string") {
    const r = redactText(ev.error, secrets);
    if (r.hits) {
      ev.error = r.text;
      hits += r.hits;
    }
  } else if (ev.error && typeof ev.error === "object") {
    if (typeof ev.error.message === "string") {
      const r = redactText(ev.error.message, secrets);
      if (r.hits) {
        try {
          ev.error.message = r.text;
          hits += r.hits;
        } catch {
          // A frozen or read-only error keeps its text; the result below still
          // gets its pass.
        }
      }
    }
    try {
      const r = redactValue(ev.error, secrets);
      if (r.hits) hits += r.hits;
    } catch {
      // A frozen error refuses the in-place rewrite; what was handled above
      // stays redacted and the call is never failed over it.
    }
  }
  if (ev.result !== undefined) hits += redactResult(ev.result, secrets);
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
  return `This session continues session ${from}${name}, which handed off at ${n} of its ${stop}-token stop. Before you change anything, run \`git status\` in each repo the note names and review any uncommitted work: it may be half done. Never revert it unreviewed. The handoff note:\n\n${note}`;
}

/**
 * What to start when a session's turn ends: `{ prompt, title }`, or null.
 * Fleet sessions never roll here (growlightd does). Semi-auto rolls after a
 * roll verb succeeded. A plain session rolls after it handed off at its stop,
 * or, past its roll point, after a reply that is a handoff note.
 */
function rollPlan(kind, policy, s, env, note, title) {
  if (kind === "fleet" || !policy.auto_roll || s.rolledTo) return null;
  if (kind === "semi" && s.rolled) {
    return { prompt: env?.[ROLL_PROMPT_ENV] || FALLBACK_KICK, title: undefined };
  }
  const handedOff = s.marks.stop || (s.marks.roll && isHandoffNote(note, policy.handoff_marker));
  if (kind === "plain" && handedOff && note) {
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
    marks: { band: null, roll: false, warn: false, stop: false },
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
  normalizeRoot,
  sessionKind,
  modelKey,
  verbOf,
  gaugeOf,
  allowedAtStop,
  fill,
  notifyBand,
  budgetNotice,
  isHandoffNote,
  nudgeMessage,
  guardTools,
  guardUnavailable,
  guardVerdict,
  SHELL_TOOLS,
  stableStringify,
  callSignature,
  isFailure,
  recordCall,
  secretValues,
  redactText,
  redactResult,
  redactFailure,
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
      const s = state(ev.sessionID);
      const p = policyOf(s);
      const tool = String(ev.tool ?? "").toLowerCase();
      // The guard is asked about the policy's write set. A shell can write
      // anything too, so the fail-closed answer covers it as well
      // (review 064 D7).
      const guarded = p.write_guard && guardTools(p).includes(tool);
      const mayWrite = guarded || SHELL_TOOLS.includes(tool);
      let refusal = null;
      try {
        if (p.stop != null && s.marks.stop && !allowedAtStop(ev.tool, kind, p)) {
          refusal = new Error(fill(messagesFor(p, kind).stop, p, s.gauge ?? p.stop));
        } else if (guarded) {
          const call = JSON.stringify({ tool: ev.tool, input: ev.input ?? null, cwd: directory });
          const r = await runSoftfig(["depth", "guard", "--garden-root", GARDEN_ROOT], call);
          const verdict = guardVerdict(r);
          if (verdict?.refuse) {
            await inject(s, ev);
            refusal = refuse(s, ev, verdict.refuse);
          } else if (verdict?.unavailable) {
            // A guard that could not run is never permission: every built-in
            // write is refused until it answers again (review 064 D7).
            refusal = refuse(s, ev, guardUnavailable(verdict.unavailable));
          }
        }
      } catch (e) {
        // Not even the guard's own trouble may allow a write (review 064 D7).
        refusal = mayWrite
          ? refuse(s, ev, guardUnavailable(String(e?.message ?? e)))
          : null;
      }
      if (refusal) throw refusal;
    });

    await ctx.tool.hook("execute.after", async (ev) => {
      try {
        const s = state(ev.sessionID);
        const p = policyOf(s);
        if (p.secret_guard) {
          // A failure gets the same pass, and more needs it: the error text is
          // where a rejected request or a shell's output carries a token
          // (review 064 D31).
          if (ev.status === "error") redactFailure(ev, secrets);
          else if (ev.status === "completed") redactResult(ev.result, secrets);
        }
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
      const notice = budgetNotice(p, kind, n, s.marks);
      if (notice) await putEntry(data.sessionID, entryKey("context"), notice);
    };

    const onTurnEnd = async (sessionID) => {
      const s = state(sessionID);
      const p = policyOf(s);
      if (kind === "fleet" || !p.auto_roll || s.rolledTo) return;
      if (!(kind === "semi" && s.rolled) && !(kind === "plain" && (s.marks.stop || s.marks.roll))) return;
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
