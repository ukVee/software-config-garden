// Unit tests for the opencode plugin's pure logic (`softfig-depth.ts`) and, at
// the end of the file, its glue driven through a mock opencode `ctx`.
//
// Run by the softfig-ipc test `the_plugin_logic_passes_its_node_tests`, which
// renders the template exactly as `softfig agents scaffold` does (garden root
// `/g`, the compiled-default policy, a binary path that does not exist) and
// points SOFTFIG_DEPTH_PLUGIN at it:
//
//   SOFTFIG_DEPTH_PLUGIN=/tmp/x/softfig-depth.mjs node --test softfig-depth.test.mjs
//
// That test also renders a second copy whose `softfig` binary exits 0 and prints
// nothing, and passes it as SOFTFIG_DEPTH_PLUGIN_EMPTY_GUARD: the one case of
// review 064 D7 that needs a real child process (a guard that ran and said
// nothing must still refuse a garden write).
//
// The glue tests never spawn a real `softfig`, never run `opencode` and never
// touch the home directory: they replace the plugin's one side effect
// (`__test.runner.call`) and drive the hooks `setup` registers. That is also
// what proves review 064 D19's PATH fallback, since the rendered
// `SOFTFIG_BIN` is `/nonexistent/softfig`.

import assert from "node:assert/strict";
import { chmodSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { pathToFileURL } from "node:url";

const path = process.env.SOFTFIG_DEPTH_PLUGIN;
if (!path) throw new Error("set SOFTFIG_DEPTH_PLUGIN to a rendered plugin file");
const mod = await import(pathToFileURL(path).href);
const t = mod.__test;
const P = t.DEFAULT_POLICY;
const __fill = t.fill;
const emptyGuardPath = process.env.SOFTFIG_DEPTH_PLUGIN_EMPTY_GUARD;

test("the default export is the plugin shape opencode 2.x loads", () => {
  assert.equal(mod.default.id, "softfig-depth");
  assert.equal(typeof mod.default.setup, "function");
});

test("the plugin acts only under the garden root", async () => {
  assert.ok(t.inGarden("/g"));
  assert.ok(t.inGarden("/g/notes"));
  assert.ok(!t.inGarden("/g-other"));
  assert.ok(!t.inGarden("/"));
  assert.ok(!t.inGarden(undefined));
  // setup outside the garden registers nothing.
  let touched = false;
  const spy = new Proxy({}, { get: () => { touched = true; return () => {}; } });
  await mod.default.setup({ location: { directory: "/elsewhere" }, tool: spy, session: spy, event: spy });
  assert.ok(!touched);
});

test("a trailing-slash root still scopes the guard", () => {
  // The root is canonicalised before render; a trailing separator must still
  // normalise to the same root so `/g` and `/g/x` both match (review 064 D5).
  assert.equal(t.normalizeRoot("/g/"), "/g");
  assert.equal(t.normalizeRoot("/g"), "/g");
  assert.equal(t.normalizeRoot("/g//"), "/g");
  assert.equal(t.normalizeRoot("/"), "/", "a bare root is never stripped to empty");
  assert.ok(t.inGarden("/g"));
  assert.ok(t.inGarden("/g/x"));
  assert.ok(!t.inGarden("/g-other/x"));
});

test("session kind comes from the launcher's env, plain by default", () => {
  assert.equal(t.sessionKind({ SOFTFIG_SESSION_KIND: "fleet" }), "fleet");
  assert.equal(t.sessionKind({ SOFTFIG_SESSION_KIND: "semi" }), "semi");
  assert.equal(t.sessionKind({ SOFTFIG_SESSION_KIND: "bogus" }), "plain");
  assert.equal(t.sessionKind({}), "plain");
});

test("model keys and verb names", () => {
  assert.equal(t.modelKey({ id: "deepseek-flash", providerID: "deepseek", variant: "default" }), "deepseek/deepseek-flash");
  assert.equal(t.modelKey(null), null);
  assert.equal(t.verbOf("softfig-mcp_growlight_block"), "growlight_block");
  assert.equal(t.verbOf("read"), null);
});

test("the gauge sums input and both cache halves of the last step", () => {
  assert.equal(t.gaugeOf({ input: 8118, output: 39, reasoning: 34, cache: { read: 2432, write: 0 } }), 10550);
  assert.equal(t.gaugeOf({ input: 1, cache: { read: 2, write: 3 } }), 6);
  assert.equal(t.gaugeOf({ input: 5 }), 5);
  assert.equal(t.gaugeOf(undefined), null);
});

test("the compiled-default policy is the spec's stop", () => {
  assert.equal(P.stop, 100000);
  assert.equal(P.warn, 90000);
  assert.ok(P.write_guard && P.secret_guard && P.repeat_nudge && P.auto_roll && P.inject);
  assert.ok(P.write_tools.includes("edit") && P.write_tools.includes("patch"));
  assert.ok(P.secret_read_patterns.includes("*/.ssh/*") && P.secret_read_patterns.includes("*/secrets.toml"));
  assert.equal(P.roll, null, "a 100k stop works to the stop");
  assert.equal(P.notify_percent, 5);
});

test("the guard routes read and shell tools on the secret guard, and write/shell on the write guard", () => {
  assert.ok(t.guardRoute(P, "read"), "read routes on the secret guard");
  assert.ok(t.guardRoute(P, "grep"));
  assert.ok(t.guardRoute(P, "glob"));
  assert.ok(t.guardRoute(P, "list"));
  assert.ok(t.guardRoute(P, "bash"), "bash routes on both guards");
  assert.ok(t.guardRoute(P, "shell"));
  assert.ok(t.guardRoute(P, "edit"), "a built-in write routes on the write guard");
  assert.ok(!t.guardRoute(P, "WebFetch"));
  // Secret guard off: reads no longer route, writes still do.
  const noSecret = { ...P, secret_guard: false };
  assert.ok(!t.guardRoute(noSecret, "read"));
  assert.ok(t.guardRoute(noSecret, "edit"));
  assert.ok(t.guardRoute(noSecret, "shell"), "shell still routes on the write guard");
  // Write guard off: writes no longer route, reads still do.
  const noWrite = { ...P, write_guard: false };
  assert.ok(t.guardRoute(noWrite, "read"));
  assert.ok(!t.guardRoute(noWrite, "edit"));
  assert.ok(t.guardRoute(noWrite, "shell"), "shell still routes on the secret guard");
  // Both off: nothing routes.
  assert.ok(!t.guardRoute({ ...P, secret_guard: false, write_guard: false }, "shell"));
});

test("past the stop, loop sessions keep only the handoff set; plain sessions keep nothing", () => {
  for (const kind of ["fleet", "semi"]) {
    for (const v of P.handoff_verbs) assert.ok(t.allowedAtStop(`softfig-mcp_${v}`, kind, P), `${kind} ${v}`);
    assert.ok(t.allowedAtStop("execute", kind, P), "Code Mode's inner calls are gated one by one");
    for (const tool of ["read", "edit", "shell", "softfig-mcp_add_note", "softfig-mcp_growlight_add_follow_up_session_x", "growlight_block"]) {
      assert.ok(!t.allowedAtStop(tool, kind, P), `${kind} ${tool}`);
    }
  }
  for (const tool of ["execute", "softfig-mcp_growlight_add_follow_up_session", "read"]) {
    assert.ok(!t.allowedAtStop(tool, "plain", P), tool);
  }
});

test("signatures ignore key order; a failure streak counts identical calls only", () => {
  assert.equal(t.callSignature("read", { b: 1, a: { d: 2, c: [1, { y: 1, x: 2 }] } }), t.callSignature("read", { a: { c: [1, { x: 2, y: 1 }], d: 2 }, b: 1 }));
  assert.notEqual(t.callSignature("read", { a: 1 }), t.callSignature("read", { a: 2 }));
  const tr = { sig: null, count: 0 };
  assert.equal(t.recordCall(tr, "x", true), 1);
  assert.equal(t.recordCall(tr, "x", true), 2);
  assert.equal(t.recordCall(tr, "x", true), 3);
  assert.equal(t.recordCall(tr, "y", true), 1, "a different call starts a new streak");
  assert.equal(t.recordCall(tr, "y", false), 0, "a success ends it");
  assert.equal(t.recordCall(tr, "y", true), 1);
  assert.match(t.nudgeMessage("edit", 3), /failed 3 times in a row/);
});

test("failures include Code Mode runs whose inner call failed", () => {
  assert.ok(t.isFailure({ status: "error" }));
  assert.ok(t.isFailure({ status: "completed", result: { output: { error: true } } }));
  assert.ok(!t.isFailure({ status: "completed", result: { output: "fine" } }));
});

test("secrets come from credential-named env vars and opencode's auth file", () => {
  const env = {
    DEEPSEEK_API_KEY: "sk-0123456789abcdef",
    GITHUB_TOKEN: "ghp_aaaaaaaaaaaaaaaaaaaa",
    SHORT_TOKEN: "abc",
    HOME: "/home/someone-with-a-long-name",
    SOFTFIG_ROLL_PROMPT: "Begin your growlight iteration now",
  };
  const auth = JSON.stringify({ deepseek: { type: "api", key: "sk-authfile-000000000" }, oc: { type: "oauth", access: "acc-111111111111", refresh: "ref-222222222222" } });
  const s = t.secretValues(env, auth);
  const names = s.map((x) => x.name).sort();
  assert.deepEqual(names, ["DEEPSEEK_API_KEY", "GITHUB_TOKEN", "auth:deepseek", "auth:oc", "auth:oc"]);
  for (let i = 1; i < s.length; i++) assert.ok(s[i - 1].value.length >= s[i].value.length, "longest first");
  assert.deepEqual(t.secretValues(env, "not json").length, 2);
});

test("redaction rewrites every text part and string output, and counts hits", () => {
  const secrets = t.secretValues({ X_API_KEY: "sk-probe-SECRET-1234567890" }, "");
  const result = {
    content: [{ type: "text", text: "a sk-probe-SECRET-1234567890 b sk-probe-SECRET-1234567890" }, { type: "file", uri: "x" }],
    output: { exitCode: 0, output: "sk-probe-SECRET-1234567890\n", nested: { deep: ["sk-probe-SECRET-1234567890"] } },
  };
  assert.equal(t.redactResult(result, secrets), 4);
  assert.equal(result.content[0].text, "a [redacted:X_API_KEY] b [redacted:X_API_KEY]");
  assert.deepEqual(result.content[1], { type: "file", uri: "x" });
  assert.equal(result.output.output, "[redacted:X_API_KEY]\n");
  assert.equal(result.output.nested.deep[0], "[redacted:X_API_KEY]");
  const plain = { content: [{ type: "text", text: "nothing here" }], output: "nothing" };
  assert.equal(t.redactResult(plain, secrets), 0);
  assert.equal(plain.output, "nothing");
  const str = { content: [], output: "x sk-probe-SECRET-1234567890" };
  assert.equal(t.redactResult(str, secrets), 1);
  assert.equal(str.output, "x [redacted:X_API_KEY]");
});

test("a failed call is redacted too, in its error and its result", () => {
  // review 064 D31: redaction used to skip `status === "error"`, which is
  // exactly where a token surfaces (a rejected request echoing its own
  // Authorization header, a shell printing env).
  const secrets = t.secretValues({ X_API_KEY: "sk-probe-SECRET-1234567890" }, "");
  const s = { status: "error", error: "401: bad key sk-probe-SECRET-1234567890" };
  assert.equal(t.redactFailure(s, secrets), 1);
  assert.equal(s.error, "401: bad key [redacted:X_API_KEY]");

  // An Error object: its message is the text the harness shows, and its own
  // enumerable fields are redacted as well.
  const e = Object.assign(new Error("boom sk-probe-SECRET-1234567890"), {
    detail: "sk-probe-SECRET-1234567890",
  });
  const ev = {
    status: "error",
    error: e,
    result: { content: [{ type: "text", text: "sk-probe-SECRET-1234567890" }] },
  };
  assert.equal(t.redactFailure(ev, secrets), 3);
  assert.equal(e.message, "boom [redacted:X_API_KEY]");
  assert.equal(e.detail, "[redacted:X_API_KEY]");
  assert.equal(ev.result.content[0].text, "[redacted:X_API_KEY]");

  // Nothing to redact, and a frozen error keeps its text without throwing.
  assert.equal(t.redactFailure({ status: "error", error: "x" }, []), 0);
  assert.equal(t.redactFailure(undefined, secrets), 0);
  assert.equal(
    t.redactFailure({ error: Object.freeze({ message: "sk-probe-SECRET-1234567890" }) }, secrets),
    0,
  );
});

test("the secret floor is eight characters, and it is best effort", () => {
  // A short token is more likely to appear as an ordinary substring, so the
  // floor keeps false hits down rather than missing an eight-character key
  // (review 064 D31).
  const s = t.secretValues(
    { A_API_KEY: "12345678", B_API_KEY: "1234567", C_API_KEY: "123456789" },
    "",
  );
  assert.deepEqual(
    s.map((x) => x.name).sort(),
    ["A_API_KEY", "C_API_KEY"],
  );
});

test("the handoff note is the last assistant text", () => {
  const messages = [
    { type: "user", content: [{ type: "text", text: "go" }] },
    { type: "assistant", content: [{ type: "reasoning", text: "think" }, { type: "text", text: "HANDOFF: at step 3" }] },
    { type: "assistant", content: [{ type: "tool", name: "read" }] },
    { type: "idle", outcome: "succeeded" },
  ];
  assert.equal(t.lastAssistantText(messages), "HANDOFF: at step 3");
  assert.equal(t.lastAssistantText([]), "");
  assert.equal(t.lastAssistantText(null), "");
});

test("the budget templates come from softfig's policy and fill every placeholder", () => {
  const p = { ...P, stop: 400000, warn: 390000, roll: 200000 };
  const t = P.messages.semi;
  assert.equal(t.progress, "Context {n} / {stop} tokens: {pct}% of your stop used, {left} left.");
  assert.equal(__fill(t.progress, p, 47300), "Context 47300 / 400000 tokens: 11% of your stop used, 352700 left.");
  assert.match(__fill(t.roll, p, 200000), /roll point \(200000 tokens, half your stop\)/);
  assert.match(__fill(P.messages.plain.stop, P, 100500), /^CONTEXT STOP \(100500 \/ 100000 tokens\)/);
  assert.match(P.messages.plain.stop, /softfig then opens a new session/);
  assert.match(P.messages.fleet.stop, /growlightd starts the next session/);
  assert.match(P.messages.plain.roll, /first line is `HANDOFF`/);
});

test("notices come at every 5% step and once per mark, like softfig's own", () => {
  const p = { ...P, stop: 400000, warn: 390000, roll: 200000 };
  const m = { band: null, roll: false, warn: false, stop: false };
  assert.match(t.budgetNotice(p, "semi", 10500, m), /^Context 10500 \/ 400000 tokens: 2% of your stop used/);
  assert.equal(t.budgetNotice(p, "semi", 12000, m), null);
  assert.match(t.budgetNotice(p, "semi", 20000, m), /: 5% of/);
  assert.match(t.budgetNotice(p, "semi", 95000, m), /: 23% of/);
  const roll = t.budgetNotice(p, "semi", 200100, m);
  assert.match(roll, /: 50% of/);
  assert.match(roll, /roll point/);
  assert.equal(t.budgetNotice(p, "semi", 200200, m), null);
  assert.match(t.budgetNotice(p, "semi", 390000, m), /Past the warn mark/);
  const stop = t.budgetNotice(p, "semi", 400001, m);
  assert.match(stop, /CONTEXT STOP/);
  assert.ok(m.stop);
  // Straight past the stop: the stop only. Notices off: nothing.
  const m2 = { band: null, roll: false, warn: false, stop: false };
  const s2 = t.budgetNotice(P, "plain", 150000, m2);
  assert.ok(/CONTEXT STOP/.test(s2) && !/warn mark|roll point/.test(s2));
  assert.equal(t.budgetNotice({ ...P, notify_percent: 0 }, "plain", 50000, { band: null, roll: false, warn: false, stop: false }), null);
  assert.equal(t.notifyBand(P, 47300), 45);
  assert.equal(t.notifyBand({ ...P, stop: null }, 47300), null);
});

test("a voluntary handoff is a reply whose first line starts with the marker", () => {
  assert.ok(t.isHandoffNote("HANDOFF\nthe task...", "HANDOFF"));
  assert.ok(t.isHandoffNote("\n## Handoff: parser fix\n...", "HANDOFF"));
  assert.ok(t.isHandoffNote("**HANDOFF** note", "HANDOFF"));
  assert.ok(!t.isHandoffNote("Here is the answer. HANDOFF later.", "HANDOFF"));
  assert.ok(!t.isHandoffNote("", "HANDOFF"));
});

test("roll plans: semi after a roll verb, plain after a stop or a handoff past the roll point, fleet never", () => {
  const env = { SOFTFIG_ROLL_PROMPT: "Begin your growlight iteration." };
  const s = t.newSessionState("ses_1");
  assert.equal(t.rollPlan("semi", P, s, env, "", "t"), null, "nothing rolled yet");
  s.rolled = true;
  assert.deepEqual(t.rollPlan("semi", P, s, env, "", "t"), { prompt: "Begin your growlight iteration.", title: undefined });
  assert.match(t.rollPlan("semi", P, s, {}, "", "t").prompt, /read your baton/);
  assert.equal(t.rollPlan("fleet", P, s, env, "note", "t"), null);
  assert.equal(t.rollPlan("semi", { ...P, auto_roll: false }, s, env, "", "t"), null);

  const p = t.newSessionState("ses_2");
  p.gauge = 100500;
  assert.equal(t.rollPlan("plain", P, p, env, "note", "t"), null, "no stop, no roll");
  p.marks.stop = true;
  assert.equal(t.rollPlan("plain", P, p, env, "", "t"), null, "no note, no roll");
  const plan = t.rollPlan("plain", P, p, env, "the note", "Fix the parser");
  assert.equal(plan.title, "Fix the parser (continued)");
  assert.match(plan.prompt, /continues session ses_2 \("Fix the parser"\), which handed off at 100500 of its 100000-token stop/);
  assert.match(plan.prompt, /git status/);
  assert.ok(plan.prompt.endsWith("the note"));
  p.rolledTo = "ses_3";
  assert.equal(t.rollPlan("plain", P, p, env, "note", "t"), null, "once per session");

  // Past the roll point, only a reply that is a handoff note rolls.
  const big = { ...P, stop: 400000, roll: 200000 };
  const q = t.newSessionState("ses_4");
  q.gauge = 210000;
  q.marks.roll = true;
  assert.equal(t.rollPlan("plain", big, q, env, "Here is the answer.", "t"), null);
  assert.match(t.rollPlan("plain", big, q, env, "HANDOFF\nnext: tests", "t").prompt, /HANDOFF\nnext: tests$/);
});

test("a handed-off session's title says where the work went", () => {
  assert.equal(t.retitle("Fix the parser", "handed off to ses_3"), "Fix the parser (handed off to ses_3)");
  assert.equal(t.retitle(undefined, "stopped, no handoff note"), "session (stopped, no handoff note)");
});

test("instruction keys match opencode's key pattern", () => {
  const ok = /^[a-z0-9][a-z0-9._-]*$/;
  for (const k of [t.entryKey("context"), t.entryKey("depth", 1), t.entryKey("nudge", 12)]) assert.match(k, ok);
  assert.equal(t.entryKey("depth", 3), "softfig-depth-3");
});

// ---- the guard's fail-closed seam (review 064 D7) ---------------------------

test("an unavailable guard is a refusal, never 'no refusal'", () => {
  // The two real verdicts stay apart: no refusal, and softfig's refusal message.
  assert.equal(t.guardVerdict({ ok: true, out: "{}\n", err: "" }), null);
  assert.deepEqual(t.guardVerdict({ ok: true, out: '{"refuse":"Use `queue_update_entry`"}\n', err: "" }), {
    refuse: "Use `queue_update_entry`",
  });
  // A non-zero exit whose body is a refusal keeps softfig's own message, so the
  // command's "the guard could not run (...)" text reaches the model verbatim.
  const couldNotRun = { refuse: "REFUSED: the softfig guard could not run (bad stdin)" };
  assert.deepEqual(t.guardVerdict({ ok: false, out: JSON.stringify(couldNotRun), err: "boom" }), couldNotRun);

  // Everything else is "the guard could not run": a write must never be allowed
  // because the guard itself broke.
  const cases = [
    [{ ok: true, out: "", err: "" }, "no verdict"], // exit 0, empty output
    [{ ok: true, out: "  \n", err: "" }, "no verdict"],
    [{ ok: true, out: "not json", err: "" }, "the guard printed no verdict"],
    [{ ok: true, out: "[]", err: "" }, "the guard printed no verdict"], // not a verdict object
    [{ ok: false, out: "", err: "ENOENT" }, "ENOENT"], // binary missing
    [{ ok: false, out: "{}", err: "boom" }, "boom"], // a clean body cannot outvote the exit
  ];
  for (const [r, why] of cases) {
    const v = t.guardVerdict(r);
    assert.ok(v && !v.refuse && v.unavailable === why, `${JSON.stringify(r)} → ${JSON.stringify(v)}`);
  }
  assert.equal(t.guardVerdict(undefined).unavailable, "no verdict");

  // The fail-closed message names the trouble and the way out.
  assert.match(t.guardUnavailable("ENOENT"), /^REFUSED: the softfig guard could not run \(ENOENT\), so a call/);
  assert.match(t.guardUnavailable(""), /could not run \(no verdict\)/);
  assert.match(t.guardUnavailable(null), /could not run \(no verdict\)/);

  // Which tools that refusal covers: the policy's write set, lowercased, plus
  // the shells a fail-closed guard must not let through either.
  assert.deepEqual(t.guardTools({ write_tools: ["Edit", "write"] }), ["edit", "write"]);
  assert.deepEqual(t.guardTools(P).sort(), ["apply_patch", "edit", "multiedit", "notebookedit", "patch", "write"]);
  for (const tool of ["bash", "shell"]) assert.ok(t.SHELL_TOOLS.includes(tool), tool);
});

/** Register a plugin's hooks on a fake opencode 2.x context and hand them back. */
async function mount(plugin) {
  const hooks = {};
  const noop = async () => {};
  await plugin.setup({
    location: { directory: "/g" },
    app: { version: "2.4.1" },
    tool: {
      hook: async (name, fn) => {
        hooks[name] = fn;
      },
    },
    session: {
      hook: async (name, fn) => {
        hooks[name] = fn;
      },
      instructions: { entry: { put: noop } },
      create: async () => null,
      update: noop,
      prompt: noop,
      get: async () => ({}),
      context: async () => [],
    },
    event: { subscribe: async () => ({ async *[Symbol.asyncIterator]() {} }) },
  });
  return hooks;
}

test("a guard binary that exits 0 with empty output still refuses a garden write", async () => {
  if (!emptyGuardPath) {
    // The Rust test always passes this; a bare `node --test` may not.
    console.error("SOFTFIG_DEPTH_PLUGIN_EMPTY_GUARD unset: skipping the spawned-guard case");
    return;
  }
  const plugin = await import(pathToFileURL(emptyGuardPath).href);
  const hooks = await mount(plugin.default);
  const before = hooks["execute.before"];
  assert.equal(typeof before, "function", "setup registered execute.before");
  await assert.rejects(
    before({ sessionID: "ses_guard", tool: "edit", input: { path: "/g/x" } }),
    (e) => /^REFUSED: the softfig guard could not run/.test(e.message),
    "a silent guard refuses the write",
  );
  // A read is routed to the guard too (the secret guard, D2), so a silent
  // guard refuses it as well: whatever is routed fails closed.
  await assert.rejects(
    before({ sessionID: "ses_guard", tool: "read", input: { path: "/g/x" } }),
    (e) => /^REFUSED: the softfig guard could not run/.test(e.message),
    "a silent guard refuses a routed read",
  );
  // A tool the guard is never asked about still runs.
  assert.equal(await before({ sessionID: "ses_guard", tool: "todowrite", input: {} }), undefined);
});

// ---- glue, through a mock opencode ctx (review 064 D13/D14/D19) --------------

/** A never-ending event stream the test pushes into. */
function eventSource() {
  const queue = [];
  let wake = null;
  return {
    push(value) {
      queue.push(value);
      if (wake) {
        const w = wake;
        wake = null;
        w();
      }
    },
    async *[Symbol.asyncIterator]() {
      for (;;) {
        if (queue.length === 0) await new Promise((r) => (wake = r));
        while (queue.length) yield queue.shift();
      }
    },
  };
}

/** Let every hook/event microtask and timer settle. */
async function settle() {
  for (let i = 0; i < 5; i++) await new Promise((r) => setImmediate(r));
}

/**
 * The parts of opencode's plugin ctx this plugin uses, recording what the
 * hooks did. `prompt` and `subscribe` can each be replaced to inject a failure.
 */
function mockCtx({ version = "2.4.1", subscribe, prompt } = {}) {
  const hooks = new Map();
  const entries = [];
  const created = [];
  const prompted = [];
  const titles = new Map();
  const events = eventSource();
  const ctx = {
    app: { version },
    location: { directory: "/g" },
    session: {
      hook: async (name, fn) => hooks.set(name, fn),
      instructions: { entry: { put: async (e) => entries.push(e) } },
      get: async ({ sessionID }) => ({ id: sessionID, title: titles.get(sessionID) ?? "Fix the parser" }),
      context: async () => [{ type: "assistant", content: [{ type: "text", text: "HANDOFF: the parser is half done" }] }],
      update: async ({ sessionID, title }) => titles.set(sessionID, title),
      create: async (input) => {
        created.push(input);
        return { id: "ses_next" };
      },
      prompt: async (input) => {
        prompted.push(input);
        if (prompt) return prompt(input, prompted.length);
        return {};
      },
    },
    tool: { hook: async (name, fn) => hooks.set(`tool:${name}`, fn) },
    event: { subscribe: subscribe ?? (async () => events) },
  };
  return { ctx, hooks, entries, created, prompted, titles, events };
}

/** Run `body` with the plugin's softfig side effect replaced. */
async function withCall(call, body) {
  const prev = t.runner.call;
  t.runner.call = call;
  try {
    return await body();
  } finally {
    t.runner.call = prev;
  }
}

/** A stub that answers `depth policy` with `policy` and everything else with `other`. */
function stub(policy = P, other = { ok: true, out: "{}", err: "" }) {
  const calls = [];
  const call = async (args, stdin) => {
    calls.push({ args, stdin });
    if (args[0] === "depth" && args[1] === "policy") {
      return { ok: true, out: JSON.stringify(policy), err: "" };
    }
    return other;
  };
  return { calls, call, policyCalls: () => calls.filter((c) => c.args[1] === "policy").length };
}

const MODEL = { providerID: "local", id: "mtp-64k", modelID: "mtp-64k", name: "MTP 64k", variant: "none" };

test("a failed policy fetch is never cached: the next context hook installs the model's stop", async () => {
  const m = mockCtx();
  const small = { ...P, stop: 49536, warn: 44582, roll: null };
  let policyCalls = 0;
  const call = async (args, stdin) => {
    if (args[0] === "depth" && args[1] === "policy") {
      policyCalls += 1;
      // The first fetch times out / finds no binary; the second answers.
      if (policyCalls === 1) return { ok: false, out: "", err: "spawn softfig ENOENT" };
      return { ok: true, out: JSON.stringify(small), err: "" };
    }
    return { ok: true, out: "", err: "" };
  };
  await withCall(call, async () => {
    await mod.default.setup(m.ctx);
    const context = m.hooks.get("context");
    await context({ sessionID: "ses_1", model: MODEL });
    assert.equal(policyCalls, 1);
    assert.deepEqual(m.entries, [], "one failure writes nothing and caches nothing");
    await context({ sessionID: "ses_1", model: MODEL });
    assert.equal(policyCalls, 2, "the second hook asks again");
    // The 49 536 stop is now in force: a step at 50 000 marks it, and a read is refused.
    m.events.push({ type: "session.step.ended", data: { sessionID: "ses_1", tokens: { input: 50000 } } });
    await settle();
    assert.match(m.entries.at(-1).value, /CONTEXT STOP \(50000 \/ 49536 tokens\)/);
    await assert.rejects(
      () => m.hooks.get("tool:execute.before")({ sessionID: "ses_1", tool: "read", input: { path: "a.md" } }),
      /CONTEXT STOP/,
    );
  });
});

test("two failed policy fetches write one softfig-guard notice and the retries go on", async () => {
  const m = mockCtx();
  let calls = 0;
  const call = async (args) => {
    if (args[0] === "depth" && args[1] === "policy") {
      calls += 1;
      return { ok: false, out: "", err: "spawn softfig ENOENT" };
    }
    return { ok: true, out: "", err: "" };
  };
  await withCall(call, async () => {
    await mod.default.setup(m.ctx);
    const context = m.hooks.get("context");
    await context({ sessionID: "ses_1", model: MODEL });
    await context({ sessionID: "ses_1", model: MODEL });
    const guards = m.entries.filter((e) => e.key === "softfig-guard");
    assert.equal(guards.length, 1, "one notice, on the second failure");
    assert.equal(guards[0].sessionID, "ses_1");
    assert.match(guards[0].value, /could not read its depth policy for local\/mtp-64k/);
    assert.match(guards[0].value, /ENOENT/);
    assert.match(guards[0].value, /100000-token stop/);
    await context({ sessionID: "ses_1", model: MODEL });
    assert.equal(calls, 3, "a failed fetch keeps being retried");
    assert.equal(m.entries.filter((e) => e.key === "softfig-guard").length, 1, "the notice is not repeated");
  });
});

test("a failed roll marks the old session, leaves rolledTo clear and retries", async () => {
  const m = mockCtx({
    prompt: async (_input, n) => {
      if (n === 1) throw new Error("prompt exploded");
      return {};
    },
  });
  const model = { providerID: "deepseek", id: "deepseek-flash", modelID: "deepseek-flash", name: "flash", variant: "high" };
  await withCall(stub().call, async () => {
    await mod.default.setup(m.ctx);
    await m.hooks.get("context")({ sessionID: "ses_1", model, agent: "build" });
    m.events.push({ type: "session.step.ended", data: { sessionID: "ses_1", tokens: { input: 100500 } } });
    await settle();
    m.events.push({ type: "session.execution.succeeded", data: { sessionID: "ses_1" } });
    await settle();
    assert.equal(m.titles.get("ses_1"), "Fix the parser (roll failed: prompt exploded)");
    assert.equal(m.created.length, 1);
    assert.deepEqual(
      m.created[0].model,
      { id: "deepseek-flash", providerID: "deepseek", variant: "high" },
      "the model ref is normalised to what session.create takes",
    );
    assert.equal(m.created[0].agent, "build");
    assert.equal(m.prompted.length, 1);
    // rolledTo was never set, so the next success event rolls again.
    m.events.push({ type: "session.execution.succeeded", data: { sessionID: "ses_1" } });
    await settle();
    assert.equal(m.prompted.length, 2, "the roll is retried");
    assert.equal(m.titles.get("ses_1"), "Fix the parser (handed off to ses_next)");
    assert.equal(m.created.length, 2);
  });
});

test("an unsupported harness version gets one notice, a probed one gets none", async () => {
  assert.deepEqual(t.versionTriple("opencode v2.4.1"), [2, 4, 1]);
  assert.deepEqual(t.versionTriple("2.3.0-beta.2"), [2, 3, 0]);
  assert.equal(t.versionTriple("unknown"), null);
  assert.equal(t.versionSupported("2.3.0"), true);
  assert.equal(t.versionSupported("v2.4.1-beta.2"), true);
  assert.equal(t.versionSupported("2.4.9"), true);
  assert.equal(t.versionSupported("2.2.9"), false);
  assert.equal(t.versionSupported("2.5.0"), true);
  assert.equal(t.versionSupported("2.6.0"), true);
  assert.equal(t.versionSupported("2.6.7"), true);
  assert.equal(t.versionSupported("2.7.0"), false);
  assert.equal(t.versionSupported("garbage"), null);

  const old = mockCtx({ version: "2.2.0" });
  await withCall(stub().call, async () => {
    await mod.default.setup(old.ctx);
    const context = old.hooks.get("context");
    await context({ sessionID: "ses_1", model: MODEL });
    await context({ sessionID: "ses_1", model: MODEL });
    const notices = old.entries.filter((e) => e.key === "softfig-harness");
    assert.equal(notices.length, 1, "one notice per session");
    assert.match(notices[0].value, /2\.2\.0/);
    assert.match(notices[0].value, /2\.3\.0/);
    assert.match(notices[0].value, /2\.7\.0/);
    assert.match(notices[0].value, /write and secret guards still run/);
  });

  const good = mockCtx({ version: "2.4.1" });
  await withCall(stub().call, async () => {
    await mod.default.setup(good.ctx);
    await good.hooks.get("context")({ sessionID: "ses_1", model: MODEL });
    assert.equal(good.entries.filter((e) => e.key === "softfig-harness").length, 0);
  });
});

test("the binary is resolved at call time, so a gone render path falls back to PATH", async () => {
  assert.equal(t.SOFTFIG_BIN, "/nonexistent/softfig", "the node test renders against a path that is not there");
  assert.equal(t.softfigBin(), "softfig", "a vanished path falls back to `softfig` on PATH");
  assert.equal(t.resolveBin("/bin/sh", () => true), "/bin/sh");
  assert.equal(t.resolveBin("/nix/store/gone/softfig", () => false), "softfig");
  assert.equal(t.resolveBin("", () => true), "softfig");
  assert.equal(t.resolveBin(undefined, () => true), "softfig");

  // A real call, against a fake `softfig` on PATH: this is what a Nix GC'd
  // render path must still reach. Nothing else on PATH can answer 49 536.
  const dir = mkdtempSync(join(tmpdir(), "softfig-depth-path-"));
  const old = process.env.PATH;
  try {
    const fake = join(dir, "softfig");
    writeFileSync(fake, '#!/bin/sh\nprintf \'%s\' \'{"stop":49536,"enabled":true}\'\n');
    chmodSync(fake, 0o755);
    process.env.PATH = `${dir}:${old ?? ""}`;
    const r = await t.runSoftfig(["depth", "policy"], "");
    assert.ok(r.ok, r.err);
    assert.equal(JSON.parse(r.out).stop, 49536);
  } finally {
    process.env.PATH = old;
    rmSync(dir, { recursive: true, force: true });
  }
});

test("a failed event subscription keeps the guards alive and notices the dead gauge", async () => {
  const m = mockCtx({
    subscribe: async () => {
      throw new Error("event bus gone");
    },
  });
  const s = stub(P, { ok: true, out: JSON.stringify({ refuse: "REFUSED: use the softfig-mcp verbs" }), err: "" });
  await withCall(s.call, async () => {
    await mod.default.setup(m.ctx); // resolves rather than rejecting
    const context = m.hooks.get("context");
    await context({ sessionID: "ses_1", model: MODEL });
    await context({ sessionID: "ses_1", model: MODEL });
    const notices = m.entries.filter((e) => e.key === "softfig-gauge");
    assert.equal(notices.length, 1);
    assert.match(notices[0].value, /event bus gone/);
    assert.match(notices[0].value, /write guard, the secret guard and depth injection still run/);
    // The write guard registered before the failed subscribe is still live.
    await assert.rejects(
      () => m.hooks.get("tool:execute.before")({ sessionID: "ses_1", tool: "edit", input: { path: "/g/a.md" } }),
      /REFUSED: use the softfig-mcp verbs/,
    );
    assert.equal(s.policyCalls(), 1, "the policy fetch still works");
  });
});
