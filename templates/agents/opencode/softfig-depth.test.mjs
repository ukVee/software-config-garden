// Unit tests for the opencode plugin's pure logic (`softfig-depth.ts`).
//
// Run by the softfig-ipc test `the_plugin_logic_passes_its_node_tests`, which
// renders the template exactly as `softfig agents scaffold` does (garden root
// `/g`, the compiled-default policy) and points SOFTFIG_DEPTH_PLUGIN at it:
//
//   SOFTFIG_DEPTH_PLUGIN=/tmp/x/softfig-depth.mjs node --test softfig-depth.test.mjs
//
// That test also renders a second copy whose `softfig` binary exits 0 and prints
// nothing, and passes it as SOFTFIG_DEPTH_PLUGIN_EMPTY_GUARD: the one case of
// review 064 D7 that needs a real child process (a guard that ran and said
// nothing must still refuse a garden write).

import assert from "node:assert/strict";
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
  assert.equal(P.roll, null, "a 100k stop works to the stop");
  assert.equal(P.notify_percent, 5);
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

// ---- the write guard's fail-closed seam (review 064 D7) ---------------------

test("an unavailable guard is a refusal, never 'no refusal'", () => {
  // The two real verdicts stay apart: no refusal, and softfig's refusal message.
  assert.equal(t.guardVerdict({ ok: true, out: "{}\n", err: "" }), null);
  assert.deepEqual(t.guardVerdict({ ok: true, out: '{"refuse":"Use `queue_update_entry`"}\n', err: "" }), {
    refuse: "Use `queue_update_entry`",
  });
  // A non-zero exit whose body is a refusal keeps softfig's own message, so the
  // command's "the guard could not run (...)" text reaches the model verbatim.
  const couldNotRun = { refuse: "REFUSED: the softfig write guard could not run (bad stdin)" };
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
  assert.match(t.guardUnavailable("ENOENT"), /^REFUSED: the softfig write guard could not run \(ENOENT\), so a write/);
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
    (e) => /^REFUSED: the softfig write guard could not run/.test(e.message),
    "a silent guard refuses the write",
  );
  // A read is not the write guard's business, so it still runs.
  assert.equal(await before({ sessionID: "ses_guard", tool: "read", input: { path: "/g/x" } }), undefined);
});
