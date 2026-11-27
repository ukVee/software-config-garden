// Unit tests for the opencode plugin's pure logic (`softfig-depth.ts`).
//
// Run by the softfig-ipc test `the_plugin_logic_passes_its_node_tests`, which
// renders the template exactly as `softfig agents scaffold` does (garden root
// `/g`, the compiled-default policy) and points SOFTFIG_DEPTH_PLUGIN at it:
//
//   SOFTFIG_DEPTH_PLUGIN=/tmp/x/softfig-depth.mjs node --test softfig-depth.test.mjs

import assert from "node:assert/strict";
import { test } from "node:test";
import { pathToFileURL } from "node:url";

const path = process.env.SOFTFIG_DEPTH_PLUGIN;
if (!path) throw new Error("set SOFTFIG_DEPTH_PLUGIN to a rendered plugin file");
const mod = await import(pathToFileURL(path).href);
const t = mod.__test;
const P = t.DEFAULT_POLICY;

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

test("the stop message is the hand-off instruction for each kind", () => {
  const loop = t.stopMessage(100123, P, "semi");
  assert.match(loop, /^CONTEXT STOP \(100123 \/ 100000 tokens\)\. Stop in place/);
  assert.match(loop, /`growlight_add_follow_up_session` with reason `context_limit`/);
  assert.match(loop, /softfig starts the next session/);
  assert.match(t.stopMessage(1, P, "fleet"), /growlightd starts the next session/);
  assert.match(t.stopMessage(1, { ...P, auto_roll: false }, "semi"), /the human starts the next session/);
  const plain = t.stopMessage(1, P, "plain");
  assert.match(plain, /Every tool is refused/);
  assert.match(plain, /Write your handoff as your reply/);
  assert.doesNotMatch(plain, /growlight_add_follow_up_session/);
  assert.match(plain, /softfig then opens a new session/);
  assert.match(t.stopMessage(1, { ...P, auto_roll: false }, "plain"), /The human then starts a new session/);
  assert.match(t.warnMessage(90001, P, "fleet"), /past the warn mark \(90000\)/);
  assert.match(t.warnMessage(90001, P, "plain"), /write a handoff note/);
  assert.equal(t.contextLine(12345, 100000), "Context 12345 / 100000");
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

test("roll plans: semi after a roll verb, plain after a stop with a note, fleet never", () => {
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
  p.stopped = true;
  assert.equal(t.rollPlan("plain", P, p, env, "", "t"), null, "no note, no roll");
  const plan = t.rollPlan("plain", P, p, env, "HANDOFF: at step 3", "Fix the parser");
  assert.equal(plan.title, "Fix the parser (continued)");
  assert.match(plan.prompt, /continues session ses_2 \("Fix the parser"\), which reached its context stop \(100500 \/ 100000 tokens\)/);
  assert.match(plan.prompt, /git status/);
  assert.ok(plan.prompt.endsWith("HANDOFF: at step 3"));
  p.rolledTo = "ses_3";
  assert.equal(t.rollPlan("plain", P, p, env, "note", "t"), null, "once per session");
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
