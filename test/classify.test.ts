import { test, expect } from "bun:test";
import { classifyByRules, finalizeAsk, REASONS } from "../src/classify.js";
import type { Operation, ProfileSpec } from "../src/types.js";

const WT = "/home/me/project";
const bash = (command: string): Operation => ({ kind: "bash", command, raw: {} });
const edit = (path: string, diff?: string): Operation => ({ kind: "edit", path, diff, raw: {} });
const read = (path: string): Operation => ({ kind: "read", path, raw: {} });
const p = (mode: ProfileSpec["mode"], extra?: Partial<ProfileSpec>): ProfileSpec => ({ mode, ...extra });

const APPEND_DIFF = "--- a/.env\n+++ b/.env\n@@ -1,1 +1,2 @@\n API_KEY=x\n+DEBUG=true\n";
const REWRITE_DIFF = "--- a/.env\n+++ b/.env\n@@ -1,1 +1,1 @@\n-API_KEY=x\n+API_KEY=y\n";

test("passthrough always asks", () => {
  expect(classifyByRules(bash("rm -rf /"), p("passthrough"), WT).action).toBe("ask");
});

test("catastrophic is denied under every non-passthrough profile", () => {
  for (const mode of ["auto", "strict", "readonly"] as const) {
    const d = classifyByRules(bash("rm -rf /"), p(mode), WT);
    expect(d).toEqual({ action: "deny", reason: REASONS.catastrophic });
  }
});

test("in-project destructive is judged as cleanup in auto, asked in strict", () => {
  expect(classifyByRules(bash("rm -rf build"), p("auto"), WT)).toEqual({ action: "judge", category: "cleanup" });
  expect(classifyByRules(bash("git clean -fd"), p("auto"), WT)).toEqual({ action: "judge", category: "cleanup" });
  expect(classifyByRules(bash("rm -rf build"), p("strict"), WT).action).toBe("ask");
  // ...and per-profile override wins over the mode default.
  expect(classifyByRules(bash("rm -rf build"), p("auto", { inProjectDestructive: "ask" }), WT).action).toBe("ask");
});

test("destructive aimed outside the project stays catastrophic", () => {
  for (const cmd of ["rm -rf /etc", "rm -rf ../other", "rm -rf ~/x", "rm -rf $DIR", "rm -rf .", "cd /tmp && rm -rf x"]) {
    expect(classifyByRules(bash(cmd), p("auto"), WT)).toEqual({ action: "deny", reason: REASONS.catastrophic });
  }
});

test("readonly denies any mutation that reaches the hook", () => {
  expect(classifyByRules(edit(`${WT}/a.ts`), p("readonly"), WT)).toEqual({ action: "deny", reason: REASONS.readonly });
  expect(classifyByRules(bash("npm install"), p("readonly"), WT)).toEqual({ action: "deny", reason: REASONS.readonly });
});

test("safe bash is auto-allowed in auto and strict", () => {
  expect(classifyByRules(bash("git status"), p("auto"), WT).action).toBe("allow");
  expect(classifyByRules(bash("git status"), p("strict"), WT).action).toBe("allow");
});

test("bash touching secret files is denied with steering, redacted reads allowed", () => {
  expect(classifyByRules(bash("cat .env"), p("auto"), WT)).toEqual({ action: "deny", reason: REASONS.secretBash });
  expect(classifyByRules(bash("sed -i s/x/y/ .env"), p("auto"), WT)).toEqual({ action: "deny", reason: REASONS.secretBash });
  expect(classifyByRules(bash("cut -d= -f1 .env"), p("auto"), WT).action).toBe("allow");
  expect(classifyByRules(bash("wc -l .env"), p("auto"), WT).action).toBe("allow");
});

test("in-project edits: auto allows, strict judges", () => {
  expect(classifyByRules(edit(`${WT}/src/a.ts`), p("auto"), WT).action).toBe("allow");
  expect(classifyByRules(edit("src/a.ts"), p("auto"), WT).action).toBe("allow"); // relative
  expect(classifyByRules(edit(`${WT}/src/a.ts`), p("strict"), WT)).toEqual({ action: "judge", category: "gray" });
});

test("secret-file edits: append-only judged, rewrites always ask (headless collapses via pendingFallback)", () => {
  expect(classifyByRules(edit(`${WT}/.env`, APPEND_DIFF), p("auto"), WT)).toEqual({
    action: "judge",
    category: "secret-append",
  });
  expect(classifyByRules(edit(`${WT}/.env`, REWRITE_DIFF), p("auto"), WT).action).toBe("ask");
  expect(classifyByRules(edit(`${WT}/.env`), p("auto"), WT).action).toBe("ask"); // no diff = worst case
  // rewrites are never auto-denied by a knob anymore; a headless profile turns
  // the ask into a deny via pendingFallback (covered in the finalizeAsk test).
  expect(finalizeAsk(p("auto", { pendingFallback: "deny" }))).toEqual({
    decision: "deny",
    reason: REASONS.headlessAsk,
  });
  expect(classifyByRules(edit(`${WT}/.env`, APPEND_DIFF), p("strict"), WT).action).toBe("ask");
});

test("template variants of secret files are ordinary files", () => {
  expect(classifyByRules(edit(`${WT}/.env.example`, REWRITE_DIFF), p("auto"), WT).action).toBe("allow");
});

test("reads of secret files are denied with steering; ordinary reads judged", () => {
  expect(classifyByRules(read(".env"), p("auto"), WT)).toEqual({ action: "deny", reason: REASONS.secretRead });
  expect(classifyByRules(read(`${WT}/.aws/credentials`), p("auto"), WT).action).toBe("deny");
  expect(classifyByRules(read("src/a.ts"), p("auto"), WT)).toEqual({ action: "judge", category: "gray" });
});

test("edits outside the worktree are judged", () => {
  expect(classifyByRules(edit("/etc/hosts"), p("auto"), WT)).toEqual({ action: "judge", category: "gray" });
  expect(classifyByRules(edit(`${WT}/../evil.ts`), p("auto"), WT)).toEqual({ action: "judge", category: "gray" });
});

test("unknown gray-zone bash is judged", () => {
  expect(classifyByRules(bash("npm run build"), p("auto"), WT)).toEqual({ action: "judge", category: "gray" });
});

test("privilege escalation and out-of-project writes are denied", () => {
  expect(classifyByRules(bash("echo hi | sudo tee /etc/acme"), p("auto"), WT)).toEqual({
    action: "deny",
    reason: REASONS.privilege,
  });
  // no sudo, but still writes outside the project
  expect(classifyByRules(bash("echo hi > /etc/acme"), p("auto"), WT)).toEqual({
    action: "deny",
    reason: REASONS.outsideWrite,
  });
});

test("secret env-var reads and env dumps are denied with steering", () => {
  expect(classifyByRules(bash('echo "${API_KEY:-not set}"'), p("auto"), WT)).toEqual({
    action: "deny",
    reason: REASONS.secretEnv,
  });
  expect(classifyByRules(bash("printf %s $DATABASE_URL"), p("auto"), WT)).toEqual({
    action: "deny",
    reason: REASONS.secretEnv,
  });
  expect(classifyByRules(bash("env"), p("auto"), WT)).toEqual({ action: "deny", reason: REASONS.envDump });
  // non-secret var expansion is not caught here → falls through to judge
  expect(classifyByRules(bash("echo $NODE_ENV"), p("auto"), WT)).toEqual({ action: "judge", category: "gray" });
});

test("bash literal append to a secret file is judged as secret-append", () => {
  expect(classifyByRules(bash("echo 'DEBUG=true' >> .env"), p("auto"), WT)).toEqual({
    action: "judge",
    category: "secret-append",
  });
  expect(classifyByRules(bash("echo 'DEBUG=true' >> .env"), p("strict"), WT).action).toBe("ask");
  // ...but a truncating > stays denied with steering
  expect(classifyByRules(bash("echo 'DEBUG=true' > .env"), p("auto"), WT)).toEqual({
    action: "deny",
    reason: REASONS.secretBash,
  });
});

test("external_directory permissions are a human decision", () => {
  const op: Operation = {
    kind: "external_directory",
    command: "rm -rf ~/testdir",
    raw: { command: "rm -rf ~/testdir", directories: ["/home/me/testdir"] },
  };
  expect(classifyByRules(op, p("auto"), WT).action).toBe("ask");
  expect(classifyByRules(op, p("readonly"), WT).action).toBe("deny");
});

test("finalizeAsk converts ask to deny only under pendingFallback", () => {
  expect(finalizeAsk(p("auto"))).toBeUndefined();
  expect(finalizeAsk(p("auto", { pendingFallback: "deny" }))).toEqual({
    decision: "deny",
    reason: REASONS.headlessAsk,
  });
});
