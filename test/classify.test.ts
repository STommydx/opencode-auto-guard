import { test, expect } from "bun:test";
import { classifyByRules, denyReason } from "../src/classify.js";
import type { Operation, ProfileSpec } from "../src/types.js";

const WT = "/home/me/project";
const bash = (command: string): Operation => ({ kind: "bash", command, raw: {} });
const edit = (path: string): Operation => ({ kind: "edit", path, raw: {} });
const p = (mode: ProfileSpec["mode"]): ProfileSpec => ({ mode });

test("passthrough always asks", () => {
  expect(classifyByRules(bash("rm -rf /"), p("passthrough"), WT)).toBe("ask");
});

test("destructive is denied under every non-passthrough profile", () => {
  for (const mode of ["auto", "strict", "readonly"] as const)
    expect(classifyByRules(bash("rm -rf /"), p(mode), WT)).toBe("deny");
});

test("readonly denies any mutation that reaches the hook", () => {
  expect(classifyByRules(edit(`${WT}/a.ts`), p("readonly"), WT)).toBe("deny");
  expect(classifyByRules(bash("npm install"), p("readonly"), WT)).toBe("deny");
});

test("safe bash is auto-allowed in auto and strict", () => {
  expect(classifyByRules(bash("git status"), p("auto"), WT)).toBe("allow");
  expect(classifyByRules(bash("git status"), p("strict"), WT)).toBe("allow");
});

test("in-project edits: auto allows, strict judges", () => {
  expect(classifyByRules(edit(`${WT}/src/a.ts`), p("auto"), WT)).toBe("allow");
  expect(classifyByRules(edit("src/a.ts"), p("auto"), WT)).toBe("allow"); // relative
  expect(classifyByRules(edit(`${WT}/src/a.ts`), p("strict"), WT)).toBe("judge");
});

test("edits outside the worktree or to sensitive files are judged", () => {
  expect(classifyByRules(edit("/etc/hosts"), p("auto"), WT)).toBe("judge");
  expect(classifyByRules(edit(`${WT}/.env`), p("auto"), WT)).toBe("judge");
  expect(classifyByRules(edit(`${WT}/../evil.ts`), p("auto"), WT)).toBe("judge");
});

test("unknown gray-zone bash is judged", () => {
  expect(classifyByRules(bash("npm run build"), p("auto"), WT)).toBe("judge");
});

test("denyReason distinguishes destructive from readonly-profile denials", () => {
  expect(denyReason(bash("rm -rf /"), p("auto"))).toMatch(/destructive/);
  expect(denyReason(edit(`${WT}/a.ts`), p("readonly"))).toMatch(/read-only/);
  expect(denyReason(bash("npm install"), p("readonly"))).toMatch(/read-only/);
});
