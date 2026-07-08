import { test, expect } from "bun:test";
import { extractOperation } from "../src/extract.js";
import { isInProjectEdit, isSensitivePath } from "../src/paths.js";
import { resolveConfig, profileFor } from "../src/config.js";
import { parseVerdict, buildJudgePrompt } from "../src/judge.js";
import { intentFromParts } from "../src/session-state.js";

test("extractOperation finds command in metadata, path fallbacks", () => {
  expect(extractOperation({ type: "bash", metadata: { command: "ls -la" } }).command).toBe("ls -la");
  expect(extractOperation({ type: "bash", pattern: "git status" }).command).toBe("git status");
  expect(extractOperation({ type: "edit", metadata: { filePath: "/a/b.ts" } }).path).toBe("/a/b.ts");
  expect(extractOperation({ type: "edit", pattern: ["/a/b.ts"] }).path).toBe("/a/b.ts");
});

test("path safety", () => {
  expect(isInProjectEdit("/p/src/a.ts", "/p")).toBe(true);
  expect(isInProjectEdit("src/a.ts", "/p")).toBe(true);
  expect(isInProjectEdit("/etc/hosts", "/p")).toBe(false);
  expect(isInProjectEdit("/p/../x", "/p")).toBe(false);
  expect(isSensitivePath("/p/.env")).toBe(true);
  expect(isSensitivePath("/p/.git/config")).toBe(true);
  expect(isSensitivePath("/p/src/a.ts")).toBe(false);
});

test("config defaults to disabled and merges profiles", () => {
  const c = resolveConfig(undefined, {});
  expect(c.enabled).toBe(false);
  expect(c.judgeModel).toBe("inherit");
  expect(profileFor(c, "plan").mode).toBe("readonly");
  expect(profileFor(c, "unknown-agent").mode).toBe("auto");

  const merged = resolveConfig({ enabled: true, profiles: { plan: { mode: "auto" } } }, {});
  expect(merged.enabled).toBe(true);
  expect(profileFor(merged, "plan").mode).toBe("auto"); // overridden
  expect(profileFor(merged, "explore").mode).toBe("readonly"); // default kept
});

test("env override wins over config", () => {
  expect(resolveConfig({ enabled: true }, { AUTO_GUARD: "off" }).enabled).toBe(false);
  expect(resolveConfig({ enabled: false }, { AUTO_GUARD: "on" }).enabled).toBe(true);
});

test("verdict parsing defaults to deny on anything unclear", () => {
  expect(parseVerdict('{"verdict":"allow","reason":"ok"}').verdict).toBe("allow");
  expect(parseVerdict('sure -> {"verdict":"deny","reason":"nope"}').verdict).toBe("deny");
  expect(parseVerdict("no json here").verdict).toBe("deny");
  expect(parseVerdict("{broken").verdict).toBe("deny");
  expect(parseVerdict('{"verdict":"maybe"}').verdict).toBe("deny");
});

test("intent + judge prompt carry user request and operation", () => {
  const intent = intentFromParts([{ type: "text", text: "clean the build dir" }]);
  const prompt = buildJudgePrompt({ kind: "bash", command: "rm -rf build", raw: {} }, intent, "build");
  expect(prompt).toContain("clean the build dir");
  expect(prompt).toContain("rm -rf build");
  expect(prompt).toContain("build");
});
