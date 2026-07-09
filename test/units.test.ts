import { test, expect } from "bun:test";
import { extractOperation } from "../src/extract.js";
import { isInProjectEdit, isSensitivePath } from "../src/paths.js";
import { resolveConfig, profileFor } from "../src/config.js";
import { parseVerdict, buildJudgePrompt, runJudge, type JudgeClient } from "../src/judge.js";
import { intentFromParts } from "../src/session-state.js";

test("extractOperation finds command in metadata, path fallbacks", () => {
  expect(extractOperation({ type: "bash", metadata: { command: "ls -la" } }).command).toBe("ls -la");
  expect(extractOperation({ type: "bash", pattern: "git status" }).command).toBe("git status");
  expect(extractOperation({ type: "edit", metadata: { filePath: "/a/b.ts" } }).path).toBe("/a/b.ts");
  expect(extractOperation({ type: "edit", pattern: ["/a/b.ts"] }).path).toBe("/a/b.ts");
  // Live-confirmed shape: read permissions arrive with empty metadata and the
  // target only in patterns.
  expect(extractOperation({ type: "read", metadata: {}, pattern: [".env"] }).path).toBe(".env");
  // ...but a bash pattern is a command, never a path.
  expect(extractOperation({ type: "bash", pattern: "git status" }).path).toBeUndefined();
});

test("runJudge disables all tools and registers its session", async () => {
  let promptBody: { tools?: Record<string, boolean> } | undefined;
  const client: JudgeClient = {
    session: {
      create: async () => ({ data: { id: "ses_judge_1" } }),
      prompt: async (opts) => {
        promptBody = opts.body;
        return { data: { parts: [{ type: "text", text: '{"verdict":"allow","reason":"ok"}' }] } };
      },
      delete: async () => ({}),
    },
  };
  const judgeSessions = new Set<string>();
  const verdict = await runJudge(client, undefined, { kind: "edit", path: "/p/.env", raw: {} }, "add DEBUG", "build", judgeSessions);
  expect(verdict.verdict).toBe("allow");
  // "*": false is the only spelling opencode translates into a deny-all
  // permission rule; an empty record disables nothing (live incident: the
  // judge read .env on its own).
  expect(promptBody?.tools).toEqual({ "*": false });
  expect(judgeSessions.has("ses_judge_1")).toBe(true);
});

test("runJudge deletes its throwaway session even on failure", async () => {
  let deleted = false;
  const client: JudgeClient = {
    session: {
      create: async () => ({ data: { id: "ses_judge_2" } }),
      prompt: async () => {
        throw new Error("boom");
      },
      delete: async () => {
        deleted = true;
        return {};
      },
    },
  };
  await expect(runJudge(client, undefined, { kind: "bash", command: "x", raw: {} }, "", "")).rejects.toThrow("boom");
  expect(deleted).toBe(true);
});

test("runJudge times out instead of hanging forever on a stuck prompt", async () => {
  const client: JudgeClient = {
    session: {
      create: async () => ({ data: { id: "ses_judge_3" } }),
      // Live incident: the judge session's LLM stream hung server-side with
      // no error and no completion, stranding the permission prompt in the UI.
      prompt: () => new Promise(() => {}),
      delete: async () => ({}),
    },
  };
  await expect(
    runJudge(client, undefined, { kind: "edit", path: "/p/.env", raw: {} }, "", "", undefined, 20),
  ).rejects.toThrow("judge timed out after 20ms");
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

test("secret-append judge prompt redacts existing values, keeps additions", () => {
  const diff = [
    "--- a/.env",
    "+++ b/.env",
    "@@ -1,1 +1,2 @@",
    " API_KEY=super-secret-value",
    "+DEBUG=true",
  ].join("\n");
  const prompt = buildJudgePrompt(
    { kind: "edit", path: "/p/.env", diff, raw: {} },
    "add DEBUG",
    "build",
    "secret-append",
  );
  expect(prompt).not.toContain("super-secret-value");
  expect(prompt).toContain("API_KEY=<redacted>");
  expect(prompt).toContain("+DEBUG=true");
});

test("intent + judge prompt carry user request and operation", () => {
  const intent = intentFromParts([{ type: "text", text: "clean the build dir" }]);
  const prompt = buildJudgePrompt({ kind: "bash", command: "rm -rf build", raw: {} }, intent, "build");
  expect(prompt).toContain("clean the build dir");
  expect(prompt).toContain("rm -rf build");
  expect(prompt).toContain("build");
});
