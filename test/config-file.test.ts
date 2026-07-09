import { test, expect } from "bun:test";
import { mkdtemp, mkdir, writeFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { loadRawConfig, globalConfigPath, projectConfigPath } from "../src/config-file.js";

test("path helpers respect XDG_CONFIG_HOME", () => {
  expect(globalConfigPath({ XDG_CONFIG_HOME: "/x/cfg" })).toBe("/x/cfg/opencode/auto-guard.json");
  expect(projectConfigPath("/repo")).toBe("/repo/.opencode/auto-guard.json");
});

test("loadRawConfig returns undefined when no files exist", async () => {
  // loadRawConfig always also checks the *real* global config path, so this
  // must redirect XDG_CONFIG_HOME too — otherwise it picks up whatever the
  // machine actually has at ~/.config/opencode/auto-guard.json.
  const dir = await mkdtemp(join(tmpdir(), "ag-test-"));
  const prevXdg = process.env.XDG_CONFIG_HOME;
  process.env.XDG_CONFIG_HOME = join(dir, "xdg");
  try {
    expect(await loadRawConfig(join(dir, "repo"))).toBeUndefined();
  } finally {
    if (prevXdg === undefined) delete process.env.XDG_CONFIG_HOME;
    else process.env.XDG_CONFIG_HOME = prevXdg;
    await rm(dir, { recursive: true, force: true });
  }
});

test("project config overrides global config key by key", async () => {
  const dir = await mkdtemp(join(tmpdir(), "ag-test-"));
  const xdg = join(dir, "xdg");
  const worktree = join(dir, "repo");
  await mkdir(join(xdg, "opencode"), { recursive: true });
  await mkdir(join(worktree, ".opencode"), { recursive: true });
  await writeFile(
    join(xdg, "opencode", "auto-guard.json"),
    JSON.stringify({ enabled: true, debug: false }),
  );
  await writeFile(
    join(worktree, ".opencode", "auto-guard.json"),
    JSON.stringify({ debug: true }),
  );
  const prevXdg = process.env.XDG_CONFIG_HOME;
  process.env.XDG_CONFIG_HOME = xdg;
  try {
    const raw = (await loadRawConfig(worktree)) as Record<string, unknown>;
    expect(raw.enabled).toBe(true); // from global
    expect(raw.debug).toBe(true); // project overrides global
  } finally {
    if (prevXdg === undefined) delete process.env.XDG_CONFIG_HOME;
    else process.env.XDG_CONFIG_HOME = prevXdg;
    await rm(dir, { recursive: true, force: true });
  }
});
