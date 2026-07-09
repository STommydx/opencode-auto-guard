import { readFile } from "node:fs/promises";
import { homedir } from "node:os";
import { join } from "node:path";

/**
 * opencode.json(c) is validated against a strict schema (no unrecognized
 * top-level keys), so plugin settings can't live there. Instead this plugin
 * reads its own JSON file(s):
 *
 *  - global:  $XDG_CONFIG_HOME/opencode/auto-guard.json (or ~/.config/opencode/auto-guard.json)
 *  - project: <worktree>/.opencode/auto-guard.json  (overrides global, key by key)
 */

export function globalConfigPath(env: Record<string, string | undefined> = process.env): string {
  const configHome = env.XDG_CONFIG_HOME || join(homedir(), ".config");
  return join(configHome, "opencode", "auto-guard.json");
}

export function projectConfigPath(worktree: string): string {
  return join(worktree, ".opencode", "auto-guard.json");
}

async function readJsonIfExists(path: string): Promise<Record<string, unknown> | undefined> {
  try {
    const text = await readFile(path, "utf8");
    const parsed = JSON.parse(text);
    return parsed && typeof parsed === "object" ? (parsed as Record<string, unknown>) : undefined;
  } catch {
    return undefined; // missing file, unreadable, or invalid JSON — fall back silently
  }
}

/** Load and shallow-merge global + project config files; project wins per key. */
export async function loadRawConfig(worktree: string | undefined): Promise<unknown> {
  const global = await readJsonIfExists(globalConfigPath());
  const project = worktree ? await readJsonIfExists(projectConfigPath(worktree)) : undefined;
  if (!global && !project) return undefined;
  return { ...(global ?? {}), ...(project ?? {}) };
}
