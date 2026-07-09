import { appendFileSync } from "node:fs";
import { mkdirSync } from "node:fs";
import { dirname } from "node:path";
import { globalConfigPath } from "./config-file.js";

/**
 * Debug tracing that does NOT depend on opencode's own log pipeline.
 *
 * `console.error` is unreliable here: opencode's TUI takes over the
 * terminal and may not surface (or may suppress) raw stderr writes from
 * plugins, so relying on it alone can make a fully working plugin look
 * silent. This appends directly to a file next to auto-guard.json instead,
 * which is guaranteed visible regardless of how the host process handles
 * stdio.
 */
export function debugLogPath(): string {
  return dirname(globalConfigPath()) + "/auto-guard-debug.log";
}

export function fileLog(...args: unknown[]): void {
  const line =
    `${new Date().toISOString()} ` +
    args.map((a) => (typeof a === "string" ? a : JSON.stringify(a))).join(" ") +
    "\n";
  try {
    mkdirSync(dirname(debugLogPath()), { recursive: true });
    appendFileSync(debugLogPath(), line);
  } catch {
    /* best-effort; never let logging break the hook */
  }
}
