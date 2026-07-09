import type { Operation } from "./types.js";

/** Case-insensitively pull the first non-empty string among `keys` from an object. */
function pickString(obj: unknown, keys: string[]): string | undefined {
  if (!obj || typeof obj !== "object") return undefined;
  const rec = obj as Record<string, unknown>;
  const lower = new Map(Object.keys(rec).map((k) => [k.toLowerCase(), k]));
  for (const key of keys) {
    const actual = lower.get(key.toLowerCase());
    if (actual === undefined) continue;
    const val = rec[actual];
    if (typeof val === "string" && val.trim() !== "") return val;
  }
  return undefined;
}

/**
 * Normalize a permission request into an {@link Operation}.
 *
 * The bash command / edit path live in `metadata`, whose exact keys are typed
 * as `unknown` in the SDK, so we probe a set of likely keys and fall back to
 * `pattern` and `title`. Enable `debug` to log the raw metadata and tighten
 * these key lists against your opencode build.
 */
export function extractOperation(input: {
  type: string;
  pattern?: string | string[];
  title?: string;
  metadata?: unknown;
}): Operation {
  const md = input.metadata;
  const pattern = Array.isArray(input.pattern)
    ? input.pattern.join(" ")
    : input.pattern;

  const command =
    pickString(md, ["command", "cmd", "script", "commandString"]) ??
    (isBashLike(input.type) ? pattern ?? input.title : undefined);

  // Non-bash permissions (edit, read, glob, ...) often carry the target only
  // in `patterns`, with empty metadata — live-confirmed for `read`, whose
  // event had `metadata: {}` but `patterns: [".env"]`. Fall back for every
  // non-bash kind, not just edit-like ones.
  const path =
    pickString(md, ["filePath", "path", "file", "filepath", "target"]) ??
    (!isBashLike(input.type) ? pattern : undefined);

  const diff = pickString(md, ["diff", "patch"]);

  return { kind: input.type, command, path, diff, raw: md };
}

export function isBashLike(kind: string): boolean {
  return kind === "bash" || kind === "shell";
}

export function isEditLike(kind: string): boolean {
  return kind === "edit" || kind === "write" || kind === "patch";
}
