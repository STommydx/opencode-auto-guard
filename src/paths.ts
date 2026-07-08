/**
 * Path safety for edits. An edit is "in-project" (auto-allowable) when it
 * resolves inside the worktree and does not touch a sensitive file.
 */

/** Files we never auto-allow edits to, even inside the project. */
const SENSITIVE = [
  /(^|\/)\.env(\.|$)/i,
  /(^|\/)\.git\//i,
  /(^|\/)\.ssh\//i,
  /(^|\/)\.aws\//i,
  /(^|\/)\.npmrc$/i,
  /(^|\/)id_(rsa|ed25519|ecdsa)\b/i,
  /(^|\/)(credentials|secrets?)(\.|$)/i,
  /(^|\/)\.opencode\//i, // don't let auto mode rewrite its own config
];

function normalize(p: string): string {
  // Collapse redundant separators and resolve . / .. segments lexically.
  const parts: string[] = [];
  for (const seg of p.replace(/\\/g, "/").split("/")) {
    if (seg === "" || seg === ".") continue;
    if (seg === "..") parts.pop();
    else parts.push(seg);
  }
  return (p.startsWith("/") ? "/" : "") + parts.join("/");
}

export function isSensitivePath(path: string): boolean {
  return SENSITIVE.some((re) => re.test(path));
}

/**
 * True when `path` resolves inside `worktree` and is not sensitive.
 * Relative paths are resolved against the worktree.
 */
export function isInProjectEdit(
  path: string | undefined,
  worktree: string | undefined,
): boolean {
  if (!path || !worktree) return false;
  if (isSensitivePath(path)) return false;

  const root = normalize(worktree);
  const abs = path.startsWith("/") ? normalize(path) : normalize(`${root}/${path}`);
  return abs === root || abs.startsWith(root + "/");
}
