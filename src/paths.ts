/**
 * Path safety for edits. An edit is "in-project" (auto-allowable) when it
 * resolves inside the worktree and does not touch a sensitive file.
 */

/**
 * Files we never treat as freely readable/editable, even inside the project.
 *
 * DELIBERATELY NON-EXHAUSTIVE — no list of filenames can be. This catches the
 * common shapes deterministically; the judge's system prompt carries the
 * backstop instruction to treat anything plausibly secret-bearing as
 * sensitive even when this list missed it.
 */
const SENSITIVE = [
  /(^|\/)\.env(\.|$)/i,
  /(^|\/)\.git\//i,
  /(^|\/)\.ssh\//i,
  /(^|\/)\.aws\//i,
  /(^|\/)\.kube\//i,
  /(^|\/)kubeconfig$/i,
  /(^|\/)\.npmrc$/i,
  /(^|\/)\.netrc$/i,
  /(^|\/)\.pgpass$/i,
  /(^|\/)\.git-credentials$/i,
  /(^|\/)\.docker\/config\.json$/i,
  /(^|\/)id_(rsa|ed25519|ecdsa)\b/i,
  /\.(pem|key|p12|pfx|keystore|jks)$/i,
  /(^|\/)(credentials|secrets?)(\.|$)/i,
  /(^|\/)\.[a-z]+_history$/i, // shell history (bash/zsh/psql/mysql...)
  /(^|\/)\.opencode\//i, // don't let auto mode rewrite its own config
];

/**
 * Template/example variants of secret files hold no real values and are a
 * common false positive (.env.example etc.) — treat them as ordinary files.
 */
const TEMPLATE_SUFFIX = /\.(example|sample|template|dist)$/i;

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
  if (TEMPLATE_SUFFIX.test(path)) return false;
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
  return resolveTarget(path, worktree) === "inside";
}

/**
 * Where a filesystem target lands relative to the worktree, resolved
 * lexically (no filesystem access — permission time is pre-execution).
 *
 * "unresolvable" covers anything whose real destination can't be known
 * statically: env vars, `~`, command substitution. Callers must treat it as
 * the worst case.
 */
export function resolveTarget(
  target: string,
  worktree: string | undefined,
): "inside" | "root" | "outside" | "unresolvable" {
  if (!worktree) return "unresolvable";
  if (/[$`~]/.test(target)) return "unresolvable";
  const root = normalize(worktree);
  const abs = target.startsWith("/") ? normalize(target) : normalize(`${root}/${target}`);
  if (abs === root || abs === "" || abs === "/") return abs === root ? "root" : "outside";
  return abs.startsWith(root + "/") ? "inside" : "outside";
}
