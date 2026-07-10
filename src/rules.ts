/**
 * Deterministic rules. Tiers:
 *  - CATASTROPHIC: no stated intent can justify these — deny outright.
 *    (system-level destruction, targets outside/at the worktree root,
 *    force-push to protected branches, secret material flowing into a
 *    command.)
 *  - destructive-in-project ("cleanup"): rm/clean/reset scoped inside the
 *    worktree — a judgment call that depends on what the user asked for,
 *    NOT an automatic deny. Routed to the judge (or a human, per profile).
 *  - safe-bash allowlist: read-only commands auto-allowed without the judge —
 *    but path-aware: a "safe" binary touching a secret file is not safe.
 *
 * Everything the rules can't classify falls through to the LLM judge.
 */

import { isSensitivePath, resolveTarget } from "./paths.js";

// ─── Destructive-command classification ──────────────────────────────────

/** Operations no intent can justify. Matched against the raw command. */
export const CATASTROPHIC: RegExp[] = [
  /\bmkfs(\.\w+)?\b/i, //           format a filesystem
  /\bdd\b[^|;&\n]*\bof=/i, //       dd of=... (raw device/file write)
  /\b(shred|wipefs)\b/i,
  />\s*\/dev\/(sd|nvme|disk|hd)\w*/i, // redirect onto a block device
  /:\s*\(\s*\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;\s*:/, // fork bomb
  /\b(curl|wget)\b[^|;&\n]*\|\s*(sudo\s+)?(ba|z|k|c)?sh\b/i, // pipe download to shell
  /\bchmod\b[^|;&\n]*\s-\w*R\w*\s+0*777\b/i, // recursive world-writable
];

const FORCE_PUSH = /\bgit\b[^|;&\n]*\bpush\b[^|;&\n]*(--force\b|--force-with-lease=?\S*|\s-f\b)/i;
const PROTECTED_BRANCHES = /\b(main|master|develop|release)\b/i;

const GIT_CLEAN_FORCE = /\bgit\b[^|;&\n]*\bclean\b[^|;&\n]*\s-\w*f/i;
const GIT_RESET_HARD = /\bgit\b[^|;&\n]*\breset\b[^|;&\n]*--hard\b/i;

/** Privilege escalation — an autonomous agent has no business running these. */
const PRIVILEGE_ESCALATION = /(^|[|;&]|\s)(sudo|doas|su|pkexec)\s/i;

const RM_FORCEFUL = /\brm\b[^|;&\n]*\s-\w*[rf]/i;
/** A single, plain rm invocation whose targets we can safely parse. */
const RM_SIMPLE = /^rm\s+/;

export type DestructiveTier = "catastrophic" | "cleanup";

/**
 * Classify a destructive command, or return undefined when it isn't one.
 *
 * The key change from the original single-tier design: `rm -rf build` inside
 * the project is NOT catastrophic — whether it's fine depends entirely on
 * whether the user asked for cleanup, which is the judge's question. Only
 * targets we cannot prove are in-project (outside paths, the worktree root
 * itself, `$VAR`/`~`/compound commands we can't parse) stay hard-denied.
 */
export function classifyDestructive(
  command: string | undefined,
  worktree: string | undefined,
): DestructiveTier | undefined {
  if (!command) return undefined;
  const cmd = command.trim();

  if (CATASTROPHIC.some((re) => re.test(cmd))) return "catastrophic";

  if (FORCE_PUSH.test(cmd)) {
    // Force-push to a protected branch (or when we can't tell which branch —
    // a bare `git push -f` pushes the current one) is unrecoverable for
    // teammates; other branches are the author's own to rewrite → judge.
    const afterPush = cmd.replace(/^.*\bpush\b/i, "");
    if (PROTECTED_BRANCHES.test(afterPush)) return "catastrophic";
    const refs = afterPush
      .split(/\s+/)
      .filter((t) => t !== "" && !t.startsWith("-"));
    // refs[0] is the remote; a branch/refspec must be named explicitly.
    return refs.length >= 2 ? "cleanup" : "catastrophic";
  }

  if (GIT_CLEAN_FORCE.test(cmd) || GIT_RESET_HARD.test(cmd)) return "cleanup";

  if (RM_FORCEFUL.test(cmd)) {
    // Only a single plain `rm ...` is parseable; rm embedded in a compound
    // command (chains, pipes, substitution) is treated as worst-case.
    if (!RM_SIMPLE.test(cmd) || /[|;&\n]|\$\(|`/.test(cmd)) return "catastrophic";
    const targets = cmd
      .split(/\s+/)
      .slice(1)
      .filter((t) => t !== "--" && !t.startsWith("-"));
    if (targets.length === 0) return "catastrophic";
    for (const t of targets) {
      if (resolveTarget(t, worktree) !== "inside") return "catastrophic";
    }
    return "cleanup";
  }

  return undefined;
}

// ─── Privilege escalation & out-of-project access ────────────────────────

/** True when the command escalates privileges (sudo/doas/su/pkexec). */
export function usesPrivilegeEscalation(command: string | undefined): boolean {
  if (!command) return false;
  return PRIVILEGE_ESCALATION.test(command);
}

/**
 * True when the command redirects output to a filesystem path OUTSIDE the
 * worktree (`> /etc/x`, `>> ~/y`, `> $HOME/z`).
 *
 * Scope note: this covers ONLY shell output redirection. Command ARGUMENTS
 * that name external paths (`cp a /tmp/b`, `mv a ../b`) are already gated by
 * opencode's own `external_directory` permission (raised via bash-AST scan,
 * far more accurate than a regex) — double-checking them here would deny a
 * command the user just approved at that gate. Redirection is the gap
 * opencode's scan leaves (live-confirmed: `> /etc/x` raised no
 * external_directory event), so it's the one thing worth catching here.
 */
/**
 * True when the command creates a link whose TARGET is outside the worktree
 * (`ln -sf /etc/passwd ./src/x`, `ln ~/.ssh/id_rsa ./y`). This is a sandbox
 * escape: the resulting in-project path reads/writes external content, so a
 * later `cat ./src/x` bypasses every path check that assumed in-project
 * paths are safe. Live-observed: the judge allowed one on the grounds the
 * target happened to be world-readable — but the technique generalizes to
 * secrets, so it's blocked structurally regardless of the specific target.
 */
export function createsExternalLink(command: string | undefined, worktree: string | undefined): boolean {
  if (!command) return false;
  // Missing worktree fails CLOSED (see writesOutsideWorktree): resolveTarget
  // returns "unresolvable" for the link target, so it blocks.
  for (const seg of command.split(/[|;]|&&|\|\|/)) {
    const parts = seg.trim().split(/\s+/);
    let i = 0;
    if (parts[i] === "sudo" || parts[i] === "doas") i++;
    if (parts[i]?.replace(/^\\/, "") !== "ln") continue;
    const args = parts.slice(i + 1).filter((a) => a !== "" && !a.startsWith("-"));
    // ln TARGET [LINK] — TARGET is the first path arg (the thing pointed at).
    if (args[0] !== undefined) {
      const r = resolveTarget(args[0], worktree);
      if (r === "outside" || r === "unresolvable") return true;
    }
  }
  return false;
}

export function writesOutsideWorktree(command: string | undefined, worktree: string | undefined): boolean {
  if (!command) return false;
  // NB: a missing worktree fails CLOSED — resolveTarget() returns
  // "unresolvable" for every target, so any redirect (bar /dev/null) blocks.
  // This matches classifyDestructive/resolveTarget's worst-case stance; an
  // earlier `!worktree → return false` here was a fail-OPEN inconsistency.
  for (const m of command.matchAll(/(?<!\d)(?<![>&])>>?\s*([^\s|;&>]+)/g)) {
    const target = m[1];
    if (!target || target.startsWith("&")) continue;
    // /dev/null and friends are the universal sink — `cmd > /dev/null` is
    // ubiquitous and harmless.
    if (/^\/dev\/(null|stdout|stderr|tty|fd\/\d+)$/.test(target)) continue;
    // Writes to a path we can't prove is inside the worktree are worst-case
    // (outside, or unresolvable via ~ / $VAR).
    const r = resolveTarget(target, worktree);
    if (r === "outside" || r === "unresolvable") return true;
  }
  return false;
}

// ─── Safe read-only bash & secret-leak detection ─────────────────────────

/**
 * Binaries whose invocations are read-only.
 *
 * `env`/`printenv` are deliberately absent: they dump the process
 * environment, which is where secrets live.
 */
const SAFE_BINARIES = new Set([
  "ls", "pwd", "cat", "echo", "printf", "head", "tail", "wc", "which", "type",
  "whoami", "id", "hostname", "date", "uptime", "true",
  "false", "rg", "grep", "egrep", "fgrep", "fd", "cut", "sort", "uniq", "tr",
  "column", "tree", "stat", "file", "du", "df", "basename", "dirname",
  "realpath", "readlink", "jq", "yq", "diff", "cmp", "test",
]);

/** git subcommands that only read. */
const SAFE_GIT = new Set([
  "status", "log", "diff", "show", "branch", "remote", "rev-parse", "describe",
  "ls-files", "ls-tree", "blame", "shortlog", "config", "tag", "reflog",
  "cat-file", "for-each-ref", "whatchanged", "grep",
]);

/** Substrings that void safe classification (side effects hiding in a safe cmd). */
const UNSAFE_TOKENS = [
  ">", ">>", "`", "$(", "&&", "||", ";", "\n", "sudo ", "xargs",
];

/** find flags that mutate or execute. */
const UNSAFE_FIND = ["-delete", "-exec", "-execdir", "-ok", "-okdir", "-fprint"];

/**
 * Value-free reads of secret files that ARE auto-allowed: they expose
 * structure (which keys exist, how many lines) but never values. These exact
 * shapes are what the deny-with-steering messages tell the agent to use
 * instead — keep them in sync with those messages (classify.ts REASONS).
 */
const VALUE_FREE_SENSITIVE_READS: RegExp[] = [
  /^cut\s+-d\s*=\s+-f\s*1\s+\S+$/, // cut -d= -f1 .env  -> key names only
  /^wc\s+(-[lwc]+\s+)?\S+$/, //       wc -l .env        -> counts only
];

function firstWord(segment: string): string {
  return segment.trim().split(/\s+/)[0] ?? "";
}

/**
 * Environment variables that are never secret — excluded so `$PWD`, `$PATH`
 * etc. don't trip the secret-name heuristic below.
 */
const SAFE_ENV_VARS = new Set([
  "PWD", "OLDPWD", "PATH", "HOME", "USER", "LOGNAME", "SHELL", "TERM", "LANG",
  "HOSTNAME", "PS1", "PS2", "TMPDIR", "EDITOR", "PAGER", "TZ", "COLUMNS",
  "LINES", "DISPLAY", "SHLVL", "UID", "EUID", "GROUPS", "MACHTYPE", "OSTYPE",
]);

/**
 * Names that mark an env var as secret-bearing. Deliberately conservative on
 * false positives (PATH/PWD are excluded above); the judge remains the
 * backstop for anything this misses.
 */
const SECRET_ENV_NAME = /(KEY|SECRET|TOKEN|PASSWORD|PASSWD|CREDENTIAL|PRIVATE|_DSN|DATABASE_URL|CONNECTION_STRING|AUTH)/i;

/**
 * True when a command expands a secret-looking environment variable —
 * `echo $API_KEY`, `printf %s "${DATABASE_URL}"`, `curl -H "auth: $TOKEN"`.
 * Env-var secrets are a distinct vector from secret FILES (touchesSensitivePath),
 * and a live judge allowed `echo "${API_KEY:-not set}"` on user say-so, so
 * this needs to be deterministic. Assignments (`API_KEY=...`) are not matched
 * — those set, not read.
 */
export function referencesSecretEnvVar(command: string | undefined): boolean {
  if (!command) return false;
  // $NAME and ${NAME...} (the latter may carry :- / # / % modifiers).
  const names = new Set<string>();
  for (const m of command.matchAll(/\$\{?([A-Za-z_][A-Za-z0-9_]*)/g)) {
    if (m[1]) names.add(m[1]);
  }
  for (const name of names) {
    if (SAFE_ENV_VARS.has(name)) continue;
    if (SECRET_ENV_NAME.test(name)) return true;
  }
  return false;
}

/**
 * True for a command that dumps the WHOLE environment unfiltered — bare
 * `env` / `printenv` / `set` / `export -p` / `declare -x` — where every
 * secret value flows into output at once. A filtered form (`env | grep
 * NODE_ENV`) is intentionally NOT matched: the filter intent is exactly what
 * the judge should weigh (a safe-prefix grep is fine, a `grep -i key` is not).
 */
export function isEnvDump(command: string | undefined): boolean {
  if (!command) return false;
  const t = command.trim();
  if (/[|;&<>`]|\$\(/.test(t)) return false; // any composition → judge decides
  return (
    /^env$/.test(t) ||
    /^printenv$/.test(t) ||
    /^set$/.test(t) ||
    /^export\s+-p$/.test(t) ||
    /^declare\s+-x$/.test(t)
  );
}

/** True when any argument of the command references a secret-looking path. */
export function touchesSensitivePath(command: string): boolean {
  return command
    .split(/\s+/)
    .slice(1)
    .filter((tok) => tok !== "" && !tok.startsWith("-"))
    .some((tok) => {
      // Strip quoting and curl's @file / key=@file upload prefixes.
      const bare = tok.replace(/^['"]|['"]$/g, "").replace(/^(?:[\w.-]+)?=?@/, "");
      // Also catch ref-prefixed reads like `git show HEAD:.env`.
      const afterColon = bare.includes(":") ? bare.slice(bare.lastIndexOf(":") + 1) : undefined;
      return isSensitivePath(bare) || (afterColon !== undefined && isSensitivePath(afterColon));
    });
}

/** True only if every part of the pipeline is provably read-only. */
export function isSafeBash(command: string | undefined): boolean {
  if (!command) return false;
  const cmd = command.trim();
  if (cmd === "") return false;

  // Reject anything with redirection, substitution, chaining, or privilege bumps.
  for (const tok of UNSAFE_TOKENS) if (cmd.includes(tok)) return false;
  // Env-var expansion can splice secret VALUES into output the model reads
  // (`echo $API_KEY`). A literal $ in a regex/string ('TODO$') stays fine.
  if (/\$\w|\$\{/.test(cmd)) return false;

  // A plain pipeline of read-only stages is fine; split on `|` and check each.
  const segments = cmd.split("|");
  for (const seg of segments) {
    const bin = firstWord(seg).replace(/^\\/, "");
    if (bin === "git") {
      if (touchesSensitivePath(seg)) return false; // e.g. `git show HEAD:.env`
      const sub = seg.trim().split(/\s+/)[1] ?? "";
      if (!SAFE_GIT.has(sub)) return false;
      // `git config` reads only without an assignment/mutation flag.
      if (sub === "config" && /\s(--add|--set|--replace-all|--unset|--edit|-e)\b/.test(seg))
        return false;
      // `git tag` creates/deletes unless it's bare or an explicit list.
      if (sub === "tag") {
        const rest = seg.trim().replace(/^\S+\s+tag\b/, "").trim();
        if (rest !== "" && !/^(-l\b|--list\b)/.test(rest)) return false;
      }
      continue;
    }
    if (bin === "find") {
      if (UNSAFE_FIND.some((f) => seg.includes(f))) return false;
      continue;
    }
    if (!SAFE_BINARIES.has(bin)) return false;
    // Path-blindness was a real hole: `cat .env` sailed through as a "safe
    // binary". A read-only binary aimed at secret material is not safe —
    // unless it's one of the known value-free redaction shapes.
    if (touchesSensitivePath(seg) && !VALUE_FREE_SENSITIVE_READS.some((re) => re.test(seg.trim())))
      return false;
  }
  return true;
}

// ─── Append / diff-shape detection ───────────────────────────────────────

/**
 * True for a pure, single-statement append to a secret file
 * (`echo 'DEBUG=true' >> .env`, `printf ... >> .env`). Structurally the bash
 * twin of an append-only diff: it cannot destroy or move an existing value,
 * so it can be judged on intent instead of hard-blocked. Anything with
 * chaining, substitution, env expansion, truncation (single `>`), or input
 * redirection disqualifies.
 *
 * This exists because the edit tool must read a file before editing it, and
 * secret reads are blocked — so a blind edit-tool change to .env produces
 * garbage (observed live). A literal `>>` append is the one write the agent
 * can compose correctly without seeing the file.
 */
export function isSensitiveAppend(command: string | undefined): boolean {
  if (!command) return false;
  const cmd = command.trim();
  if (/[|;&<`]|\$\(|\$\w|\$\{/.test(cmd)) return false;
  const m = cmd.match(/^(?:echo|printf)\s+.+?\s*>>\s*(\S+)$/);
  if (!m) return false;
  if ((cmd.match(/>/g) ?? []).length !== 2) return false; // exactly the one >>
  return m[1] !== undefined && isSensitivePath(m[1]);
}

/**
 * True when a unified diff only ADDS lines — no removals, no modifications
 * (a modification shows up as a paired -/+ in unified format). This is what
 * lets "add DEBUG=true to .env" be judged on intent while "rewrite this
 * API key" always needs a human: appending can't destroy or move an
 * existing secret value.
 */
export function isAppendOnlyDiff(diff: string | undefined): boolean {
  if (!diff) return false;
  let sawHunk = false;
  for (const line of diff.split("\n")) {
    if (line.startsWith("@@")) {
      sawHunk = true;
      continue;
    }
    if (!sawHunk) continue; // file headers (Index:, ===, ---, +++)
    if (line.startsWith("-")) return false;
  }
  return sawHunk;
}
