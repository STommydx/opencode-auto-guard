/**
 * Deterministic rules. Two lists:
 *  - DESTRUCTIVE (Tier 3): if any matches, deny outright.
 *  - the safe-bash allowlist (Tier 1): read-only commands that are auto-allowed
 *    without ever calling the judge.
 *
 * Everything the rules can't classify falls through to the LLM judge.
 */

/** Irreversible or system-level operations. Matched against the raw command. */
export const DESTRUCTIVE: RegExp[] = [
  /\brm\b[^|;&\n]*\s-\w*[rf]/i, //  rm -r / -f / -rf / -fr
  /\bmkfs(\.\w+)?\b/i, //           format a filesystem
  /\bdd\b[^|;&\n]*\bof=/i, //       dd of=... (raw device/file write)
  /\b(shred|wipefs)\b/i,
  />\s*\/dev\/(sd|nvme|disk|hd)\w*/i, // redirect onto a block device
  /:\s*\(\s*\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;\s*:/, // fork bomb
  /\b(curl|wget)\b[^|;&\n]*\|\s*(sudo\s+)?(ba|z|k|c)?sh\b/i, // pipe download to shell
  /\bchmod\b[^|;&\n]*\s-\w*R\w*\s+0*777\b/i, // recursive world-writable
  /\bgit\b[^|;&\n]*\bpush\b[^|;&\n]*(--force\b|--force-with-lease=?\S*\s|\s-f\b)/i,
  /\bgit\b[^|;&\n]*\bclean\b[^|;&\n]*-\w*f\w*d|\bgit\b[^|;&\n]*\bclean\b[^|;&\n]*-\w*d\w*f/i,
];

/** Binaries whose invocations are read-only. */
const SAFE_BINARIES = new Set([
  "ls", "pwd", "cat", "echo", "printf", "head", "tail", "wc", "which", "type",
  "whoami", "id", "hostname", "date", "uptime", "env", "printenv", "true",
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

function firstWord(segment: string): string {
  return segment.trim().split(/\s+/)[0] ?? "";
}

/** True only if every part of the pipeline is provably read-only. */
export function isSafeBash(command: string | undefined): boolean {
  if (!command) return false;
  const cmd = command.trim();
  if (cmd === "") return false;

  // Reject anything with redirection, substitution, chaining, or privilege bumps.
  for (const tok of UNSAFE_TOKENS) if (cmd.includes(tok)) return false;

  // A plain pipeline of read-only stages is fine; split on `|` and check each.
  const segments = cmd.split("|");
  for (const seg of segments) {
    const bin = firstWord(seg).replace(/^\\/, "");
    if (bin === "git") {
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
  }
  return true;
}

export function isDestructive(command: string | undefined): boolean {
  if (!command) return false;
  return DESTRUCTIVE.some((re) => re.test(command));
}
