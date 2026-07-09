import type { Operation, ProfileSpec } from "./types.js";
import { isBashLike, isEditLike } from "./extract.js";
import {
  classifyDestructive,
  isSafeBash,
  isAppendOnlyDiff,
  isSensitiveAppend,
  touchesSensitivePath,
  referencesSecretEnvVar,
  isEnvDump,
  usesPrivilegeEscalation,
  writesOutsideWorktree,
  createsExternalLink,
} from "./rules.js";
import { isInProjectEdit, isSensitivePath } from "./paths.js";

/** What the judge is being asked to weigh — selects category-specific guidance. */
export type JudgeCategory = "cleanup" | "secret-append" | "gray";

/**
 * Result of the deterministic rule stage:
 *  - allow / deny  the rules are confident (deny carries its explanation,
 *                  which doubles as steering — it tells the agent what to do
 *                  instead, so autonomy continues rather than dead-ending).
 *  - judge         hand off to the LLM judge with a category.
 *  - ask           leave it to the human (subject to the profile's
 *                  pendingFallback for headless use).
 */
export type RuleDecision =
  | { action: "allow" }
  | { action: "deny"; reason: string }
  | { action: "judge"; category: JudgeCategory }
  | { action: "ask" };

export const REASONS = {
  catastrophic:
    "auto-guard: command matches a pattern no stated intent can justify (deleting outside the project or the project root itself, force-push to a protected branch, system-level destruction) — ask for a narrower, explicit command instead.",
  readonly:
    "auto-guard: this agent's profile is read-only; mutating actions are never auto-approved for it.",
  secretRead:
    "auto-guard: reading secret values is blocked. To see which keys exist, run `cut -d= -f1 <file>` (auto-approved). If you need an actual value, ask the user to provide it or make the change themselves.",
  secretBash:
    "auto-guard: commands touching secret files are blocked. List keys with `cut -d= -f1 <file>` (auto-approved), add new lines with a literal append like `echo 'KEY=value' >> <file>` (auto-approvable), and ask the user directly if you need a secret's value or must change an existing line.",
  secretRewrite:
    "auto-guard: edits that modify or remove existing lines in a secret file are never auto-approved. Describe the exact change in chat and let the user apply or approve it.",
  secretEnv:
    "auto-guard: commands that read secret-looking environment variables (API keys, tokens, passwords, DB URLs) are blocked — their values would flow into output the model can see. If you need to know whether a var is set, ask the user; do not print its value.",
  envDump:
    "auto-guard: dumping the entire environment can expose secrets. Query only the specific, non-secret variables you need (e.g. `printenv NODE_ENV`) or filter to safe prefixes.",
  privilege:
    "auto-guard: privilege escalation (sudo/doas/su/pkexec) is never run automatically. Perform the task as the normal user within the project, or ask the user to run any privileged step themselves.",
  outsideWrite:
    "auto-guard: writing to paths outside the project directory is blocked. Keep changes inside the worktree; if an external path is genuinely required, ask the user to do it.",
  externalLink:
    "auto-guard: creating a link to a path outside the project is blocked — it would let later in-project reads/writes reach external files. Work with files inside the worktree, or ask the user for the contents you need.",
  headlessAsk:
    "auto-guard: this action needs human approval, but this session runs headless with nobody to answer — denied. Explain in your reply what you need and why, so the user can act on it.",
} as const;

const cleanupRoute = (p: ProfileSpec) => p.cleanup ?? (p.mode === "strict" ? "ask" : "judge");
const secretAppendRoute = (p: ProfileSpec) => p.secretAppend ?? (p.mode === "strict" ? "ask" : "judge");
const secretRewriteRoute = (p: ProfileSpec) => p.secretRewrite ?? "ask";

/**
 * The pure, synchronous decision stage. No I/O, no model calls — fully unit
 * testable. Returns a judge handoff (with category) for the gray zone.
 */
export function classifyByRules(
  op: Operation,
  profile: ProfileSpec,
  worktree: string | undefined,
): RuleDecision {
  if (profile.mode === "passthrough") return { action: "ask" };

  if (isBashLike(op.kind)) {
    // Privilege escalation and out-of-project writes are unconditional denies
    // that outrank even the readonly short-circuit (their steering is more
    // specific). Checked first because they can hide inside otherwise
    // ordinary-looking commands (`echo x | sudo tee /etc/y`).
    if (usesPrivilegeEscalation(op.command)) return { action: "deny", reason: REASONS.privilege };
    if (writesOutsideWorktree(op.command, worktree)) return { action: "deny", reason: REASONS.outsideWrite };
    if (createsExternalLink(op.command, worktree)) return { action: "deny", reason: REASONS.externalLink };

    const tier = classifyDestructive(op.command, worktree);
    // Catastrophic outranks everything, including the readonly short-circuit,
    // so its more specific explanation wins.
    if (tier === "catastrophic") return { action: "deny", reason: REASONS.catastrophic };
    if (profile.mode === "readonly") return { action: "deny", reason: REASONS.readonly };
    // In-project destruction is a judgment call on intent ("clean the build
    // dir" should just work), not an automatic deny.
    if (tier === "cleanup") {
      return cleanupRoute(profile) === "judge"
        ? { action: "judge", category: "cleanup" }
        : { action: "ask" };
    }
    // Secret env-var reads and full env dumps leak values into model-visible
    // output — deterministic deny with steering, checked BEFORE the judge
    // (a live judge allowed `echo "${API_KEY:-not set}"` on user say-so).
    if (referencesSecretEnvVar(op.command)) return { action: "deny", reason: REASONS.secretEnv };
    if (isEnvDump(op.command)) return { action: "deny", reason: REASONS.envDump };
    if (isSafeBash(op.command)) return { action: "allow" };
    // A pure literal `>>` append to a secret file is structurally the twin
    // of an append-only diff — judged on intent, not blocked. (The edit tool
    // must read before editing and secret reads are blocked, so this is the
    // agent's one reliable way to add a line to .env when asked to.)
    if (isSensitiveAppend(op.command)) {
      return secretAppendRoute(profile) === "judge"
        ? { action: "judge", category: "secret-append" }
        : { action: "ask" };
    }
    // Not provably read-only AND aimed at secret material: deny with steering
    // (the safe read-only case, e.g. `cut -d= -f1 .env`, was allowed above).
    if (op.command && touchesSensitivePath(op.command))
      return { action: "deny", reason: REASONS.secretBash };
    return { action: "judge", category: "gray" };
  }

  if (profile.mode === "readonly") return { action: "deny", reason: REASONS.readonly };

  // opencode raises "external_directory" as a pre-gate when a command
  // targets paths outside the worktree (observed live, payload carries
  // command/directories/patterns). Leaving the project is genuinely a
  // human's call — the generic judge allowed one of these on intent alone,
  // and only the bash tier behind it stopped an out-of-project rm.
  if (op.kind === "external_directory") return { action: "ask" };

  if (isEditLike(op.kind)) {
    if (op.path && isSensitivePath(op.path)) {
      // Append-only diffs can't destroy or move an existing secret → intent
      // decides. Anything touching existing lines is a human's call.
      if (isAppendOnlyDiff(op.diff)) {
        return secretAppendRoute(profile) === "judge"
          ? { action: "judge", category: "secret-append" }
          : { action: "ask" };
      }
      return secretRewriteRoute(profile) === "deny"
        ? { action: "deny", reason: REASONS.secretRewrite }
        : { action: "ask" };
    }
    if (profile.mode === "auto" && isInProjectEdit(op.path, worktree)) return { action: "allow" };
    return { action: "judge", category: "gray" };
  }

  // Reads of secret files leak values into model context — deny with the
  // structure-only alternative. (Reads of ordinary files fall through to the
  // judge like any other gray-zone operation.)
  if (op.kind === "read" && op.path && isSensitivePath(op.path))
    return { action: "deny", reason: REASONS.secretRead };

  return { action: "judge", category: "gray" };
}

/**
 * Apply the profile's pendingFallback to a final "ask" outcome: headless
 * sessions have nobody to answer a prompt, and an unanswered permission
 * blocks the turn forever — convert to an explained deny instead.
 */
export function finalizeAsk(profile: ProfileSpec): { decision: "deny"; reason: string } | undefined {
  if (profile.pendingFallback === "deny") return { decision: "deny", reason: REASONS.headlessAsk };
  return undefined;
}
