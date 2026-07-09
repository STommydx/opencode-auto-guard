import type { Operation, ProfileSpec } from "./types.js";
import { isBashLike, isEditLike } from "./extract.js";
import { isDestructive, isSafeBash } from "./rules.js";
import { isInProjectEdit } from "./paths.js";

/**
 * Result of the deterministic rule stage:
 *  - allow/deny  the rules are confident.
 *  - judge       hand off to the LLM judge.
 *  - ask         leave it to the human (passthrough, or nothing to decide).
 */
export type RuleOutcome = "allow" | "deny" | "judge" | "ask";

/**
 * The pure, synchronous decision stage. No I/O, no model calls — fully unit
 * testable. Returns "judge" when the gray zone needs the LLM.
 */
export function classifyByRules(
  op: Operation,
  profile: ProfileSpec,
  worktree: string | undefined,
): RuleOutcome {
  if (profile.mode === "passthrough") return "ask";

  // Tier 3: destructive commands are denied under every profile.
  if (isBashLike(op.kind) && isDestructive(op.command)) return "deny";

  // Read-only agents: anything that reached the hook is a mutation → deny.
  if (profile.mode === "readonly") return "deny";

  // Tier 1: provably read-only bash is auto-allowed without the judge.
  if (isBashLike(op.kind) && isSafeBash(op.command)) return "allow";

  // In-project edits are auto-allowed in `auto` mode only; `strict` judges them.
  if (isEditLike(op.kind) && profile.mode === "auto" && isInProjectEdit(op.path, worktree))
    return "allow";

  // Everything else is the gray zone.
  return "judge";
}

/**
 * Human-readable explanation for a rule-based "deny", surfaced back to the
 * agent as reply feedback so it can react instead of just stopping cold.
 * Only meaningful to call when {@link classifyByRules} returned "deny".
 */
export function denyReason(op: Operation, profile: ProfileSpec): string {
  if (isBashLike(op.kind) && isDestructive(op.command)) {
    return "auto-guard: command matches a known-destructive pattern (e.g. rm -rf, force-push, fork bomb) and is always blocked regardless of stated intent — ask for a narrower, explicit command instead.";
  }
  if (profile.mode === "readonly") {
    return "auto-guard: this agent's profile is read-only; mutating actions are never auto-approved for it.";
  }
  return "auto-guard: blocked by rule.";
}
