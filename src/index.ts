import type { Plugin } from "@opencode-ai/plugin";
import type { AutoGuardConfig, Decision, ModelRef, Verdict } from "./types.js";
import { resolveConfig, profileFor } from "./config.js";
import { loadRawConfig } from "./config-file.js";
import { SessionStore, intentFromParts } from "./session-state.js";
import { extractOperation } from "./extract.js";
import { classifyByRules } from "./classify.js";
import { runJudge, type JudgeClient } from "./judge.js";
import { fileLog, debugLogPath } from "./debug-log.js";

/**
 * opencode auto-guard plugin.
 *
 * Turns `permission.ask` prompts into automatic allow/deny decisions using a
 * per-agent profile, deterministic rules, and an intent-aware LLM judge for
 * the gray zone. Inert until `enabled` is true in the plugin's own config
 * file (see config-file.ts) or `AUTO_GUARD=on` is set.
 */
export const AutoGuard: Plugin = async ({ client, worktree }) => {
  // Unconditional, independent of config/debug state: proves the plugin
  // factory actually ran in this process. console.error is not reliable
  // under opencode's TUI (may be swallowed), so this always also hits a
  // plain file — see debug-log.ts.
  fileLog("factory invoked; worktree =", worktree, "; this file =", debugLogPath());

  const store = new SessionStore();
  const verdictCache = new Map<string, Verdict>();
  let cfg: AutoGuardConfig = resolveConfig(undefined, process.env);

  async function refreshConfig(): Promise<void> {
    const raw = await loadRawConfig(worktree);
    cfg = resolveConfig(raw, process.env);
  }

  function log(...args: unknown[]): void {
    if (!cfg.debug) return;
    console.error("[auto-guard]", ...args);
    fileLog(...args);
  }

  await refreshConfig();
  fileLog("config resolved; enabled =", cfg.enabled, "debug =", cfg.debug);
  log("loaded; enabled =", cfg.enabled);

  return {
    "chat.message": async (input, output) => {
      // Refresh config each turn so toggling `enabled` takes effect promptly.
      await refreshConfig();
      const model: ModelRef | undefined = input.model ?? output.message?.model;
      store.update(input.sessionID, {
        agent: input.agent ?? output.message?.agent,
        intent: intentFromParts(output.parts ?? []),
        model,
      });
      fileLog("chat.message; session =", input.sessionID, "agent =", input.agent ?? output.message?.agent, "enabled =", cfg.enabled);
    },

    "permission.ask": async (input, output) => {
      fileLog("permission.ask; session =", input.sessionID, "type =", input.type, "enabled =", cfg.enabled);
      if (!cfg.enabled) return; // inert: leave the human prompt untouched

      const state = store.get(input.sessionID);
      const profile = profileFor(cfg, state?.agent);
      const op = extractOperation(input);
      if (cfg.debug) log("ask", { agent: state?.agent, profile: profile.mode, type: input.type, raw: input.metadata });

      const outcome = classifyByRules(op, profile, worktree);
      if (outcome === "allow" || outcome === "deny") {
        output.status = outcome;
        log("rules ->", outcome, op.command ?? op.path ?? op.kind);
        return;
      }
      if (outcome === "ask") return;

      // Gray zone: judge it (cached per session + operation).
      const key = `${input.sessionID}:${op.kind}:${op.command ?? op.path ?? ""}`;
      let verdict = verdictCache.get(key);
      if (!verdict) {
        const model = cfg.judgeModel === "inherit" ? state?.model : cfg.judgeModel;
        try {
          verdict = await runJudge(
            client as unknown as JudgeClient,
            model,
            op,
            state?.intent ?? "",
            state?.agent ?? "",
          );
        } catch (err) {
          const fallback: Decision = cfg.onError; // "deny" | "ask"
          log("judge error ->", fallback, String(err));
          if (fallback === "deny") output.status = "deny";
          return;
        }
        verdictCache.set(key, verdict);
      }
      output.status = verdict.verdict;
      log("judge ->", verdict.verdict, `(${verdict.reason})`, op.command ?? op.path ?? op.kind);
    },

    event: async ({ event }) => {
      // Drop state for finished sessions to avoid unbounded growth.
      if (event.type === "session.deleted") {
        const id = (event as { properties?: { info?: { id?: string } } }).properties?.info?.id;
        if (id) store.delete(id);
      }
    },
  };
};

export default AutoGuard;
