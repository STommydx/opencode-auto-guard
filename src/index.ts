import type { Plugin } from "@opencode-ai/plugin";
import type { AutoGuardConfig, Decision, ModelRef, Operation, Verdict } from "./types.js";
import { resolveConfig, profileFor } from "./config.js";
import { loadRawConfig } from "./config-file.js";
import { SessionStore, intentFromParts } from "./session-state.js";
import { extractOperation } from "./extract.js";
import { classifyByRules, denyReason } from "./classify.js";
import { runJudge, type JudgeClient } from "./judge.js";
import { fileLog, debugLogPath } from "./debug-log.js";

/**
 * Minimal shape of the "permission.asked" event this plugin cares about.
 *
 * Confirmed by live-tracing a real session, NOT from the SDK's published
 * `Event`/`Permission` types — those list a "permission.updated" event with
 * a `type`/`pattern`/`title` shaped payload, but the type opencode actually
 * emits on the wire is "permission.asked" with `permission`/`patterns`
 * fields instead. Treat the SDK's Event union as unreliable for this one.
 */
interface PermissionAskedProperties {
  id: string;
  sessionID: string;
  permission: string; // e.g. "bash", "edit", "webfetch" — NOT called `type` on the wire
  patterns?: string[];
  metadata: unknown;
  always?: string[];
  tool?: { messageID?: string; callID?: string };
}

/**
 * opencode auto-guard plugin.
 *
 * Auto-decides permission requests using a per-agent profile, deterministic
 * rules, and an intent-aware LLM judge for the gray zone. Inert until
 * `enabled` is true in the plugin's own config file (see config-file.ts) or
 * `AUTO_GUARD=on` is set.
 *
 * Implementation note: opencode exposes a `permission.ask` hook in its types
 * (mutate `output.status` in place), but in this build nothing invokes it —
 * confirmed by tracing the compiled binary. What *is* wired is the same
 * mechanism opencode's own `--auto` flag uses internally: a `"permission.asked"`
 * event on the generic `event` hook, answered via the public REST endpoint
 * `POST /session/{id}/permissions/{permissionID}`
 * (`client.postSessionIdPermissionsPermissionId`). So this plugin listens on
 * `event` and replies directly instead of mutating hook output. Confirmed
 * live: the event name and payload shape here were captured from a real
 * session, not inferred from (stale) published SDK types.
 */
export const AutoGuard: Plugin = async ({ client, worktree }) => {
  // Unconditional, independent of config/debug state: proves the plugin
  // factory actually ran in this process. console.error is not reliable
  // under opencode's TUI (may be swallowed), so this always also hits a
  // plain file — see debug-log.ts.
  fileLog("factory invoked; worktree =", worktree, "; this file =", debugLogPath());

  const store = new SessionStore();
  const verdictCache = new Map<string, Verdict>();
  const decided = new Set<string>(); // permission IDs already answered — avoid double replies
  const seenEventTypes = new Set<string>(); // for the "what event types actually flow through" trace
  let cfg: AutoGuardConfig = resolveConfig(undefined, process.env);

  async function refreshConfig(): Promise<void> {
    const raw = await loadRawConfig(worktree);
    cfg = resolveConfig(raw, process.env);
  }

  function log(...args: unknown[]): void {
    // console.error is intentionally NOT used here: opencode's TUI owns the
    // terminal (alternate screen buffer / raw mode), and raw stderr writes
    // from a plugin corrupt its rendering — confirmed live. File-only.
    if (!cfg.debug) return;
    fileLog(...args);
  }

  await refreshConfig();
  fileLog("config resolved; enabled =", cfg.enabled, "debug =", cfg.debug);
  log("loaded; enabled =", cfg.enabled);

  /**
   * Same rules-then-judge pipeline as before; returns undefined for "ask"
   * (leave it pending). `reason` is only populated for "deny" — opencode's
   * permission-reply schema accepts an optional feedback message on reject
   * (undocumented in the public SDK types but confirmed in the internal
   * PermissionReplyInput schema), which lets the agent see *why* and adjust
   * instead of the turn just stopping with no explanation.
   */
  async function decide(
    op: Operation,
    sessionID: string,
  ): Promise<{ decision: Decision; reason?: string } | undefined> {
    const state = store.get(sessionID);
    const profile = profileFor(cfg, state?.agent);
    log("ask", { agent: state?.agent, profile: profile.mode, type: op.kind, raw: op.raw });

    const outcome = classifyByRules(op, profile, worktree);
    if (outcome === "allow") {
      log("rules -> allow", op.command ?? op.path ?? op.kind);
      return { decision: "allow" };
    }
    if (outcome === "deny") {
      const reason = denyReason(op, profile);
      log("rules -> deny", op.command ?? op.path ?? op.kind, `(${reason})`);
      return { decision: "deny", reason };
    }
    if (outcome === "ask") return undefined;

    // Gray zone: judge it (cached per session + operation).
    const key = `${sessionID}:${op.kind}:${op.command ?? op.path ?? ""}`;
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
        return fallback === "deny"
          ? { decision: "deny", reason: "auto-guard: safety judge failed to run; denying by default." }
          : undefined;
      }
      verdictCache.set(key, verdict);
    }
    log("judge ->", verdict.verdict, `(${verdict.reason})`, op.command ?? op.path ?? op.kind);
    return { decision: verdict.verdict, reason: verdict.verdict === "deny" ? `auto-guard: ${verdict.reason}` : undefined };
  }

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

    event: async ({ event }) => {
      if (cfg.debug && !seenEventTypes.has(event.type)) {
        seenEventTypes.add(event.type);
        fileLog("event seen (first time) ->", event.type);
      }

      if (event.type === "session.deleted") {
        const id = (event as { properties?: { info?: { id?: string } } }).properties?.info?.id;
        if (id) store.delete(id);
        return;
      }

      // Cast: the SDK's published Event union doesn't include "permission.asked"
      // at all (confirmed stale against the real wire event — see the class
      // doc comment above), so TS can't verify this comparison structurally.
      if ((event.type as string) !== "permission.asked") return;
      const properties = (event as unknown as { properties: PermissionAskedProperties }).properties;
      fileLog("permission.asked; id =", properties.id, "session =", properties.sessionID, "permission =", properties.permission, "enabled =", cfg.enabled);

      if (!cfg.enabled) return; // inert: leave the human prompt untouched
      if (decided.has(properties.id)) return; // already answered this one
      decided.add(properties.id);

      const op = extractOperation({
        type: properties.permission,
        pattern: properties.patterns,
        metadata: properties.metadata,
      });
      const decided_ = await decide(op, properties.sessionID);
      if (!decided_) return; // "ask": leave the human prompt untouched
      const { decision, reason } = decided_;

      // `message` is undocumented in the public SDK's body type but present
      // in the internal PermissionReplyInput schema ({reply, message?}) —
      // see decide()'s doc comment. Typed loosely here, then cast at the
      // call site since the generated SDK type doesn't declare it.
      const body: { response: "once" | "always" | "reject"; message?: string } = {
        response: decision === "allow" ? "once" : "reject",
      };
      if (decision === "deny" && reason) body.message = reason;

      try {
        await client.postSessionIdPermissionsPermissionId({
          path: { id: properties.sessionID, permissionID: properties.id },
          body: body as { response: "once" | "always" | "reject" },
        });
        log("replied", decision, reason ? `(${reason})` : "", "to permission", properties.id);
      } catch (err) {
        log("reply error ->", String(err));
      }
    },
  };
};

export default AutoGuard;
