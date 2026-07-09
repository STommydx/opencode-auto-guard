import type { Plugin } from "@opencode-ai/plugin";
import { createOpencodeClient } from "@opencode-ai/sdk/v2";
import type { AutoGuardConfig, Decision, ModelRef, Operation, Verdict } from "./types.js";
import { resolveConfig, profileFor } from "./config.js";
import { loadRawConfig } from "./config-file.js";
import { SessionStore, intentFromParts } from "./session-state.js";
import { extractOperation } from "./extract.js";
import { classifyByRules, finalizeAsk } from "./classify.js";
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
 * event on the generic `event` hook, answered via `POST /permission/{requestID}/reply`
 * (the `client` passed into the plugin only exposes the *deprecated*
 * `POST /session/{id}/permissions/{permissionID}` route — its payload schema
 * has no `message` field, so any feedback text sent through it is silently
 * dropped by validation, and a bare reject hard-stops the agent's turn by
 * design. The current route, `permission.reply({requestID, reply, message})`,
 * is only exposed on the `/v2` SDK client, so this plugin constructs one of
 * those itself — reusing the host client's transport, NOT dialing
 * `serverUrl`, which in TUI mode is a placeholder no server listens on (see
 * the comment at the construction site below). A non-empty `message` on
 * reject is what
 * makes opencode continue the turn with an explanation instead of aborting
 * it — confirmed by reading opencode's own source, not just observed
 * behavior.
 */
export const AutoGuard: Plugin = async ({ client, worktree, serverUrl, directory }) => {
  // Unconditional, independent of config/debug state: proves the plugin
  // factory actually ran in this process. console.error is not reliable
  // under opencode's TUI (may be swallowed), so this always also hits a
  // plain file — see debug-log.ts.
  fileLog("factory invoked; worktree =", worktree, "; this file =", debugLogPath());
  // Unconditional: the literal serverUrl value the plugin was handed. In TUI
  // mode this is a placeholder (http://localhost:4096) that nothing listens
  // on — see the transport comment below. Logged anyway so a future
  // regression is diagnosable from the log alone.
  fileLog("serverUrl =", serverUrl.toString(), "directory =", directory);

  // ROOT CAUSE of the long-standing "Unable to connect" reply failures:
  // in TUI mode opencode runs NO TCP server at all (Server.url is undefined;
  // the live process holds zero listening sockets — verified via /proc). The
  // `serverUrl` handed to plugins is then a hardcoded placeholder,
  // `http://localhost:4096`, that nothing listens on. The `client` opencode
  // passes in still works because it is constructed with an *in-process*
  // fetch (`Server.Default().app.fetch`) that dispatches straight into the
  // server's route handlers without any network — see opencode source,
  // packages/opencode/src/plugin/index.ts (v1.17.x). So a self-built v2
  // client MUST reuse that same transport instead of dialing serverUrl.
  // The generated hey-api client exposes it via `_client.getConfig().fetch`
  // (protected in TS, plain property at runtime); when a real server IS
  // listening, that fetch is just a thin wrapper over global fetch, so
  // reusing it is correct in both modes. Headers are carried over too so an
  // OPENCODE_SERVER_PASSWORD auth header survives.
  const transport =
    (
      client as unknown as {
        _client?: { getConfig?: () => { fetch?: typeof fetch; headers?: unknown } };
      }
    )._client?.getConfig?.() ?? {};
  fileLog("transport extracted from host client; fetch =", Boolean(transport.fetch), "headers =", Boolean(transport.headers));

  const v2 = createOpencodeClient({
    baseUrl: serverUrl.toString(),
    directory,
    fetch: transport.fetch,
    headers: transport.headers as Record<string, string> | undefined,
  });
  const store = new SessionStore();
  const verdictCache = new Map<string, Verdict>();
  const decided = new Set<string>(); // permission IDs already answered — avoid double replies
  // Sessions created by runJudge. Their permission asks are auto-denied
  // instead of judged: judging them spawns another judge session, which
  // happened live (judge read .env -> recursive judge #2 allowed it) before
  // tools were properly disabled. Kept as a second line of defense.
  const judgeSessions = new Set<string>();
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
   * Rules-then-judge pipeline; returns undefined for "ask" (leave it
   * pending). `reason` is only populated for "deny" — sent back as the
   * reject's `message` so the agent gets an explanation instead of a bare
   * hard stop. See the class doc comment for why that matters.
   */
  async function decide(
    op: Operation,
    sessionID: string,
  ): Promise<{ decision: Decision; reason?: string } | undefined> {
    const state = store.get(sessionID);
    const profile = profileFor(cfg, state?.agent);
    log("ask", { agent: state?.agent, profile: profile.mode, type: op.kind, raw: op.raw });

    const outcome = classifyByRules(op, profile, worktree);
    if (outcome.action === "allow") {
      log("rules -> allow", op.command ?? op.path ?? op.kind);
      return { decision: "allow" };
    }
    if (outcome.action === "deny") {
      log("rules -> deny", op.command ?? op.path ?? op.kind, `(${outcome.reason})`);
      return { decision: "deny", reason: outcome.reason };
    }
    if (outcome.action === "ask") {
      // pendingFallback ("deny" for headless workers) converts an otherwise
      // human-pending prompt into an explained rejection — nobody is there
      // to answer, and an unanswered permission blocks the turn forever.
      const fallback = finalizeAsk(profile);
      log(
        fallback ? "rules -> ask, headless fallback -> deny" : "rules -> ask (left to human)",
        op.command ?? op.path ?? op.kind,
      );
      return fallback;
    }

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
          judgeSessions,
          undefined,
          outcome.category,
        );
      } catch (err) {
        const fallback: Decision = cfg.onError; // "deny" | "ask"
        log("judge error ->", fallback, String(err));
        if (fallback === "deny")
          return { decision: "deny", reason: "auto-guard: safety judge failed to run; denying by default." };
        return finalizeAsk(profile);
      }
      verdictCache.set(key, verdict);
    }
    log("judge ->", verdict.verdict, `(${verdict.reason})`, op.command ?? op.path ?? op.kind);
    return { decision: verdict.verdict, reason: verdict.verdict === "deny" ? `auto-guard: ${verdict.reason}` : undefined };
  }

  return {
    "chat.message": async (input, output) => {
      // Judge sessions are the plugin's own throwaway prompts — don't let
      // their synthetic "user request" overwrite anything or count as intent.
      if (judgeSessions.has(input.sessionID)) return;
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

      // A permission ask coming FROM a judge session means the judge tried
      // to act despite tools being disabled — deny it outright rather than
      // judging it (which would recurse) or leaving it to the human (which
      // would strand a prompt the user never initiated).
      if (judgeSessions.has(properties.sessionID)) {
        log("deny (judge session tried to act)", properties.id);
        try {
          await v2.permission.reply(
            {
              requestID: properties.id,
              reply: "reject",
              message: "auto-guard: judge sessions may not use tools.",
              directory,
            },
            { throwOnError: true },
          );
        } catch (err) {
          log("reply error ->", String(err));
        }
        return;
      }

      const op = extractOperation({
        type: properties.permission,
        pattern: properties.patterns,
        metadata: properties.metadata,
      });
      const decided_ = await decide(op, properties.sessionID);
      if (!decided_) return; // "ask": leave the human prompt untouched
      const { decision, reason } = decided_;

      // A non-empty `message` on reject is REQUIRED for the turn to continue
      // (see the class doc comment) — never send an empty one.
      const message =
        decision === "deny"
          ? (reason ?? "auto-guard: this action was automatically denied by policy.")
          : undefined;

      try {
        // throwOnError defaults to false on every generated SDK method — a
        // non-2xx response (e.g. 404 if this lands on the wrong directory-
        // scoped instance, 401 if OPENCODE_SERVER_PASSWORD is set) otherwise
        // resolves "successfully" with an .error field we'd never inspect,
        // looking byte-for-byte identical to success in the debug log.
        // `directory` is also re-sent per-call (not just at client
        // construction) — matches what opencode's own TUI does for this
        // exact call (sync.tsx), not just what the client defaults to.
        await v2.permission.reply(
          {
            requestID: properties.id,
            reply: decision === "allow" ? "once" : "reject",
            message,
            directory,
          },
          { throwOnError: true },
        );
        log("replied", decision, reason ? `(${reason})` : "", "to permission", properties.id);
      } catch (err) {
        log("reply error ->", String(err));
      }
    },
  };
};

export default AutoGuard;
