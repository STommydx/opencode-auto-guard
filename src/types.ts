/** A concrete model reference opencode can prompt with. */
export type ModelRef = { providerID: string; modelID: string };

/**
 * How auto-guard treats requests for a given agent once they reach the
 * `permission.ask` hook (reads never reach it, so they are unaffected):
 *
 * - `auto`        rules decide the obvious cases; safe bash and in-project
 *                 edits are auto-allowed; everything else goes to the judge.
 * - `strict`      like `auto` but edits are NOT auto-allowed — they go to the
 *                 judge too. Only read-only bash is auto-allowed.
 * - `readonly`    anything that reaches the hook is a mutation, so deny it.
 *                 Pair with native `permission: { edit: "deny", bash: "deny" }`.
 * - `passthrough` never decide — leave the request as a normal human prompt.
 *                 This is the per-agent "off" switch.
 */
export type ProfileMode = "auto" | "strict" | "readonly" | "passthrough";

export type ProfileSpec = {
  mode: ProfileMode;
  /**
   * In-project destructive commands (rm -rf build, git clean -f, git reset
   * --hard, force-push to a non-protected branch). Default: auto → "judge"
   * (intent decides — "clean the build dir" should just work), strict → "ask".
   */
  cleanup?: "judge" | "ask";
  /**
   * Append-only edits to secret files (a .env diff that only ADDS lines).
   * Default: auto → "judge", strict → "ask".
   */
  secretAppend?: "judge" | "ask";
  /**
   * Edits that modify or remove existing lines in a secret file. Rare and
   * high-stakes — never auto-approved. Default: "ask" (human decides);
   * "deny" for unattended use.
   */
  secretRewrite?: "ask" | "deny";
  /**
   * What to do with a final "ask" outcome. "deny" converts it into an
   * explained rejection — for headless workers where nobody can answer a
   * pending prompt and an unanswered permission blocks the turn forever.
   */
  pendingFallback?: "ask" | "deny";
};

export interface AutoGuardConfig {
  /** Master switch. Defaults to false — the plugin is inert until enabled. */
  enabled: boolean;
  /** Model the safety judge uses. "inherit" reuses the acting session's model. */
  judgeModel: "inherit" | ModelRef;
  /** Reserved: include recent tool history in the judge context (cost lever). */
  includeHistory: boolean;
  /** What to do when the judge cannot run (session/model/API failure). */
  onError: "deny" | "ask";
  /** Emit verbose decisions + raw permission metadata to stderr. */
  debug: boolean;
  /** Per-agent profiles. Key by agent name; "*" is the fallback. */
  profiles: Record<string, ProfileSpec>;
}

/** Normalized view of a permission request, extracted defensively. */
export interface Operation {
  /** The permission type: "bash" | "edit" | "webfetch" | ... */
  kind: string;
  /** Shell command, when kind is bash-like. */
  command?: string;
  /** Target path, when kind is edit-like. */
  path?: string;
  /** Unified diff, when the permission carries one (edit does, live-confirmed). */
  diff?: string;
  /** The raw metadata blob, kept for debugging/judge context. */
  raw: unknown;
}

/** Per-session context captured from chat.message, read at permission time. */
export interface SessionState {
  agent: string;
  intent: string;
  model?: ModelRef;
}

export type Decision = "allow" | "deny" | "ask";

export interface Verdict {
  verdict: "allow" | "deny";
  reason: string;
}
