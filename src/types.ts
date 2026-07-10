/** A concrete model reference opencode can prompt with. */
export type ModelRef = { providerID: string; modelID: string };

/**
 * How auto-guard treats a request for a given agent. Bash commands and edits
 * always reach the hook; reads reach it only when opencode is configured to
 * gate them (in-project reads are usually auto-allowed before the hook).
 *
 * - `auto`        rules decide the obvious cases; safe bash and in-project
 *                 edits are auto-allowed; everything else goes to the judge.
 * - `strict`      like `auto` but edits are NOT auto-allowed — they go to the
 *                 judge too. Only read-only bash is auto-allowed. (Effectively
 *                 `auto` with conservative defaults, not a distinct engine.)
 * - `readonly`    anything that reaches the hook is a mutation, so deny it.
 *                 Pair with native `permission: { edit: "deny", bash: "deny" }`.
 * - `passthrough` never decide — leave the request as a normal human prompt.
 *                 This is the per-agent "off" switch.
 */
export type ProfileMode = "auto" | "strict" | "readonly" | "passthrough";

/** Where a gray-zone category is routed: the LLM judge, or a human prompt. */
export type GrayRoute = "judge" | "ask";

export type ProfileSpec = {
  mode: ProfileMode;
  /**
   * In-project destructive commands (rm -rf build, git clean -f, git reset
   * --hard, force-push to a non-protected branch). Default: auto → "judge"
   * (intent decides — "clean the build dir" should just work), strict → "ask".
   * (Named to avoid colliding with the internal "cleanup" destructive tier.)
   */
  inProjectDestructive?: GrayRoute;
  /**
   * Append-only edits to secret files (a .env diff that only ADDS lines).
   * Default: auto → "judge", strict → "ask". Edits that modify/remove existing
   * secret lines are always a human "ask" and are not configurable.
   */
  secretAppend?: GrayRoute;
  /**
   * What to do with a final "ask" outcome. "deny" converts it into an
   * explained rejection — for headless workers where nobody can answer a
   * pending prompt and an unanswered permission blocks the turn forever.
   * This subsumes the old per-category `secretRewrite: "deny"`: a headless
   * profile denies every unanswerable ask, rewrites included.
   */
  pendingFallback?: "ask" | "deny";
};

export interface AutoGuardConfig {
  /** Master switch. Defaults to false — the plugin is inert until enabled. */
  enabled: boolean;
  /** Model the safety judge uses. "inherit" reuses the acting session's model. */
  judgeModel: "inherit" | ModelRef;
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
