import type { AutoGuardConfig, ProfileSpec } from "./types.js";

/** Built-in per-agent profiles. Users' profiles are merged over these. */
export const DEFAULT_PROFILES: Record<string, ProfileSpec> = {
  "*": { mode: "auto" },
  plan: { mode: "readonly" },
  explore: { mode: "readonly" },
  general: { mode: "strict" },
};

export const DEFAULT_CONFIG: AutoGuardConfig = {
  enabled: false,
  judgeModel: "inherit",
  includeHistory: false,
  onError: "deny",
  debug: false,
  profiles: DEFAULT_PROFILES,
};

/**
 * Resolve the effective config from a plain settings object (already merged
 * from whatever file(s) it came from).
 *
 * Precedence: code defaults < `raw` < the AUTO_GUARD env override.
 * `AUTO_GUARD=off` force-disables, `AUTO_GUARD=on` force-enables.
 */
export function resolveConfig(
  raw: unknown,
  env: Record<string, string | undefined> = {},
): AutoGuardConfig {
  const user = (raw && typeof raw === "object" ? raw : {}) as Partial<AutoGuardConfig>;

  const cfg: AutoGuardConfig = {
    enabled: typeof user.enabled === "boolean" ? user.enabled : DEFAULT_CONFIG.enabled,
    judgeModel: user.judgeModel ?? DEFAULT_CONFIG.judgeModel,
    includeHistory:
      typeof user.includeHistory === "boolean"
        ? user.includeHistory
        : DEFAULT_CONFIG.includeHistory,
    onError: user.onError === "ask" ? "ask" : DEFAULT_CONFIG.onError,
    debug: typeof user.debug === "boolean" ? user.debug : DEFAULT_CONFIG.debug,
    // Merge profiles so users can override a single agent without losing the rest.
    profiles: { ...DEFAULT_PROFILES, ...(user.profiles ?? {}) },
  };

  const override = (env.AUTO_GUARD ?? "").trim().toLowerCase();
  if (override === "off" || override === "false" || override === "0") cfg.enabled = false;
  if (override === "on" || override === "true" || override === "1") cfg.enabled = true;

  return cfg;
}

export function profileFor(cfg: AutoGuardConfig, agent: string | undefined): ProfileSpec {
  if (agent && cfg.profiles[agent]) return cfg.profiles[agent];
  return cfg.profiles["*"] ?? { mode: "auto" };
}
