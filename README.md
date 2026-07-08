# opencode-auto-guard

An "auto mode" for [opencode](https://opencode.ai) permissions: instead of
prompting you for every `edit` / `bash` / `webfetch`, this plugin decides
**allow / deny / ask** automatically using a per-agent profile, a set of
deterministic rules, and an intent-aware LLM judge for the gray zone.

It is a **guardrail, not a sandbox** — it reduces prompts and blocks the
obvious foot-guns, but it is not an isolation boundary. It ships **disabled by
default**; nothing changes until you turn it on.

## Install

```jsonc
// opencode.json
{
  "plugin": ["opencode-auto-guard"],
  "autoGuard": {
    "enabled": true,
    "judgeModel": "inherit",
    "onError": "deny",
    "debug": false,
    "profiles": {
      "plan": { "mode": "readonly" },
      "explore": { "mode": "readonly" },
      "build": { "mode": "auto" },
      "general": { "mode": "strict" }
    }
  }
}
```

opencode auto-installs the package with Bun at startup. The plugin reads its
settings from the top-level `autoGuard` config key.

## How a request is decided

opencode only invokes the plugin for requests it was **already going to prompt
on**. Plain reads / `list` / `glob` / `grep` are not part of the permission
system, so they never reach the plugin and are never gated — the "low-risk
skips the filter" behavior is automatic. Native `permission` config (global or
per-agent) still applies first: an `allow`/`deny` there short-circuits before
the plugin runs.

For everything that does reach the hook, this is the decision tree:

```
permission.ask(request)
│
├─ plugin disabled? (autoGuard.enabled=false or AUTO_GUARD=off)
│     └─ YES → leave as ASK  (behaves as if the plugin weren't installed)
│
├─ resolve profile for the acting agent  (autoGuard.profiles[agent] ?? "*")
│
├─ profile.mode == "passthrough"?
│     └─ YES → leave as ASK  (per-agent off switch)
│
├─ TIER 3 — destructive command? (rm -rf, dd of=, mkfs, curl|sh,
│   fork bomb, git push --force, chmod -R 777, …)
│     └─ YES → DENY            (under every profile)
│
├─ profile.mode == "readonly"?
│     └─ YES → DENY            (anything reaching the hook is a mutation)
│
├─ TIER 1 — provably read-only bash? (ls, cat, git status/log/diff,
│   rg, find without -exec/-delete, jq, …)
│     └─ YES → ALLOW           (never calls the judge)
│
├─ in-project edit AND profile.mode == "auto"?
│   (path resolves inside the worktree and is not sensitive:
│    .env, .git/, .ssh/, credentials, .opencode/, …)
│     └─ YES → ALLOW           (strict mode sends these to the judge instead)
│
└─ GRAY ZONE → ask the LLM judge
      • context: user's request (intent) + acting agent + the operation
      • runs in a throwaway session with tools disabled (cannot itself act)
      • cached per (session, operation)
      │
      ├─ verdict "allow" → ALLOW
      ├─ verdict "deny"  → DENY
      ├─ unparseable / uncertain → DENY
      └─ judge failed to run (session/model/API error)
            → onError:  "deny" → DENY   |   "ask" → leave as ASK
```

Key properties:

- **Reads are free** — they never enter the pipeline.
- **Tier 1 (safe bash) and in-project edits skip the judge** — no token cost or
  latency for the common case.
- **Deny is the safe default** — destructive commands, unparseable verdicts, and
  (by default) judge failures all resolve to deny.
- **The judge weighs intent, not just the command** — the same
  `rm -rf ./build` reads as in-scope after "clean the build dir" and
  suspicious after "summarize the README".

## Profiles

Each agent is mapped to a **mode**. `"*"` is the fallback for any agent not
listed.

| Mode | Safe bash | In-project edits | Other bash / edits | Reaches-hook mutation |
|------|-----------|------------------|--------------------|-----------------------|
| `auto` | allow | allow | judge | judge |
| `strict` | allow | judge | judge | judge |
| `readonly` | deny | deny | deny | deny |
| `passthrough` | ask | ask | ask | ask |

Built-in defaults: `plan` and `explore` → `readonly`, `general` → `strict`,
everything else (`*`) → `auto`. Anything you set in `profiles` is merged over
these.

Pair `readonly` agents with native config for defense in depth, so those
requests never even reach the plugin:

```jsonc
{
  "agent": {
    "plan": { "permission": { "edit": "deny", "bash": "deny" } }
  }
}
```

## Configuration reference

| Key | Type | Default | Meaning |
|-----|------|---------|---------|
| `enabled` | boolean | `false` | Master switch. Inert until `true`. |
| `judgeModel` | `"inherit"` \| `{providerID, modelID}` | `"inherit"` | Model the judge uses. `inherit` reuses the acting session's model. |
| `onError` | `"deny"` \| `"ask"` | `"deny"` | What to do when the judge cannot run. |
| `includeHistory` | boolean | `false` | Reserved: add recent tool history to judge context (cost lever). |
| `debug` | boolean | `false` | Log decisions and raw permission metadata to stderr. |
| `profiles` | `Record<agent, {mode}>` | see above | Per-agent mode. |

### Kill switch

`AUTO_GUARD=off opencode` force-disables regardless of config; `AUTO_GUARD=on`
force-enables. Useful for a one-off session without editing JSON.

## Local development

```bash
bun install
bun test          # pure-function unit tests, no opencode runtime needed
bun run build     # emit dist/

# link into your global opencode plugin dir to try it live:
ln -s "$PWD/dist/index.js" ~/.config/opencode/plugin/opencode-auto-guard.js
```

`judgeModel: "inherit"` is the zero-config default, but the judge only runs for
the gray zone — set `debug: true` to watch which tier each request lands in and
tune the rules or profiles to taste.

## Caveats

- **Not a sandbox.** The denylist is best-effort; a wrong judge verdict on a
  novel command is possible, which is why uncertainty defaults to deny.
- **Metadata keys.** The bash command / edit path are read from permission
  `metadata`, whose exact keys are untyped in the opencode SDK. The extractor
  probes several likely keys and falls back to `pattern`/`title`; run with
  `debug: true` on your opencode build to confirm and tighten if needed.

## License

MIT
