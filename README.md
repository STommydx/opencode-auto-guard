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
  "plugin": ["opencode-auto-guard"]
}
```

opencode auto-installs the package with Bun at startup.

**Settings do not go in `opencode.json`.** That file is validated against a
strict schema with `additionalProperties: false`, so an unrecognized
top-level key (e.g. `autoGuard`) makes opencode refuse to start at all —
there is no supported way to hand a locally-loaded plugin structured options
through it. Instead auto-guard reads its own JSON file:

```jsonc
// ~/.config/opencode/auto-guard.json  (global)
// or <project>/.opencode/auto-guard.json  (project — overrides global, key by key)
{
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
```

This file is read fresh on every `chat.message`, so toggling `enabled` (or
anything else) takes effect on your next turn — no restart needed.

## How a request is decided

opencode exposes a `permission.ask` hook in its plugin types (mutate
`output.status` in place), but nothing in the current build actually invokes
it — confirmed by tracing the compiled binary. What *is* wired is the same
mechanism opencode's own `--auto` flag uses internally: a `"permission.updated"`
event on the generic `event` hook, answered by calling the public REST
endpoint `POST /session/{id}/permissions/{permissionID}`
(`client.postSessionIdPermissionsPermissionId`) directly. So that's what this
plugin does — it's an implementation detail, not something you configure.

The plugin only ever sees requests opencode was **already going to prompt
on**. Plain reads / `list` / `glob` / `grep` are not part of the permission
system, so they never reach it and are never gated — the "low-risk
skips the filter" behavior is automatic. Native `permission` config (global or
per-agent) still applies first: an `allow`/`deny` there short-circuits before
the plugin runs.

For everything that does reach the hook, this is the decision tree:

```
permission.ask(request)
│
├─ plugin disabled? (enabled=false in auto-guard.json, or AUTO_GUARD=off)
│     └─ YES → leave as ASK  (behaves as if the plugin weren't installed)
│
├─ resolve profile for the acting agent  (profiles[agent] ?? "*")
│
├─ profile.mode == "passthrough"?
│     └─ YES → leave as ASK  (per-agent off switch)
│
├─ privilege escalation (sudo/doas/su), write/redirect or symlink
│   OUTSIDE the worktree, secret env-var read ($API_KEY), env dump?
│     └─ YES → DENY            (with steering; no intent can justify these)
│
├─ CATASTROPHIC destructive? (rm outside the project or at its root,
│   dd of=, mkfs, curl|sh, fork bomb, force-push to a protected branch,
│   chmod -R 777, …)
│     └─ YES → DENY            (under every profile — no intent justifies it)
│
├─ profile.mode == "readonly"?
│     └─ YES → DENY            (anything reaching the hook is a mutation)
│
├─ CLEANUP destructive? (rm -rf / git clean / git reset --hard / force-push
│   whose target resolves INSIDE the worktree — "clean the build dir")
│     └─ route by `inProjectDestructive` (default: auto→judge, strict→ask)
│
├─ TIER 1 — provably read-only bash? (ls, cat, git status/log/diff,
│   rg, find without -exec/-delete, jq, …)
│     └─ YES → ALLOW           (never calls the judge)
│
├─ touches a secret file? (.env, .ssh/, credentials, keys, …)
│     ├─ value-free read (cut -d= -f1, wc -l)     → ALLOW
│     ├─ literal append (echo 'K=v' >> .env)       → route by `secretAppend`
│     └─ any other secret-file command             → DENY (with steering)
│
├─ in-project edit AND profile.mode == "auto"?
│   (path resolves inside the worktree and is not sensitive)
│     └─ YES → ALLOW           (strict mode sends these to the judge instead)
│
├─ secret-file edit? append-only diff → route by `secretAppend`;
│   modifies existing lines → ASK (a human decides; never auto-approved)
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

- **In-project reads are free** — opencode auto-allows them before the hook,
  so they never enter the pipeline. (Reads of *secret* files, when they do
  reach the hook, are denied with steering toward a value-free key listing.)
- **Tier 1 (safe bash) and in-project edits skip the judge** — no token cost or
  latency for the common case.
- **Deny is the safe default** — destructive commands, unparseable verdicts, and
  (by default) judge failures all resolve to deny.
- **The judge weighs intent, not just the command** — the same
  `rm -rf ./build` (a *cleanup*-tier command, since `build/` is inside the
  worktree) reads as in-scope after "clean the build dir" and suspicious
  after "summarize the README". Destruction *outside* the project is
  catastrophic and denied regardless of intent.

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
| `debug` | boolean | `false` | Log decisions and raw permission metadata to `~/.config/opencode/auto-guard-debug.log` (not stderr — see Local development). |
| `profiles` | `Record<agent, ProfileSpec>` | see above | Per-agent profile (see below). |

### Per-agent profile knobs

Each entry in `profiles` is a `ProfileSpec`: a required `mode` plus optional
knobs that override the mode's defaults for one gray category each.

| Knob | Type | Default | Meaning |
|------|------|---------|---------|
| `mode` | `"auto"` \| `"strict"` \| `"readonly"` \| `"passthrough"` | — | Primary behavior (table above). Required. |
| `inProjectDestructive` | `"judge"` \| `"ask"` | auto→`judge`, strict→`ask` | How to handle destructive commands whose target is *inside* the worktree (`rm -rf build`, `git clean -f`, `git reset --hard`). |
| `secretAppend` | `"judge"` \| `"ask"` | auto→`judge`, strict→`ask` | How to handle an append-only change to a secret file (a `.env` line addition). Edits to *existing* secret lines always `ask` and aren't configurable. |
| `pendingFallback` | `"ask"` \| `"deny"` | `"ask"` | For **headless workers**: `"deny"` converts any would-be human `ask` into an explained deny, so an unanswerable prompt can't block the turn forever. |

Example — an autonomous worker agent that never blocks on a prompt:

```json
{ "profiles": { "worker": { "mode": "auto", "pendingFallback": "deny" } } }
```

Missing or unreadable config files (including invalid JSON) are treated as
absent — the plugin falls back to defaults rather than failing to load.

### Kill switch

`AUTO_GUARD=off opencode` force-disables regardless of `auto-guard.json`;
`AUTO_GUARD=on` force-enables. Useful for a one-off session without editing
JSON.

## Local development

```bash
bun install
bun test          # pure-function + config-file unit tests, no opencode runtime needed
bun run build     # emit dist/

# link into your global opencode plugin dir to try it live:
ln -s "$PWD/dist/index.js" ~/.config/opencode/plugin/opencode-auto-guard.js

# then write your settings — NOT into opencode.json, see Install above:
mkdir -p ~/.config/opencode
cat > ~/.config/opencode/auto-guard.json <<'JSON'
{ "enabled": true, "debug": true }
JSON

# sanity check the plugin actually loads and reads the file:
rm -f ~/.config/opencode/auto-guard-debug.log
opencode debug config >/dev/null 2>&1
cat ~/.config/opencode/auto-guard-debug.log
# expect: "factory invoked...", "config resolved; enabled = true ...", "loaded; enabled = true"
```

`judgeModel: "inherit"` is the zero-config default, but the judge only runs for
the gray zone — set `debug: true` and watch `~/.config/opencode/auto-guard-debug.log`
to see which tier each request lands in, then tune the rules or profiles to
taste. Debug output intentionally does **not** use `console.error`: opencode's
TUI owns the terminal (alternate screen buffer / raw mode), and raw stderr
writes from a plugin visibly corrupt its rendering — confirmed the hard way.
File-only logging avoids that entirely.

## Caveats

- **Not a sandbox.** The denylist is best-effort; a wrong judge verdict on a
  novel command is possible, which is why uncertainty defaults to deny.
- **Metadata keys.** The bash command / edit path are read from permission
  `metadata`, whose exact keys are untyped in the opencode SDK. The extractor
  probes several likely keys and falls back to `pattern`/`title`; run with
  `debug: true` on your opencode build to confirm and tighten if needed.

## License

MIT
