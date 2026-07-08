import type { ModelRef, SessionState } from "./types.js";

/**
 * Tracks per-session context (agent, latest user intent, model) captured from
 * the `chat.message` hook, so the `permission.ask` hook — which receives none
 * of it — can read it back by sessionID.
 */
export class SessionStore {
  private map = new Map<string, SessionState>();

  update(
    sessionID: string,
    next: { agent?: string; intent?: string; model?: ModelRef },
  ): void {
    const prev = this.map.get(sessionID);
    this.map.set(sessionID, {
      agent: next.agent ?? prev?.agent ?? "",
      intent: next.intent ?? prev?.intent ?? "",
      model: next.model ?? prev?.model,
    });
  }

  get(sessionID: string): SessionState | undefined {
    return this.map.get(sessionID);
  }

  delete(sessionID: string): void {
    this.map.delete(sessionID);
  }
}

/** Join the text parts of a user message into a single intent string. */
export function intentFromParts(parts: Array<{ type: string; text?: string }>): string {
  return parts
    .filter((p) => p.type === "text" && typeof p.text === "string")
    .map((p) => (p.text as string).trim())
    .filter((t) => t !== "")
    .join("\n")
    .slice(0, 2000);
}
