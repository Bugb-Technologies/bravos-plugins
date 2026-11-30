// @comment -- "Cursor's hook contract (.cursor/hooks.json): the session is conversation_id and the folder workspace_roots (or CURSOR_PROJECT_DIR); a refusal is permission deny with user_message (the CLI builds the model's tool error from it) and agent_message (the server path); allowing must still print {} (output that is not JSON blocks the edit); a hook's output reaches the model only, so a card goes into additional_context with the instruction to show it, cut to Cursor's limit. Pure."
import { commonPayload, firstRoot, forTheModel, str } from '../shared.mjs';

// Cursor drops additional_context longer than this (and blocks with failClosed), so a note is cut to fit.
export const CONTEXT_MAX = 9500;
// Cursor runs the hooks in .claude/settings.json too, and its payload says so with cursor_version: such a payload is Cursor's, whatever the hook was registered for.
export const claimsPayload = (p) => typeof p?.cursor_version === 'string';
export const normalize = (p, env) => commonPayload(p, env, firstRoot(p.workspace_roots) ?? str(env.CURSOR_PROJECT_DIR) ?? str(p.cwd));
export const guardAnswer = (reason) => (reason ? { permission: 'deny', user_message: reason, agent_message: reason } : {});
export function cardsAnswer({ systemMessage = '', additionalContext = '' } = {}) {
  if (!systemMessage && !additionalContext) return {};
  const text = forTheModel(additionalContext, systemMessage);
  return { additional_context: text.length > CONTEXT_MAX ? `${text.slice(0, CONTEXT_MAX - 1)}…` : text };
}
export const displayMode = () => 'reply';

// The session-start answer: additional_context reaches the model; Cursor shows nothing to the person from sessionStart.
export const sessionAnswer = (text) => ({ additional_context: text });
