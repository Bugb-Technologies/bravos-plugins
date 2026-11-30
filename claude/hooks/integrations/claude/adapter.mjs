// @comment -- "claude's hook contract (hooks.json / settings.json, hookSpecificOutput): the payload as sent, a refusal as a PreToolUse permissionDecision deny with its reason, a card as systemMessage for the person and additionalContext for the model, and where the startup picture is drawn. Checked against its docs (capabilities.json, checked.sources). Pure."
import { commonPayload } from '../shared.mjs';

export const normalize = (p, env) => commonPayload(p, env);
export const guardAnswer = (reason) => (reason ? { hookSpecificOutput: { hookEventName: 'PreToolUse', permissionDecision: 'deny', permissionDecisionReason: reason } } : null);
export const cardsAnswer = ({ systemMessage = '', additionalContext = '' } = {}) =>
  !systemMessage && !additionalContext ? {} : { ...(systemMessage ? { systemMessage } : {}), hookSpecificOutput: { hookEventName: 'PostToolUse', additionalContext } };
// @comment -- "Claude Code says where it runs: the terminal CLI draws the hook's systemMessage as a banner; the desktop app, IDE extensions and SDK do not, so the agent opens its first reply with the card. An older CLI that says nothing is the terminal."
export function displayMode(env = process.env) {
  const entry = String(env.CLAUDE_CODE_ENTRYPOINT ?? '');
  return entry === '' || entry === 'cli' ? 'banner' : 'reply';
}

// The session-start answer: the card for the person (systemMessage, when there is one) and the briefing for the model.
export const sessionAnswer = (text, out = {}) => ({ ...out, hookSpecificOutput: { hookEventName: 'SessionStart', additionalContext: text } });
