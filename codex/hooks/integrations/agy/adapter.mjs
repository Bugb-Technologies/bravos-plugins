// @comment -- "Antigravity's hook contract (.agents/hooks.json): the session is conversationId, the folder workspacePaths, and the tool and its input are nested in toolCall; a refusal is decision deny with its reason; its PostToolUse cannot reach the model, so a card is {} here and the note is queued for PreInvocation (lib/agent-io.mjs queueNote, deliverNotes). Pure."
import { firstRoot, str } from '../shared.mjs';

export function normalize(p) {
  const call = p.toolCall && typeof p.toolCall === 'object' ? p.toolCall : {};
  return { sessionId: str(p.conversationId), cwd: firstRoot(p.workspacePaths) ?? str(p.cwd), toolName: str(call.name), toolInput: call.args && typeof call.args === 'object' ? call.args : {} };
}
export const guardAnswer = (reason) => (reason ? { decision: 'deny', reason } : {});
export const cardsAnswer = () => ({});
export const displayMode = () => 'reply';

// @comment -- "Steps injected before the model's next call (SessionStart and PreInvocation): a systemMessage step is an object holding its own systemMessage string. No metadata: a live session on agy 1.4.12 (2026-11-29) showed that a step with metadata panics the hook caller ('cannot convert string to message') and is dropped, although the docs' example carries one; the same step without it reached the model."
export const systemStep = (text) => ({ systemMessage: { systemMessage: text } });
export const sessionAnswer = (text) => ({ injectSteps: [systemStep(text)] });
