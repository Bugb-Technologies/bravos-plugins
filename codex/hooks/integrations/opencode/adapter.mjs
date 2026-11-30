// @comment -- "opencode's plugin calls bravos hook and translates a neutral answer itself: a refusal is { decision: 'deny', reason } (thrown or a blocked tool call), allowing is {}, and a card is additionalContext for the model with the instruction to show it, because the plugin cannot draw in the transcript. Pure."
import { commonPayload, forTheModel } from '../shared.mjs';

export const normalize = (p, env) => commonPayload(p, env);
export const guardAnswer = (reason) => (reason ? { decision: 'deny', reason } : {});
export const cardsAnswer = ({ systemMessage = '', additionalContext = '' } = {}) => (!systemMessage && !additionalContext ? {} : { additionalContext: forTheModel(additionalContext, systemMessage) });
export const displayMode = () => 'reply';

// The session-start answer: the card for the person (systemMessage, when there is one) and the briefing for the model.
export const sessionAnswer = (text, out = {}) => ({ ...out, hookSpecificOutput: { hookEventName: 'SessionStart', additionalContext: text } });
