// @comment -- "What the per-agent adapters share: reading a string field, the first workspace root, the payload shape most agents send (session_id, cwd, tool_name, tool_input), and the 'show the person this' wrapping for agents that can only reach the model. Pure; no file or network access."
export const str = (v) => (typeof v === 'string' && v ? v : null);
export const firstRoot = (xs) => (Array.isArray(xs) ? xs.find((x) => typeof x === 'string' && x) : null);

/** The common payload: session_id (or Cursor's conversation_id), cwd (or the project dir the agent sets), tool_name and tool_input. */
export function commonPayload(p, env, cwd = str(p.cwd) ?? str(env.CLAUDE_PROJECT_DIR)) {
  return {
    sessionId: str(p.session_id) ?? str(p.conversation_id),
    cwd,
    toolName: str(p.tool_name),
    toolInput: p.tool_input && typeof p.tool_input === 'object' ? p.tool_input : {},
  };
}

/** For an agent that shows a hook's output to the model only: the model's line, then the card with the instruction to show it as it is. */
export const forTheModel = (additionalContext, systemMessage) => [additionalContext, systemMessage ? `Show the person this, as it is:\n${systemMessage}` : ''].filter(Boolean).join('\n');
