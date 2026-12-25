// @comment -- "Grok Build's terminal agent (grok, formerly the Cursor CLI) and its hook contract (.grok/hooks/*.json, Claude Code's file format): the payload carries hookEventName and workspaceRoot beside the snake_case fields; a refusal is Claude Code's permissionDecision deny, whose reason reaches the model cut to 256 characters; an after-edit additionalContext reaches the model, and systemMessage does not, so a card is handed over with the instruction to show it; at session start nothing reaches the model, and the first 256 characters of systemMessage are shown to the person. It also runs the hooks in .claude/settings.json. Checked live on 1.0.116. Pure."
import { commonPayload, forTheModel, str } from '../shared.mjs';

// A refusal's reason past this many characters is cut before the model sees it, so a longer one goes into a file the reason names (hooks/lib/refusal-file.mjs).
export const REASON_MAX = 256;
// additionalContext is cut at 10,000 characters.
export const CONTEXT_MAX = 9500;
// Grok Build runs other agents' hooks too (.claude/settings.json); these two fields together are its own payload.
export const claimsPayload = (p) => typeof p?.hookEventName === 'string' && typeof p?.workspaceRoot === 'string';
// Set for every hook Grok Build starts, whatever payload shape it sends, and not in the shell its agent uses.
export const runsHook = (env) => typeof env?.GROK_HOOK_EVENT === 'string' && env.GROK_HOOK_EVENT !== '';
// The shell Grok Build's agent uses names itself, so a command the agent runs by hand (session-start.mjs --briefing) knows who asked.
export const runsShell = (env) => Boolean(env?.GROK_AGENT || env?.GROK_SESSION_ID);
export function normalize(p, env) {
  const c = commonPayload(p, env, str(p.cwd) ?? str(p.workspaceRoot) ?? str(env.GROK_WORKSPACE_ROOT) ?? str(env.CLAUDE_PROJECT_DIR));
  return {
    sessionId: c.sessionId ?? str(p.sessionId),
    cwd: c.cwd,
    toolName: c.toolName ?? str(p.toolName),
    toolInput: p.tool_input && typeof p.tool_input === 'object' ? p.tool_input : p.toolInput && typeof p.toolInput === 'object' ? p.toolInput : {},
  };
}
export const guardAnswer = (reason) => (reason ? { hookSpecificOutput: { hookEventName: 'PreToolUse', permissionDecision: 'deny', permissionDecisionReason: reason } } : {});
export function cardsAnswer({ systemMessage = '', additionalContext = '' } = {}) {
  if (!systemMessage && !additionalContext) return {};
  const text = forTheModel(additionalContext, systemMessage);
  return { hookSpecificOutput: { hookEventName: 'PostToolUse', additionalContext: text.length > CONTEXT_MAX ? `${text.slice(0, CONTEXT_MAX - 1)}…` : text } };
}
export const displayMode = () => 'hook-card';
/** The session a command in the agent's shell belongs to. */
export const shellSession = (env) => str(env?.GROK_SESSION_ID);

// A hook's message past this many characters is cut before the person sees it.
export const MESSAGE_MAX = 256;
// What the person needs first from a card: whose it is, the threats, and what to do next.
const FIRST = [/^BRAVOS/, /^THREATS/, /^NEXT/, /^Join your team/, /then: bravos setup/];
// @comment -- "The Bravos card in the 256 characters Grok Build shows of a hook's message: rules and blank lines go, then whole lines are kept in the order that matters (the name, the threats, the next step or how to join, then the rest from the top) while they fit, and printed in the card's own order."
export function shortCard(card) {
  const lines = card.split('\n').map((l) => l.trimEnd()).filter((l) => l && !/^─+$/.test(l));
  const rank = (l) => { const i = FIRST.findIndex((re) => re.test(l)); return i === -1 ? FIRST.length : i; };
  const order = lines.map((l, i) => ({ l, i })).sort((a, b) => rank(a.l) - rank(b.l) || a.i - b.i);
  const kept = [];
  let left = MESSAGE_MAX + 1;
  for (const row of order) {
    const size = [...row.l].length + 1;
    if (size > left) continue;
    kept.push(row);
    left -= size;
  }
  return kept.sort((a, b) => a.i - b.i).map((r) => r.l).join('\n');
}

// The session-start answer: the card for the person, short enough to be shown whole; the briefing is sent too, but this agent gives it to nobody, so the instruction files have the agent run it.
export const sessionAnswer = (text, out = {}) => ({ ...(out.systemMessage ? { ...out, systemMessage: shortCard(out.systemMessage) } : out), hookSpecificOutput: { hookEventName: 'SessionStart', additionalContext: text } });
