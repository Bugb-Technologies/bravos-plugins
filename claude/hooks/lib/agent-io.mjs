// @comment -- "One place that knows how each coding agent hands an edit hook its payload and reads its answer, so the record guard (before an edit) and the cards hook (after one) speak every agent's shape: Claude Code and Codex (hookSpecificOutput), Cursor (.cursor/hooks.json preToolUse permission and postToolUse additional_context), Antigravity (.agents/hooks.json PreToolUse decision; its PostToolUse cannot reach the model, so notes wait for PreInvocation), and opencode and omp, whose plugins call bravos hook and translate a neutral { decision, reason } / { additionalContext } answer into a thrown error or a blocked tool call. Shapes were checked against each agent's docs and its installed build on 2026-11-28. Dependency-free and pure except the note queue, which writes only under the git directory."
import { mkdirSync, readFileSync, renameSync, rmSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';

export const HARNESSES = ['claude', 'codex', 'cursor', 'agy', 'opencode', 'omp'];
const SESSION = /^[A-Za-z0-9._-]{1,128}$/;
// Cursor drops additional_context longer than this (and blocks with failClosed), so a note is cut to fit.
const CURSOR_CONTEXT_MAX = 9500;

/** The --harness value a hook was started with; anything unknown reads as claude, the shape every hook began with. */
export function harnessArg(argv) {
  const i = argv.indexOf('--harness');
  const v = i >= 0 ? argv[i + 1] : 'claude';
  return HARNESSES.includes(v) ? v : 'claude';
}

const str = (v) => (typeof v === 'string' && v ? v : null);

// @comment -- "The fields a hook needs, read from whichever agent sent the payload: the session id (session_id; Cursor's conversation_id; Antigravity's conversationId), the folder to find the repository from (cwd; Cursor's workspace_roots; Antigravity's workspacePaths), the tool and its input (Antigravity nests both in toolCall). A Claude-registered hook that Cursor runs (Cursor loads .claude/settings.json by default, and its payload carries cursor_version) is read as Cursor, so its answer is in Cursor's shape."
export function normalize(harness, payload, env = process.env) {
  const p = payload && typeof payload === 'object' ? payload : {};
  const viaCursor = harness !== 'cursor' && typeof p.cursor_version === 'string';
  const h = viaCursor ? 'cursor' : harness;
  const roots = (xs) => (Array.isArray(xs) ? xs.find((x) => typeof x === 'string' && x) : null);
  if (h === 'agy') {
    const call = p.toolCall && typeof p.toolCall === 'object' ? p.toolCall : {};
    return { harness: h, viaCursor, sessionId: str(p.conversationId), cwd: roots(p.workspacePaths) ?? str(p.cwd), toolName: str(call.name), toolInput: call.args && typeof call.args === 'object' ? call.args : {} };
  }
  return {
    harness: h,
    viaCursor,
    sessionId: str(p.session_id) ?? str(p.conversation_id),
    cwd: h === 'cursor' ? roots(p.workspace_roots) ?? str(env.CURSOR_PROJECT_DIR) ?? str(p.cwd) : str(p.cwd) ?? str(env.CLAUDE_PROJECT_DIR),
    toolName: str(p.tool_name),
    toolInput: p.tool_input && typeof p.tool_input === 'object' ? p.tool_input : {},
  };
}

// @comment -- "The record guard's answer in the agent's own shape. Allowing prints the agent's empty answer where one is needed: Cursor blocks the edit on output that is not JSON, so it always gets {}. A refusal names the reason where that agent hands it to the model: Cursor's CLI builds the model's tool error from user_message, the server path from agent_message, so both carry it."
export function guardAnswer(harness, reason) {
  if (!reason) return harness === 'cursor' || harness === 'agy' || harness === 'opencode' || harness === 'omp' ? {} : null;
  if (harness === 'cursor') return { permission: 'deny', user_message: reason, agent_message: reason };
  if (harness === 'agy' || harness === 'opencode' || harness === 'omp') return { decision: 'deny', reason };
  return { hookSpecificOutput: { hookEventName: 'PreToolUse', permissionDecision: 'deny', permissionDecisionReason: reason } };
}

// @comment -- "The cards hook's answer in the agent's own shape: for the person a card (systemMessage) where the agent can show one, and for the model the line it must act on (additionalContext). Cursor shows a hook's output to the model only, so the card goes into additional_context with the instruction to show it, cut to fit Cursor's limit. Antigravity's PostToolUse cannot reach the model: its note is queued (queueNote) and this answer is {}. opencode and omp get both texts and put them in the tool result their plugin hands the model."
export function cardsAnswer(harness, { systemMessage = '', additionalContext = '' } = {}) {
  if (!systemMessage && !additionalContext) return harness === 'claude' || harness === 'codex' ? {} : {};
  if (harness === 'cursor') {
    const text = [additionalContext, systemMessage ? `Show the person this, as it is:\n${systemMessage}` : ''].filter(Boolean).join('\n');
    return { additional_context: text.length > CURSOR_CONTEXT_MAX ? `${text.slice(0, CURSOR_CONTEXT_MAX - 1)}…` : text };
  }
  if (harness === 'agy') return {};
  if (harness === 'opencode' || harness === 'omp') return { additionalContext: [additionalContext, systemMessage ? `Show the person this, as it is:\n${systemMessage}` : ''].filter(Boolean).join('\n') };
  return { ...(systemMessage ? { systemMessage } : {}), hookSpecificOutput: { hookEventName: 'PostToolUse', additionalContext } };
}

const noteFile = (commonDir, sessionId) => (commonDir && typeof sessionId === 'string' && SESSION.test(sessionId) && !sessionId.startsWith('.') ? join(commonDir, 'bravos', 'agent-notes', `${sessionId}.json`) : null);

// @comment -- "Antigravity's after-edit notes wait here until its next model call: one small file per session under the git directory (never committed), 0600, bounded to the last 20 notes. A failure to write loses the note, never the edit."
export function queueNote(commonDir, sessionId, text) {
  const file = noteFile(commonDir, sessionId);
  if (!file || !text) return false;
  try {
    let notes = [];
    try {
      const j = JSON.parse(readFileSync(file, 'utf8'));
      if (Array.isArray(j?.notes)) notes = j.notes.filter((n) => typeof n === 'string');
    } catch {
      /* none queued */
    }
    mkdirSync(join(file, '..'), { recursive: true, mode: 0o700 });
    const tmp = `${file}.tmp-${process.pid}`;
    writeFileSync(tmp, JSON.stringify({ notes: [...notes, text].slice(-20) }) + '\n', { mode: 0o600 });
    renameSync(tmp, file);
    return true;
  } catch {
    return false;
  }
}

// @comment -- "Hands Antigravity the notes waiting for this session, once, as its PreInvocation injectSteps system message (the nested { systemMessage: { systemMessage } } shape its hooks contract requires), and clears them. Nothing waiting: {}."
export function deliverNotes(commonDir, sessionId) {
  const file = noteFile(commonDir, sessionId);
  if (!file) return {};
  let notes = [];
  try {
    notes = JSON.parse(readFileSync(file, 'utf8'))?.notes ?? [];
    rmSync(file, { force: true });
  } catch {
    return {};
  }
  const text = (Array.isArray(notes) ? notes : []).filter((n) => typeof n === 'string' && n).join('\n\n');
  return text ? { injectSteps: [{ systemMessage: { systemMessage: text, metadata: { source: 'bravos' } } }] } : {};
}

// @comment -- "Whether the repository's .cursor/hooks.json registers this Bravos hook itself (bravos hook <name> --harness cursor). Then a copy that Cursor runs from .claude/settings.json stays quiet, so the person and the model hear each card and refusal once."
export function cursorRunsOwn(root, name) {
  try {
    return new RegExp(`\\bbravos hook ${name} --harness cursor\\b`).test(readFileSync(join(root, '.cursor', 'hooks.json'), 'utf8'));
  } catch {
    return false;
  }
}

const OWN_SETTINGS = { claude: '.claude/settings.json', codex: '.codex/hooks.json', agy: '.agents/hooks.json', cursor: '.cursor/hooks.json' };
// @comment -- "Whether the repository's own settings for this agent register the record guard (bravos hook record-guard --harness <agent>, not a plugin's --plugin form). Then a plugin's copy of the registration stays quiet, so the person and the model see the record once."
export function repoRunsOwn(root, harness) {
  const rel = OWN_SETTINGS[harness];
  if (!rel) return false;
  try {
    const text = readFileSync(join(root, rel), 'utf8');
    return [...text.matchAll(new RegExp(`bravos hook record-guard --harness ${harness}([^"\\n]*)`, 'g'))].some((m) => !/--plugin/.test(m[1]));
  } catch {
    return false;
  }
}
