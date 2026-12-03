// @comment -- "One place that knows how each coding agent hands an edit hook its payload and reads its answer, so the record guard (before an edit) and the cards hook (after one) speak every agent's shape: Claude Code and Codex (hookSpecificOutput), Cursor (.cursor/hooks.json preToolUse permission and postToolUse additional_context), Antigravity (.agents/hooks.json PreToolUse decision; its PostToolUse cannot reach the model, so notes wait for PreInvocation), and opencode and omp, whose plugins call bravos hook and translate a neutral { decision, reason } / { additionalContext } answer into a thrown error or a blocked tool call. Shapes were checked against each agent's docs and its installed build on 2026-11-28. Dependency-free and pure except the note queue, which writes only under the git directory."
import { mkdirSync, readFileSync, renameSync, rmSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';

import * as claude from '../integrations/claude/adapter.mjs';
import * as codex from '../integrations/codex/adapter.mjs';
import * as cursor from '../integrations/cursor/adapter.mjs';
import * as agy from '../integrations/agy/adapter.mjs';
import * as opencode from '../integrations/opencode/adapter.mjs';
import * as omp from '../integrations/omp/adapter.mjs';
import { integration } from './integrations.mjs';

// @comment -- "Each agent's payload and answer shapes live in its own folder (hooks/integrations/<agent>/adapter.mjs) beside what it can do (capabilities.json); this module picks the adapter and keeps what is shared: the Cursor-runs-Claude's-hooks rule, Antigravity's note queue, and whether the repository runs its own copy."
const ADAPTERS = { claude, codex, cursor, agy, opencode, omp };
export const HARNESSES = Object.keys(ADAPTERS);
const SESSION = /^[A-Za-z0-9._-]{1,128}$/;
const adapter = (harness) => ADAPTERS[harness] ?? claude;

/** The --harness value a hook was started with; anything unknown reads as claude, the shape every hook began with. */
export function harnessArg(argv) {
  const i = argv.indexOf('--harness');
  const v = i >= 0 ? argv[i + 1] : 'claude';
  return HARNESSES.includes(v) ? v : 'claude';
}

// @comment -- "The fields a hook needs, read by the sending agent's adapter: the session id, the folder to find the repository from, the tool and its input. A Claude-registered hook that Cursor runs (Cursor loads .claude/settings.json by default, and its payload carries cursor_version) is read as Cursor, so its answer is in Cursor's shape."
export function normalize(harness, payload, env = process.env) {
  const p = payload && typeof payload === 'object' ? payload : {};
  // Another agent can run a hook registered for this one; its adapter recognises its own payload (claimsPayload).
  const via = HARNESSES.find((id) => id !== harness && ADAPTERS[id].claimsPayload?.(p));
  const h = via ?? harness;
  return { harness: h, viaCursor: via === 'cursor', ...adapter(h).normalize(p, env) };
}

/** The record guard's answer in the agent's own shape (its adapter's guardAnswer). */
export const guardAnswer = (harness, reason) => adapter(harness).guardAnswer(reason || '');

/** The cards hook's answer in the agent's own shape (its adapter's cardsAnswer). */
export const cardsAnswer = (harness, texts = {}) => adapter(harness).cardsAnswer(texts);

/** The session-start answer in the agent's own shape (its adapter's sessionAnswer): out holds what the person may see (systemMessage), text the briefing for the model. */
export const sessionAnswer = (harness, out, text) => adapter(harness).sessionAnswer(text, out);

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

// @comment -- "Hands Antigravity the notes waiting for this session, once, as its PreInvocation injectSteps system message (the agy adapter's systemStep: the nested { systemMessage: { systemMessage } } shape, with no metadata), and clears them. Nothing waiting: {}."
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
  return text ? { injectSteps: [agy.systemStep(text)] } : {};
}

// @comment -- "Whether the repository's .cursor/hooks.json registers this Bravos hook itself (bravos hook <name> --harness cursor). Then a copy that Cursor runs from .claude/settings.json stays quiet, so the person and the model hear each card and refusal once."
export function cursorRunsOwn(root, name) {
  try {
    return new RegExp(`\\bbravos hook ${name} --harness cursor\\b`).test(readFileSync(join(root, '.cursor', 'hooks.json'), 'utf8'));
  } catch {
    return false;
  }
}

// The agents whose own settings file registers hooks as JSON (capabilities.json wired.file); plugin-file agents have no such registration to defer to.
const ownSettings = (harness) => { const f = HARNESSES.includes(harness) ? integration(harness).wired?.file : null; return typeof f === 'string' && f.endsWith('.json') ? f : null; };
// @comment -- "Whether the repository's own settings for this agent register the record guard (bravos hook record-guard --harness <agent>, not a plugin's --plugin form). Then a plugin's copy of the registration stays quiet, so the person and the model see the record once."
export function repoRunsOwn(root, harness) {
  const rel = ownSettings(harness);
  if (!rel) return false;
  try {
    const text = readFileSync(join(root, rel), 'utf8');
    return [...text.matchAll(new RegExp(`bravos hook record-guard --harness ${harness}([^"\\n]*)`, 'g'))].some((m) => !/--plugin/.test(m[1]));
  } catch {
    return false;
  }
}

// @comment -- "Whether a tool is the agent's shell, by the name each agent gives it: Claude Code and Codex Bash (Codex also shell, exec_command, local_shell), Cursor Shell, Antigravity run_command, opencode and omp bash."
const SHELL_TOOL = /^(?:Bash|bash|shell|Shell|run_command|exec_command|local_shell|run_terminal_cmd)$/;
export const isShellTool = (name) => typeof name === 'string' && SHELL_TOOL.test(name);

// The fields a shell tool carries its command in, across the agents: Claude Code, Codex, Cursor's Shell, omp's and opencode's bash (command), Antigravity's run_command (CommandLine), and an argv array joined.
const COMMAND_KEYS = /^(?:command|cmd|commandline|command_line|script|argv|args)$/i;
// @comment -- "The command a shell tool call is about to run, read from whichever field the agent puts it in (command, Antigravity's CommandLine, an argv array joined); null when the call carries none. Only the tool input is read."
export function shellCommandOf(toolInput) {
  if (!toolInput || typeof toolInput !== 'object') return null;
  for (const [k, v] of Object.entries(toolInput)) {
    if (!COMMAND_KEYS.test(k)) continue;
    if (typeof v === 'string' && v) return v;
    if (Array.isArray(v) && v.every((x) => typeof x === 'string')) return v.join(' ');
  }
  return null;
}

// The bravos gate's entry in .guardlink/config.json pre_pr (src/guardlink.ts PRE_PR_ENTRY).
const PRE_PR_CHECK = /\.bravos\/hooks\/pre-pr\.mjs --check|\bbravos hook pre-pr\b/;
const runsPrePr = (c) => typeof c === 'string' && (c.includes('.bravos/hooks/pre-pr.mjs') || /\bbravos hook pre-pr(?![\w-])/.test(c));
const commandsIn = (list) => (Array.isArray(list) ? list : []).flatMap((e) => (e && typeof e === 'object' ? (Array.isArray(e.hooks) ? e.hooks : [e]) : [])).map((h) => h?.command).filter((c) => typeof c === 'string');
const readJson = (root, rel) => {
  try {
    return JSON.parse(readFileSync(join(root, rel), 'utf8'));
  } catch {
    return null;
  }
};
// @comment -- "Where this repository opted in to the pre-PR gate (bravos setup --pre-pr-hook), agent by agent: Claude Code's and Codex's PreToolUse, Cursor's preToolUse, Antigravity's bravos group, and the gate's entry in GuardLink's pre_pr list, the record setup writes for every agent (the one an opencode- or omp-only repository has, since their plugin files are the same in every repository). Read-only; an unreadable file reads as not opted in."
export function prePrWiring(root) {
  const settings = (rel) => commandsIn(readJson(root, rel)?.hooks?.PreToolUse).some(runsPrePr);
  return {
    claude: settings('.claude/settings.json'),
    codex: settings('.codex/hooks.json'),
    cursor: commandsIn(readJson(root, '.cursor/hooks.json')?.hooks?.preToolUse).some(runsPrePr),
    antigravity: commandsIn(readJson(root, '.agents/hooks.json')?.bravos?.PreToolUse).some(runsPrePr),
    guardlink: (Array.isArray(readJson(root, '.guardlink/config.json')?.pre_pr) ? readJson(root, '.guardlink/config.json').pre_pr : []).some((e) => PRE_PR_CHECK.test(String(e?.command ?? ''))),
  };
}
/** Whether the repository opted in to the pre-PR gate for any agent. */
export const prePrOptedIn = (root) => Object.values(prePrWiring(root)).some(Boolean);
