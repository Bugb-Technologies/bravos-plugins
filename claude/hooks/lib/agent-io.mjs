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
