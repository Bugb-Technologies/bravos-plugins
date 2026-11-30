// @comment -- "bravos threat cards PostToolUse hook entry (Claude Code and Codex; Cursor postToolUse on Write; Antigravity PostToolUse, delivered at its next PreInvocation with --deliver; opencode and omp through their plugins): after an edit, shows the developer a card for each new critical or high exposure no test has confirmed or refuted (hooks/lib/cards.mjs), gives the agent one line to raise it, logs it for bravos watch and, when the person turned it on, sends a desktop notification. Silent when BRAVOS_THREAT_CARDS=off, when the person switched cards off (bravos prefs set cards off), or when it is the plugin's copy in a repository that registers its own; the no-record nudge has its own switch (bravos prefs set nudge off). Always exits 0; a failure shows nothing."
import { readFileSync, realpathSync } from 'node:fs';
import { basename, isAbsolute, join, relative } from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { agentLine, decideCards, notify, readSeen, renderCard, targetRecorded, writeSeen } from './lib/cards.mjs';
import { gitCommonDir, readPrefs } from './lib/prefs.mjs';
import { cardsAnswer, cursorRunsOwn, deliverNotes, harnessArg, normalize, queueNote } from './lib/agent-io.mjs';
import { audience } from './lib/audience.mjs';
import { logWatchEvent } from './lib/snapshot.mjs';
import { adoptedPrinciples, principlesForFile } from './lib/principles.mjs';
import { moduleNudgeLine, noRecordLine, readSession, realInput, recordAgentLine, recordCardKey, renderRecordCard, ruleChanges, ruleThreats, uncoveredFiles, writeSession } from './lib/record-guard.mjs';
import { allRecords } from './lib/records.mjs';
import { touchedFiles } from './lib/cards.mjs';
import { useBravosTools } from './lib/bravos-tools.mjs';

// Bravos's own guardlink and cxg first on PATH for everything this hook starts (hooks/lib/bravos-tools.mjs).
useBravosTools();

// @comment -- "The after-edit note about the company's security design principles: when the edited file matches the paths an adopted principle names, one line for the agent naming that principle and its statement, so it keeps to it while it works. Statements come from principles.md, fingerprint-checked, cleaned to one line and cut short."
function principleNote(root, toolInput) {
  const file = typeof toolInput?.file_path === 'string' ? toolInput.file_path : typeof toolInput?.path === 'string' ? toolInput.path : '';
  if (!file) return '';
  const rel = (isAbsolute(file) ? relative(root, file) : file).split('\\').join('/');
  if (!rel || rel.startsWith('..')) return '';
  const hits = principlesForFile(adoptedPrinciples(root), rel).slice(0, 3);
  if (!hits.length) return '';
  return `${rel} is under the team's security design principles: ${hits.map((p) => `${p.id} (${p.kind}) "${p.statement.slice(0, 200)}"`).join('; ')}. Keep to ${hits.length === 1 ? 'it' : 'them'}; if this change cannot, say so and ask the person (.guardlink/principles.md).`;
}

async function readPayload() {
  if (process.stdin.isTTY) return {};
  const read = (async () => {
    const chunks = [];
    for await (const c of process.stdin) chunks.push(c);
    return Buffer.concat(chunks).toString('utf8');
  })().catch(() => '');
  const raw = await Promise.race([read, new Promise((r) => setTimeout(() => r(''), 1000).unref())]);
  try {
    const p = JSON.parse(raw);
    return p && typeof p === 'object' ? p : {};
  } catch {
    return {};
  }
}

// @comment -- "The plugin's copy stays quiet where the repository registers its own cards (Claude Code, Codex, Antigravity or Cursor settings): its .bravos/hooks/cards.mjs, or the hook launcher (bravos hook cards). The copy the launcher runs is the repository's own, so it never defers."
function deferToRepo(root) {
  if (globalThis[Symbol.for('bravos.hook-launcher')] === true) return false;
  try {
    if (realpathSync(fileURLToPath(import.meta.url)) === realpathSync(join(root, '.bravos', 'hooks', 'cards.mjs'))) return false;
  } catch {
    /* no repository copy */
  }
  for (const f of ['.claude/settings.json', '.codex/hooks.json', '.agents/hooks.json', '.cursor/hooks.json']) {
    try {
      if (/\.bravos\/hooks\/cards\.mjs|\bbravos hook cards\b/.test(readFileSync(join(root, f), 'utf8'))) return true;
    } catch {
      /* not registered there */
    }
  }
  return false;
}

async function main() {
  let out = {};
  const asked = harnessArg(process.argv);
  let n = { harness: asked, viaCursor: false };
  let commonDir = null;
  try {
    if (process.env.BRAVOS_THREAT_CARDS === 'off') throw new Error('off');
    // A machine without Bravos gets only the session-start invitation: no threat cards.
    if (audience(process.env).kind === 'none') throw new Error('off');
    n = normalize(asked, await readPayload(), process.env);
    const top = spawnSync('git', ['rev-parse', '--show-toplevel'], { cwd: n.cwd || process.cwd(), encoding: 'utf8', timeout: 3000, stdio: ['ignore', 'pipe', 'ignore'] });
    if (top.status !== 0) throw new Error('not a repository');
    const root = top.stdout.trim();
    commonDir = gitCommonDir(root);
    if (deferToRepo(root)) throw new Error('repo copy');
    // Antigravity's PreInvocation: hand over what its after-edit hooks queued for this session, and nothing else.
    if (process.argv.includes('--deliver')) {
      process.stdout.write(JSON.stringify(n.harness === 'agy' ? deliverNotes(commonDir, n.sessionId) : {}) + '\n');
      process.exit(0);
    }
    // Cursor also runs the Claude Code registration; where it has its own, that one answers.
    if (n.viaCursor && cursorRunsOwn(root, 'cards')) throw new Error('cursor runs its own');
    const payload = { tool_name: n.toolName, tool_input: n.toolInput, session_id: n.sessionId };
    const note = principleNote(root, payload.tool_input);
    if (note) out = { hookSpecificOutput: { hookEventName: 'PostToolUse', additionalContext: note } };
    const prefs = readPrefs(commonDir);
    // Cards switched off show no card; the principles note and the no-record nudge (its own switch) still speak.
    const cardsOff = prefs.cards?.value === 'off';
    const harness = n.harness;
    const { cards, seen } = cardsOff ? { cards: [], seen: {} } : decideCards({ root, toolName: payload.tool_name, toolInput: payload.tool_input, seen: readSeen(commonDir) });
    // @comment -- "Security decision records after an edit: a new exposure of an adopted record rule's threat, or a removed check of one, is a card once per rule and file; and, from the first session, the first edit of a module the ledger says needs a record and has none gets one line per module per session (code with security claims outside the ledger, one per file), unless the person switched the nudge off. Only adopted records raise cards; a failure here leaves the threat cards as they are."
    let recordCards = [];
    let recordNote = '';
    try {
      const records = allRecords(root);
      const adopted = records.filter((r) => r.state === 'adopted');
      const files = touchedFiles(root, realInput(payload.tool_input));
      if (adopted.length && !cardsOff) {
        recordCards = ruleChanges(root, files, ruleThreats(root, adopted)).filter((c) => !seen[recordCardKey(c)]);
        for (const c of recordCards) seen[recordCardKey(c)] = new Date().toISOString();
      }
      // The no-record nudge speaks from the first session: no adopted record is needed, only the person not having switched it off.
      if (typeof payload.session_id === 'string' && prefs.nudge?.value !== 'off' && process.env.BRAVOS_RECORD_NUDGE !== 'off') {
        const s = uncoveredFiles(root, files, readSession(commonDir, payload.session_id), records);
        if ((s.files.length || s.modules.length) && writeSession(commonDir, payload.session_id, s.state)) recordNote = [s.modules.length ? moduleNudgeLine(s.modules) : '', s.files.length ? noRecordLine(s.files) : ''].filter(Boolean).join('\n');
      }
    } catch {
      recordCards = [];
      recordNote = '';
    }
    if (cards.length || recordCards.length) {
      writeSeen(commonDir, seen);
      const target = targetRecorded(root);
      const shown = cards.slice(0, 3);
      const more = cards.length - shown.length;
      const text = [
        ...(recordCards.length ? ['bravos · decision record', ...recordCards.slice(0, 3).map(renderRecordCard)] : []),
        ...(cards.length ? ['bravos · threat card', ...shown.map((c) => renderCard(c, { target, harness })), ...(more > 0 ? [`… and ${more} more: bravos watch lists them`] : []), 'Shown once per threat. bravos watch and the dashboard keep the list.'] : []),
      ].join('\n');
      out = { systemMessage: text, hookSpecificOutput: { hookEventName: 'PostToolUse', additionalContext: [recordCards.length ? recordAgentLine(recordCards) : '', cards.length ? agentLine(cards, { target, harness }) : '', note, recordNote].filter(Boolean).join('\n') } };
      for (const c of cards) logWatchEvent(root, { summary: `card: ${c.severity.toUpperCase()} ${c.threat} on ${c.asset} · ${c.file}${c.line ? `:${c.line}` : ''} · untested`, keys: [`bravos-card:${c.threat}`] });
      for (const c of recordCards) logWatchEvent(root, { summary: `record: ${c.record.id} ${c.rule.id} ${c.kind === 'break' ? 'broken' : 'check removed'} · ${c.file}`, keys: [`bravos-record:${c.record.id}`] });
      if (prefs.notify?.value === 'on' || process.env.BRAVOS_NOTIFY === 'on') {
        if (cards.length) notify(cards[0], basename(root), { root });
      }
    } else if (recordNote) {
      out = { hookSpecificOutput: { hookEventName: 'PostToolUse', additionalContext: [note, recordNote].filter(Boolean).join('\n') } };
    }
  } catch (e) {
    // Cards switched off still leave the principles note; anything else that failed shows nothing.
    if (!(e instanceof Error && e.message === 'cards off')) out = {};
  }
  // @comment -- "The answer in the agent's own shape (hooks/lib/agent-io.mjs). Antigravity's after-edit hook cannot reach the model, so its note waits for the next model call (PreInvocation, bravos hook cards --harness agy --deliver)."
  const said = { systemMessage: out.systemMessage ?? '', additionalContext: out.hookSpecificOutput?.additionalContext ?? '' };
  if (n.harness === 'agy' && (said.systemMessage || said.additionalContext)) queueNote(commonDir, n.sessionId, [said.additionalContext, said.systemMessage ? `Show the person this, as it is:\n${said.systemMessage}` : ''].filter(Boolean).join('\n'));
  out = n.harness === 'claude' || n.harness === 'codex' ? out : cardsAnswer(n.harness, said);
  process.stdout.write(JSON.stringify(out) + '\n');
  process.exit(0);
}

main();
