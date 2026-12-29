// @comment -- "bravos threat cards PostToolUse hook entry (Claude Code and Codex; Cursor postToolUse on Write; Grok Build in the terminal PostToolUse; Antigravity PostToolUse, delivered at its next PreInvocation with --deliver; opencode and omp through their plugins): after an edit, shows the developer a card for each new critical or high exposure no test has confirmed or refuted (hooks/lib/cards.mjs), gives the agent one line to raise it, logs it for bravos watch and, when the person turned it on, sends a desktop notification. Silent when BRAVOS_THREAT_CARDS=off, when the person switched cards off (bravos prefs set cards off), or when it is the plugin's copy in a repository that registers its own; the no-record nudge has its own switch (bravos prefs set nudge off). Always exits 0; a failure shows nothing."
import { gitTopOf, judgingProjects, projectRootFrom } from './lib/project-root.mjs';
import { colourTerminal } from './lib/hook-card.mjs';
import { existsSync, readFileSync, realpathSync } from 'node:fs';
import { basename, join } from 'node:path';
import { realNearest, spawnSync } from './lib/proc.mjs';
import { fileURLToPath } from 'node:url';
import { agentLine, decideCards, notify, readSeen, renderCard, targetRecorded, writeSeen } from './lib/cards.mjs';
import { readPrefs, stateDir } from './lib/prefs.mjs';
import { cardsAnswer, deliverNotes, harnessArg, isShellTool, normalize, queueNote, runnerHasOwn, shellCommandOf } from './lib/agent-io.mjs';
import { changedFiles, readWatch, snapshot, writeFastPath, writeWatch } from './lib/shell-writes.mjs';
import { audience } from './lib/audience.mjs';
import { logWatchEvent } from './lib/snapshot.mjs';
import { notePresence } from './lib/presence.mjs';
import { jobPrompt, takeJob } from './lib/inbox.mjs';
import { decisionPromptLine, newDecisionChanges } from './lib/decision-changes.mjs';
import { readLedger } from './lib/ledger.mjs';
import { keyPrefix, mergeScoped, moduleNudgeLine, noRecordLine, readSession, realInput, scopeState, recordAgentLine, recordCardKey, renderRecordCard, ruleChanges, ruleHandover, ruleThreats, uncoveredFiles, writeSession } from './lib/record-guard.mjs';
import { readBindingRecords } from './lib/records.mjs';
import { readCoach } from './lib/coach.mjs';
import { touchedFiles } from './lib/cards.mjs';
import { preferBravosTools } from './lib/bravos-tools.mjs';

// Bravos's own guardlink and bravos-cxg first on PATH for everything this hook starts (hooks/lib/bravos-tools.mjs).
preferBravosTools();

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

// The folder a hook works in when git does not know it: the nearest folder at or above cwd holding .guardlink, or null.
function plainRoot(cwd) {
  let dir;
  try { dir = realpathSync(cwd); } catch { return null; }
  for (;;) {
    if (existsSync(join(dir, '.guardlink'))) return dir;
    const up = join(dir, '..');
    if (realpathSync(up) === dir) return null;
    dir = realpathSync(up);
  }
}

async function main() {
  let out = {};
  const asked = harnessArg(process.argv);
  let n = { harness: asked, runner: asked };
  let commonDir = null;
  let job = null;
  try {
    // A machine without Bravos gets only the session-start invitation: no threat cards.
    if (audience(process.env).kind === 'none') throw new Error('off');
    n = normalize(asked, await readPayload(), process.env);
    const top = spawnSync('git', ['rev-parse', '--show-toplevel'], { cwd: n.cwd || process.cwd(), encoding: 'utf8', timeout: 3000, stdio: ['ignore', 'pipe', 'ignore'] });
    // A folder git does not know is its own root when Bravos is set up in it (.guardlink there); its seen cards live under the Bravos home.
    // A project set up in a subfolder of its repository (apps/web) is its own root, from any folder inside it (hooks/lib/project-root.mjs).
    const root = projectRootFrom(n.cwd || process.cwd()) ?? (top.status === 0 ? top.stdout.trim() : plainRoot(n.cwd || process.cwd()));
    if (!root) throw new Error('not a Bravos folder');
    commonDir = stateDir(root);
    if (deferToRepo(root)) throw new Error('repo copy');
    // The session is working, on this tool and file (hooks/lib/presence.mjs); Antigravity's PreInvocation is a model call.
    notePresence(root, process.argv.includes('--deliver') ? { harness: n.harness, sessionId: n.sessionId, event: 'prompt' } : { harness: n.harness, sessionId: n.sessionId, event: 'tool', tool: n.toolName, toolInput: n.toolInput });
    // A job the desktop app queued for this session reaches the model after this tool call (hooks/lib/inbox.mjs).
    job = takeJob(root, n.sessionId, { via: process.argv.includes('--deliver') ? 'model call' : 'tool call' });
    if (process.env.BRAVOS_THREAT_CARDS === 'off') throw new Error('off');
    // Antigravity's PreInvocation: hand over what its after-edit hooks queued for this session, and nothing else.
    if (process.argv.includes('--deliver')) {
      if (job && n.harness === 'agy') queueNote(commonDir, n.sessionId, jobPrompt(job));
      process.stdout.write(JSON.stringify(n.harness === 'agy' ? deliverNotes(commonDir, n.sessionId) : {}) + '\n');
      process.exit(0);
    }
    // Cursor and Grok Build also run another agent's registration; where they have their own, that one answers.
    // Quiet only when every judging project registers the runner's own cards: they also hand over the outer project's record rules, which a nested settings file must not silence.
    const realRoot = realNearest(root);
    const gitTop = gitTopOf(root);
    const outer = gitTop ? judgingProjects([n.cwd || root, root], process.env).filter((d) => d !== realRoot) : [];
    if ([root, ...outer].every((r) => runnerHasOwn(r, 'cards', asked, n.runner))) throw new Error('the agent runs its own');
    const payload = { tool_name: n.toolName, tool_input: n.toolInput, session_id: n.sessionId };
    const prefs = readPrefs(commonDir);
    // Cards switched off show no card; the no-record nudge (its own switch) still speaks.
    const cardsOff = prefs.cards?.value === 'off';
    const harness = n.harness;
    const { cards, seen } = cardsOff ? { cards: [], seen: {} } : decideCards({ root, toolName: payload.tool_name, toolInput: payload.tool_input, seen: readSeen(commonDir) });
    // @comment -- "Security decision records after an edit: a new exposure of an adopted record rule's threat, or a removed check of one, is a card once per rule and file; and, from the first session, the first edit of a module the ledger says needs a record and has none gets one line per module per session (code with security claims outside the ledger, one per file), unless the person switched the nudge off. Only adopted records raise cards; a failure here leaves the threat cards as they are."
    let recordCards = [];
    let recordNote = '';
    let ruleNote = '';
    try {
      // The records are read once for this call; one that cannot be read is said, and nothing else about records runs.
      const bound = readBindingRecords(root);
      if (bound.error) ruleNote = `Bravos could not read the security decision records here (${bound.error}), so their rules were not handed over after this edit (bravos records check).`;
      const records = bound.records;
      const adopted = records.filter((r) => r.state === 'adopted');
      // @comment -- "After a shell call, the files it changed are the covered files whose content differs from the last look (taken before the call by the record guard, or after the last edit or shell call), since a command does not say what it writes. The first look in a repository only records the baseline. After an edit, the look is refreshed, so the edit is never taken for the shell's."
      const viaShell = isShellTool(payload.tool_name) && shellCommandOf(payload.tool_input) !== null;
      // @comment -- "Every judging project is checked after the call, not only the one the agent works in: where the top level and a subfolder are both set up, the outer project's covered files changed by a shell call or an edit get its cards and its rules too. Each project keeps its own fast-path literals and its own last look (shell-writes.mjs), so one project never overwrites or is compared with another's."
      const judged = [{ root, records, adopted }, ...outer.map((d) => {
        const b = readBindingRecords(d);
        const rs = b.error ? [] : b.records;
        return { root: d, records: rs, adopted: rs.filter((r) => r.state === 'adopted') };
      })];
      const look = (j) => {
        // The shell fast path's literals follow the records as they change (a record adopted, a path added).
        writeFastPath(commonDir, j.adopted, j.root);
        if (!viaShell) return touchedFiles(j.root, realInput(payload.tool_input));
        const before = j.adopted.length ? readWatch(commonDir, j.root) : null;
        const now = j.adopted.length ? snapshot(j.root, j.adopted) : null;
        if (now) writeWatch(commonDir, now, j.root);
        return before && now ? changedFiles(before, now) : [];
      };
      for (const j of judged) j.files = look(j);
      const files = judged[0].files;
      if (!cardsOff) {
        for (const j of judged.filter((x) => x.adopted.length)) {
          const fresh = ruleChanges(j.root, j.files, ruleThreats(j.root, j.adopted)).filter((c) => !seen[recordCardKey(c)]);
          for (const c of fresh) seen[recordCardKey(c)] = new Date().toISOString();
          recordCards.push(...fresh);
        }
      }
      // The no-record nudge speaks from the first session: no adopted record is needed, only the person not having switched it off.
      const session = typeof payload.session_id === 'string' ? payload.session_id : null;
      let state = session ? readSession(commonDir, session) : { read: {}, noRecord: {}, rules: {} };
      let dirty = false;
      if (session && prefs.nudge?.value !== 'off' && process.env.BRAVOS_RECORD_NUDGE !== 'off') {
        const ledger = readLedger(root, { records, review: false, files: [] });
        const s = uncoveredFiles(root, files, state, records, ledger);
        if (s.files.length || s.modules.length) {
          state = s.state;
          dirty = true;
          recordNote = [s.modules.length ? moduleNudgeLine(s.modules) : '', s.files.length ? noRecordLine(s.files) : ''].filter(Boolean).join('\n');
        }
        // @comment -- "The decision check after the same edit, under the same switch: new claims about data, flows or boundaries, or new code that decides access, aimed at the record that covers the file (amend it?), a module the ledger marked optional, a new module, or code no module owns. Raised once per record or module per session, never a block (hooks/lib/decision-changes.mjs)."
        const d = newDecisionChanges(root, files, state, { records, ledger });
        if (d.changes.length) {
          state = d.state;
          dirty = true;
          recordNote = [recordNote, decisionPromptLine(d.changes)].filter(Boolean).join('\n');
        }
      }
      // @comment -- "After every edit of a covered file, the enforced rules that bind it, for the agent to check its change against (ruleHandover), once per file per turn: a turn is one prompt where the agent has a prompt hook (the coach counts them), else a quarter of an hour. Not a card and not switched off with cards: it is how a rule keeps being checked after the first edit."
      // Each project's rules, with its session keys counted from the git top level (record-guard.mjs scopeState).
      const coach = session ? readCoach(commonDir, session) : null;
      const turn = coach ? `p${coach.prompts}` : `t${Math.floor(Date.now() / 900000)}`;
      const notes = [];
      for (const j of judged.filter((x) => x.adopted.length)) {
        const prefix = gitTop ? keyPrefix(gitTop, realNearest(j.root)) : '';
        const h = ruleHandover({ files: j.files, records: j.records, state: scopeState(state, prefix), turn: session ? turn : null, via: viaShell ? 'shell' : 'edit' });
        if (h.text) {
          notes.push(h.text);
          state = mergeScoped(state, h.state, prefix);
          dirty = true;
        }
      }
      if (notes.length) ruleNote = notes.join('\n\n');
      for (const j of judged) if (!viaShell && j.adopted.length && j.files.length) writeWatch(commonDir, snapshot(j.root, j.adopted), j.root);
      // The nudge speaks only when its once-per-session mark was saved, as before; the rules are short enough to repeat.
      if (session && dirty && !writeSession(commonDir, session, state)) recordNote = '';
    } catch {
      recordCards = [];
      recordNote = '';
      ruleNote = '';
    }
    if (cards.length || recordCards.length) {
      writeSeen(commonDir, seen);
      const target = targetRecorded(root);
      const shown = cards.slice(0, 3);
      const color = colourTerminal(process.env);
      const more = cards.length - shown.length;
      const text = [
        ...(recordCards.length ? recordCards.slice(0, 3).map((c) => renderRecordCard(c, { color })) : []),
        ...(cards.length ? [...shown.map((c) => renderCard(c, { target, harness, color })), ...(more > 0 ? [`… and ${more} more: bravos watch lists them`] : []), 'Shown once per threat. bravos watch and the dashboard keep the list.'] : []),
      ].join('\n\n');
      out = { systemMessage: text, hookSpecificOutput: { hookEventName: 'PostToolUse', additionalContext: [recordCards.length ? recordAgentLine(recordCards) : '', cards.length ? agentLine(cards, { target, harness }) : '', recordNote, ruleNote].filter(Boolean).join('\n') } };
      for (const c of cards) logWatchEvent(root, { summary: `card: ${c.severity.toUpperCase()} ${c.threat} on ${c.asset} · ${c.file}${c.line ? `:${c.line}` : ''} · untested`, keys: [`bravos-card:${c.threat}`] });
      for (const c of recordCards) logWatchEvent(root, { summary: `record: ${c.record.id} ${c.rule.id} ${c.kind === 'break' ? 'broken' : 'check removed'} · ${c.file}`, keys: [`bravos-record:${c.record.id}`] });
      if (prefs.notify?.value === 'on' || process.env.BRAVOS_NOTIFY === 'on') {
        if (cards.length) notify(cards[0], basename(root), { root });
      }
    } else if (recordNote || ruleNote) {
      out = { hookSpecificOutput: { hookEventName: 'PostToolUse', additionalContext: [recordNote, ruleNote].filter(Boolean).join('\n') } };
    }
  } catch (e) {
    // Cards switched off still leave the record notes; anything else that failed shows nothing.
    if (!(e instanceof Error && e.message === 'cards off')) out = {};
  }
  // @comment -- "The answer in the agent's own shape (hooks/lib/agent-io.mjs). Antigravity's after-edit hook cannot reach the model, so its note waits for the next model call (PreInvocation, bravos hook cards --harness agy --deliver)."
  if (job && commonDir && process.argv.includes('--deliver')) {
    // Cards are off, so the early answer above did not run: deliver the job on its own.
    if (n.harness === 'agy') queueNote(commonDir, n.sessionId, jobPrompt(job));
    process.stdout.write(JSON.stringify(n.harness === 'agy' ? deliverNotes(commonDir, n.sessionId) : {}) + '\n');
    process.exit(0);
  }
  if (job) out = { ...out, hookSpecificOutput: { hookEventName: 'PostToolUse', additionalContext: [out.hookSpecificOutput?.additionalContext, jobPrompt(job)].filter(Boolean).join('\n\n') } };
  const said = { systemMessage: out.systemMessage ?? '', additionalContext: out.hookSpecificOutput?.additionalContext ?? '' };
  if (n.harness === 'agy' && (said.systemMessage || said.additionalContext)) queueNote(commonDir, n.sessionId, [said.additionalContext, said.systemMessage ? `Show the person this, as it is:\n${said.systemMessage}` : ''].filter(Boolean).join('\n'));
  out = n.harness === 'claude' || n.harness === 'codex' ? out : cardsAnswer(n.harness, said);
  process.stdout.write(JSON.stringify(out) + '\n');
  process.exit(0);
}

main();
