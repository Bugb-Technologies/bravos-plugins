// @comment -- "Each scanner finding's one state, the same everywhere it is counted (the dashboard, bravos sast status, the briefing): New (found, not yet tested), Testing (a replay of its threat is running now), Confirmed (a test reproduced it), Not exploitable (a test tried and was refused; the control that stopped it is named), By design (an adopted decision record makes it the product), Not reached (nothing leads to it, or a test fixture), Could not test (the newest replay of its threat ended could not test, with the reason). Built only from what is already recorded: the newest SAST run, the threat model export, GuardLink's hypothesis ledger (the caller passes it, or null), the replay lock in the git folder and the replay receipts under the Bravos home. Never writes; a fact that cannot be read leaves the finding New rather than guessing. A New finding whose recorded test no longer counts (the code changed since, another weakness, no receipt or no commit named) is also counted apart as test again, so the states line says how many need a new test and how many were never tested."
import { CUT, cut } from './cut.mjs';
import { posixModelPaths, spawnSync } from './proc.mjs';
import { existsSync, readFileSync, readdirSync, statSync } from 'node:fs';
import { homedir } from 'node:os';
import { join } from 'node:path';
import { folderId, folderStateDir } from './plain-files.mjs';
import { claimId, readModel, samePair, sarifCwes, triageFinding } from './sast-link.mjs';
import { evidenceReader, evidenceReason } from './sast-evidence.mjs';
import { SAST_WORDS } from './sast-words.mjs';
import { findingByDesign, latestRun } from './sast.mjs';
import { allRecords } from './records.mjs';
import { SCALES, effectiveSeverity, sarifFor, sarifSeverities } from './severity.mjs';
import { refutedJudge, scopeConfirmed } from './test-result.mjs';

const arr = (v) => (Array.isArray(v) ? v : []);

/** The states in the order a reader works through them, with their words on the page. */
export const STATES = Object.freeze([
  ['confirmed', 'Confirmed'],
  ['testing', 'Testing'],
  ['new', 'New'],
  ['could-not-test', 'Could not test'],
  ['not-exploitable', 'Not exploitable'],
  ['protected', SAST_WORDS.states.protected.label],
  ['by-design', 'By design'],
  ['not-reached', 'Not reached'],
]);

// @comment -- "Which repository a replay record belongs to. Receipts live machine-wide under the Bravos home and name their kit by its path in the repository, which another repository can share (kit names come from the threat). A record counts for this repository only when its repository fingerprint (the root commit, written since this change) is one of this repository's root commits, or its checkout commit is in this repository's object store (one git cat-file --batch-check for all of them), which keeps clones and worktrees of one project together. A folder git cannot name (no git, or no commit yet) is fingerprinted by its real path (plain-files.mjs folderId), and its records count for it alone. A record with neither counts for none."
export function repoFingerprint(root) {
  const r = spawnSync('git', ['rev-list', '--max-parents=0', 'HEAD'], { cwd: root, encoding: 'utf8', timeout: 10000, stdio: ['ignore', 'pipe', 'ignore'] });
  return (r.status === 0 ? String(r.stdout).split('\n').filter((x) => /^[0-9a-f]{40}$/.test(x)).sort()[0] : null) ?? folderId(root);
}
export function ownRecords(root, records) {
  const roots = new Set(String(spawnSync('git', ['rev-list', '--max-parents=0', 'HEAD'], { cwd: root, encoding: 'utf8', timeout: 10000, stdio: ['ignore', 'pipe', 'ignore'] }).stdout ?? '').split('\n').filter(Boolean));
  if (!roots.size) roots.add(folderId(root));
  const checkouts = [...new Set(records.map((r) => r?.checkout).filter((c) => typeof c === 'string' && /^[0-9a-f]{40}$/.test(c)))];
  const known = new Set();
  if (checkouts.length) {
    const out = spawnSync('git', ['cat-file', '--batch-check'], { cwd: root, stdio: ['pipe', 'pipe', 'ignore'], input: checkouts.join('\n') + '\n', encoding: 'utf8', timeout: 20000, maxBuffer: 16 * 1024 * 1024 });
    for (const line of String(out.stdout ?? '').split('\n')) { const [sha, type] = line.split(' '); if (type === 'commit') known.add(sha); }
  }
  return records.filter((r) => (typeof r?.repo === 'string' && roots.has(r.repo)) || (typeof r?.checkout === 'string' && known.has(r.checkout)));
}

// GuardLink's hypothesis ledger, or null when it cannot be read: the evidence reader's (sast-evidence.mjs), the one every surface reads.
export { readLedger } from './sast-evidence.mjs';

// @comment -- "Every exposure claim GuardLink knows, with its key, place, severity and state, whether or not a ledger file exists yet (with none, every claim reads untested). readLedger is null then; this is what links a claim to its test and its finding before the first test is recorded. Null when GuardLink cannot answer."
export function readClaims(root, env = process.env) {
  const r = spawnSync('guardlink', ['hypothesis', 'list', '--json'], { cwd: root, env, encoding: 'utf8', timeout: 60000, maxBuffer: 32 * 1024 * 1024, stdio: ['ignore', 'pipe', 'ignore'] });
  try {
    const doc = JSON.parse(r.stdout);
    // A claim confirmed only by an @confirmed line in another file reads untested (ledger-confirmed.mjs).
    return Array.isArray(doc?.records) ? scopeConfirmed(doc.records) : null;
  } catch {
    return null;
  }
}

// @comment -- "The source @confirmed annotations GuardLink parses (guardlink parse, to stdout; nothing is written), each with its threat, asset, severity, place and description: the Pentests tab joins a test to the claim whose @confirmed names its @id. Null when GuardLink cannot answer."
export function readConfirmed(root, env = process.env, doc = readParsed(root, env)) {
  return Array.isArray(doc?.confirmed) ? doc.confirmed.map((c) => ({ threat: c?.threat ?? null, asset: c?.asset ?? null, severity: typeof c?.severity === "string" ? c.severity : null, description: typeof c?.description === 'string' ? cut(c.description, CUT.text) : '', location: { file: c?.location?.file ?? null, line: c?.location?.line ?? null } })) : null;
}

// @comment -- "The threat model as guardlink parse prints it, or null when GuardLink gives no answer: the dashboard reads the source @confirmed lines and the exposure titles from one run of it."
export function readParsed(root, env = process.env) {
  const r = spawnSync('guardlink', ['parse', '.', '--no-pretty'], { cwd: root, env, encoding: 'utf8', timeout: 120000, maxBuffer: 256 * 1024 * 1024, stdio: ['ignore', 'pipe', 'ignore'] });
  try {
    const doc = posixModelPaths(JSON.parse(r.stdout));
    return doc && typeof doc === 'object' ? doc : null;
  } catch {
    return null;
  }
}

// The controls the threat model names against each asset and threat (its @mitigates), for the Not exploitable line.
function controls(root) {
  const out = new Map();
  try {
    const doc = JSON.parse(readFileSync(join(root, '.guardlink', 'report.json'), 'utf8'));
    for (const m of arr(doc?.mitigations)) {
      const k = `${claimId(m?.asset)}|${claimId(m?.threat)}`;
      if (!out.has(k)) out.set(k, []);
      if (m?.control) out.get(k).push({ control: String(m.control), file: typeof m?.location?.file === 'string' ? m.location.file.replace(/^\.\//, '') : null });
    }
  } catch { /* no export */ }
  return out;
}
// The controls for one claim: those written in its own file when there are any, else every control on its asset and threat.
const controlsFor = (all, link) => { const list = all.get(`${claimId(link.asset)}|${claimId(link.threat)}`) ?? []; const own = list.filter((m) => m.file && m.file === link.file); return [...new Set((own.length ? own : list).map((m) => m.control))]; };

// @comment -- "What the replay tooling says about each claim right now: the claims a running replay is testing (the lock in the git folder names its kits' claim keys while its process lives), and each claim's newest receipt (under the Bravos home's replay evidence), kept when it ended could not test or not recorded with a reason."
export function replayFacts(root, env = process.env) {
  const testing = new Set();
  const latest = new Map();
  try {
    const gitDir = spawnSync('git', ['rev-parse', '--absolute-git-dir'], { cwd: root, encoding: 'utf8', timeout: 10000, stdio: ['ignore', 'pipe', 'ignore'] }).stdout.trim();
    const lock = join(gitDir || folderStateDir(root, env), 'bravos-replay.lock');
    const pid = Number(readFileSync(join(lock, 'pid'), 'utf8'));
    let alive = false;
    try { process.kill(pid, 0); alive = true; } catch (e) { alive = e?.code === 'EPERM'; }
    if (alive) for (const k of arr(JSON.parse(readFileSync(join(lock, 'claims.json'), 'utf8')))) testing.add(String(k));
  } catch { /* no replay running */ }
  const evidence = join(env.BRAVOS_HOME || join(homedir(), '.bravos'), 'replay-evidence');
  const found = [];
  const consider = (r) => { found.push(r); };
  const keep = (r) => {
    if (typeof r?.claimKey !== 'string' || typeof r?.at !== 'string') return;
    const prev = latest.get(r.claimKey);
    if (!prev || prev.at < r.at) latest.set(r.claimKey, { at: r.at, recorded: !!r.recorded, observed: r.observed ?? null, reason: typeof r.reason === 'string' ? cut(r.reason, CUT.reason) : null, kit: typeof r.kit === 'string' ? r.kit : null, grant: typeof r.grant === 'string' ? r.grant : null, sourceSha256: typeof r.sourceSha256 === 'string' ? r.sourceSha256 : null });
  };
  try {
    for (const run of readdirSync(evidence)) {
      const dir = join(evidence, run);
      if (run === 'could-not-test') {
        for (const f of readdirSync(dir)) { try { const r = JSON.parse(readFileSync(join(dir, f), 'utf8')); for (const k of arr(r?.claimKeys)) consider({ ...r, claimKey: k, recorded: false }); } catch { /* skip */ } }
        continue;
      }
      if (!/^replay-/.test(run)) continue;
      for (const kit of readdirSync(dir)) {
        const file = join(dir, kit, 'receipt.json');
        if (!existsSync(file) || statSync(file).size > 1024 * 1024) continue;
        try { consider(JSON.parse(readFileSync(file, 'utf8'))); } catch { /* skip */ }
      }
    }
  } catch { /* no evidence yet */ }
  // Only this repository's records: another repository's could share a claim key (a fork, a copied annotation).
  for (const r of ownRecords(root, found)) keep(r);
  return { testing, latest };
}

// @comment -- "The state of each finding in the newest run, by finding id, and the counts the headline gives: how many findings (every finding the analyzer kept, AI agent settings included, and every code finding it set aside on evidence: the total every page gives, sast-kinds.mjs kindCounts), how many can be reached (reached code, infrastructure or workflow, a dependency whose vulnerable function is called or a malicious package, a secret outside tests: sast-kinds.mjs canReach), how many in each state. A dependency whose vulnerable function is not known to be called is New with that said, never Not reached; an AI agent setting is New, to change or keep with a reason. A code finding's state is what the evidence reader (sast-evidence.mjs) decides, the same answer the gate, the lists and the agent question give: a test that got through is Confirmed (it wins over By design and over Not reached: a by-design guard that a test broke is a real bug), a test that showed it safe is Safe in testing, a check in the code an annotation names is Guarded in code, each with the reason and the date; a result that went stale is New and says test again, with what changed. Any other linked finding's state is its own claim's (the ledger record at that annotation's place, never another claim on the same asset and threat): Confirmed (or retest, confirmed before the code changed) wins over By design, then refuted is Not exploitable. Then a running replay is Testing, a newest receipt that ended could not test is Could not test, anything else is New."
export function findingStates(root, { ledger = null, env = process.env, run = latestRun(root) } = {}) {
  if (!run) return null;
  const model = readModel(root);
  // Whatever the caller passed: a claim confirmed only by an @confirmed line in another file reads untested (ledger-confirmed.mjs).
  ledger = scopeConfirmed(ledger);
  const cwes = sarifCwes(join(root, '.bravos', 'sast', run.name));
  // Each finding's effective severity (hooks/lib/severity.mjs), the one the view and the pre-PR gate use: a live key critical, a dead one low, a dependency at its advisory's rating.
  const sarif = sarifSeverities(join(root, '.bravos', 'sast', run.name));
  const bySeverity = Object.fromEntries(SCALES.map((k) => [k, 0]));
  const mitigations = controls(root);
  const facts = replayFacts(root, env);
  const evidence = evidenceReader({ root, env, model, cwes, ledger: ledger ?? null, report: run.report });
  let decisions = [];
  try { decisions = allRecords(root); } catch { decisions = []; }
  const byId = new Map();
  // A refuted record reads Safe in testing only when it counts (test-result.mjs: a receipt, the same weakness, nothing changed since), as in the gate.
  const judge = refutedJudge({ root, env, records: arr(ledger) });
  const counts = Object.fromEntries(STATES.map(([k]) => [k, 0]));
  let total = 0;
  let reached = 0;
  // New findings whose test no longer counts (stale, another weakness, no receipt, the code changed): counted apart, as test again.
  let testAgain = 0;
  for (const f of arr(run.report?.findings)) {
    const t = triageFinding(f, model, cwes);
    if (t.kind === 'set-aside') continue;
    total += 1;
    const id = String(f?.finding_id ?? '');
    const severity = effectiveSeverity(f, sarifFor(sarif, f)).ranked;
    let state;
    let detail = null;
    let claim = null;
    // An AI agent setting is counted in the total, as every page counts it, never as reached: a setting to change, or keep with the reason written down.
    if (t.kind === 'agent-settings') {
      byId.set(id, { state: 'new', detail: 'an AI agent setting: change it, or write down why it is needed', claim: null, severity, threat: null, asset: null, test: null });
      counts.new += 1;
      if (bySeverity[severity] !== undefined) bySeverity[severity] += 1;
      continue;
    }
    const ev = evidence.of(f);
    // The analyzer's evidence decides before the scan's reach: a finding a test confirmed at its own place is confirmed though the graph calls it unreached. A ledger result found by place alone keeps the older order (Not reached first).
    const decided = ev && ev.state !== 'open' && ev.source === 'analyzer';
    if (!decided && (t.kind === 'not-reached' || t.kind === 'fixture')) {
      state = 'not-reached';
      detail = t.kind === 'fixture' ? 'a secret in a test or fixture folder' : cut(String(t.reason ?? 'not reached from any entry point'), CUT.reason);
    } else {
      reached += t.kind === 'not-reached' || t.reach === 'unknown' ? 0 : 1;
      const designed = f?.finding_class === 'secret' ? null : findingByDesign(decisions, f);
      // The ledger record of the one claim this finding links to: the same asset and threat at the annotation's own place (its origin, else its code location). An analyzer join names no place: it takes the pair's record only when exactly one claim has that pair.
      const pair = t.link && ledger ? ledger.filter((r) => samePair(r, t.link)) : [];
      const at = (r, file, line) => file && Number.isInteger(line) && String(r?.file ?? '').replace(/^\.\//, '') === file && r?.line === line;
      // A join that names its claim's place (the analyzer's declared_at) takes the record at that place only: a line that moved since reads untested, never another place's result.
      const placed = t.link?.via === 'join' && t.link.originFile;
      let rec = t.link ? pair.find((r) => at(r, t.link.originFile, t.link.originLine)) ?? (placed ? null : pair.find((r) => at(r, t.link.file, t.link.line))) ?? null : null;
      let ambiguous = false;
      if (!rec && t.link?.via === 'join' && !placed) { if (pair.length === 1) rec = pair[0]; else ambiguous = pair.length > 1; }
      claim = rec?.key ?? null;
      const latest = rec ? facts.latest.get(rec.key) ?? null : null;
      const named = () => controlsFor(mitigations, t.link ?? {});
      const control = () => { const n = named(); return n.length ? `refused; the threat model's control for it: ${n.join(', ')}` : 'a test tried and was refused'; };
      const why = ev ? cut(evidenceReason(ev) ?? '', CUT.reason) : '';
      if (ev) {
        // A code finding: the evidence reader decides, and a stale result says test again, with what changed.
        if (ev.state === 'confirmed') { state = 'confirmed'; detail = designed ? `${why} A decision record makes it by design (${designed.label}), so its guard is ${ev.source === 'ledger' && !rec?.outcome ? 'in doubt' : 'broken'}.` : why; }
        else if (designed) { state = 'by-design'; detail = designed.label; }
        else if (ev.state === 'shown_safe_by_test') { state = 'not-exploitable'; const n = named(); detail = `${why}${n.length ? ` The threat model's control for it: ${n.join(', ')}.` : ''}`; }
        else if (ev.state === 'protected') { state = 'protected'; detail = why; }
        else if (rec && facts.testing.has(rec.key)) state = 'testing';
        else if (latest && !latest.recorded && latest.reason && /could not test/i.test(latest.reason)) { state = 'could-not-test'; detail = latest.reason; }
        else { state = 'new'; if (ev.stale) testAgain += 1; detail = ev.stale ? why : ev.ambiguous || ambiguous ? 'joined to more than one claim on its asset and threat, so its own test is not known' : t.link ? 'in the threat model, not tested yet' : t.reach === 'unknown' ? 'not in the threat model yet; reach not known' : 'not in the threat model yet'; }
      }
      // Its own claim's Confirmed wins over By design: a by-design guard that a test broke is a real bug (the 1.27.0 gate's rule).
      else if (rec?.state === 'confirmed') {
        state = 'confirmed';
        // With no outcome of its own, the record comes from an @confirmed line someone wrote: nothing on record reproduced it.
        const how = rec.outcome ? 'a test reproduced it' : 'marked @confirmed in the code, with no test result on record';
        detail = designed ? `${how}, though a decision record makes it by design (${designed.label}): its guard is ${rec.outcome ? 'broken' : 'in doubt'}` : how;
      }
      else if (rec?.state === 'retest') { state = 'confirmed'; detail = 'confirmed before; the code changed since, so replay it'; }
      else if (designed) { state = 'by-design'; detail = designed.label; }
      else if (rec?.state === 'refuted') {
        const exposure = model.find((e) => samePair(e, t.link) && e.originFile === String(rec.file ?? '').replace(/^\.\//, '') && e.originLine === rec.line);
        const v = judge.verdict([rec], { file: exposure?.file ?? t.link.file ?? null, cwes: [...arr(exposure?.refs), ...arr(rec?.external_refs), ...arr(cwes.get(id)).flatMap((x) => [...(x.cwes ?? [])])], threat: t.link.threat });
        if (v?.counts) { state = 'not-exploitable'; detail = control(); }
        else { state = 'new'; if (v) testAgain += 1; detail = v?.reason ?? 'in the threat model, not tested yet'; }
      }
      else if (rec && facts.testing.has(rec.key)) state = 'testing';
      else if (latest && !latest.recorded && latest.reason && /could not test/i.test(latest.reason)) { state = 'could-not-test'; detail = latest.reason; }
      else { state = 'new'; detail = ambiguous ? 'joined to more than one claim on its asset and threat, so its own test is not known' : t.malicious ? `${t.reason}${t.link ? '; in the threat model, not tested yet' : ''}` : f?.finding_class === 'dependency' && t.reach === 'unknown' ? `${t.reason}${t.link ? '; in the threat model, not tested yet' : ''}` : t.link ? 'in the threat model, not tested yet' : t.reach === 'unknown' ? 'not in the threat model yet; reach not known' : 'not in the threat model yet'; }
      byId.set(id, { state, detail, claim, severity, threat: t.link?.threat ?? null, asset: t.link?.asset ?? null, place: t.link?.file ? { file: t.link.file, line: t.link.line ?? null } : null, test: latest ? { kit: latest.kit, at: latest.at, grant: latest.grant } : null, evidence: ev ? { state: ev.state, reason: evidenceReason(ev), at: ev.at ?? null, source: ev.source, stale: ev.stale ?? null, ...(ev.via ? { via: ev.via } : {}) } : null });
      counts[state] += 1;
      if (bySeverity[severity] !== undefined) bySeverity[severity] += 1;
      continue;
    }
    byId.set(id, { state, detail, claim, severity, threat: t.link?.threat ?? null, asset: t.link?.asset ?? null, test: null, evidence: ev ? { state: ev.state, reason: evidenceReason(ev), at: ev.at ?? null, source: ev.source, stale: ev.stale ?? null, ...(ev.via ? { via: ev.via } : {}) } : null });
    counts[state] += 1;
  }
  return { run: run.name, total, reached, counts, testAgain, bySeverity, byId };
}

/** The states line bravos sast status and the briefing give: the headline, then each state's count that is not zero, in the dashboard's order (New split into new and test again: a result whose test no longer counts is not a new lead), then the effective severity of every finding not ruled out as not reached. */
export const stateLine = (s) => {
  if (!s) return null;
  const again = Math.min(s.testAgain ?? 0, s.counts.new ?? 0);
  const parts = STATES.flatMap(([k, label]) => (k === 'new' ? [[label, s.counts.new - again], [SAST_WORDS.evidence.testAgainLabel, again]] : [[label, s.counts[k]]])).filter(([, n]) => n);
  return `SAST states: ${headline(s)} ${parts.map(([label, n]) => `${label} ${n}`).join(' · ')}${severityText(s)}`;
};

// @comment -- "The severity part of the states line: the effective severity (hooks/lib/severity.mjs) of each finding that is not ruled out as not reached, at most five words; nothing when there are none, or for a states object from before the tally."
const severityText = (s) => {
  const parts = SCALES.filter((k) => s.bySeverity?.[k]).map((k) => `${k} ${s.bySeverity[k]}`);
  return parts.length ? `. By severity, not counting the not reached: ${parts.join(' · ')}` : '';
};

/** The one-line headline the dashboard, bravos sast status and the briefing all give. */
export const headline = (s) => (s ? `Of ${s.total} finding${s.total === 1 ? '' : 's'}, ${s.reached} can be reached. ${s.counts.confirmed} ${s.counts.confirmed === 1 ? 'is' : 'are'} confirmed.` : null);
