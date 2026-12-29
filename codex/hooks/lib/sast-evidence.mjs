// @comment -- "The one reader of what decided a code finding, for every surface that shows or judges one: the pre-PR gate and the CI judge (sast-gate.mjs), bravos sast candidates and its queue, bravos sast status and the briefing (finding-state.mjs), the local dashboard and the desktop view model (src/dashboard-sast.ts), bravos graph security-review (src/security-context.ts) and the SARIF CI uploads (sast-words.mjs sarifWithWords). The order is the analyzer's: a fresh test that got through (confirmed), then a fresh test that showed it safe (shown_safe_by_test), then a check in the code an annotation names (protected), then the scan (open). When the report carries the analyzer's evidence_state it decides, and the ledger is not read for it. A report from an older analyzer carries none: then the finding's own claim in GuardLink's test ledger decides, and a refuted result counts only while git shows no file changed since its test (GuardLink notices a change inside the tested function only, so a weakened check in another file would leave it refuted). A result that went stale is open and says test again, with what changed. Read only."
import { spawnSync } from './proc.mjs';
import { atRev } from './git-paths.mjs';
import { scopeConfirmed } from './ledger-confirmed.mjs';
import { changedFiles, changedSinceTest, checkoutOf, fingerprintOf, outcomeAt, outcomeBy, refutedVerdict } from './test-result.mjs';
// Git's changes since a test, and whether a refuted result counts: the one rule every reader shares (test-result.mjs).
export { changedFiles, changedSinceTest };
import { analyzerEvidence, commitOnlyStale, evidenceApplies } from './sast-kinds.mjs';
import { linkFinding, samePair } from './sast-link.mjs';
import { evidenceWords, SAST_WORDS } from './sast-words.mjs';

const arr = (v) => (Array.isArray(v) ? v : []);
const W = SAST_WORDS.evidence;
const fill = (s, vars) => String(s).replace(/\{(\w+)\}/g, (m, k) => (k in vars ? String(vars[k]) : m));
const day = (at) => (typeof at === 'string' && at.length >= 10 ? at.slice(0, 10) : 'an unknown date');
const norm = (f) => (typeof f === 'string' ? f.replace(/^\.\//, '') : null);

/** GuardLink's hypothesis ledger (guardlink hypothesis list --json), or null when it cannot be read; a claim confirmed only by an @confirmed line in another file reads untested (ledger-confirmed.mjs). */
export function readLedger(root, env = process.env) {
  const r = spawnSync('guardlink', ['hypothesis', 'list', '--json'], { cwd: root, env, encoding: 'utf8', timeout: 60000, maxBuffer: 32 * 1024 * 1024, stdio: ['ignore', 'pipe', 'ignore'] });
  try {
    const doc = JSON.parse(r.stdout);
    return doc?.ledger === 'present' && Array.isArray(doc.records) ? scopeConfirmed(doc.records) : null;
  } catch {
    return null;
  }
}

// @comment -- "The ledger records of the one claim a finding links to: the same asset and threat at the place its annotation is written (as GuardLink's ledger names it), else at the code place of a claim linked by reference or place. An analyzer join takes the place it names (declared_at); one that names none takes a place only when the threat model holds exactly one exposure of that pair, else when the ledger holds exactly one record of it; more than one is ambiguous, and settles nothing. Never by threat name alone, so one tested look-alike never settles its siblings."
// @mitigates #sast-findings against #unreviewed-finding using #sast-new-reached-gate -- "a test result settles only the finding linked to the claim at that place; a sibling exposure of the same threat stays untested"
export function claimRecords(link, ledger, model) {
  if (!link) return { recs: [], ambiguous: false };
  const pair = arr(ledger).filter((r) => samePair(r, link));
  const at = (file, line) => (file && Number.isInteger(line) ? pair.filter((r) => norm(r?.file) === file && r?.line === line) : []);
  if (link.via !== 'join') {
    const own = at(norm(link.originFile), link.originLine);
    return { recs: own.length ? own : at(norm(link.file), link.line), ambiguous: false };
  }
  // A join that names its claim's place (the analyzer's declared_at) takes the records at that place only: a line that moved reads untested.
  if (link.originFile) return { recs: at(norm(link.originFile), link.originLine), ambiguous: false };
  const same = arr(model).filter((e) => samePair(e, link));
  if (same.length === 1 && same[0].originFile && Number.isInteger(same[0].originLine)) return { recs: at(norm(same[0].originFile), same[0].originLine), ambiguous: false };
  if (same.length > 1) return { recs: [], ambiguous: true };
  return pair.length === 1 ? { recs: pair, ambiguous: false } : { recs: [], ambiguous: pair.length > 1 };
}

// @comment -- "The decision from a claim's ledger records, for a report with no evidence of its own: any confirmed record is confirmed (one with no outcome of its own comes from an @confirmed line someone wrote, and its reason says no test is on record); a result GuardLink marks for retest (the code under it changed) is open, to test again; every record refuted is shown safe only when test-result.mjs counts it (a Bravos receipt, the tested class in the claim's CWE family, a real date, nothing changed since by git), else open with its reason; anything else is open."
export function ledgerDecision(recs, { changes, now = Date.now(), file = null, cwes = [], threat = null } = {}) {
  if (!recs.length) return null;
  const test = (r) => ({ outcome: r?.outcome?.outcome ?? r?.state ?? null, at: outcomeAt(r), by: outcomeBy(r) });
  const confirmed = recs.find((r) => r?.state === 'confirmed');
  if (confirmed) return { state: 'confirmed', reason: !confirmed.outcome ? W.confirmedByHand : outcomeAt(confirmed) ? fill(W.confirmed, { date: day(outcomeAt(confirmed)) }) : W.confirmedUndated, at: outcomeAt(confirmed), stale: null, test: test(confirmed) };
  const retest = recs.find((r) => r?.state === 'retest' || r?.expired === true);
  if (retest) {
    const prev = retest?.previous?.outcome ?? retest?.outcome?.outcome ?? null;
    const at = retest?.previous?.at ?? outcomeAt(retest);
    const what = 'the code under the claim';
    return { state: 'open', reason: prev === 'confirmed' ? fill(W.staleReal, { date: day(at) }) : fill(W.staleSafe, { date: day(at), what }), at, stale: { what, at, action: W.testAgain }, test: test(retest) };
  }
  const v = refutedVerdict(recs, { changes, file, cwes, threat, now });
  if (!v) return { state: 'open', reason: null, at: null, stale: null, test: null };
  const newest = [...recs].sort((a, b) => String(outcomeAt(b) ?? '').localeCompare(String(outcomeAt(a) ?? '')))[0];
  if (v.counts) return { state: 'shown_safe_by_test', reason: v.reason, at: v.at, stale: null, test: test(newest) };
  return { state: 'open', reason: v.reason, at: v.at, stale: { what: v.what, at: v.at, action: W.testAgain }, test: test(newest) };
}

// @comment -- "One reader per run. of(f) gives a code finding's evidence: { state (confirmed, shown_safe_by_test, protected, open), reason (one plain sentence, or null when nothing decided it), at (the deciding test's date), stale (what changed, for a result to test again), source (analyzer, ledger, or none), setAside (shown safe or protected: neither blocks nor warns), link, recs, ambiguous }; null for any other kind, which keeps its own rules. The analyzer's state wins whenever the report carries evidence (analysis.evidence, or the finding's own key): then the ledger is never read for that finding. The ledger, when the caller does not pass it, and git's changes are each read once, only when a finding needs them."
export function evidenceReader({ root, env = process.env, model = [], cwes = new Map(), ledger, report = null, now = Date.now() } = {}) {
  const reportKnows = !!(report && typeof report === 'object' && report.analysis && typeof report.analysis.evidence === 'object' && report.analysis.evidence);
  let records = ledger;
  const ledgerRecords = () => {
    if (records === undefined) records = root ? readLedger(root, env) : null;
    // A ledger the caller passed is scoped here too: a claim confirmed only by an @confirmed line in another file reads untested.
    records = scopeConfirmed(records);
    return records;
  };
  let changes;
  const gitChanges = () => {
    if (changes !== undefined) return changes;
    const refuted = arr(ledgerRecords()).filter((r) => r?.state === 'refuted');
    const oldest = refuted.map(outcomeAt).filter((a) => a && !Number.isNaN(Date.parse(a))).sort()[0];
    // Each result whose receipt carries the fingerprint of the code it tested is compared with the code now; else with the commit it names (test-result.mjs).
    changes = oldest && root ? changedFiles(root, env, oldest, { checkouts: refuted.map(checkoutOf), fingerprint: refuted.some(fingerprintOf) }) : null;
    return changes;
  };
  // @comment -- "The analyzer's answer stands, with one exception: its open refutation went stale only for its commit (evidence.test.stale_kind checkout_missing, differs_from_checkout or walk_too_large), the ledger record it names (same receipt) is on this finding's claim, nothing on the claim is confirmed, and test-result.mjs counts that record through the code fingerprint (the code now is the code it tested). Then the finding is shown safe by that test, as the analyzer would show it, on every surface. Any other kind, an unknown or missing stale_kind, another receipt, a confirmed record, or a count through the commit rule alone: the analyzer's answer stands."
  // @mitigates #sast-findings against #unreviewed-finding using #sast-new-reached-gate -- "the analyzer's open answer is overridden only for its own refutation, on the same receipt, when the code is byte for byte what it tested (the fingerprint), never when anything on the claim is confirmed"
  const fingerprintSettles = (f, a, link, facts) => {
    const stale = commitOnlyStale(f);
    if (!stale || !link) return {};
    const { recs } = claimRecords(link, ledgerRecords(), model);
    if (recs.some((r) => r?.state === 'confirmed' || r?.outcome?.outcome === 'confirmed')) return {};
    const rec = recs.find((r) => r?.state === 'refuted' && outcomeBy(r) === stale.by);
    if (!rec || !fingerprintOf(rec)) return {};
    const v = refutedVerdict([rec], { changes: gitChanges(), now, ...facts([rec]) });
    if (!v?.counts || v.via !== 'fingerprint') return {};
    return { state: 'shown_safe_by_test', reason: v.reason, at: v.at, stale: null, via: 'fingerprint', analyzer_stale: stale.kind, recs: [rec] };
  };
  const cache = new Map();
  const of = (f) => {
    if (!evidenceApplies(f)) return null;
    if (cache.has(f)) return cache.get(f);
    const link = linkFinding(f, model, cwes);
    // The claim's file and CWEs (its exposure's and its records') and the finding's, for whether the tested class is this weakness.
    const facts = (recs) => {
      const exposure = link ? model.find((e) => samePair(e, link) && recs.some((r) => norm(r?.file) === e.originFile && r?.line === e.originLine)) : null;
      return { file: exposure?.file ?? link?.file ?? null, cwes: [...arr(exposure?.refs), ...recs.flatMap((r) => arr(r?.external_refs)), ...arr(cwes.get(f?.finding_id)).flatMap((x) => [...(x.cwes ?? [])])], threat: link?.threat ?? null };
    };
    const a = analyzerEvidence(f);
    let out;
    if (a) out = { ...a, source: 'analyzer', ...fingerprintSettles(f, a, link, facts) };
    else if (reportKnows) out = { state: 'open', reason: null, at: null, stale: null, test: null, source: 'analyzer' };
    else {
      const { recs, ambiguous } = claimRecords(link, ledgerRecords(), model);
      const needsGit = recs.length && recs.every((r) => r?.state === 'refuted');
      const d = ledgerDecision(recs, { changes: needsGit ? gitChanges() : null, now, ...facts(recs) });
      out = d ? { ...d, source: 'ledger', recs, ambiguous } : { state: 'open', reason: null, at: null, stale: null, test: null, source: 'none', recs, ambiguous };
    }
    out = { recs: [], ambiguous: false, ...out, link, setAside: out.state === 'shown_safe_by_test' || out.state === 'protected' };
    cache.set(f, out);
    return out;
  };
  return { of, ledger: ledgerRecords, changes: gitChanges };
}

// The reason a person reads for a settled or stale finding: one builder for every surface (sast-words.mjs evidenceWords).
export const evidenceReason = evidenceWords;

// @comment -- "The one line a reviewer reads first: how many findings were set aside on evidence and why, by state, or null when none were."
export function setAsideLine(list) {
  const n = { shown_safe_by_test: 0, protected: 0 };
  for (const x of arr(list)) if (x?.evidence_state in n) n[x.evidence_state] += 1;
  const total = n.shown_safe_by_test + n.protected;
  if (!total) return null;
  const parts = Object.entries(n).filter(([, v]) => v).map(([k, v]) => fill(W.parts[k], { n: v }));
  return fill(W.setAsideLine, { n: total, parts: parts.join(', ') });
}

// @comment -- "Whether this branch itself adds what settles a finding: the test result (the ledger file changed on the branch, and the deciding test is not in the base's ledger) or the annotation (its line is one the branch added or changed). Read from git only; a base ledger git cannot show is read as empty, so the test counts as the branch's own."
export function addedByBranch(e, { root, base, run, options, lines }) {
  if (!e?.setAside) return null;
  const changedAt = (place) => {
    const m = /^(.*):(\d+)$/.exec(String(place ?? ''));
    return !!m && arr(lines?.get(norm(m[1]))).some(([a, b]) => Number(m[2]) >= a && Number(m[2]) <= b);
  };
  if (e.state === 'protected') return e.annotation?.at && changedAt(e.annotation.at) ? W.addedNote : null;
  const ledgerFile = '.guardlink/hypotheses.json';
  if (!lines?.has(ledgerFile)) return null;
  const at = e.test?.at ?? e.at;
  if (!at) return W.addedTest;
  const r = run('git', ['show', atRev(base, ledgerFile)], { ...options, cwd: root });
  let entries = [];
  try { entries = r.status === 0 ? arr(JSON.parse(String(r.stdout ?? '')).entries) : []; } catch { entries = []; }
  return entries.some((x) => x?.at === at && (!e.test?.by || x?.by === e.test.by)) ? null : W.addedTest;
}

