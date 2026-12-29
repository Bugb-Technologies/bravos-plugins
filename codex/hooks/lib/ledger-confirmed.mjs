// @comment -- "Which claims a written @confirmed really confirms, for every reader of guardlink hypothesis list: the finding decision (sast-evidence.mjs), the CI replay judge (ci-settings.mjs judgeReplay), the GitHub issue labels (threat-issues.mjs), the finding states behind bravos sast status, the briefing and the dashboard (finding-state.mjs), and bravos graph security-review (src/security-context.ts). GuardLink up to and including 2.9.0 reports every exposure on the same asset and threat as confirmed once one @confirmed line exists anywhere, each with no outcome of its own, so one reproduced flaw made untested claims in other files read as proven. A record with its own confirmed outcome (a test of that claim) always stays confirmed, and so does a record that is a written @confirmed line itself. A confirmed record with no outcome of its own counts only when the threat model holds an @confirmed line of its pair in its own file: the list does not say which exposure a line sits beside, so a hand-written line counts for the claims in its file and no other. Anything else reads untested. Dependency-free and pure. The CI steps run ci-settings.mjs and threat-issues.mjs as lone files, so each carries this file's scoping block word for word, and a test keeps the copies equal."
// @mitigates #sast-findings against #unreviewed-finding using #sast-new-reached-gate -- "an untested claim never reads confirmed because a sibling claim of the same asset and threat in another file was confirmed"

// BEGIN scope-confirmed: copied whole into ci-settings.mjs and threat-issues.mjs, which CI runs as lone files (tests/ledger-confirmed.test.ts keeps the copies equal).
const lcArr = (v) => (Array.isArray(v) ? v : []);
const lcNorm = (f) => String(f ?? '').replace(/^\.\//, '');
const lcId = (v) => String(v ?? '').replace(/^#+/, '');
// A record's own ledger outcome: GuardLink gives one for a claim that was tested, and null for one it derives from the pair. An entry that does not name its outcome counts as its own confirmation: when in doubt, the flaw shows.
const lcOwn = (r) => (r?.outcome && typeof r.outcome === 'object' ? (typeof r.outcome.outcome === 'string' ? r.outcome.outcome : 'confirmed') : null);

/** Whether a ledger record is a written @confirmed line itself, which GuardLink lists as its own record (verb confirmed, claim "<threat> on <asset>"), rather than an exposure. */
function isConfirmedLine(r) {
  if (typeof r?.verb === 'string') return r.verb === 'confirmed';
  return typeof r?.claim === 'string' && typeof r?.threat === 'string' && typeof r?.asset === 'string' && r.claim === `${r.threat} on ${r.asset}`;
}

/** Whether a record GuardLink lists as confirmed is confirmed at its own place: its own confirmed outcome, a written @confirmed line itself, or an @confirmed line of its pair in its own file. False for any record GuardLink does not list as confirmed. */
function confirmedHere(r, records) {
  if (r?.state !== 'confirmed') return false;
  if (lcOwn(r) === 'confirmed' || isConfirmedLine(r)) return true;
  const file = lcNorm(r.file);
  return lcArr(records).some((x) => x !== r && isConfirmedLine(x) && x?.state === 'confirmed' && lcId(x.asset) === lcId(r.asset) && lcId(x.threat) === lcId(r.threat) && lcNorm(x.file) === file);
}

/** The records with each confirmed one that is not confirmed at its own place read untested (confirmed_elsewhere: true says why). The same array when nothing changes; never mutates. Idempotent. */
function scopeConfirmed(records) {
  if (!Array.isArray(records)) return records;
  let changed = false;
  const out = records.map((r) => {
    if (r?.state !== 'confirmed' || confirmedHere(r, records)) return r;
    changed = true;
    return { ...r, state: 'untested', confirmed_elsewhere: true };
  });
  return changed ? out : records;
}
// END scope-confirmed

export { confirmedHere, isConfirmedLine, scopeConfirmed };

/** A guardlink hypothesis list document with its records scoped (scopeConfirmed) and its summary counted again from them; any other value as it was. */
export function scopeDocument(doc) {
  if (!doc || typeof doc !== 'object' || !Array.isArray(doc.records)) return doc;
  const records = scopeConfirmed(doc.records);
  if (records === doc.records) return doc;
  const summary = doc.summary && typeof doc.summary === 'object' ? { ...doc.summary } : null;
  if (summary) {
    const moved = records.filter((r, i) => r !== doc.records[i]).length;
    if (typeof summary.confirmed === 'number') summary.confirmed -= moved;
    if (typeof summary.untested === 'number') summary.untested += moved;
  }
  return { ...doc, records, ...(summary ? { summary } : {}) };
}
