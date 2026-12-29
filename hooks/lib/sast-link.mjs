// @comment -- "Whether a scanner finding is already in the threat model, and how: through the finding id the threat carries (an @exposes reference sast:<finding_id>, written when the threat is first written for the finding), through the analyzer's own join (guardlink_join), or through place and weakness (an exposure at the finding's file whose symbol range holds the finding's line, with a compatible CWE where both name one). The order is that: an analyzer id that changes between scans (ids derive from the symbol and message) falls back to the join or the place and still reads as linked, so no duplicate threat is written. A finding that links nowhere is new. Reads the threat model's export (.guardlink/report.json, which bravos sast run refreshes) and the run's SARIF for CWE ids; never writes."
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { sarifFor, sarifPlace } from './severity.mjs';
import { calledFunction, fixturePath, isMalicious, packageNotReached, setAsideByAnalyzer } from './sast-kinds.mjs';

const arr = (v) => (Array.isArray(v) ? v : []);
const cweNumbers = (values) => new Set(arr(values).flatMap((v) => [...String(v ?? '').matchAll(/CWE-?(\d{1,5})/gi)].map((m) => Number(m[1]))));

// @comment -- "The exposures in the threat model's export, each with its references, place and symbol range; the export missing or unreadable is an empty model, so every finding reads as new rather than wrongly linked."
export function readModel(root) {
  let doc;
  try {
    doc = JSON.parse(readFileSync(join(root, '.guardlink', 'report.json'), 'utf8'));
  } catch {
    return [];
  }
  return arr(doc?.exposures).map((e) => {
    const loc = e?.location ?? {};
    const anchor = loc.anchor ?? {};
    return {
      asset: String(e?.asset ?? ''),
      threat: String(e?.threat ?? ''),
      refs: arr(e?.external_refs).map(String),
      file: typeof loc.file === 'string' ? loc.file.replace(/^\.\//, '') : null,
      line: Number.isInteger(loc.line) ? loc.line : null,
      start: Number.isInteger(anchor.start_line) ? anchor.start_line : null,
      end: Number.isInteger(anchor.end_line) ? anchor.end_line : null,
      // Where the annotation itself is written (a .gal sidecar, or the comment above the code): the place GuardLink's ledger names the claim by.
      originFile: typeof loc.origin_file === 'string' ? loc.origin_file.replace(/^\.\//, '') : (typeof loc.file === 'string' ? loc.file.replace(/^\.\//, '') : null),
      originLine: Number.isInteger(loc.origin_line) ? loc.origin_line : Number.isInteger(loc.line) ? loc.line : null,
    };
  });
}

// @comment -- "The CWE ids the run's SARIF gives each result (result properties cwe_ids, or its rule's tags), with the result's place and severity facts, indexed by finding id and by issue key; a key holds every result that carries it, and a finding takes its own by severity.mjs sarifFor, the choice every severity reader makes. An unreadable SARIF gives none, and the place alone then decides."
export function sarifCwes(runDir) {
  const out = new Map();
  let doc;
  try {
    doc = JSON.parse(readFileSync(join(runDir, 'report.sarif'), 'utf8'));
  } catch {
    return out;
  }
  for (const run of arr(doc?.runs)) {
    const rules = new Map(arr(run?.tool?.driver?.rules).map((r) => [r?.id, r?.properties ?? {}]));
    for (const r of arr(run?.results)) {
      const p = r?.properties ?? {};
      const rp = rules.get(r?.ruleId) ?? {};
      const cwes = cweNumbers([...arr(p.cwe_ids), ...arr(p.cwes), ...arr(rp.tags)]);
      const facts = { ...sarifPlace(r), cwes, sinkSeverity: p.sink_severity, securitySeverity: rp['security-severity'] };
      for (const key of new Set([p.finding_id, p.issue_key])) if (typeof key === 'string') out.set(key, [...(out.get(key) ?? []), facts]);
    }
  }
  return out;
}

const joinedByAnalyzer = (f) => f?.guardlink_join && f.guardlink_join !== 'unjoined' && f.guardlink_join !== 'none';

// @comment -- "A claim's asset or threat id without its leading #: the analyzer's join writes internal and ssrf, GuardLink's records and export #internal and #ssrf. Every place that compares a join, a link or a graph answer with a ledger record or a model entry compares through samePair, so the two spellings never read as two claims."
export const claimId = (v) => String(v ?? '').trim().replace(/^#+/, '');
export const samePair = (a, b) => !!a && !!b && claimId(a.asset) !== '' && claimId(a.asset) === claimId(b.asset) && claimId(a.threat) === claimId(b.threat);

/** The reference a threat written for this finding carries on its @exposes. */
export const findingRef = (f) => (typeof f?.finding_id === 'string' && /^[A-Za-z0-9_:.-]+$/.test(f.finding_id) ? `sast:${f.finding_id}` : null);

// @comment -- "Links one finding: by its reference first, then the analyzer's join, then place and weakness. Returns how it linked and the claim, or null when it is new."
export function linkFinding(f, model, cwes = new Map()) {
  const ref = findingRef(f);
  if (ref) {
    const hit = model.find((e) => e.refs.includes(ref));
    if (hit) return { via: 'ref', asset: hit.asset, threat: hit.threat, file: hit.file, line: hit.line, originFile: hit.originFile, originLine: hit.originLine };
  }
  if (joinedByAnalyzer(f)) {
    const j = typeof f.guardlink_join === 'object' ? f.guardlink_join : {};
    const asset = j.asset ? `#${claimId(j.asset)}` : null;
    const threat = j.threat ? `#${claimId(j.threat)}` : null;
    // @mitigates #sast-findings against #unreviewed-finding using #sast-new-reached-gate -- "a joined finding takes the test result of the claim at the place the analyzer names (declared_at), with ids compared without their leading #, so a confirmed test is found and blocks; a place with no record reads untested, never another place's result"
    // The analyzer names the claim's place (declared_at, file:line): the exposure written there, so its test is found at the place GuardLink's ledger names it by (a sidecar's own line, or the comment above the code).
    const m = typeof j.declared_at === 'string' ? /^(.+):(\d+)$/.exec(j.declared_at.replace(/^\.\//, '')) : null;
    const place = m ? { file: m[1], line: Number(m[2]) } : null;
    const hit = place ? model.find((e) => samePair(e, { asset, threat }) && ((e.file === place.file && e.line === place.line) || (e.originFile === place.file && e.originLine === place.line))) : null;
    if (hit) return { via: 'join', asset: hit.asset, threat: hit.threat, file: hit.file, line: hit.line, originFile: hit.originFile, originLine: hit.originLine };
    return { via: 'join', asset, threat, file: f.file ?? null, line: f.line ?? null, ...(place ? { originFile: place.file, originLine: place.line } : {}) };
  }
  const file = typeof f?.file === 'string' ? f.file.replace(/^\.\//, '') : null;
  const line = Number.isInteger(f?.line) ? f.line : null;
  if (!file || line === null) return null;
  // A map of plain sets (an older caller's) is read as it is.
  const picked = sarifFor(cwes, f);
  const own = picked instanceof Set ? picked : picked.cwes;
  const mine = own instanceof Set && own.size ? own : cweNumbers([f.cwe, ...arr(f.cwes)]);
  const hit = model.find((e) => {
    if (e.file !== file) return false;
    const inRange = e.start !== null && e.end !== null ? line >= e.start && line <= e.end : e.line !== null && Math.abs(e.line - line) <= 10;
    if (!inRange) return false;
    const theirs = cweNumbers(e.refs);
    return !mine.size || !theirs.size || [...mine].some((n) => theirs.has(n));
  });
  return hit ? { via: 'place', asset: hit.asset, threat: hit.threat, file: hit.file, line: hit.line, originFile: hit.originFile, originLine: hit.originLine } : null;
}

// What marks a key as test data, and a called vulnerable function, are sast-kinds.mjs's, the one rule every reader uses; re-exported here for the readers that import them from this module.
export { fixturePath } from './sast-kinds.mjs';
const FIXTURE = { test: (path) => fixturePath(path) };

// @comment -- "The queue's leads, new and not new, in the design's terms: a reached code or infrastructure finding, a dependency whose vulnerable function is called, a malicious package (it runs when installed, whatever is called), and a secret committed outside test and fixture folders are leads; a lead linked to a threat is in the model already; a finding whose reach the graph could not decide is a lead too, after the reached ones, and so is a dependency whose vulnerable function is not known to be called or not (never not reached); only what the analyzer says nothing reaches (the graph reached nothing, or a package first-party code does not import) is not reached, listed with the scanner's reason and never queued. An AI agent setting is its own kind, agent-settings: a setting to change or keep with a reason, never a threat lead and never set aside by the analyzer, which did not set it aside."
export function triageFinding(f, model, cwes) {
  const cls = f?.finding_class ?? 'static_analysis';
  // Set aside by the analyzer for a reason other than evidence (sast-kinds.mjs setAsideByAnalyzer): a code finding it set aside on evidence is triaged like any other, and takes its state from the evidence reader.
  if (setAsideByAnalyzer(f)) return { kind: 'set-aside', link: null };
  if (cls === 'agent_config') return { kind: 'agent-settings', link: null };
  const link = linkFinding(f, model, cwes);
  if (cls === 'secret') return f?.secret_check !== 'live' && FIXTURE.test(String(f?.file ?? '')) ? { kind: 'fixture', link } : { kind: link ? 'linked' : 'new', link };
  if (cls === 'dependency') {
    const vf = f?.vulnerable_function_reachability;
    const why = (fallback) => String(vf?.detail ?? vf?.reason ?? fallback).replace(/_/g, ' ');
    if (isMalicious(f)) return { kind: link ? 'linked' : 'new', link, reach: 'reached', malicious: true, reason: 'a malicious package: it can run when it is installed, whatever the code calls' };
    if (calledFunction(f)) return { kind: link ? 'linked' : 'new', link, reach: 'reached' };
    if (packageNotReached(f)) return { kind: 'not-reached', link, reason: vf?.detail ?? vf?.reason ?? 'not imported by first-party code' };
    const imported = String(f?.dependency_reachability?.state ?? '').toLowerCase() === 'imported';
    return { kind: link ? 'linked' : 'new', link, reach: 'unknown', reason: `${imported ? 'imported; ' : ''}whether the vulnerable function is called is not known${vf?.reason || vf?.detail ? ` (${why('')})` : ''}` };
  }
  if (f?.reachable === true) return { kind: link ? 'linked' : 'new', link, reach: 'reached' };
  // Reach the code graph could not decide (no route model for this framework, an unresolved callable) is not "not reached": it is a lead, after the reached ones.
  if (f?.reachable !== false) return { kind: link ? 'linked' : 'new', link, reach: 'unknown', reason: f?.reach_label ?? 'reach not known' };
  return { kind: 'not-reached', link, reason: f?.reach_label ?? 'not reached from any entry point' };
}
