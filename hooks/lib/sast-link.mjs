// @comment -- "Whether a scanner finding is already in the threat model, and how: through the finding id the threat carries (an @exposes reference sast:<finding_id>, written when the threat is first written for the finding), through the analyzer's own join (guardlink_join), or through place and weakness (an exposure at the finding's file whose symbol range holds the finding's line, with a compatible CWE where both name one). The order is that: an analyzer id that changes between scans (ids derive from the symbol and message) falls back to the join or the place and still reads as linked, so no duplicate threat is written. A finding that links nowhere is new. Reads the threat model's export (.guardlink/report.json, which bravos sast run refreshes) and the run's SARIF for CWE ids; never writes."
import { readFileSync } from 'node:fs';
import { join } from 'node:path';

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

// @comment -- "The CWE ids the run's SARIF gives each finding (result properties cwe_ids, or its rule's tags), keyed by finding id and by issue key; an unreadable SARIF gives none, and the place alone then decides."
export function sarifCwes(runDir) {
  const out = new Map();
  let doc;
  try {
    doc = JSON.parse(readFileSync(join(runDir, 'report.sarif'), 'utf8'));
  } catch {
    return out;
  }
  for (const run of arr(doc?.runs)) {
    const ruleTags = new Map(arr(run?.tool?.driver?.rules).map((r) => [r?.id, arr(r?.properties?.tags)]));
    for (const r of arr(run?.results)) {
      const p = r?.properties ?? {};
      const cwes = cweNumbers([...arr(p.cwe_ids), ...arr(p.cwes), ...(ruleTags.get(r?.ruleId) ?? [])]);
      for (const key of [p.finding_id, p.issue_key]) if (typeof key === 'string' && cwes.size) out.set(key, cwes);
    }
  }
  return out;
}

const joinedByAnalyzer = (f) => f?.guardlink_join && f.guardlink_join !== 'unjoined' && f.guardlink_join !== 'none';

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
    return { via: 'join', asset: j.asset ?? null, threat: j.threat ?? null, file: f.file ?? null, line: f.line ?? null };
  }
  const file = typeof f?.file === 'string' ? f.file.replace(/^\.\//, '') : null;
  const line = Number.isInteger(f?.line) ? f.line : null;
  if (!file || line === null) return null;
  const mine = cwes.get(f.finding_id) ?? cwes.get(f.issue_key) ?? cweNumbers([f.cwe, ...arr(f.cwes)]);
  const hit = model.find((e) => {
    if (e.file !== file) return false;
    const inRange = e.start !== null && e.end !== null ? line >= e.start && line <= e.end : e.line !== null && Math.abs(e.line - line) <= 10;
    if (!inRange) return false;
    const theirs = cweNumbers(e.refs);
    return !mine.size || !theirs.size || [...mine].some((n) => theirs.has(n));
  });
  return hit ? { via: 'place', asset: hit.asset, threat: hit.threat, file: hit.file, line: hit.line, originFile: hit.originFile, originLine: hit.originLine } : null;
}

// Folders whose secrets are test fixtures, never leaks to report.
const FIXTURE_DIR = /(^|\/)(tests?|__tests__|spec|specs|fixtures?|testdata|test-data|__fixtures__|examples?)(\/|$)/i;
// Test files by their language's own naming: Go's _test.go, JS and TS .test/.spec, Python's test_*.py and *_test.py, Java's *Test.java, C#'s *Tests.cs, Ruby's _spec.rb.
const FIXTURE_FILE = /(_test\.go|\.(test|spec)\.[cm]?[jt]sx?|(^|\/)test_[^/]*\.py|_test\.py|Tests?\.java|Tests?\.cs|_spec\.rb)$/;
const FIXTURE = { test: (path) => FIXTURE_DIR.test(path) || FIXTURE_FILE.test(path) };
const calledFunction = (f) => /^(function_reached|reachable|called|reached)$/i.test(String(f?.vulnerable_function_reachability?.state ?? f?.vulnerable_function_reachability ?? ''));

// @comment -- "The queue's leads, new and not new, in the design's terms: a reached code or infrastructure finding, a dependency whose vulnerable function is called, and a secret committed outside test and fixture folders are leads; a lead linked to a threat is in the model already; a finding whose reach the graph could not decide is a lead too, after the reached ones; only what the graph says nothing reaches is not reached, listed with the scanner's reason and never queued."
export function triageFinding(f, model, cwes) {
  const cls = f?.finding_class ?? 'static_analysis';
  if (f?.suppressed || cls === 'agent_config') return { kind: 'set-aside', link: null };
  const link = linkFinding(f, model, cwes);
  if (cls === 'secret') return FIXTURE.test(String(f?.file ?? '')) ? { kind: 'fixture', link } : { kind: link ? 'linked' : 'new', link };
  if (cls === 'dependency') return calledFunction(f) ? { kind: link ? 'linked' : 'new', link } : { kind: 'not-reached', link, reason: f?.vulnerable_function_reachability?.detail ?? f?.vulnerable_function_reachability?.reason ?? 'the vulnerable function is not called' };
  if (f?.reachable === true) return { kind: link ? 'linked' : 'new', link, reach: 'reached' };
  // Reach the code graph could not decide (no route model for this framework, an unresolved callable) is not "not reached": it is a lead, after the reached ones.
  if (f?.reachable !== false) return { kind: link ? 'linked' : 'new', link, reach: 'unknown', reason: f?.reach_label ?? 'reach not known' };
  return { kind: 'not-reached', link, reason: f?.reach_label ?? 'not reached from any entry point' };
}
