// @comment -- "The one answer to what kind a SAST result is and how many there are of each, for every place that counts a run: bravos sast status, the briefing, bravos sast candidates, the dashboard, bravos watch, the CI summary, the desktop view model and bravos report data. Six kinds, in the server's words plus one: Code, Packages, Secret keys, Infrastructure, CI workflows, AI agent settings. A result's kind comes from its finding class, then the tool the analyzer names (discovered_by or tool, when the report carries them), then its rule id and, for a workflow, its path. Counts are one total (every result the analyzer did not set aside) with one count per kind, and a kind whose scan step failed, was skipped or did not run is Not checked with the analyzer's reason, never 0. Dependency-free: it reads only the finding and the report it is given, so it can be copied into target repositories and imported by any reader."

const arr = (v) => (Array.isArray(v) ? v : []);

/** The six kinds in the order every place lists them, with their words: the label a heading uses, and the words a sentence uses. */
export const KINDS = Object.freeze([
  Object.freeze({ id: 'code', label: 'Code', words: 'code' }),
  Object.freeze({ id: 'packages', label: 'Packages', words: 'packages' }),
  Object.freeze({ id: 'secrets', label: 'Secret keys', words: 'secret keys' }),
  Object.freeze({ id: 'infrastructure', label: 'Infrastructure', words: 'infrastructure' }),
  Object.freeze({ id: 'workflows', label: 'CI workflows', words: 'CI workflows' }),
  Object.freeze({ id: 'agent-settings', label: 'AI agent settings', words: 'AI agent settings' }),
]);
export const KIND_IDS = Object.freeze(KINDS.map((k) => k.id));
export const kindLabel = (id) => KINDS.find((k) => k.id === id)?.label ?? null;

// The analyzer's own name for what found a result (discovered_by, which may be a list such as ["iac:zizmor"], or a plain tool), lower case; empty when the report names none.
const toolText = (f) => [f?.tool, ...arr(f?.discovered_by), typeof f?.discovered_by === 'string' ? f.discovered_by : null].filter((v) => typeof v === 'string' && v).join(' ').toLowerCase();
const WORKFLOW_FILE = /(^|\/)\.github\/workflows\/[^/]+\.ya?ml$/i;

// @comment -- "A result's kind. The finding class first (secret, dependency, agent_config); then the tool the analyzer names, when the report carries it (a later analyzer writes discovered_by and tool into report.json); then the rule id, which is all today's report.json gives: bravos-iac-zizmor- is a CI workflow, any other bravos-iac- rule infrastructure (wherever it fired: a tool's results stay under one kind), a Bravos Semgrep rule about GitHub Actions (bravos-gha-) a CI workflow. A code rule that fired on a file under .github/workflows/ is about that workflow, so it is a CI workflow too. Anything else is code."
const CLASSES = new Set(['static_analysis', 'dependency', 'secret', 'agent_config']);
// The finding class and rule id, from a report.json finding or from the CI judge's own entry of one (kind = finding_class, rule = rule_id); a queue item's own kind word (lead, not-reached) is not a class.
const classOf = (f) => f?.finding_class ?? (CLASSES.has(f?.kind) ? f.kind : undefined);
const ruleOf = (f) => String(f?.rule_id ?? f?.rule ?? '');
export function sastKind(f) {
  const cls = classOf(f);
  if (cls === 'secret') return 'secrets';
  if (cls === 'dependency') return 'packages';
  if (cls === 'agent_config') return 'agent-settings';
  const tool = toolText(f);
  const rule = ruleOf(f);
  if (/zizmor/.test(tool) || /^bravos-iac-zizmor-/.test(rule) || /(^|\.)bravos-gha-/.test(rule)) return 'workflows';
  if (/osv|deps:/.test(tool)) return 'packages';
  if (/gitleaks|secret/.test(tool)) return 'secrets';
  if (/agent[_ -]?config/.test(tool)) return 'agent-settings';
  // An infrastructure tool's rule (KICS, Checkov, Trivy) stays infrastructure wherever it fires, so each tool's results are counted under one kind, as the CI judge's table names them.
  if (/(^|\s)iac:|kics|checkov|trivy/.test(tool) || /^bravos-iac-/.test(rule)) return 'infrastructure';
  if (typeof f?.file === 'string' && WORKFLOW_FILE.test(f.file.replace(/\\/g, '/'))) return 'workflows';
  return 'code';
}

const IAC_TOOL = { kics: 'KICS', checkov: 'Checkov', zizmor: 'zizmor', trivy: 'Trivy' };
const TOOL_NAMES = [[/zizmor/, 'zizmor'], [/kics/, 'KICS'], [/checkov/, 'Checkov'], [/trivy/, 'Trivy'], [/osv/, 'osv-scanner'], [/gitleaks/, 'gitleaks'], [/agent[_ -]?config/, 'agent settings check'], [/codegraph|code_graph|sink/, 'code graph'], [/absence/, 'absence check'], [/semgrep/, 'Semgrep']];
// @comment -- "The tool that found a result, when it can be known: the analyzer's own discovered_by or tool first, else the rule id's prefix. Null rather than a guess for a plain Semgrep rule with no prefix of its own."
export function toolOf(f) {
  const named = toolText(f);
  for (const [re, name] of TOOL_NAMES) if (named && re.test(named)) return name;
  const rule = ruleOf(f);
  const iac = /^bravos-iac-([a-z0-9]+)-/.exec(rule)?.[1] ?? /(^|\s)iac:([a-z0-9]+)/.exec(named)?.[2];
  if (iac) return IAC_TOOL[iac] ?? iac;
  if (/^bravos-deps-osv-/.test(rule)) return 'osv-scanner';
  if (/^codegraph-sink-/.test(rule)) return 'code graph';
  if (/^absence-/.test(rule)) return 'absence check';
  if (/^semgrep-|(^|\.)bravos-gha-/.test(rule)) return 'Semgrep';
  if (classOf(f) === 'dependency') return 'osv-scanner';
  if (classOf(f) === 'secret') return 'gitleaks';
  if (classOf(f) === 'agent_config') return 'agent settings check';
  return null;
}

// @comment -- "A known malicious package: an OSV MAL- advisory (by its rule id, title or aliases), or an advisory whose own title says malicious code or a malicious package. Such a package is labelled Malicious package and always counted as one that can be reached: it can run when it is installed, whatever the code calls."
export function isMalicious(f) {
  if (f?.finding_class !== 'dependency') return false;
  const ids = [f?.rule_id, f?.advisory_id, ...arr(f?.aliases), ...arr(f?.advisory_aliases)].map((v) => String(v ?? ''));
  if (ids.some((v) => /(^|[-_/ ])MAL-\d{4}-\d+/.test(v))) return true;
  return /^MAL-\d{4}-\d+/.test(String(f?.title ?? '')) || /\bmalicious (code|package)\b/i.test(`${f?.title ?? ''} ${f?.advisory_summary ?? ''}`);
}

// @comment -- "What marks a key as test or sample data, by its path alone: the one rule the gate, bravos sast status, the briefing, the SAST queue and the view use, the analyzer's own fixture verdict counting only where it agrees. A folder a test runner or build reads as tests by convention (test, tests, __tests__, spec, specs, fixture, fixtures, __fixtures__, __mocks__, testdata, test-data, Gradle's testFixtures, androidTest and integrationTest, a .NET project named *.Tests or *.UnitTests), or a test file by its language's naming. A folder of sample code (example, examples, sample, samples) only at the top of the repository: deeper it is most often a package name (com/example, org.example) or the application's own code. Nothing under a production source set (src/main/, Maven's and Gradle's) is test data, whatever its packages are called. A key the provider accepted (live) is never test data, wherever it sits."
const TEST_DIR = /^(tests?|__tests__|specs?|fixtures?|__fixtures__|__mocks__|testdata|test-data|testFixtures|androidTest|integrationTest|[^/]+\.(?:Unit|Integration)?Tests?)$/i;
const SAMPLE_DIR = /^(examples?|samples?)$/i;
// Test files by their language's own naming: Go's _test.go, JS and TS .test/.spec, Python's test_*.py and *_test.py, Java's *Test.java, C#'s *Tests.cs, Ruby's _spec.rb.
const FIXTURE_FILE = /(_test\.go|\.(test|spec)\.[cm]?[jt]sx?|(^|\/)test_[^/]*\.py|_test\.py|Tests?\.java|Tests?\.cs|_spec\.rb)$/;
export function fixturePath(path) {
  const parts = String(path ?? '').replace(/\\/g, '/').replace(/^\.\//, '').split('/').filter(Boolean);
  if (!parts.length) return false;
  for (let i = 0; i + 1 < parts.length; i += 1) if (parts[i] === 'src' && parts[i + 1] === 'main') return false;
  const dirs = parts.slice(0, -1);
  return dirs.some((d) => TEST_DIR.test(d)) || (dirs.length > 0 && SAMPLE_DIR.test(dirs[0])) || FIXTURE_FILE.test(parts.join('/'));
}

/** A dependency advisory whose vulnerable function the analyzer showed called. */
export const calledFunction = (f) => /^(function_reached|reachable|called|reached)$/i.test(String(f?.vulnerable_function_reachability?.state ?? f?.vulnerable_function_reachability ?? ''));
// @comment -- "A dependency the analyzer says nothing reaches: its vulnerable function walked and not reached, or the package not imported by first-party code. Anything else (undetermined, imported only at package level, no verdict) is not known, never not reached."
export function packageNotReached(f) {
  const fn = String(f?.vulnerable_function_reachability?.state ?? (typeof f?.vulnerable_function_reachability === 'string' ? f.vulnerable_function_reachability : '')).toLowerCase();
  if (/^(not_reached|function_not_reached|not_called|unreachable|not_imported)$/.test(fn)) return true;
  return !fn && String(f?.dependency_reachability?.state ?? '').toLowerCase() === 'not_imported';
}

// ── What the analyzer says decided a code finding (bravos.evidence/v1) ──
/** The analyzer's four evidence states, in the order it decides them. */
export const EVIDENCE_STATES = Object.freeze(['confirmed', 'shown_safe_by_test', 'protected', 'open']);
/** The two that set a finding aside, with the suppression justification the analyzer writes for each. */
export const EVIDENCE_JUSTIFICATION = Object.freeze({ shown_safe_by_test: 'shown_safe_by_test', protected: 'guarded_and_declared' });
const EVIDENCE_JUSTIFIED = new Set(Object.values(EVIDENCE_JUSTIFICATION));
const ISO_DAY = /^\d{4}-\d{2}-\d{2}(T[\d:.]+(Z|[+-]\d{2}:?\d{2})?)?$/;
const evidenceObj = (v) => (v && typeof v === 'object' && !Array.isArray(v) ? v : {});

// @comment -- "Whether a finding is one the analyzer's evidence rule applies to: a static-analysis finding of our own code (the Code kind). A package, a secret key, an infrastructure or workflow setting and an AI agent setting never carry evidence; one that does by mistake has it ignored, and is judged as before."
export const evidenceApplies = (f) => !!f && typeof f === 'object' && (f.finding_class ?? 'static_analysis') === 'static_analysis' && sastKind(f) === 'code';

// @comment -- "What the analyzer wrote about the evidence on one code finding (evidence_state, evidence_reason, evidence), read the same way by every surface: the state when it is one of the four, its reason cleaned and cut, the date of the test that decided it, and, for a result that went stale, what changed and that it is to be tested again. Null when the finding carries no state the rule knows, or is not a Code finding: then nothing here decides it."
// @mitigates #sast-findings against #unreviewed-finding using #sast-new-reached-gate -- "evidence keys on a package, secret, infrastructure, workflow or agent-settings finding are ignored, so a mistaken key never settles one; an unknown state is no state"
export function analyzerEvidence(f) {
  if (!evidenceApplies(f) || !EVIDENCE_STATES.includes(f.evidence_state)) return null;
  const ev = evidenceObj(f.evidence);
  const test = evidenceObj(ev.test);
  const at = typeof test.at === 'string' && ISO_DAY.test(test.at) ? test.at : null;
  const staleList = Array.isArray(ev.stale) ? ev.stale.map(evidenceObj) : [];
  const staleTest = staleList.find((s) => s.kind === 'test') ?? staleList[0] ?? null;
  const stale = f.evidence_state === 'open' && (staleTest || test.fresh === false)
    ? { what: clean(staleTest?.reason ?? test.stale_reason ?? 'the code changed since the test', 200), at: typeof staleTest?.at === 'string' && ISO_DAY.test(staleTest.at) ? staleTest.at : at, action: 'test again' }
    : null;
  const ann = evidenceObj(ev.annotation);
  const guard = evidenceObj(ev.guard);
  return {
    state: f.evidence_state,
    reason: clean(f.evidence_reason, 300) || null,
    at: f.evidence_state === 'confirmed' || f.evidence_state === 'shown_safe_by_test' ? at : stale?.at ?? null,
    stale,
    test: Object.keys(test).length ? { outcome: clean(test.outcome, 20) || null, at, by: clean(test.by, 80) || null } : null,
    annotation: typeof ann.at === 'string' ? { verb: clean(ann.verb, 20) || null, at: clean(ann.at, 200) } : null,
    guard: typeof guard.at === 'string' ? { at: clean(guard.at, 200) } : null,
  };
}

// The kinds of stale evidence whose only problem is the commit the analyzer compared with (bravos.evidence/v1 evidence.test.stale_kind): the code itself may be the same.
export const COMMIT_ONLY_STALE = Object.freeze(['checkout_missing', 'differs_from_checkout', 'walk_too_large']);

/** The analyzer's open refutation that went stale only for its commit: its test (by, receipt) when evidence.test is a refuted result whose stale_kind is one of COMMIT_ONLY_STALE, and nothing in the evidence is confirmed; else null. */
export function commitOnlyStale(f) {
  if (!evidenceApplies(f) || f.evidence_state !== 'open') return null;
  const ev = evidenceObj(f.evidence);
  const test = evidenceObj(ev.test);
  if (test.outcome !== 'refuted' || !COMMIT_ONLY_STALE.includes(test.stale_kind)) return null;
  if ((Array.isArray(ev.stale) ? ev.stale : []).some((s) => evidenceObj(s).outcome === 'confirmed')) return null;
  const by = typeof test.by === 'string' && /^bravos:cxg:[0-9a-f]{32}$/.test(test.by) ? test.by : null;
  if (!by || (test.receipt !== undefined && test.receipt !== by.slice('bravos:cxg:'.length))) return null;
  return { by, kind: test.stale_kind };
}

/** A code finding the analyzer set aside on evidence: a test showed it safe, or a check it names guards it. */
export const settledByEvidence = (f) => { const e = analyzerEvidence(f); return !!e && (e.state === 'shown_safe_by_test' || e.state === 'protected'); };

// @comment -- "Whether the analyzer set a finding aside for a reason other than evidence (out of ship scope, a duplicate, the threat model's @shield or acceptance): those are counted apart and never listed. A code finding it set aside on evidence is not: it stays counted and listed, in its own state. A package, secret or setting suppressed with an evidence justification by mistake is not set aside either: the justification has no basis for its kind, so it is judged like any other."
export function setAsideByAnalyzer(f) {
  if (!f || typeof f !== 'object' || !f.suppressed) return false;
  if (settledByEvidence(f)) return false;
  if (!evidenceApplies(f) && EVIDENCE_JUSTIFIED.has(f.suppression_justification)) return false;
  return true;
}

// @comment -- "Whether a result can be reached, the one rule the headline, the toolbar, bravos sast status and the briefing count by: a code, infrastructure or workflow result the code graph reached; a package whose vulnerable function is called, or a malicious package (it runs when installed); a secret key outside test and fixture folders (or one its provider accepted, wherever it sits). An AI agent setting is a setting, not a path, and is never counted as reached. A code finding set aside on evidence keeps its reach: it is listed in its own state."
export function canReach(f) {
  if (!f || typeof f !== 'object' || setAsideByAnalyzer(f)) return false;
  const kind = sastKind(f);
  if (kind === 'secrets') return f.secret_check === 'live' || !fixturePath(f.file);
  if (kind === 'packages') return isMalicious(f) || calledFunction(f);
  if (kind === 'agent-settings') return false;
  return f.reachable === true;
}

// The steps of the analyzer's run each kind depends on (analyzer 0.6.8's analysis.stages ids; the older deterministic_analysis.stages and stage_status use the same ids). Code is two steps: Semgrep and the code graph's sinks.
export const KIND_STAGES = Object.freeze({ code: ['1a_semgrep', '1c_codegraph_sinks'], packages: ['1e_deps'], secrets: ['1f_secrets'], infrastructure: ['1d_iac'], workflows: ['1d_iac'], 'agent-settings': ['1g_agent_config'] });
const STAGE_NAMES = { '1a_semgrep': 'Semgrep SAST', '1c_codegraph_sinks': 'CodeGraph Sink Analysis', '1d_iac': 'Infrastructure Scan', '1e_deps': 'Dependency Scan', '1f_secrets': 'Secret Scan', '1g_agent_config': 'Agent Config' };
const DONE = /^(completed?|succeeded|success|ok|done|ran|passed)$/i;
const obj = (v) => (v && typeof v === 'object' && !Array.isArray(v) ? v : null);
const clean = (v, n) => String(v ?? '').replace(/[\u0000-\u001f\u007f]/g, ' ').replace(/\s+/g, ' ').trim().slice(0, n);

// @comment -- "Each step the report's own ledger names, by id, with its label, state and the analyzer's reason: analysis.stages (0.6.8) first, else deterministic_analysis.stages, else stage_status, and the failed, skipped and partial lists beside them. Null when the report keeps no ledger at all (an older analyzer): then nothing can be said either way, and no kind is marked."
export function stageLedger(report) {
  const r = obj(report);
  if (!r) return null;
  const a = obj(r.analysis);
  const list = [a?.stages, obj(r.deterministic_analysis)?.stages, r.stage_status].find(Array.isArray);
  const named = [['failed', a?.failed_stages], ['skipped', a?.skipped_stages], ['partial', a?.partial_stages]];
  if (!list && !named.some(([, l]) => Array.isArray(l) && l.length)) return null;
  const out = new Map();
  for (const x of arr(list).map(obj).filter(Boolean).slice(0, 80)) {
    const id = clean(x.id ?? x.stage, 80);
    if (!id) continue;
    out.set(id, { id, label: clean(x.label ?? STAGE_NAMES[id] ?? id, 80), state: clean(x.status ?? x.state, 40).toLowerCase() || 'unknown', detail: clean(typeof x.detail === 'string' && x.detail ? x.detail : x.cause, 300) || null });
  }
  for (const [state, l] of named) {
    for (const s of arr(l).slice(0, 80)) {
      const id = clean(obj(s)?.id ?? obj(s)?.stage ?? (typeof s === 'string' ? s : ''), 80);
      if (!id) continue;
      const prev = out.get(id);
      // A step a list names as failed, skipped or partial is that, whatever a stale row beside it says.
      if (!prev || DONE.test(prev.state)) out.set(id, { id, label: prev?.label ?? STAGE_NAMES[id] ?? id, state, detail: prev?.detail ?? (clean(obj(s)?.detail ?? obj(s)?.cause, 300) || null) });
    }
  }
  return out;
}

const stageWhy = (s) => `${s.label} ${s.state === 'missing' ? 'did not run' : s.state}${s.detail ? `: ${s.detail}` : ''}`;
// @comment -- "Whether each kind was checked, from the report's step ledger: checked when every step it depends on completed, Not checked when none did (failed, skipped, or absent from a ledger the report keeps), partly checked when only some did, each with the analyzer's reason. Null when the report keeps no ledger: an older analyzer's run is read as before."
export function kindStatus(report) {
  const ledger = stageLedger(report);
  if (!ledger) return null;
  const out = {};
  for (const id of KIND_IDS) {
    const steps = KIND_STAGES[id].map((s) => ledger.get(s) ?? { id: s, label: STAGE_NAMES[s] ?? s, state: 'missing', detail: null });
    const bad = steps.filter((s) => !DONE.test(s.state));
    const state = !bad.length ? 'checked' : bad.length === steps.length && !bad.some((s) => s.state === 'partial') ? 'not-checked' : 'partial';
    out[id] = { state, reason: bad.length ? bad.map(stageWhy).join('; ') : null };
  }
  return out;
}

const joinedByAnalyzer = (f) => f?.guardlink_join && f.guardlink_join !== 'unjoined' && f.guardlink_join !== 'none';

// @comment -- "The one count of a run: total is every result the analyzer did not set aside, whatever its kind; reached is canReach over those; joined is the analyzer's own join to the threat model; one count per kind, the malicious packages among packages, and for each kind whether it was checked (kindStatus, from the report when it is given). What the analyzer set aside (suppressed: out of ship scope, duplicates) is counted apart, by its reason. A code finding it set aside on evidence (a test showed it safe, a named check guards it) stays in the total and is counted again under settled, by its state, so it never drops out of a count. findings, secrets and agentConfig are kept for older readers: findings is the total, the other two their kinds' counts."
export function kindCounts(all, report = null) {
  const list = arr(all).filter((f) => f && typeof f === 'object');
  const live = list.filter((f) => !setAsideByAnalyzer(f));
  const byKind = Object.fromEntries(KIND_IDS.map((k) => [k, 0]));
  for (const f of live) byKind[sastKind(f)] += 1;
  const settled = { shown_safe_by_test: 0, protected: 0 };
  for (const f of live) { const e = analyzerEvidence(f); if (e && e.state in settled) settled[e.state] += 1; }
  const setAsideBy = {};
  for (const f of list) if (setAsideByAnalyzer(f)) {
    // Only a reason the analyzer gave, in its own short token, is named; one with none is counted, not named.
    const why = typeof f.suppression_justification === 'string' && /^[a-z0-9_ -]{1,60}$/i.test(f.suppression_justification) ? f.suppression_justification : null;
    if (why) setAsideBy[why] = (setAsideBy[why] ?? 0) + 1;
  }
  const status = kindStatus(report);
  const a = obj(obj(report)?.analysis);
  return {
    total: live.length,
    findings: live.length,
    reached: live.filter(canReach).length,
    joined: live.filter(joinedByAnalyzer).length,
    byKind,
    kinds: KINDS.map((k) => ({ id: k.id, label: k.label, count: byKind[k.id], state: status?.[k.id]?.state ?? 'checked', reason: status?.[k.id]?.reason ?? null })),
    malicious: live.filter(isMalicious).length,
    secrets: byKind.secrets,
    agentConfig: byKind['agent-settings'],
    // The analysis says it is incomplete but keeps no ledger that names what: said once, never read as clean.
    incomplete: a && a.complete === false && !status ? clean(a.incomplete_reason, 300) || 'the analyzer says the analysis is incomplete' : null,
    setAside: list.length - live.length,
    setAsideBy,
    settled,
  };
}

const SET_ASIDE_WORDS = { out_of_ship_scope: ['out of ship scope', 'out of ship scope'], duplicate_finding_in_function: ['duplicate', 'duplicates'] };
const plural = (k, one, many = `${one}s`) => `${k} ${k === 1 ? one : many}`;
// @comment -- "One kind's count in words: 'packages 26 (1 malicious package)'; a kind whose step did not run is 'packages not checked (Dependency Scan failed: …)', never 0; one partly checked keeps its count and says what was missed."
export function kindText(k, malicious = 0) {
  const w = KINDS.find((x) => x.id === k.id)?.words ?? k.id;
  const mal = k.id === 'packages' && malicious ? ` (${plural(malicious, 'malicious package')})` : '';
  if (k.state === 'not-checked') return `${w} not checked${k.reason ? ` (${k.reason})` : ''}${k.count ? `, ${k.count} found before it stopped` : ''}`;
  if (k.state === 'partial') return `${w} ${k.count}${mal}, partly checked${k.reason ? ` (${k.reason})` : ''}`;
  return `${w} ${k.count}${mal}`;
}

// @comment -- "The counts in words, the one line bravos sast status, the briefing, the end of bravos sast run, the dashboard's note and the CI summary give: '143 findings (17 reached, 2 joined to the threat model): code 22, packages 26 (1 malicious package), secret keys 7, infrastructure 74, CI workflows 6, AI agent settings 8; 1 set aside by the analyzer (1 duplicate)'. A kind with none is left out unless its step did not run, which is always said."
export function kindCountsText(c) {
  const kinds = arr(c?.kinds).filter((k) => k.count || k.state !== 'checked').map((k) => kindText(k, c.malicious));
  const reasons = Object.entries(c?.setAsideBy ?? {}).sort((a, b) => b[1] - a[1]).slice(0, 3).map(([k, v]) => `${v} ${SET_ASIDE_WORDS[k]?.[v === 1 ? 0 : 1] ?? k.replace(/_/g, ' ')}`);
  return `${plural(c.total ?? c.findings ?? 0, 'finding')} (${c.reached} reached, ${c.joined} joined to the threat model)${kinds.length ? `: ${kinds.join(', ')}` : ''}${c.incomplete ? `; incomplete: ${c.incomplete}` : ''}${c.setAside ? `; ${c.setAside} set aside by the analyzer${reasons.length ? ` (${reasons.join(', ')})` : ''}` : ''}`;
}
