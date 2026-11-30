// @comment -- "A scanner finding's effective severity: the one answer the SAST view, the briefing's SAST states, bravos sast status and the pre-PR SAST gate all give, as finding-state.mjs is for states. In order: a leaked key the analyzer checked (0.6.5) by its real impact (live critical, dead low; unchecked and fixture keep the analyzer's level and say why); a code-graph sink's own severity; a rule's security-severity; a KICS rule's level; a dependency's advisory's own rating (0.6.5). scale is what the page shows and never invents a rating (unrated when nothing above rates it); ranked is what gates and counts use, the analyzer's level (error high, warning medium, note low) where nothing else rates it, as the gate always did. Dependency-free; reads only the finding and its SARIF facts."
import { readFileSync } from 'node:fs';
import { join } from 'node:path';

export const SCALES = Object.freeze(['critical', 'high', 'medium', 'low', 'info']);
/** The analyzer's SARIF level on the scale: KICS's own mapping (HIGH to error, MEDIUM to warning, LOW to note, INFO to none), read back. */
export const LEVEL_SCALE = Object.freeze({ error: 'high', warning: 'medium', note: 'low', none: 'info', info: 'info' });
const arr = (v) => (Array.isArray(v) ? v : []);

const word = (v) => {
  const w = String(v ?? '').trim().toLowerCase();
  return SCALES.includes(w) ? w : w === 'moderate' ? 'medium' : w === 'informational' ? 'info' : null;
};
const fromScore = (n) => (typeof n === 'number' && Number.isFinite(n) ? (n >= 9 ? 'critical' : n >= 7 ? 'high' : n >= 4 ? 'medium' : n > 0 ? 'low' : 'info') : null);

// The reasons analyzer 0.6.5 gives for a key it did not check, in words (bravos-engine inside_out::secret_check::Reason).
export const CHECK_REASONS = Object.freeze({
  disabled: 'the check was turned off for this run',
  no_verifier: 'Bravos has no check for this kind of key',
  needs_paired_secret: 'checking it needs a second secret it pairs with',
  test_or_fixture: 'it is in a test or fixture path, so it was not checked',
  vendored: 'it is in vendored code, so it was not checked',
  generated: 'it is in generated code, so it was not checked',
  timeout: 'the provider did not answer in time',
  network_unreachable: 'there was no network to reach the provider',
  network_error: 'the request to the provider failed',
  rate_limited: 'the provider was rate-limiting',
  provider_error: 'the provider had an error',
  provider_refused: 'the provider would not say',
  redirect_refused: 'the provider redirected, and a key is never sent on',
  unexpected_response: 'the provider answered in a way that is not a clear yes or no',
  time_budget: "the run's time for checks ran out",
});
export const VERDICTS = Object.freeze(['live', 'dead', 'unchecked', 'fixture']);
// The provider as people write it; secret_check_provider is a lower-case id.
const PROVIDERS = { github: 'GitHub', gitlab: 'GitLab', openai: 'OpenAI', slack: 'Slack', stripe: 'Stripe', anthropic: 'Anthropic', sendgrid: 'SendGrid', twilio: 'Twilio', npm: 'npm', huggingface: 'Hugging Face', aws: 'AWS' };
export const providerName = (p) => (typeof p === 'string' && p ? PROVIDERS[p] ?? p.charAt(0).toUpperCase() + p.slice(1) : null);
/** The verdict of a key the analyzer checked, or null (an older report, or not a secret). */
export const secretVerdict = (f) => (f?.finding_class === 'secret' && VERDICTS.includes(f?.secret_check) ? f.secret_check : null);
export const checkReasonText = (reason) => (typeof reason === 'string' && reason ? CHECK_REASONS[reason] ?? reason.replace(/_/g, ' ') : null);

// @comment -- "The effective severity of one finding (see the module comment). sarif is { sinkSeverity, securitySeverity } from the run's SARIF file for this finding, when there is one."
export function effectiveSeverity(f, sarif = {}) {
  const level = String(f?.severity ?? '').toLowerCase();
  const levelScale = LEVEL_SCALE[level] ?? null;
  const out = (scale, source) => ({ scale, source, ranked: scale === 'unrated' ? levelScale ?? 'low' : scale });
  const verdict = secretVerdict(f);
  if (verdict) {
    const who = providerName(f.secret_check_provider) ?? 'its provider';
    if (verdict === 'live') return out('critical', `live: ${who} accepted the key`);
    if (verdict === 'dead') return out('low', `dead: ${who} said the key no longer works`);
    return out(levelScale ?? 'unrated', `the analyzer's level; the key was not checked (${checkReasonText(f.secret_check_reason) ?? verdict})`);
  }
  const sink = word(sarif?.sinkSeverity) ?? word(/\(severity: (\w+)/i.exec(String(f?.message ?? ''))?.[1]);
  if (sink) return out(sink, "the analyzer's sink severity");
  const rule = word(sarif?.securitySeverity) ?? fromScore(typeof sarif?.securitySeverity === 'string' && /^\d+(\.\d+)?$/.test(sarif.securitySeverity) ? Number(sarif.securitySeverity) : sarif?.securitySeverity);
  if (rule) return out(rule, "the rule's security-severity");
  if (/^bravos-iac-kics-/.test(String(f?.rule_id ?? '')) && levelScale) return out(levelScale, "KICS's level for the rule");
  const advisory = f?.finding_class === 'dependency' ? word(f?.advisory_severity) : null;
  if (advisory) return out(advisory, f.advisory_severity_basis === 'cvss' ? "the advisory's CVSS score" : "the advisory's own rating");
  return out('unrated', null);
}

// @comment -- "What a run's SARIF file adds to severity, by finding id and by issue key: a code-graph sink's sink_severity and the rule's security-severity. An absent or unreadable file is an empty map."
export function sarifSeverities(runDir) {
  const out = new Map();
  try {
    const doc = JSON.parse(readFileSync(join(runDir, 'report.sarif'), 'utf8'));
    for (const run of arr(doc?.runs)) {
      const rules = new Map(arr(run?.tool?.driver?.rules).map((r) => [r?.id, r?.properties ?? {}]));
      for (const r of arr(run?.results)) {
        const p = r?.properties ?? {};
        const facts = { sinkSeverity: p.sink_severity, securitySeverity: (rules.get(r?.ruleId) ?? {})['security-severity'] };
        for (const k of [p.finding_id, p.issue_key]) if (typeof k === 'string') out.set(k, facts);
      }
    }
  } catch {
    /* none */
  }
  return out;
}

/** The SARIF facts for one finding from that map. */
export const sarifFor = (map, f) => map.get(f?.finding_id) ?? map.get(f?.issue_key) ?? {};
