// @comment -- "The pull request that carries a person's acceptance of an entitlement. guardlink lint --since <base> holds every @entitles a branch adds as an error (entitles-written), since an agent must never write one; but a person accepting a proposal on bravos review records, or at their own terminal, is GuardLink writing it, in this branch. This tells the two apart, for the pre-PR gate and the CI gate alike, without skipping lint and without touching the ledger: an entitles-written error is explained only when the branch's ledger (.guardlink/entitlement-proposals.json) holds that proposal as accepted, the base branch's ledger does not, the proposal cites its check and carries no ownership warning, and the source holds exactly the lines GuardLink writes for it (the @entitles with the proposal's actor, capability, asset, threat and rationale, followed by its 'Entitlement accepted by <name> on <day>' @comment). An explained one is reported as needing a code owner's review of the ledger, never passed silently: the review page cannot tell who clicked, so that review is the proof. Anything else stays an error. Read-only."
import { spawnSync } from 'node:child_process';
import { readFileSync, realpathSync } from 'node:fs';
import { pathToFileURL } from 'node:url';
import { treeReader } from './repo-files.mjs';

export const PROPOSALS_FILE = '.guardlink/entitlement-proposals.json';

/** The proposals in a ledger's text: [] when there is no ledger, null when it does not parse. */
export function ledgerProposals(text) {
  if (text === null || text === undefined || text === '') return [];
  try {
    const j = JSON.parse(String(text));
    return Array.isArray(j?.proposals) ? j.proposals.filter((p) => p && typeof p.id === 'string') : null;
  } catch {
    return null;
  }
}

// GuardLink's own cleaning of a description (review/index.ts oneLine and escapeDesc), so the line compared is the line it writes.
const gOneLine = (s) => String(s ?? '').replace(/[\r\n\u0085\u2028\u2029]/g, ' ').replace(/\s{2,}/g, ' ').trim().slice(0, 1000);
const gEscape = (s) => s.replace(/\\/g, '\\\\').replace(/"/g, '\\"');

/** The claim lint names for a proposal (actor to capability [on asset] [against threat]). */
export const claimOf = (p) => `${p.actor} to ${p.capability}${p.asset ? ` on ${p.asset}` : ''}${p.threat ? ` against ${p.threat}` : ''}`;
/** The @entitles body GuardLink writes for a proposal (buildEntitlesBody). */
export const entitlesBody = (p) => `@entitles ${claimOf(p)}${p.rationale ? ` -- "${gEscape(gOneLine(p.rationale))}"` : ''}`;
/** The start of the @comment GuardLink writes beneath it (buildAcceptedEntitlementLines). */
export const acceptedComment = (p) => `@comment -- "${gEscape(gOneLine(`Entitlement accepted by ${p.decision?.by} on ${p.decision?.at} via guardlink entitle (proposal ${p.id}).`))}`;

// @exposes #records to #governance-forgery [medium] -- "explainEntitles() trusts the branch ledger read by explainAt() and the @entitles line at v.file:v.line: an agent that writes both by hand where the record guard cannot see it (a script file it runs, an encoded command, a directory-wide checkout) is explained too; the absent control here is a code owner's review of .guardlink/entitlement-proposals.json, which only CODEOWNERS and branch protection enforce"
// @audit #records -- "the explained entitlement is listed in the gate's output and the step summary, and records verify-github reports whether a code owner approved the ledger's change"
// @comment -- "The pure decision: lint's violations against the branch's and the base's ledgers and the source as it reads (read(file) gives the text or null). Returns { accepted, remaining, notes }: accepted are the entitles-written errors a person's acceptance on this branch explains, each with the proposal, who accepted it and when; remaining are every other violation, unchanged; notes say why a candidate was not explained, so a near miss is visible."
export function explainEntitles({ violations = [], branch = [], base = [], read }) {
  const accepted = [];
  const remaining = [];
  const notes = [];
  const used = new Set();
  const acceptedInBase = new Set(base.filter((p) => p.status === 'accepted').map((p) => p.id));
  for (const v of violations) {
    if (v?.rule !== 'entitles-written' || v.level !== 'error') {
      remaining.push(v);
      continue;
    }
    const cands = branch.filter((p) => p.status === 'accepted' && !used.has(p.id) && claimOf(p) === v.claim && String(p.decision?.written_to ?? '').split(':')[0] === v.file);
    let hit = null;
    for (const p of cands) {
      const why = [];
      if (acceptedInBase.has(p.id)) why.push('it was already accepted on the base branch');
      if (!p.decision?.by || !p.decision?.at) why.push('its decision names nobody');
      if (p.inert || !p.citation?.file) why.push('it cites no check (inert)');
      if ((p.warnings ?? []).some((w) => String(w).startsWith('ownership-class:'))) why.push('it carries an ownership warning, never by design');
      const lines = String(read(v.file) ?? '').split('\n');
      const at = lines[v.line - 1] ?? '';
      if (!at.includes(entitlesBody(p))) why.push(`${v.file}:${v.line} is not the line GuardLink writes for it`);
      else if (!lines.slice(v.line, v.line + 4).some((l) => l.includes(acceptedComment(p)))) why.push(`no "Entitlement accepted by ${p.decision?.by}" comment follows it`);
      if (!why.length) {
        hit = p;
        break;
      }
      notes.push(`${v.file}:${v.line} @entitles ${v.claim}: proposal ${p.id} is accepted on this branch, but ${why.join('; ')}`);
    }
    if (!hit) {
      remaining.push(v);
      continue;
    }
    used.add(hit.id);
    accepted.push({ id: hit.id, by: hit.decision.by, at: hit.decision.at, file: v.file, line: v.line, claim: v.claim, citation: `${hit.citation.file}:${hit.citation.line}` });
  }
  return { accepted, remaining, notes };
}

/** What to say about an explained one: accepted here, by whom, and the review it waits on. */
export const acceptedLine = (a) => `entitlement ${a.id} accepted on this branch by ${a.by} (${a.at}): the @entitles at ${a.file}:${a.line} is the line GuardLink wrote for it, resting on ${a.citation}. It needs a code owner's review of ${PROPOSALS_FILE} before it merges (the review page cannot tell who clicked; the review is the proof)`;

// @comment -- "Reads both ledgers for a root and a base ref and explains lint's violations: the branch's ledger from the working tree through the repository reader (a regular file inside the repository), the base's from git show with an argv. A ledger that does not parse explains nothing."
export function explainAt(root, baseRef, violations, run = (args) => spawnSync('git', args, { cwd: root, encoding: 'utf8', timeout: 15000, maxBuffer: 8 * 1024 * 1024 })) {
  const reader = treeReader(root);
  const branch = ledgerProposals(reader.read(PROPOSALS_FILE));
  // <rev>:./<path>: read from the folder git runs in, the project's, as git-paths.mjs atRev (this script imports only node: built-ins).
  const shown = run(['show', `${baseRef}:./${PROPOSALS_FILE}`]);
  const base = shown?.status === 0 ? ledgerProposals(shown.stdout) : [];
  if (branch === null || base === null) return { accepted: [], remaining: violations, notes: [`${PROPOSALS_FILE} does not parse${branch === null ? ' on this branch' : ' on the base branch'}, so no @entitles is explained`] };
  return explainEntitles({ violations, branch, base, read: (f) => reader.read(f) });
}

// @comment -- "The CI entry: node entitle-gate.mjs <lint.json> <base-sha> prints bravos.entitle-gate/v1 JSON with errors (lint's errors less those a person's acceptance explains), accepted and notes. The workflow runs the base branch's copy, never this pull request's. Exit 0 with the JSON; 2 when used wrongly or lint.json is not guardlink.lint JSON, which the workflow reads as unknown."
const isMain = (() => {
  try {
    return !!process.argv[1] && import.meta.url === pathToFileURL(realpathSync(process.argv[1])).href;
  } catch {
    return false;
  }
})();

if (isMain) {
  const [lintFile, baseRef] = process.argv.slice(2);
  let lint = null;
  try {
    lint = JSON.parse(readFileSync(String(lintFile ?? ''), 'utf8'));
  } catch {
    lint = null;
  }
  if (!baseRef || !/^[\w./-]{1,200}$/.test(baseRef) || typeof lint?.summary?.errors !== 'number' || !Array.isArray(lint?.violations)) {
    process.stderr.write('usage: node entitle-gate.mjs <guardlink lint --json output> <base ref>\n');
    process.exit(2);
  }
  const root = spawnSync('git', ['rev-parse', '--show-toplevel'], { encoding: 'utf8' }).stdout?.trim() || process.cwd();
  const r = explainAt(root, baseRef, lint.violations);
  const errors = Math.max(0, lint.summary.errors - r.accepted.length);
  process.stdout.write(JSON.stringify({ schema: 'bravos.entitle-gate/v1', errors, accepted: r.accepted.map((a) => ({ ...a, text: acceptedLine(a) })), notes: r.notes, remaining: r.remaining }, null, 2) + '\n');
  process.exit(0);
}
