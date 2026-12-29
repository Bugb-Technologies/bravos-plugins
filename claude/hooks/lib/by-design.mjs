// @comment -- "By design, part three: what each open exposure an adopted record makes by design looks like, for the dashboard, bravos report, the briefing and the pre-PR gate alike. An item names the record and its Not a bug item, who it is for, the guard its holds if: cites, the entitlement (none, awaiting review, accepted by whom), the guard's own tests (the attacker claims recorded on the guard's file: held, broken or untested) and whether the guard expired (the code at the cited line changed since the commit the record was adopted at, or its entitlement accepted at: 'guard changed: retest due'). By-design items are left out of vulnerability counts and kept on every page. A confirmed result on the by-design exposure itself is 'confirmed, by design', and passes the gate only once the guard held against attackers (the ledger does not say who ran it; until then it reads 'guard not yet shown' and the guard is the next test); a confirmation whose evidence shows an attacker identity succeeding is never by design. An attacker's success on the guard's own claims is never by design and blocks like any confirmed exploit. Read-only: git and the files only."
import { spawnSync } from './proc.mjs';
import { atRev } from './git-paths.mjs';
import { ledgerProposals, PROPOSALS_FILE } from './entitle-gate.mjs';
import { intendedFor } from './intended.mjs';
import { treeReader } from './repo-files.mjs';
import { allRecords } from './records.mjs';

const SHA = /^[0-9a-f]{40}$/;
const git = (root, args) => {
  const r = spawnSync('git', args, { cwd: root, encoding: 'utf8', timeout: 10000, maxBuffer: 16 * 1024 * 1024, stdio: ['ignore', 'pipe', 'ignore'] });
  return r.status === 0 ? r.stdout : null;
};

/** The source file a claim is about: a sidecar under .guardlink/annotations/ stands for the file it annotates. */
export const logicalFile = (f) => {
  const s = String(f ?? '');
  return s.startsWith('.guardlink/annotations/') ? s.slice('.guardlink/annotations/'.length).replace(/\.gal$/, '') : s;
};

/** The weakness facts of an exposure as guardlink ci or parse gives it. */
const factsOf = (e) => ({
  file: e.location?.file ?? e.file,
  line: e.location?.line ?? e.line ?? null,
  cwes: [...new Set((e.external_refs ?? e.externalRefs ?? []).flatMap((r) => [...String(r).matchAll(/CWE-?(\d{1,5})/gi)].map((m) => Number(m[1]))))],
  names: `${String(e.threat ?? '').replace(/^#/, '')} ${e.description ?? ''}`,
});

// An adoption that recorded no commit (one made before adoptions carried their baseline): the commit that last changed
// that person's answers file, which is the commit carrying the adoption; with that file uncommitted, HEAD.
const slug = (s) => String(s).toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 40);
const adoptionCommit = (root, by) => {
  const file = `.guardlink/records-answers/${slug(by)}.json`;
  const dirty = git(root, ['status', '--porcelain', '--', file]);
  if (dirty) return git(root, ['rev-parse', 'HEAD'])?.trim() || null;
  return git(root, ['log', '-1', '--format=%H', '--', file])?.trim() || null;
};
const isAncestor = (root, a, b) => spawnSync('git', ['merge-base', '--is-ancestor', a, b], { cwd: root, stdio: 'ignore', timeout: 10000 }).status === 0;

// @comment -- "The commit a by-design item's guard is measured from: for a record approved on the default branch, the commit that last changed it there; for one adopted by name, the commit each adoption recorded (or, for an older adoption, the commit that last changed that person's answers file), the newest of them; and, when its entitlement was accepted later, the first commit whose ledger holds that acceptance. Null when git cannot say, and the item then reads as not checked."
export function guardBaseline(root, record, proposal = null) {
  let base = null;
  if (record.approval?.via === 'main' && record.approval.ref) base = git(root, ['log', '-1', '--format=%H', record.approval.ref, '--', record.file])?.trim() || null;
  else for (const a of record.adopters ?? []) {
    const c = SHA.test(String(a.baseline ?? '')) ? a.baseline : adoptionCommit(root, a.by);
    if (c && (!base || isAncestor(root, base, c))) base = c;
  }
  if (proposal?.status === 'accepted') {
    // Oldest first, bounded: the first commit in which the ledger shows this proposal accepted.
    const commits = (git(root, ['log', '--format=%H', '--reverse', '-n', '200', '--', PROPOSALS_FILE]) ?? '').split('\n').filter((x) => SHA.test(x));
    for (const c of commits) {
      const p = (ledgerProposals(git(root, ['show', atRev(c, PROPOSALS_FILE)])) ?? []).find((x) => x.id === proposal.id);
      if (p?.status === 'accepted') {
        if (!base || isAncestor(root, base, c)) base = c;
        break;
      }
    }
  }
  return base && SHA.test(base) ? base : null;
}

// @comment -- "Whether the code at a guard's cited line changed since a commit: the working tree against that commit, the file alone, with no context lines; a hunk whose old side touches the cited line or the line either side of it, or an insertion right there, is a change. The cited line is the line as it read at the baseline, since a record that is edited is adopted again. A file gone, or absent at the baseline, counts as changed."
export function guardChanged(root, baseline, guard) {
  if (!baseline || !guard?.file) return null;
  if (git(root, ['cat-file', '-e', atRev(baseline, guard.file)]) === null) return true;
  const patch = git(root, ['-c', 'core.quotePath=false', 'diff', '--no-ext-diff', '--no-textconv', '--no-color', '--unified=0', baseline, '--', guard.file]);
  if (patch === null) return null;
  for (const m of patch.matchAll(/^@@ -(\d+)(?:,(\d+))? \+\d+(?:,\d+)? @@/gm)) {
    const start = Number(m[1]);
    const count = m[2] === undefined ? 1 : Number(m[2]);
    const hit = count === 0 ? start >= guard.line - 1 && start <= guard.line : start <= guard.line + 1 && start + count - 1 >= guard.line - 1;
    if (hit) return true;
  }
  return /^\+\+\+ \/dev\/null$/m.test(patch);
}

// What the guard's tests say now. A broken guard wins; a guard that changed since the baseline is due a retest until its tests
// have results again (GuardLink puts them back to untested when the code under them changes), and then reads as retested.
const verdictOf = (v, changed) => (v === 'broken' ? 'broken' : changed && v !== 'held' ? 'retest due' : v);
const verdictLabel = (v, changed, baseline) => {
  const out = verdictOf(v, changed);
  if (out === 'broken') return 'guard broken: an attacker got through, a confirmed bug';
  if (out === 'retest due') return `guard changed since ${String(baseline).slice(0, 7)}: retest due`;
  return changed && out === 'held' ? `guard held (retested after it changed since ${String(baseline).slice(0, 7)})` : `guard ${out}`;
};

// Whether a claim's recorded evidence shows an attacker identity succeeding (bravos-cxg's attacker_status, echoed into the ledger by the replay).
const attackerSucceeded = (r) => r?.state === 'confirmed' && /\battacker_status=2\d\d\b/.test(String(r.outcome?.evidence ?? ''));

/** Whether a confirmed by-design item may pass the gate: only when its guard has been shown to hold. */
export const exemptFromGate = (x) => x.guardVerdict === 'held';

// The guard's tests: the ledger's records for claims on the guard's own file. Any confirmed one is a broken guard.
function guardTests(ledger, guard, own = null) {
  const on = (ledger ?? []).filter((r) => r !== own && logicalFile(r.file) === guard.file);
  const tests = on.map((r) => ({ claim: r.claim ?? `${r.asset} to ${r.threat}`, threat: r.threat, state: r.state, outcome: r.outcome?.outcome ?? null }));
  const broken = tests.filter((t) => t.state === 'confirmed' || (t.state === 'retest' && t.outcome === 'confirmed'));
  const held = tests.filter((t) => t.state === 'refuted');
  // GuardLink puts a held test back to untested once the code under it changes: no current result is untested.
  const verdict = broken.length ? 'broken' : !held.length ? 'untested' : held.length === tests.length ? 'held' : 'partly tested';
  return { tests, verdict };
}

// @comment -- "The by-design items for a set of open exposures (guardlink ci's, or parse's unmitigated ones) and the hypothesis ledger's records: each exposure the lookup matches (an adopted record, a structured item, its kind and where:, never ownership) becomes one item with its labels; everything else is returned as rest, unchanged, for the counts. opts.records, opts.proposals and opts.git (false) let a caller pass what it already read and skip git."
export function byDesignItems(root, exposures = [], ledger = [], opts = {}) {
  const records = opts.records ?? allRecords(root);
  if (!records.some((r) => r.state === 'adopted' && (r.notABugItems ?? []).some((x) => x.kind))) return { items: [], rest: exposures };
  let proposals = opts.proposals;
  if (!proposals) {
    try {
      proposals = ledgerProposals(treeReader(root).read(PROPOSALS_FILE)) ?? [];
    } catch {
      proposals = [];
    }
  }
  const items = [];
  const rest = [];
  for (const e of exposures) {
    const f = factsOf(e);
    const m = f.file ? intendedFor(records, f).matches[0] : null;
    if (!m) {
      rest.push(e);
      continue;
    }
    const record = records.find((r) => r.id === m.record);
    const own = (ledger ?? []).find((r) => r.asset === e.asset && r.threat === e.threat && logicalFile(r.file) === f.file);
    // A confirmation whose replay evidence shows an attacker identity succeeding is a bug, never by design: it stays in the counts.
    if (attackerSucceeded(own)) {
      rest.push(e);
      continue;
    }
    const proposal = proposals.find((p) => p.actor === m.actor && p.threat === e.threat && p.target?.file === f.file && ['proposed', 'accepted'].includes(p.status)) ?? null;
    const baseline = opts.git === false ? null : guardBaseline(root, record, proposal);
    const changed = opts.git === false ? null : guardChanged(root, baseline, m.guard);
    const guard = guardTests(ledger, m.guard, own);
    const entitlement = proposal ? { id: proposal.id, status: proposal.status, by: proposal.decision?.by ?? null, at: proposal.decision?.at ?? null } : null;
    const verdict = verdictOf(guard.verdict, changed);
    // By design counts only once the guard is shown to hold; until then it is still not a vulnerability (the record decided that), but the guard is the next test.
    const shown = verdict === 'held';
    const labels = [
      `by design per ${m.record} ${m.item}${shown || verdict === 'broken' ? '' : ', guard not yet shown'}`,
      entitlement?.status === 'accepted' ? `entitlement accepted by ${entitlement.by}` : entitlement ? 'entitlement awaiting review' : 'no entitlement proposed yet',
      verdictLabel(guard.verdict, changed, baseline),
    ];
    if (own?.state === 'confirmed') labels.push('confirmed, by design');
    items.push({
      record: m.record,
      item: m.item,
      actor: m.actor,
      scope: m.scope,
      approval: m.approval,
      asset: e.asset,
      threat: e.threat,
      severity: e.severity ?? null,
      file: f.file,
      line: f.line,
      guard: m.guard,
      entitlement,
      state: own?.state ?? 'untested',
      guardTests: guard.tests,
      guardVerdict: verdict,
      guardShown: shown,
      baseline,
      guardChanged: changed,
      label: labels.join(' · '),
    });
  }
  return { items, rest };
}

/** One line for an item, as the briefing, the gate and the terminal say it. */
export const byDesignLine = (x) => `${x.threat} on ${x.asset} at ${x.file}:${x.line} — ${x.label} (for ${x.actor}${x.scope ? ` ${x.scope}` : ''}; guard ${x.guard.file}:${x.guard.line})`;

/** The same exposure in the shapes the callers carry: ci's location, the ledger's physical file, a gate claim. */
export const sameClaim = (x, c) => c?.asset === x.asset && c?.threat === x.threat && logicalFile(c?.location?.file ?? c?.file) === x.file;
