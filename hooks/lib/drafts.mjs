// @comment -- "Background drafting of security decision records (records round two, PR 3): which modules of the reviewed ledger need a record and have none, which already have a draft waiting (a bravos/record-<module> branch, or its open pull request), and how many may be drafted now. At most a few per run and a few waiting at once, so a large repository is not flooded, and never two drafts for one module. Bravos runs no model: a coding agent writes each draft in a subagent from the stored documents, confirmed intent rules and the code, and draft-check.mjs holds it to its sources. Reads git and the repository only; never throws to a hook."
import { spawnSync } from 'node:child_process';
import { readdirSync } from 'node:fs';
import { join } from 'node:path';
import { DECISION_PLACEHOLDER, confirmedIntent } from './draft-check.mjs';
import { documentSections, moduleFiles, readLedger, repoFiles } from './ledger.mjs';
import { oneLine, treeReader } from './principles.mjs';
import { allRecords, approvalContext, ID } from './records.mjs';

export const DRAFT_PREFIX = 'bravos/record-';
/** Drafts started in one run (one background pass per session). */
export const DRAFT_LIMIT = 2;
/** Drafts waiting for review at once, across the repository. */
export const MAX_OPEN = 3;
export const draftBranch = (key) => `${DRAFT_PREFIX}${key}`;

const git = (root, args) => {
  const r = spawnSync('git', args, { cwd: root, encoding: 'utf8', timeout: 8000, maxBuffer: 16 * 1024 * 1024, stdio: ['ignore', 'pipe', 'ignore'] });
  return r.status === 0 ? r.stdout : null;
};

// @comment -- "The draft branches this clone knows, local and on its remotes (bravos/record-<module>), by module key. Read with for-each-ref; nothing is fetched."
export function draftRefs(root) {
  const out = new Map();
  const text = git(root, ['for-each-ref', '--format=%(refname)', `refs/heads/${DRAFT_PREFIX}*`, `refs/remotes/*/${DRAFT_PREFIX}*`]) ?? '';
  for (const ref of text.split('\n').map((l) => l.trim()).filter(Boolean)) {
    const key = ref.slice(ref.indexOf(DRAFT_PREFIX) + DRAFT_PREFIX.length);
    if (!/^[a-z0-9][a-z0-9-]{0,60}$/.test(key)) continue;
    out.set(key, [...(out.get(key) ?? []), ref]);
  }
  return out;
}

// @comment -- "The highest record id used anywhere a new draft could collide: this checkout's records, the default branch's, every draft branch's, and the files in every worktree of this clone (a draft just started is not committed yet). A draft takes the next one, so two drafts started in parallel never share an id."
export function nextDraftId(root, records = allRecords(root)) {
  let max = 0;
  const take = (id) => {
    if (ID.test(id)) max = Math.max(max, Number(id.slice(4)));
  };
  for (const r of records) take(r.id);
  const refs = [...[...draftRefs(root).values()].flat()];
  const ctx = approvalContext(root);
  if (ctx?.ref) refs.push(ctx.ref);
  // SDR-0 is the application's own record (bravos records new --app), never a module draft: these patterns leave it out on purpose, and it cannot raise the next module id anyway.
  for (const ref of refs) {
    for (const name of (git(root, ['ls-tree', '--name-only', `${ref}:.guardlink/records`]) ?? '').split('\n')) {
      const m = /^(SDR-[1-9][0-9]{0,3})[-.]/.exec(name.trim());
      if (m) take(m[1]);
    }
  }
  for (const line of (git(root, ['worktree', 'list', '--porcelain']) ?? '').split('\n')) {
    if (!line.startsWith('worktree ')) continue;
    try {
      for (const name of readdirSync(join(line.slice(9).trim(), '.guardlink', 'records'))) {
        const m = /^(SDR-[1-9][0-9]{0,3})[-.]/.exec(name);
        if (m) take(m[1]);
      }
    } catch {
      /* a worktree with no records folder */
    }
  }
  return `SDR-${max + 1}`;
}

// @comment -- "What may be drafted now. Only from a ledger a person reviewed (its module list on the default branch): an unreviewed ledger could make the agent draft for a boundary nobody agreed. A module needs a draft when the ledger marks it as needing a record and it has none; one with a draft branch or an open draft pull request (openPrs, when the CLI could ask GitHub) already has its draft and is never drafted twice. A draft branch for a module that has since got a record no longer counts as waiting. The queue holds at most limit modules and never lets more than maxOpen drafts wait at once."
export function draftQueue(root, opts = {}) {
  const limit = Math.max(0, opts.limit ?? DRAFT_LIMIT);
  const maxOpen = Math.max(0, opts.maxOpen ?? MAX_OPEN);
  const ledger = opts.ledger ?? readLedger(root, { files: opts.files });
  if (!ledger.exists) return { state: 'no-ledger', queue: [], waiting: [], open: [], candidates: [] };
  if (ledger.review?.state !== 'reviewed') return { state: 'unreviewed', queue: [], waiting: [], open: [], candidates: [], review: ledger.review };
  const refs = draftRefs(root);
  const prs = new Set((opts.openPrs ?? []).map((p) => String(p.headRefName ?? '')).filter((h) => h.startsWith(DRAFT_PREFIX)).map((h) => h.slice(DRAFT_PREFIX.length)));
  const needs = ledger.modules.filter((m) => m.needs === 'yes');
  const candidates = needs.filter((m) => !m.records.length);
  const open = needs.filter((m) => !m.records.length && (refs.has(m.key) || prs.has(m.key))).map((m) => ({ name: m.name, key: m.key, branch: draftBranch(m.key), refs: refs.get(m.key) ?? [], pr: prs.has(m.key) }));
  const free = candidates.filter((m) => !open.some((o) => o.key === m.key));
  const slots = Math.max(0, Math.min(limit, maxOpen - open.length));
  return { state: free.length ? 'ok' : 'none', queue: free.slice(0, slots), waiting: free.slice(slots), open, candidates, slots, limit, maxOpen };
}

// @comment -- "What the drafting agent is handed for one module: its code (a bounded list of files), the stored documents' sections that name it, already in the citation form a draft must use, and the intent rules a person confirmed (ids and a short line each). The documents and intent are cited, never copied into the brief beyond their headings and a line."
export function draftBrief(root, m, opts = {}) {
  const files = moduleFiles(m, opts.files ?? repoFiles(root));
  const key = m.key;
  const sections = (opts.sections ?? documentSections(root)).filter((s) => s.key === key || s.key.split('-').includes(key) || key.split('-').every((w) => s.key.split('-').includes(w)));
  const intentText = treeReader(root).read('.guardlink/intent.md') ?? '';
  const ok = confirmedIntent(intentText);
  const intent = [];
  for (const line of String(intentText).split(/\r?\n/)) {
    const x = /^\s*[-*]\s+(INV-\d+)\s*:\s*(.+)$/.exec(line);
    if (x && ok.has(x[1]) && !intent.some((i) => i.id === x[1])) intent.push({ id: x[1], text: oneLine(x[2], 140) });
  }
  return { name: m.name, key, paths: m.paths, branch: draftBranch(key), evidence: m.evidence, why: m.why, files: files.slice(0, 40), moreFiles: Math.max(0, files.length - 40), documents: sections.map((s) => `${s.id} § ${s.heading}`), intent: intent.slice(0, 30) };
}

// @comment -- "The file a draft starts from, in the plain template: a drafted: header saying who drafted it and that it binds nobody until approved; What this module does left as the team's placeholder; Always and never empty with the drafting rules beside it in comments (one plain line per rule, about 15 words, each citing its source); Allowed on purpose left for a person; What would hurt us most from the documents only. The agent fills it in; bravos records check then holds every line to its source and length."
export function draftSkeleton(id, module, paths, today) {
  return [
    '---',
    `record: ${id}`,
    `module: ${module}`,
    `paths: [${paths.join(', ')}]`,
    `drafted: by a coding agent on ${today}, for the team's review; binds nobody until approved`,
    '---',
    `# ${module}`,
    '',
    '## What this module does',
    DECISION_PLACEHOLDER,
    '<!-- Replace the line above only with one or two lines a stored document, a confirmed intent rule or a person stated, citing it: (SRC-n § Section), (intent: INV-n) or (said by <name>). Never a decision the team did not make. -->',
    '',
    '## Always and never',
    '<!-- One rule per line, about 15 plain words a CXO can read (at most 25): "- R1 enforced: <text> (SRC-n § Section)". Every rule cites its source. What the code does today is "(observed: <file>:<line>)": it is not a decision, so it is guidance until the team confirms it. -->',
    '',
    '## Allowed on purpose',
    '<!-- Left for a person. Filled only from a stored document, a confirmed intent rule or a person\'s own words (said by <name>), never from the code: a line here makes behaviour look intended. Ask the person what looks wrong in this module and is intended. Bravos still tests that nobody else can. -->',
    '',
    '## What would hurt us most',
    '<!-- From the documents, cited; otherwise leave it for the team. -->',
    '',
  ].join('\n');
}
