// @comment -- "The by-design lookup (bravos records intended): does an adopted security decision record say, under Not a bug, that this behaviour at this place is the product? Exact and deterministic, no model. A match needs an adopted record (approved on the default branch, or adopted by name); an item with for: (the actor) and holds if: (the check, cited as file:line); the file inside the item's where: (the record's paths by default) and, when both name one, the same route; and a weakness in a kind the item declares with kind: (command-execution covers CWE-77/78/94/95/96 and nothing else). The item's words never decide a match: they only suggest a kind, said as a note for a person to confirm, since 'admins can execute scheduled report jobs' reads like command execution and is not. The kinds are narrower than the conflicts list's on purpose: an item about running commands excuses command or code execution, never a SQL injection beside it. Ownership questions (another tenant, IDOR, missing or wrong authorization: CWE-284/285/639/862/863 and their kin) never match, whatever an item says, as GuardLink's own rule for @entitles has it. Every step that would call something a vulnerability asks this first: the threat hunt, annotate, SAST, the conflicts list, testing and reports."
import { readFileSync, readdirSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { globMatch } from './principles.mjs';
import { allRecords, intendedFields } from './records.mjs';
import { kindById } from './kinds.mjs';

// The kinds an item can declare (kind:), each with the CWEs and names it covers; kinds.mjs holds the table.
export { INTENDED_KINDS, suggestKinds } from './kinds.mjs';
// Never by design: who may act on whose object. Both peers hold the capability, so a record cannot say whose it was.
export const OWNERSHIP_CWES = [284, 285, 269, 266, 566, 639, 732, 862, 863, 915, 1220];
const OWNERSHIP_NAMES = /\b(idor|tenant\w*|cross[-_ ]?(?:org\w*|tenant|account)|ownership|authz|authori[sz]\w*|access[-_ ]?control|privilege\w*|bola|bfla|missing[-_ ]?auth\w*)\b/i;

const cweList = (v) => [...new Set((Array.isArray(v) ? v : [v]).flatMap((r) => [...String(r ?? '').matchAll(/CWE-?(\d{1,5})/gi)].map((m) => Number(m[1]))))];
const sample = (g) => g.replace(/\*\*.*$/, 'x').replace(/[*?]/g, 'x').replace(/\{[^}]*\}/g, 'x');

// @comment -- "Why a candidate is an ownership question, or null: its CWE is one of the ownership classes, or, with no CWE, its threat or rule name says so (idor, tenant, cross-org, authorization). Such a candidate is never by design."
export function ownershipReason(c) {
  const hit = c.cwes.find((n) => OWNERSHIP_CWES.includes(n));
  if (hit) return `CWE-${hit} is an ownership question (who may act on whose object)`;
  const m = OWNERSHIP_NAMES.exec(c.names ?? '');
  return m ? `"${m[0]}" is an ownership question (who may act on whose object)` : null;
}

// Why a kind covers the candidate, or null: by CWE when it has any, else by its threat or rule name.
function covers(kind, c) {
  if (c.cwes.length) {
    const n = c.cwes.find((x) => kind.cwes.includes(x));
    return n ? `CWE-${n} is ${kind.label}` : null;
  }
  return kind.names.test(c.names ?? '') ? `its name says ${kind.label}` : null;
}

// @comment -- "The pure match: candidate { file, line?, route?, cwes, names } against the records' Not a bug items. Returns { matches, notes, ownership }: matches are items of adopted records with for:, a cited holds if: and a kind: that covers the candidate's weakness, each with the reason; notes are what would have covered the place but does not count (an unadopted record, a missing field, or an item whose words only read like a covering kind), said so the agent and the person know, never treated as by design; ownership is set when the candidate is an ownership question, which no item can make by design."
export function intendedFor(records, c) {
  const out = { matches: [], notes: [], ownership: ownershipReason(c) };
  for (const r of records) {
    for (const item of r.notABugItems ?? []) {
      const f = intendedFields(item, r.paths);
      if (!f.paths.some((g) => globMatch(g, c.file))) continue;
      if (c.route && f.routes.length && !f.routes.some((x) => x.method === c.route.method && x.path === c.route.path)) continue;
      const tag = `${r.id} ${item.id}`;
      // Only a declared kind can cover the candidate. Every declared kind is tried; the first that covers it answers.
      const declared = f.kinds.map(kindById).filter(Boolean).map((k) => ({ k, why: covers(k, c) })).find((x) => x.why);
      if (!declared) {
        // No declared kind covers it. When the words read like a kind that would, say so for a person to confirm; never match.
        const hint = f.kinds.length ? null : f.suggested.map(kindById).filter(Boolean).find((k) => covers(k, c));
        if (hint) out.notes.push(`${tag} ("${item.text.slice(0, 120)}") reads like ${hint.id}, but it has no kind:, so it is not by design; if that is what it means, a person adds kind: ${hint.id} and adopts it again`);
        continue;
      }
      const { k: fam, why } = declared;
      if (out.ownership) {
        out.notes.push(`${tag} declares ${fam.id}, but ${out.ownership}, which is never by design: test it as a bug`);
        continue;
      }
      if (r.state !== 'adopted') {
        out.notes.push(`${tag} would cover this, but ${r.id} is ${r.state === 'draft' ? 'a draft nobody has approved' : r.state}, so it is not by design yet`);
        continue;
      }
      if (!f.structured) {
        out.notes.push(`${tag} ("${item.text.slice(0, 120)}") would cover this, but it has no ${!f.actor ? 'for:' : 'holds if: citing the check'}, so it is a note for agents only, never by design`);
        continue;
      }
      out.matches.push({
        record: r.id,
        item: item.id,
        text: item.text,
        actor: `#${f.actor}`,
        scope: f.scope,
        guard: f.guard,
        holdsIf: item.holdsIf,
        family: fam.id,
        kinds: f.kinds,
        approval: r.approval?.via === 'main' ? `approved on ${r.approval.ref}` : `adopted by ${(r.adopters ?? []).map((a) => `${a.by} (${a.date})`).join(', ')}`,
        reason: `${why}, which ${tag} declares (kind: ${fam.id}) is the product for #${f.actor}${f.scope ? ` (${f.scope})` : ''}; the check that must hold is ${f.guard.file}:${f.guard.line}`,
      });
    }
  }
  return out;
}

// The definitions file's line for a threat: its CWEs and name, for a lookup given only --threat.
function threatFacts(root, id) {
  const want = String(id).replace(/^#/, '');
  let names = [];
  try {
    const c = JSON.parse(readFileSync(join(root, '.guardlink', 'config.json'), 'utf8'));
    if (typeof c?.definitions === 'string' && /^[\w.-]+$/.test(c.definitions)) names = [c.definitions];
  } catch {
    /* no config */
  }
  if (!names.length) {
    try {
      names = readdirSync(join(root, '.guardlink')).filter((n) => /^definitions\.[a-z]+$/.test(n));
    } catch {
      names = [];
    }
  }
  for (const n of names) {
    try {
      const abs = join(root, '.guardlink', n);
      if (statSync(abs).size > 2 * 1024 * 1024) continue;
      for (const line of readFileSync(abs, 'utf8').split('\n')) {
        if (!/@threat\b/.test(line) || !line.includes(`(#${want})`)) continue;
        const name = /@threat\s+(\S+)/.exec(line)?.[1] ?? '';
        return { cwes: cweList(line), names: `${want} ${name}` };
      }
    } catch {
      /* unreadable */
    }
  }
  return { cwes: [], names: want };
}

// @comment -- "The lookup as a command runs it: the place (file, optional line and route) and the weakness (--cwe, or the threat's CWEs and name from the definitions, or both), against the repository's records as they read now. Never throws: no records, or a record that cannot be read, is no match."
export function intendedLookup(root, q, opts = {}) {
  const records = opts.records ?? allRecords(root);
  const facts = q.threat ? threatFacts(root, q.threat) : { cwes: [], names: '' };
  const cwes = [...new Set([...cweList(q.cwe ?? []), ...facts.cwes])];
  const names = [q.names ?? '', facts.names].filter(Boolean).join(' ');
  const rm = q.route ? /^(\S+)\s+(\S+)$/.exec(String(q.route).trim()) : null;
  const route = rm ? { method: rm[1].toUpperCase(), path: rm[2] } : null;
  return { query: { file: q.file, line: q.line ?? null, threat: q.threat ?? null, cwes, route }, ...intendedFor(records, { file: q.file, line: q.line ?? null, route, cwes, names }) };
}

/** The answer in one line: "no", or what matches and why. */
export function intendedLine(a) {
  if (a.matches.length) return a.matches.map((m) => `by design: matches ${m.record} ${m.item} (${m.approval}), for ${m.actor}${m.scope ? ` ${m.scope}` : ''}, guard at ${m.guard.file}:${m.guard.line}. ${m.reason}.`).join('\n');
  return `no${a.ownership ? `: ${a.ownership}, never by design` : ''}${a.notes.length ? ` (${a.notes.join('; ')})` : ''}`;
}
