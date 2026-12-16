// @comment -- "The check a drafted security decision record must pass (a record whose header says drafted:, written by a coding agent for the team's review). Every rule says where it comes from: a rule of the application's own record (SDR-0 Rn), a person's own words (said by <name>), or the code (observed: <file>:<line>), which is what the code does today and not a decision, so it may only be guidance. Each citation is checked against the repository: SDR-0 has the rule (the approved version where there is one), the file and line exist. Not a bug is never filled from code: each line there must cite SDR-0 or a person. A decision with no source stays the team's placeholder. Read-only; returns problems and notes, never throws."
import { oneLine } from './repo-files.mjs';

export const DECISION_PLACEHOLDER = 'The team writes the decision here: no person and no rule of the application\'s record has stated it yet.';

const OBSERVED = /\(observed:\s*([A-Za-z0-9_.\-/]+):(\d{1,6})(?:-(\d{1,6}))?\)/g;
const APP = /\(SDR-0\s+(R[1-9][0-9]{0,2})\)/gi;
const SAID = /\(said by\s+([^)]{2,80})\)/gi;

/** The longest a drafted rule may be, in words, its citations not counted: one plain line a CXO can read (the drafting aims at about 15). */
export const MAX_RULE_WORDS = 25;

// @comment -- "A rule's words, its citations ((SDR-0 Rn), (said by <name>), (observed: <file>:<line>)) left out, for the drafting length check."
export function ruleWords(text) {
  const t = String(text ?? '').replace(OBSERVED, ' ').replace(APP, ' ').replace(SAID, ' ');
  return t.split(/\s+/).filter((w) => /[\p{L}\p{N}]/u.test(w)).length;
}

/** The sources a line of a drafted record cites. */
export function sourcesOf(text) {
  const t = String(text ?? '');
  return {
    observed: [...t.matchAll(OBSERVED)].map((m) => ({ file: m[1], line: Number(m[2]), end: m[3] ? Number(m[3]) : Number(m[2]) })),
    app: [...t.matchAll(APP)].map((m) => m[1].toUpperCase()),
    said: [...t.matchAll(SAID)].map((m) => oneLine(m[1], 80)),
  };
}

// @comment -- "Checks the citations of one drafted record against the repository through the reader (regular files inside it only). Problems fail bravos records check, so a draft whose sources do not hold cannot go out for review; notes tell the reviewer what is left for them: observed rules to confirm or remove, an empty Not a bug to fill from their own words, a decision left to write."
export function draftProblems(record, reader, appRules = null) {
  const problems = [];
  const notes = [];
  const id = record.id;
  // The rule ids of SDR-0, the application's own record, that a draft may cite (null: there is no SDR-0 here).
  const app = appRules instanceof Set ? appRules : null;
  const lines = new Map();
  const lineCount = (file) => {
    if (!lines.has(file)) {
      const t = reader.read(file);
      lines.set(file, t === null ? -1 : String(t).split('\n').length);
    }
    return lines.get(file);
  };
  const verify = (where, s) => {
    for (const r of s.app) {
      if (!app) problems.push(`${id} ${where} cites SDR-0 ${r}, and this repository has no application record (bravos records new --app)`);
      else if (!app.has(r)) problems.push(`${id} ${where} cites SDR-0 ${r}, which SDR-0 does not have`);
    }
    for (const o of s.observed) {
      const n = lineCount(o.file);
      if (n < 0) problems.push(`${id} ${where} cites ${o.file}, which is not a file in this repository`);
      else if (o.line < 1 || o.end < o.line || o.end > n) problems.push(`${id} ${where} cites ${o.file}:${o.line}${o.end !== o.line ? `-${o.end}` : ''}, past the end of the file (${n} lines)`);
    }
  };
  const decided = (s) => s.app.length + s.said.length > 0;

  const ds = sourcesOf(record.decision);
  verify('Decision', ds);
  if (record.decision === DECISION_PLACEHOLDER) notes.push(`${id}: the decision is left for the team to write; no person and no rule of SDR-0 stated it`);
  else if (!decided(ds)) problems.push(`${id} Decision cites no rule of SDR-0 and no person: a draft states only what the team decided. Cite the source, or leave the team's placeholder ("${DECISION_PLACEHOLDER}")`);

  const observed = [];
  for (const r of record.rules) {
    const s = sourcesOf(r.text);
    verify(r.id, s);
    // @comment -- "A drafted rule is one plain line: more than MAX_RULE_WORDS words (citations not counted) is a problem, so the draft goes back to its author before anyone reviews it."
    const words = ruleWords(r.text);
    if (words > MAX_RULE_WORDS) problems.push(`${id} ${r.id} is ${words} words; a drafted rule is one plain line of about 15 words (at most ${MAX_RULE_WORDS}, citations not counted), so a CXO can read it. Split it into two rules or say it more simply`);
    if (!decided(s) && !s.observed.length) problems.push(`${id} ${r.id} says nowhere where it comes from: cite (SDR-0 Rn), (said by <name>) or, for what the code does today, (observed: <file>:<line>)`);
    else if (!decided(s)) {
      observed.push(r.id);
      if (r.kind === 'enforced') problems.push(`${id} ${r.id} is observed from the code only, so it is what the code does today, not a decision: make it guidance until the team confirms it`);
    }
  }
  if (observed.length) notes.push(`${id}: ${observed.join(', ')} ${observed.length === 1 ? 'is' : 'are'} observed from the code, not decided; the reviewer confirms (cite who decided it) or removes ${observed.length === 1 ? 'it' : 'them'}`);

  record.notABug.forEach((line, n) => {
    const s = sourcesOf(line);
    verify(`Not a bug ${n + 1}`, s);
    if (s.observed.length) problems.push(`${id} Not a bug ${n + 1} cites the code: Not a bug is never filled from code alone, because it can make a real vulnerability look intended. Take it out, or cite a rule of SDR-0 or the person who said it`);
    else if (!decided(s)) problems.push(`${id} Not a bug ${n + 1} cites no rule of SDR-0 and no person; in a draft every Not a bug line says who decided it`);
  });
  if (!record.notABug.length) notes.push(`${id}: Not a bug is empty, as a draft leaves it: ask the person what looks wrong in this module and is intended, and add only what they say (said by <name>)`);
  return { problems, notes };
}
