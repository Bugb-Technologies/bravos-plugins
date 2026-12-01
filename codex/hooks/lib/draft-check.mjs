// @comment -- "The check a drafted security decision record must pass (a record whose header says drafted:, written by a coding agent for the team's review). Every rule says where it comes from: a stored document's section (SRC-n § Section), an intent rule a person confirmed (intent: INV-n), a person's own words (said by <name>), or the code (observed: <file>:<line>), which is what the code does today and not a decision, so it may only be guidance. Each citation is checked against the repository: the document and its section exist, the intent rule is confirmed, the file and line exist. Not a bug is never filled from code: each line there must cite a document, a confirmed intent rule or a person. A decision with no source stays the team's placeholder. Read-only; returns problems and notes, never throws."
import { findSection } from './context.mjs';
import { oneLine } from './principles.mjs';

export const DECISION_PLACEHOLDER = 'The team writes the decision here: no stored document, confirmed intent rule or person has stated it yet.';
const SOURCES_DIR = '.bravos/context/sources';

const OBSERVED = /\(observed:\s*([A-Za-z0-9_.\-/]+):(\d{1,6})(?:-(\d{1,6}))?\)/g;
const DOC = /\((SRC-[1-9][0-9]{0,4})\s*§\s*([^)]{1,120})\)/g;
const INTENT = /\(intent:\s*(INV-[0-9]{1,4})\)/gi;
const SAID = /\(said by\s+([^)]{2,80})\)/gi;

/** The longest a drafted rule may be, in words, its citations not counted: one plain line a CXO can read (the drafting aims at about 15). */
export const MAX_RULE_WORDS = 25;

// @comment -- "A rule's words, its citations ((SRC-n § Section), (intent: INV-n), (said by <name>), (observed: <file>:<line>)) left out, for the drafting length check."
export function ruleWords(text) {
  const t = String(text ?? '').replace(OBSERVED, ' ').replace(DOC, ' ').replace(INTENT, ' ').replace(SAID, ' ');
  return t.split(/\s+/).filter((w) => /[\p{L}\p{N}]/u.test(w)).length;
}

/** The sources a line of a drafted record cites. */
export function sourcesOf(text) {
  const t = String(text ?? '');
  return {
    observed: [...t.matchAll(OBSERVED)].map((m) => ({ file: m[1], line: Number(m[2]), end: m[3] ? Number(m[3]) : Number(m[2]) })),
    docs: [...t.matchAll(DOC)].map((m) => ({ id: m[1], section: m[2].trim() })),
    intent: [...t.matchAll(INTENT)].map((m) => m[1].toUpperCase()),
    said: [...t.matchAll(SAID)].map((m) => oneLine(m[1], 80)),
  };
}

// @comment -- "The INV ids in .guardlink/intent.md a named person confirmed: an INV-n bullet whose attribution after the last ' — ' is present and does not start with draft (the reading bravos rules and the pre-PR gate use)."
export function confirmedIntent(text) {
  const ok = new Set();
  for (const line of String(text ?? '').split(/\r?\n/)) {
    const m = /^\s*[-*]\s+(INV-\d+)\s*:\s*(.+)$/.exec(line);
    if (!m) continue;
    const dash = m[2].lastIndexOf(' — ');
    if (dash >= 0 && !/^draft\b/i.test(m[2].slice(dash + 3).trim())) ok.add(m[1]);
  }
  return ok;
}

// @comment -- "Checks the citations of one drafted record against the repository through the reader (regular files inside it only). Problems fail bravos records check, so a draft whose sources do not hold cannot go out for review; notes tell the reviewer what is left for them: observed rules to confirm or remove, an empty Not a bug to fill from their own words, a decision left to write."
export function draftProblems(record, reader) {
  const problems = [];
  const notes = [];
  const id = record.id;
  let names = [];
  try {
    names = reader.list(SOURCES_DIR);
  } catch {
    names = [];
  }
  const docText = new Map();
  const doc = (srcId) => {
    if (!docText.has(srcId)) {
      const name = names.find((n) => n === `${srcId}.md` || (n.startsWith(`${srcId}-`) && n.endsWith('.md')));
      docText.set(srcId, name ? reader.read(`${SOURCES_DIR}/${name}`) : null);
    }
    return docText.get(srcId);
  };
  const intent = confirmedIntent(reader.read('.guardlink/intent.md') ?? '');
  const lines = new Map();
  const lineCount = (file) => {
    if (!lines.has(file)) {
      const t = reader.read(file);
      lines.set(file, t === null ? -1 : String(t).split('\n').length);
    }
    return lines.get(file);
  };
  const verify = (where, s) => {
    for (const d of s.docs) {
      const text = doc(d.id);
      if (text === null) problems.push(`${id} ${where} cites ${d.id}, which is not a stored document (bravos context list)`);
      else if (!findSection(String(text), d.section)) problems.push(`${id} ${where} cites ${d.id} § ${d.section}, and that document has no such section`);
    }
    for (const i of s.intent) if (!intent.has(i)) problems.push(`${id} ${where} cites ${i}, which no person has confirmed in .guardlink/intent.md; cite it once it is confirmed, or leave it out`);
    for (const o of s.observed) {
      const n = lineCount(o.file);
      if (n < 0) problems.push(`${id} ${where} cites ${o.file}, which is not a file in this repository`);
      else if (o.line < 1 || o.end < o.line || o.end > n) problems.push(`${id} ${where} cites ${o.file}:${o.line}${o.end !== o.line ? `-${o.end}` : ''}, past the end of the file (${n} lines)`);
    }
  };
  const decided = (s) => s.docs.length + s.intent.length + s.said.length > 0;

  const ds = sourcesOf(record.decision);
  verify('Decision', ds);
  if (record.decision === DECISION_PLACEHOLDER) notes.push(`${id}: the decision is left for the team to write; no document, confirmed rule or person stated it`);
  else if (!decided(ds)) problems.push(`${id} Decision cites no document, confirmed intent rule or person: a draft states only what the team decided. Cite the source, or leave the team's placeholder ("${DECISION_PLACEHOLDER}")`);

  const observed = [];
  for (const r of record.rules) {
    const s = sourcesOf(r.text);
    verify(r.id, s);
    // @comment -- "A drafted rule is one plain line: more than MAX_RULE_WORDS words (citations not counted) is a problem, so the draft goes back to its author before anyone reviews it."
    const words = ruleWords(r.text);
    if (words > MAX_RULE_WORDS) problems.push(`${id} ${r.id} is ${words} words; a drafted rule is one plain line of about 15 words (at most ${MAX_RULE_WORDS}, citations not counted), so a CXO can read it. Split it into two rules or say it more simply`);
    if (!decided(s) && !s.observed.length) problems.push(`${id} ${r.id} says nowhere where it comes from: cite (SRC-n § Section), (intent: INV-n), (said by <name>) or, for what the code does today, (observed: <file>:<line>)`);
    else if (!decided(s)) {
      observed.push(r.id);
      if (r.kind === 'enforced') problems.push(`${id} ${r.id} is observed from the code only, so it is what the code does today, not a decision: make it guidance until the team confirms it`);
    }
  }
  if (observed.length) notes.push(`${id}: ${observed.join(', ')} ${observed.length === 1 ? 'is' : 'are'} observed from the code, not decided; the reviewer confirms (cite who decided it) or removes ${observed.length === 1 ? 'it' : 'them'}`);

  record.notABug.forEach((line, n) => {
    const s = sourcesOf(line);
    verify(`Not a bug ${n + 1}`, s);
    if (s.observed.length) problems.push(`${id} Not a bug ${n + 1} cites the code: Not a bug is never filled from code alone, because it can make a real vulnerability look intended. Take it out, or cite a document, a confirmed intent rule or the person who said it`);
    else if (!decided(s)) problems.push(`${id} Not a bug ${n + 1} cites no document, confirmed intent rule or person; in a draft every Not a bug line says who decided it`);
  });
  if (!record.notABug.length) notes.push(`${id}: Not a bug is empty, as a draft leaves it: ask the person what looks wrong in this module and is intended, and add only what they say (said by <name>)`);
  return { problems, notes };
}
