// @comment -- "The plain-wording contract for a @threat definition, in one place for the CLI (bravos wording, records annotate, records check) and the session briefing. The name is the title a person reads: what could go wrong, about 8 words, sentence case. The description is one plain sentence of 25 words or fewer, then ' Technical: ', then the technical text with every code reference kept; a threat for a security decision record's rule opens 'SDR-n Rk: ' first, which is how tools join it to its rule. A threat without the plain part stays valid everywhere. An @exposes may open its description the same way, with a title for its one place (claimTitle, exposureTitles). Pure functions and one read of the definitions files; nothing here writes."
import { readFileSync, readdirSync } from 'node:fs';
import { join } from 'node:path';

/** What separates the plain sentence from the technical text, a space each side. */
export const TECHNICAL = ' Technical: ';
/** The name bravos records annotate prints when no plain title is written yet: it parses, and records check and bravos wording name it as unfilled. */
export const PLACEHOLDER_TITLE = 'Write the harm in plain words';
/** The sentence bravos records annotate prints in place of the plain one. */
export const PLACEHOLDER_SENTENCE = '<what could go wrong and for whom, in one plain sentence>';
/** The longest plain sentence, in words. */
export const SENTENCE_WORDS = 25;
/** The longest title, in words; about 8 is the aim. */
export const TITLE_WORDS = 10;

// The opening that joins a threat to its rules: the same record and rule forms as rulesSaid in records.mjs ("SDR-3 R1", "SDR-0 R1-R3", "SDR-0 R4, R5"), then a colon.
const SDR_PART = 'SDR-(?:0|[1-9][0-9]{0,3})';
const RULE_PART = 'R[1-9][0-9]{0,2}';
const OPENING = new RegExp(`^\\s*(${SDR_PART}\\s+${RULE_PART}(?:\\s*(?:[-\u2013\u2014]|\\bto\\b|,|\\band\\b|&)\\s*R?[1-9][0-9]{0,2})*)\\s*:\\s*`, 'i');

const words = (s) => String(s ?? '').trim().split(/\s+/).filter(Boolean);
/** Text compared word for word: runs of white space count as one space. */
export const sameWords = (a, b) => words(a).join(' ') === words(b).join(' ');

/**
 * A threat description in its parts: the record opening ("SDR-3 R1:") or null, the plain sentence (null when the
 * description has no ' Technical: '), and the technical text (all of the rest when there is no plain part).
 * hasPlain is true only for a written plain sentence, never for the placeholder.
 */
export function splitWording(description) {
  const text = String(description ?? '');
  const m = OPENING.exec(text);
  const opening = m ? `${m[1].replace(/\s+/g, ' ').trim()}:` : null;
  const rest = m ? text.slice(m[0].length) : text;
  if (rest.startsWith('Technical: ')) return { opening, plain: '', technical: rest.slice('Technical: '.length).trim(), hasPlain: false };
  const at = rest.indexOf(TECHNICAL);
  if (at === -1) return { opening, plain: null, technical: rest.trim(), hasPlain: false };
  const plain = rest.slice(0, at).trim();
  return { opening, plain, technical: rest.slice(at + TECHNICAL.length).trim(), hasPlain: plain.length > 0 && !isPlaceholderSentence(plain) };
}

const isPlaceholderSentence = (s) => String(s ?? '').includes(PLACEHOLDER_SENTENCE) || /^<[^>]*>\.?$/.test(String(s ?? '').trim());
export const isPlaceholderTitle = (name) => words(name).join(' ').toLowerCase() === PLACEHOLDER_TITLE.toLowerCase();

/** Whether a threat still carries a placeholder bravos records annotate printed: its title, its sentence, or both. */
export function unfilled(threat) {
  const parts = splitWording(threat?.description);
  const out = [];
  if (isPlaceholderTitle(threat?.name)) out.push('title');
  if (parts.plain !== null && isPlaceholderSentence(parts.plain)) out.push('sentence');
  return out;
}

/**
 * What a threat's wording breaks of the contract. A threat with no plain part breaks nothing (it stays valid); one with a
 * placeholder, or a plain part that is too long, empty or in Title Case, gets one plain line per problem.
 */
export function wordingProblems(threat) {
  const name = String(threat?.name ?? '');
  const parts = splitWording(threat?.description);
  const out = [];
  const holes = unfilled(threat);
  if (holes.includes('title')) out.push(`the title is still the placeholder "${PLACEHOLDER_TITLE}": write what could go wrong, in about 8 words`);
  if (holes.includes('sentence')) out.push('the plain sentence is still the placeholder: write what could go wrong and for whom, in one sentence');
  if (parts.plain === null) return out;
  if (parts.plain === '') out.push('there is no plain sentence before " Technical: "');
  const sentence = words(parts.plain).length;
  if (parts.hasPlain && sentence > SENTENCE_WORDS) out.push(`the plain sentence has ${sentence} words: keep it to ${SENTENCE_WORDS} or fewer`);
  if (!parts.technical) out.push('there is no technical text after " Technical: "');
  const title = words(name);
  if (!holes.includes('title') && title.length > TITLE_WORDS) out.push(`the title has ${title.length} words: aim for about 8, ${TITLE_WORDS} at most`);
  if (title.length >= 4 && title.slice(1).every((w) => /^[A-Z]/.test(w))) out.push('the title is in Title Case: write it in sentence case');
  return out;
}

/**
 * An exposure's description in its parts: the title for its one place (the plain sentence before ' Technical: ', without a
 * closing full stop) or null, and the technical text (the whole description when it has no title).
 */
export function claimTitle(description) {
  const parts = splitWording(description);
  if (!parts.hasPlain || !parts.technical) return { title: null, text: String(description ?? '') };
  return { title: parts.plain.replace(/(?<!\.)\.$/, ''), text: parts.opening ? `${parts.opening} ${parts.technical}` : parts.technical };
}

/** What an exposure's title breaks of the contract. An exposure with no title breaks nothing: it stays valid, and its threat names the class. */
export function claimTitleProblems(description) {
  const parts = splitWording(description);
  if (parts.plain === null) return [];
  const out = [];
  if (parts.plain === '') out.push('there is no title before " Technical: "');
  else if (!parts.hasPlain) out.push('the title is still the placeholder: write what someone could do here and what it leads to');
  if (!parts.technical) out.push('there is no technical text after " Technical: "');
  const title = words(parts.plain);
  if (parts.hasPlain && title.length > SENTENCE_WORDS) out.push(`the title has ${title.length} words: aim for about 15, ${SENTENCE_WORDS} at most`);
  if (title.length >= 4 && title.slice(1).every((w) => /^[A-Z]/.test(w))) out.push('the title is in Title Case: write it in sentence case');
  return out;
}

// A threat's name is a title only when it says what could go wrong: SQL_Injection is a class, and the reference already shows it (GuardLink's own rule, SPEC 2.13).
const plainName = (name) => /\bcould\b/i.test(name) && !name.includes('_') && !/[a-z][A-Z]/.test(name) && !/\b[A-Z]{2,}[a-z]?\b/.test(name) && !isPlaceholderTitle(name);
const bareRef = (v) => String(v ?? '').trim().replace(/^#/, '').toLowerCase();

// @comment -- "The titles the dashboard shows for a claim, from GuardLink's parsed model, by the rule GuardLink's own dashboard uses: the title of the @exposes at that place, else the one title every titled exposure of the same asset and threat in that file agrees on (a @confirmed, which has a place of its own, borrows it this way; an untitled exposure never does), else the threat's name when it is itself a plain title, else null. A place is the claim's file and line, or the .gal sidecar's own. The class, severity and references are never replaced: the page shows them beside the title."
export function exposureTitles(model) {
  const list = (v) => (Array.isArray(v) ? v : []);
  const at = (file, line) => (file ? `${String(file).replace(/^\.\//, '')}:${line ?? ''}` : null);
  // An asset or a threat may be written by its id or its name: each spelling counts as the one definition.
  const alias = (rows, spellings) => new Map(list(rows).filter((r) => r?.id).flatMap((r) => spellings(r).filter(Boolean).map((n) => [bareRef(n), bareRef(r.id)])));
  const assets = alias(model?.assets, (a) => [a.id, Array.isArray(a.path) ? a.path.join('.') : a.path]);
  const threats = alias(model?.threats, (t) => [t.id, t.canonical_name, t.name]);
  const pairOf = (c) => `${assets.get(bareRef(c?.asset)) ?? bareRef(c?.asset)}|${threats.get(bareRef(c?.threat)) ?? bareRef(c?.threat)}`;
  const places = new Set();
  const byPlace = new Map();
  const byFile = new Map();
  const add = (map, key, title) => map.set(key, (map.get(key) ?? new Set()).add(title));
  for (const e of list(model?.exposures)) {
    const { title } = claimTitle(e?.description);
    const l = e?.location ?? {};
    for (const [file, line] of [[l.file, l.line], [l.origin_file, l.origin_line]]) {
      if (!file) continue;
      places.add(`${pairOf(e)}|${at(file, line)}`);
      if (!title) continue;
      add(byPlace, `${pairOf(e)}|${at(file, line)}`, title);
      add(byFile, `${pairOf(e)}|${at(file, null)}`, title);
    }
  }
  const names = new Map();
  for (const t of list(model?.threats)) for (const n of [t?.id, t?.canonical_name, t?.name]) if (n && plainName(String(t.name ?? ''))) names.set(bareRef(n), String(t.name));
  const only = (set) => (set?.size === 1 ? [...set][0] : null);
  return (claim) => {
    const here = `${pairOf(claim)}|${at(claim?.file, claim?.line)}`;
    // An untitled exposure never takes another place's title: that would say something false about this one.
    const own = places.has(here) ? only(byPlace.get(here)) : only(byFile.get(`${pairOf(claim)}|${at(claim?.file, null)}`));
    return own ?? names.get(bareRef(claim?.threat)) ?? null;
  };
}

// @comment -- "For the session briefing, without running GuardLink: the @threat lines of the .guardlink/definitions.* files, counted, and how many carry a written plain sentence. Reads only those files; null when there is no .guardlink folder or no threat in it."
export function definitionsWording(root) {
  let names = [];
  try {
    names = readdirSync(join(root, '.guardlink')).filter((n) => /^definitions\.[A-Za-z0-9]+$/.test(n)).sort();
  } catch {
    return null;
  }
  let threats = 0;
  let plain = 0;
  for (const n of names) {
    let text = '';
    try {
      text = readFileSync(join(root, '.guardlink', n), 'utf8');
    } catch {
      continue;
    }
    for (const line of text.split('\n')) {
      if (!/@threat\s/.test(line)) continue;
      threats++;
      const d = /--\s*"((?:[^"\\]|\\.)*)"/.exec(line);
      if (d && splitWording(d[1]).hasPlain) plain++;
    }
  }
  return threats ? { threats, plain } : null;
}

// @comment -- "The briefing's one line about plain wording: only while most threats have no plain title and sentence, and not once the person switched it off (bravos prefs set wording off). It asks the agent to offer the rewrite once, never to do it unasked: bravos-plain-words rewrites in batches and ends in one change a person reviews."
export function wordingLine(w, prefs = null) {
  if (!w || typeof w !== 'object' || prefs?.wording?.value === 'off') return null;
  const threats = Number(w.threats) || 0;
  const plain = Number(w.plain) || 0;
  if (threats < 1 || plain * 2 >= threats) return null;
  const missing = threats - plain;
  return `Wording: ${missing} of ${threats} threat${threats === 1 ? '' : 's'} ${missing === 1 ? 'has' : 'have'} no plain title and sentence, so the dashboard shows the technical names. Offer the person once this session to make the threat model readable (bravos-plain-words: names and descriptions rewritten in batches, every id, severity and reference kept, checked with bravos wording check, one change for them to review). Never rewrite threats unasked, in the background or from a hook. They switch this line off with bravos prefs set wording off --by "<their name>".`;
}
