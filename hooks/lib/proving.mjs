import { readFileSync } from 'node:fs';
import { join } from 'node:path';

/** The choices proving.md may hold; `never` is read as `none`. */
export const PROVING_CHOICES = ['auto', 'ask', 'schedule', 'none'];

// @comment -- "The choice word in proving.md: its one choice: line's first word, lowercased, with never read as none. Empty when there is no choice line, more than one, or a word that is none of the four: such a file reads as unreadable, which narrows to ask."
export function provingChoice(text) {
  const values = [...String(text ?? '').matchAll(/^choice:[ \t]*(.*?)[ \t]*\r?$/gmi)];
  if (values.length !== 1) return '';
  const word = (values[0][1] || '').toLowerCase().split(/\s/)[0] ?? '';
  const choice = word === 'never' ? 'none' : word;
  return PROVING_CHOICES.includes(choice) ? choice : '';
}

// @comment -- "Reads .guardlink/proving.md, how findings are proven here, as the file on disk says (committed or not, git or not): choice auto | ask | schedule | none, the loopback target, the start command, and who set it (a person's '— confirmed by <name>, <date>' line, or setup's '— set by bravos setup as the default, <date>'). No file is the default: auto, the app on this machine (status default). A file whose choice cannot be read is status unreadable and reads as ask, the narrower answer, so a damaged file never turns testing on without asking."
export function readProving(root) {
  let text;
  try {
    text = readFileSync(join(root, '.guardlink', 'proving.md'), 'utf8');
  } catch {
    return { status: 'default', choice: 'auto', target: null, start: null, generation: false, by: null, date: null };
  }
  const field = (name) => text.match(new RegExp(`^${name}:\\s*(\\S[^\\n]*?)\\s*$`, 'mi'))?.[1]?.replace(/\s+\(.*\)$/, '') ?? null;
  const by = text.match(/—\s*(?:confirmed|set)\s+by\s+([^,\n]+?)\s*,\s*(\S+)/i);
  const choice = provingChoice(text);
  if (!choice) return { status: 'unreadable', choice: 'ask', target: null, start: null, generation: false, by: null, date: null };
  return {
    status: 'set',
    choice,
    target: field('target'),
    start: field('start'),
    generation: /^(yes|true|allowed)/i.test(field('generation') ?? ''),
    by: by?.[1] ?? null,
    date: by?.[2] ?? null,
  };
}
