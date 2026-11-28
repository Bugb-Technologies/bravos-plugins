// @comment -- "Finds skills the retired Python bravos (siete's `bravos skills install`) left at user level, in ~/.claude/skills, ~/.agents/skills and ~/.codex/skills. A harness lists them beside the repository's own skills, and some share a name with this package's (bravos-annotate, bravos-codegraph, bravos-sast), so an agent can load one and follow it: they describe commands this bravos does not have (bravos auto, bravos intake, a bravos annotate that starts a second agent on the person's credentials). A skill counts as old when the Python CLI's own lock in that folder lists it, or, with no lock, when its SKILL.md carries none of this package's marker and names one of those commands. Read-only; dependency-free, so the session hook can use it."
import { existsSync, readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';

/** The marker this package writes into every SKILL.md it installs (src/skills.ts MARKER). */
const OWN_MARKER = '<!-- bravos:generated -->';
/** The Python CLI's skills lock, written beside the skills it installed. */
const PY_LOCK = '.bravos-skills.lock';
/** Commands and tools only the Python CLI had. */
const PY_SIGNS = /\bbravos (?:auto|intake|loop|round|retest|push|run)\b|request_verification|list_needs_you|answer_needs_you/;
const ROOTS = ['.claude/skills', '.agents/skills', '.codex/skills'];
const NAME = /^bravos(?:-[a-z0-9]+)*$/;

const readHead = (file, max = 256 * 1024) => {
  try {
    return readFileSync(file, 'utf8').slice(0, max);
  } catch {
    return null;
  }
};

// @comment -- "The old skills per user-level folder: [{ root: '~/.claude/skills', names: [...] }], folders with none left out. Only names of the form bravos or bravos-<word>... are ever reported, so nothing else from those folders reaches the briefing."
export function legacySkills(env = process.env) {
  const home = env?.HOME;
  if (!home) return [];
  const out = [];
  for (const rel of ROOTS) {
    const dir = join(home, rel);
    let entries;
    try {
      entries = readdirSync(dir, { withFileTypes: true }).filter((e) => (e.isDirectory() || e.isSymbolicLink()) && NAME.test(e.name)).map((e) => e.name);
    } catch {
      continue;
    }
    let locked = new Set();
    try {
      const lock = JSON.parse(readFileSync(join(dir, PY_LOCK), 'utf8'));
      if (lock && typeof lock.skills === 'object' && lock.skills) locked = new Set(Object.keys(lock.skills));
    } catch {
      /* no Python lock here */
    }
    const names = entries.filter((name) => {
      const text = readHead(join(dir, name, 'SKILL.md'));
      if (text === null || text.includes(OWN_MARKER)) return false;
      return locked.has(name) || PY_SIGNS.test(text);
    }).sort();
    if (names.length) out.push({ root: `~/${rel}`, names });
  }
  return out;
}

/** The command that moves them out of the way, reversibly: into ~/.bravos/retired-skills/<folder>/, never deleted. */
export function retireCommand(found) {
  return found
    .map(({ root, names }) => {
      const to = `~/.bravos/retired-skills/${root.split('/')[1].replace(/^\./, '')}`;
      return `mkdir -p ${to} && mv ${names.map((n) => `${root}/${n}`).join(' ')} ${to}/`;
    })
    .join(' && ');
}

// @comment -- "The briefing's line about old skills: which ones, that the agent must not follow them, and the one command the person can run to move them aside. The agent is told to leave the moving to the person: they are the person's files, outside the repository."
export function legacySkillsLine(found) {
  if (!Array.isArray(found) || !found.length) return null;
  const list = found.map(({ root, names }) => `${root}: ${names.join(', ')}`).join('; ');
  const count = found.reduce((n, f) => n + f.names.length, 0);
  return `Old skills: ${count} skill${count === 1 ? '' : 's'} from the retired Python bravos ${count === 1 ? 'is' : 'are'} installed for this person (${list}), and your harness may list ${count === 1 ? 'it' : 'them'} beside this repository's. Never load or follow ${count === 1 ? 'it' : 'them'}: ${count === 1 ? 'it describes' : 'they describe'} commands this bravos does not have (bravos auto, bravos intake, a bravos annotate that starts a second agent), and where a name is also this repository's, use the repository's copy. Tell the person once that these can be moved aside, reversibly, from their own terminal: ${retireCommand(found)}`;
}
