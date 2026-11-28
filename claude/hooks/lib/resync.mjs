// @comment -- "Staleness and stranded-work facts shared by the session briefing, the autopilot Stop hook and bravos resync: how far the checkout's branch is behind its base (as of the last fetch, never fetching), and which local branches carry .guardlink/ work their base does not have. Read-only git calls through a runner the caller supplies (argv, no shell); every failure reads as nothing to report."

/** A branch this many commits behind its base is stale whatever its age. */
export const STALE_BEHIND = 20;
/** A branch any number of commits behind is stale once its shared base is older than this. */
export const STALE_DAYS = 7;
/** How many local branches, most recently committed first, are looked at for stranded annotation work. */
export const STRANDED_SCAN = 10;

const DAY_MS = 86400000;

/**
 * Decides whether a checkout is stale. `behind` is commits on the base not on HEAD; `baseAge` is the
 * shared base's commit time in seconds. Returns { behind, baseDate } or null when nothing is worth saying.
 */
// @comment -- "Pure threshold: stale at STALE_BEHIND commits behind, or any commits behind with a shared base older than STALE_DAYS; never stale on the base branch itself or with unreadable inputs."
export function staleness({ behind, baseAge, branch, base, now = Date.now() } = {}) {
  const n = Number(behind);
  if (!Number.isFinite(n) || n <= 0) return null;
  if (branch && base && (base === branch || base.endsWith(`/${branch}`))) return null;
  const at = Number(baseAge) * 1000;
  const old = Number.isFinite(at) && at > 0 && now - at > STALE_DAYS * DAY_MS;
  if (n < STALE_BEHIND && !old) return null;
  return { behind: n, baseDate: Number.isFinite(at) && at > 0 ? new Date(at).toISOString().slice(0, 10) : null };
}

/**
 * Reads behind-count and shared-base time for HEAD against `base`. `git(args)` resolves to trimmed
 * stdout or null. Resolves { behind, baseAge } with nulls where git could not answer.
 */
// @comment -- "Two read-only git calls against the last-fetched base ref: rev-list --count HEAD..base and the merge-base's commit time."
export async function gitStaleness(git, base) {
  const [behind, mb] = await Promise.all([git(['rev-list', '--count', `HEAD..${base}`]), git(['merge-base', 'HEAD', base])]);
  const baseAge = mb ? await git(['log', '-1', '--format=%ct', mb]) : null;
  return { behind: behind === null ? null : Number(behind), baseAge: baseAge === null ? null : Number(baseAge) };
}

/**
 * Local branches that look left behind (no commit for STALE_DAYS) yet carry `.guardlink/` changes their
 * base does not have: [{ branch, files }], most recently committed first. A branch being worked on is a
 * feature branch, not stranded work, so it is never listed; nor is `current` (the stale line covers it).
 */
// @comment -- "Lists up to STRANDED_SCAN local branches by recency, keeps those idle for STALE_DAYS other than the base and the current branch, and counts the .guardlink/ files each changed since it left base (base...branch); branches with nothing there are dropped."
export async function strandedBranches(git, base, { scan = STRANDED_SCAN, current = null, now = Date.now() } = {}) {
  const refs = await git(['for-each-ref', '--sort=-committerdate', `--count=${scan}`, '--format=%(refname:short) %(committerdate:unix)', 'refs/heads']);
  if (!refs) return [];
  const short = base.replace(/^origin\//, '');
  const names = refs
    .split('\n')
    .map((l) => l.trim().split(' '))
    .filter(([name, at]) => name && name !== short && name !== current && now - Number(at) * 1000 > STALE_DAYS * DAY_MS)
    .map(([name]) => name);
  const found = await Promise.all(
    names.map(async (branch) => {
      const out = await git(['diff', '--name-only', `${base}...${branch}`, '--', '.guardlink/']);
      const files = out ? out.split('\n').filter(Boolean).length : 0;
      return files > 0 ? { branch, files } : null;
    }),
  );
  return found.filter(Boolean);
}

/** The briefing line for a stale checkout, or null. */
// @comment -- "Formats the stale-checkout line the agent reads: how far behind, since when, and the two ways out (update the branch, or carry its annotations with bravos-resync)."
export function staleLine(s, { branch, base }) {
  if (!s) return null;
  const since = s.baseDate ? ` (shared base ${s.baseDate}, as of last fetch)` : ' (as of last fetch)';
  return `Branch: ${branch ?? 'this checkout'} is ${s.behind} commits behind ${base}${since}. The model below describes that older code: update the branch, or carry its annotation work to ${base} with bravos-resync.`;
}

/** The briefing line for stranded annotation work, or null. */
// @comment -- "Formats the stranded-work line: up to three branches with their .guardlink/ file counts, then a count of the rest."
export function strandedLine(list, base) {
  if (!Array.isArray(list) || list.length === 0) return null;
  const shown = list.slice(0, 3).map((b) => `${b.branch} (${b.files} files)`).join(', ');
  const more = list.length > 3 ? ` and ${list.length - 3} more` : '';
  return `Annotation work not on ${base}: ${shown}${more}; bravos-resync carries it.`;
}
