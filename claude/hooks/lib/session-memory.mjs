// @comment -- "What the session-start hook remembers between sessions, in one small file under the git directory (never committed): the security picture at the last fresh start (open exposures, confirmed, held, untested, to retest, coverage, commit), so the next briefing and card can say what moved since, and whether the continuous-helper offer was already made in this clone. Pure reads and one write; any failure reads as no memory and never stops a session."
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';

const file = (commonDir) => (commonDir ? join(commonDir, 'bravos', 'last-session.json') : null);
const num = (v) => (Number.isFinite(Number(v)) ? Number(v) : null);

/** The numbers worth comparing between two session starts, or null when guardlink gave none. */
export function pictureOf(i) {
  const ci = i?.guardlink?.ci;
  const s = i?.guardlink?.states;
  if (!ci && !s) return null;
  return {
    sha: typeof i.sha === 'string' ? i.sha : null,
    open: num(ci?.summary?.exposures ?? (Array.isArray(ci?.exposures) ? ci.exposures.length : null)),
    confirmed: Array.isArray(ci?.confirmed) ? ci.confirmed.length : null,
    crit: Array.isArray(ci?.exposures) ? ci.exposures.filter((e) => e?.severity === 'critical').length : null,
    held: num(s?.refuted),
    untested: num(s?.untested),
    retest: num(s?.retest),
    coverage: num(ci?.summary?.coverage?.percent),
  };
}

export function readSessionMemory(commonDir) {
  const p = file(commonDir);
  try {
    if (!p || !existsSync(p)) return null;
    const m = JSON.parse(readFileSync(p, 'utf8'));
    return m && typeof m === 'object' ? m : null;
  } catch {
    return null;
  }
}

// @comment -- "Written only by a fresh start (not resume or compact), so 'since last session' always means since the last time a person opened one; the continuous offer flag is kept across writes."
export function writeSessionMemory(commonDir, i, at = new Date().toISOString(), extra = {}) {
  const p = file(commonDir);
  if (!p) return;
  try {
    const prev = readSessionMemory(commonDir) ?? {};
    const picture = pictureOf(i);
    const next = { ...prev, ...extra, ...(picture ? { at, picture } : {}) };
    mkdirSync(join(commonDir, 'bravos'), { recursive: true });
    writeFileSync(p, JSON.stringify(next, null, 2) + '\n', { mode: 0o600 });
  } catch {
    // No memory next time; never a failed session.
  }
}

const ago = (at, now) => {
  const ms = now - Date.parse(at);
  if (!Number.isFinite(ms) || ms < 0) return 'earlier';
  const h = Math.round(ms / 3600000);
  if (h < 1) return 'under an hour ago';
  if (h < 48) return `${h} hour${h === 1 ? '' : 's'} ago`;
  return `${Math.round(h / 24)} days ago`;
};

/** What moved since the last fresh start, as short parts ("+1 confirmed", "coverage 54% → 56%"); [] when nothing did or nothing is known. */
export function changesSince(prev, now) {
  if (!prev || !now) return [];
  const parts = [];
  const delta = (k, label) => {
    if (prev[k] == null || now[k] == null || prev[k] === now[k]) return;
    const d = now[k] - prev[k];
    parts.push(`${d > 0 ? '+' : '−'}${Math.abs(d)} ${label}`);
  };
  delta('confirmed', 'confirmed');
  delta('held', 'held (refuted)');
  delta('open', 'open');
  delta('untested', 'untested');
  delta('retest', 'to retest');
  if (prev.coverage != null && now.coverage != null && prev.coverage !== now.coverage) parts.push(`coverage ${prev.coverage}% → ${now.coverage}%`);
  return parts;
}

/** The briefing's line, or null on a first session or when nothing moved. */
export function sinceLine(memory, i, now = Date.now()) {
  const prev = memory?.picture;
  const parts = changesSince(prev, pictureOf(i));
  if (!memory?.at || !prev) return null;
  const when = ago(memory.at, now);
  const commit = prev.sha && prev.sha !== i.sha ? ` at ${String(prev.sha).slice(0, 7)}` : '';
  if (!parts.length) return `Since last session (${when}${commit}): no change in the security picture.`;
  return `Since last session (${when}${commit}): ${parts.join(' · ')}. Say this to the person in one line in your first reply, with what a new confirmed finding or a lost held result needs next.`;
}
