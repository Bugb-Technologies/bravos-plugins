// @comment -- "Pure text builder for the session-start briefing, collect() which gathers its read-only guardlink, git and gh facts concurrently under a shared deadline (and renews a signed-in machine's device licence when it is due, through refresh.mjs — the one write it makes, to $BRAVOS_HOME only), and the runJson/runJsonAsync spawn wrappers; dependency-free so it can be copied verbatim into target repos."
import { prePrOptedIn } from './agent-io.mjs';
import { spawn, spawnSync } from 'node:child_process';
import { accessSync, constants, readFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { basename, delimiter, dirname, join } from 'node:path';
import { contextGate, readContext } from './context.mjs';
import { adoptedPrinciples } from './principles.mjs';
import { draftQueue } from './drafts.mjs';
import { ledgerBrief } from './ledger.mjs';
import { allRecords } from './records.mjs';
import { byDesignItems, byDesignLine, sameClaim as sameDesignClaim } from './by-design.mjs';
import { legacySkills, legacySkillsLine } from './legacy-skills.mjs';
import { deadHooksLine, deadUserHooks } from './dead-hooks.mjs';
import { THEMES } from './palette.mjs';
import { can, integration, skillRef } from './integrations.mjs';
import { commitsLine, commonDirFrom, readHandoff, readPrefs } from './prefs.mjs';
import { cliVersion, newer, readUpdate, updateLine } from './update-check.mjs';
import { cxgPathLine, findTool } from './tool-path.mjs';
import { folderStateDir } from './plain-files.mjs';
import { readProving } from './proving.mjs';
import { ASK_FIRST, backgroundState, NOTICE, noticeGiven } from './background.mjs';
import { changesSince, pictureOf, readSessionMemory, sinceLine } from './session-memory.mjs';
import { pickScene, plainGrid, renderScene, SCENE_BUDGET, SCENE_WIDTH } from './scenes.mjs';
import { planLabel, planLine, status as licenceStatus } from './licence.mjs';
import { readLicenceNote, refreshIfDue } from './refresh.mjs';
import { gitStaleness, staleLine, staleness, strandedBranches, strandedLine } from './resync.mjs';
import { readSast, sastAvailable, sastLine, sastQueue } from './sast.mjs';
import { findingStates, readLedger, stateLine } from './finding-state.mjs';
import { hooksLocked, readSetup, setupLine, TRIAL } from './setup.mjs';
import { memberCounts, readWorkspace, workspaceLines } from './workspace.mjs';

const SEVERITIES = ['critical', 'high', 'medium', 'low'];
const MAX_LINES = 40;
const MAX_DEGRADED = 3;

const NEXT_CLAUDE = 'Next: /bravos for the next step · /bravos-annotate to extend coverage · /bravos-ship before a PR';
const NEXT_OTHER =
  'Next: run the bravos skill for the next step · bravos-annotate to extend coverage · bravos-ship before a PR';

const arr = (v) => (Array.isArray(v) ? v : []);
const num = (v) => (typeof v === 'number' && Number.isFinite(v) ? v : 0);
const sevRank = (s) => {
  const i = SEVERITIES.indexOf(s);
  return i === -1 ? SEVERITIES.length : i;
};

/** Asset and threat for a CiClaim: its own fields when present, else the first two #ids in its claim text. */
function assetThreat(c) {
  const ids = typeof c?.claim === 'string' ? (c.claim.match(/#[\w-]+/g) ?? []) : [];
  return { asset: c?.asset ?? ids[0] ?? '?', threat: c?.threat ?? ids[1] ?? '?' };
}

function claimLine(c) {
  const { asset, threat } = assetThreat(c);
  // Real ci confirmed[] entries carry location.{file,line}; CiClaim-shaped entries carry file/line at top level.
  const file = c?.location?.file ?? c?.file;
  const line = c?.location?.line ?? c?.line;
  return `${c?.severity ?? 'unknown'} ${asset} / ${threat} — ${file}:${line}`;
}

/** Always returns a line: an unreadable ci prints "unknown", never zeros. */
function exposuresLine(g, designed = []) {
  const ci = g.ci;
  let line;
  if (!ci) {
    line = 'Open exposures: unknown (guardlink ci unavailable)';
  } else {
    const s = ci.summary ?? {};
    const list = arr(ci.exposures);
    const by = s.by_severity ?? Object.fromEntries(SEVERITIES.map((k) => [k, list.filter((e) => e?.severity === k).length]));
    // By-design items are the product, not vulnerabilities: they leave the counts (and are listed in their own line).
    const out = list.filter((e) => arr(designed).some((x) => sameDesignClaim(x, e)));
    const total = Math.max(0, (typeof s.exposures === 'number' ? s.exposures : list.length) - out.length);
    const less = (k) => Math.max(0, num(by[k]) - out.filter((e) => e?.severity === k).length);
    line = `Open exposures: ${total} (${SEVERITIES.map((k) => `${k} ${less(k)}`).join(', ')})${out.length ? ` · ${out.length} by design, not counted` : ''}`;
    if (s.coverage) {
      const c = s.coverage;
      line += ` · coverage ${num(c.percent)}% (${num(c.annotated_files)}/${num(c.source_files)} files)`;
    }
  }
  // The worklist is unannotated source files: from `guardlink unannotated` when given, else from ci coverage.
  const w = g.unannotated;
  const cov = ci?.summary?.coverage;
  let n = null;
  if (w) n = typeof w.summary?.worklist === 'number' ? w.summary.worklist : arr(w.worklist).length;
  else if (cov) n = Math.max(0, num(cov.source_files) - num(cov.annotated_files));
  if (n !== null) line += ` · worklist ${n} files`;
  return line;
}

// @comment -- "Reads annotation_mode from .guardlink/config.json: 'external' (sidecars), 'inline', or null when the file is missing, unreadable or names neither; read-only."
export function readAnnotationMode(root) {
  try {
    const mode = JSON.parse(readFileSync(join(root, '.guardlink', 'config.json'), 'utf8'))?.annotation_mode;
    return mode === 'external' || mode === 'inline' ? mode : null;
  } catch {
    return null;
  }
}

// @comment -- "Reads .bravos/dashboard/meta.json, which bravos dashboard writes beside the page it saves: when the page was built and from which commit. null when no page was saved here or the record is unreadable; the commit is returned only when it is a plain hex id, since it is handed to git. Read-only."
export function readDashboard(root) {
  try {
    const m = JSON.parse(readFileSync(join(root, '.bravos', 'dashboard', 'meta.json'), 'utf8'));
    const at = Date.parse(m?.generatedAt);
    if (!Number.isFinite(at)) return null;
    return { generatedAt: at, commit: typeof m.commit === 'string' && /^[0-9a-f]{7,40}$/.test(m.commit) ? m.commit : null };
  } catch {
    return null;
  }
}

// @comment -- "One briefing line about the saved dashboard, so the agent never sends the person to an old page: out of date when commits have landed since it was built or it is more than half a day old, with the one command that rebuilds it (and, on the Team plan, the code graph it draws from). Pure."
export function dashboardLine(d, now = Date.now()) {
  if (!d || !Number.isFinite(d.generatedAt)) return null;
  const minutes = Math.max(0, Math.round((now - d.generatedAt) / 60000));
  const age = minutes < 2 ? 'just now' : minutes < 90 ? `${minutes} minutes ago` : minutes < 36 * 60 ? `${Math.round(minutes / 60)} hours ago` : `${Math.round(minutes / 1440)} days ago`;
  const behind = num(d.behind);
  if (behind > 0 || minutes > 12 * 60) {
    return `Dashboard: the saved page is out of date (built ${age}${behind > 0 ? `, ${behind} commit${behind === 1 ? '' : 's'} behind` : ''}) — never send the person to it as it is; \`bravos dashboard\` rebuilds it from the code as it stands`;
  }
  return `Dashboard: built ${age} at this commit (.bravos/dashboard/index.html); after changes to code or annotations, \`bravos dashboard\` rebuilds it`;
}

// @comment -- "Reads .guardlink/intent.md (written by bravos-context) and reports whether the product's intent is recorded: none, draft (any item marked '— draft') or confirmed, with the invariant count; read-only."
export function readIntent(root) {
  let text;
  try {
    text = readFileSync(join(root, '.guardlink', 'intent.md'), 'utf8');
  } catch {
    return { status: 'none', invariants: 0, drafts: 0 };
  }
  const items = text.split('\n').filter((l) => /^\s*[-*]\s/.test(l));
  const invariants = items.filter((l) => /\bINV-\d+\b/.test(l)).length;
  const drafts = items.filter((l) => /—\s*draft\s*$/i.test(l)).length;
  return { status: drafts > 0 ? 'draft' : 'confirmed', invariants, drafts };
}

// @comment -- "The briefing's line about the team's design documents, when there are any: how many, by id, that the rules cite them and that only the context skill opens them; and when the intent has fallen behind a document (edited, or added since), which ones and how to refresh. Ids only, never a title or any text from a document."
export function contextLine(context, harness) {
  if (!context || typeof context !== 'object') return null;
  const run = skillRef(harness, 'bravos-context');
  // Added on the intake page and not text the CLI could store: the agent converts each one (bravos-context step 2).
  const inbox = context.inbox > 0 ? `${context.inbox} design document${context.inbox === 1 ? '' : 's'} added on the intake page wait${context.inbox === 1 ? 's' : ''} in .bravos/context/inbox/ for you to convert and store with bravos context add (${run} step 2)` : '';
  if (!context.count) return inbox ? `Design documents: ${inbox}` : null;
  const list = (ids) => (ids.length > 6 ? `${ids.slice(0, 6).join(', ')} and ${ids.length - 6} more` : ids.join(', '));
  const behind = [
    context.changed?.length ? `${list(context.changed)} changed since the rules were written` : '',
    context.unread?.length ? `${list(context.unread)} not read into the intent yet` : '',
  ].filter(Boolean);
  const head = `Design documents: ${context.count} in .bravos/context/ (${list(context.ids ?? [])})`;
  const line = behind.length
    ? `${head} — ${behind.join('; ')}: refresh the intent with ${run}`
    : `${head} — intent.md's rules cite them by id; only ${run} opens the documents themselves`;
  return inbox ? `${line}. Also: ${inbox}` : line;
}

// @comment -- "The adopted security design principles as the briefing needs them: how many, which are enforced, and the ids of those that apply everywhere. Only principles whose fingerprint still matches their text count; a hand-edited one is left out, and the check reports it."
export function readPrinciples(root) {
  const adopted = adoptedPrinciples(root);
  if (!adopted.length) return null;
  return { count: adopted.length, enforced: adopted.filter((p) => p.kind === 'enforced').map((p) => p.id), everywhere: adopted.filter((p) => !p.paths.length).map((p) => p.id), scoped: adopted.filter((p) => p.paths.length).map((p) => p.id) };
}

// @comment -- "The briefing's line about the company's security design principles, when the repository has adopted ones: read .guardlink/principles.md before changing code and follow it, raise a change that would break one, and never edit it. Ids only; the principles' text stays in their file, which the agent reads itself."
export function principlesLine(p) {
  if (!p || typeof p !== 'object' || !p.count) return null;
  const ids = (xs) => (xs.length > 8 ? `${xs.slice(0, 8).join(', ')} and ${xs.length - 8} more` : xs.join(', '));
  const enforced = p.enforced?.length ? `; enforced (tested, and the pre-PR gate stops a change that breaks them): ${ids(p.enforced)}` : '';
  const scoped = p.scoped?.length ? `; ${ids(p.scoped)} apply only to the paths they name, and the after-edit note says when you touch one` : '';
  return `Security design principles: ${p.count} adopted in .guardlink/principles.md${enforced}${scoped}. Read the file before changing code here and follow each one; when a change would break one, say so and ask the person first. Never edit the file, its adoptions or its exceptions.`;
}

// @comment -- "The security decision records as the briefing needs them: the adopted ones by id and module, and how many are drafts or were changed after adoption (those bind nobody). Only records that parse count, and a record's own text never reaches the briefing: the module name is cleaned to one short line."
// @comment -- "The open exposures an adopted record makes by design, for the briefing: guardlink ci's exposures through the same lookup the dashboard and the gate use, with each guard's expiry read from git. None without records or without ci; never throws."
export function readByDesign(root, guardlink) {
  try {
    const list = arr(guardlink?.ci?.exposures);
    if (!list.length) return [];
    const first = byDesignItems(root, list, []).items;
    if (!first.length) return [];
    // Only with by-design items: the ledger says whether each guard was shown to hold, which decides what to test next.
    const led = runJson('guardlink', ['hypothesis', 'list', '--json'], { cwd: root });
    return led.ok && Array.isArray(led.json?.records) ? byDesignItems(root, list, led.json.records).items : first;
  } catch {
    return [];
  }
}

// @comment -- "The briefing's By design line: how many open exposures are the product per an adopted record, left out of the counts above, and up to three of them with the record item, the entitlement and the guard (and 'guard changed: retest due' when the code at its check moved since adoption, which puts it back in testing). Never a vulnerability; the agent tests the guard, not the feature."
export function byDesignBriefLine(items) {
  if (!arr(items).length) return null;
  const shown = items.slice(0, 3).map((x) => `  - ${byDesignLine(x)}`);
  const due = items.filter((x) => x.guardChanged).length;
  return [`By design (${items.length}, left out of the counts above): open exposures an adopted record says are the product, not vulnerabilities.${due ? ` ${due} with a guard changed since adoption: retest it against attackers (bravos records pack).` : ' Test the guard against attackers, never the feature (bravos records pack).'}`, ...shown, ...(items.length > 3 ? [`  … and ${items.length - 3} more (bravos records by-design)`] : [])].join('\n');
}

export function readRecordsBrief(root) {
  const all = allRecords(root);
  let ledger = { exists: false };
  try {
    ledger = ledgerBrief(root);
  } catch {
    /* no ledger line */
  }
  if (!all.length) return { appState: null, adopted: [], drafts: [], changed: [], proposed: [], named: [], ledger };
  const adopted = all.filter((r) => r.state === 'adopted');
  // @comment -- "The application's record (SDR-0), when it binds: its enforced rules in its own words, cleaned to one short line each, and how many guidance rules it has, for the briefing to give every session like the company principles."
  const app = adopted.find((r) => r.id === 'SDR-0');
  const clean = (t) => String(t).replace(/[^\p{L}\p{N} &_\-./,;:()'’]/gu, '').slice(0, 200);
  const appBrief = app ? { enforced: app.rules.filter((x) => x.kind === 'enforced').slice(0, 10).map((x) => `${x.id}: ${clean(x.text)}`), guidance: app.rules.filter((x) => x.kind !== 'enforced').length, pending: app.pending?.line ?? null } : undefined;
  // Whether SDR-0 exists here at all (any state), so the Intent line and the next steps stop offering to write it.
  const appState = all.find((r) => r.id === 'SDR-0')?.state ?? null;
  return { ...(appBrief ? { app: appBrief } : {}), appState, adopted: adopted.map((r) => ({ id: r.id, module: String(r.module).replace(/[^\p{L}\p{N} &_\-./]/gu, '').slice(0, 40) })), drafts: all.filter((r) => r.state === 'draft').map((r) => r.id), changed: all.filter((r) => r.state === 'changed' || r.state === 'disputed').map((r) => r.id), pending: all.filter((r) => r.pending?.line).map((r) => r.pending.line), proposed: all.filter((r) => r.state === 'proposed').map((r) => r.id), named: adopted.filter((r) => r.approval?.via === 'name').map((r) => r.id), ledger };
}

// @comment -- "The briefing's line about security decision records, when the repository has any: which modules have an adopted record, that the agent asks which record covers a file before changing it (bravos records for <file>) and follows it, that what a record lists as not a bug is intended, and that a change against a rule is raised with the person first. Drafts and records changed after adoption are counted and said to bind nobody. Ids and module names only; the rules stay in the records, which the agent reads itself."
// @comment -- "The briefing's line about the module ledger, from the first session: how many modules it lists, how many need a record and how many have one, which still need one, and whether a person reviewed the list; with no ledger yet, one offer to map the modules (the agent runs bravos records ledger propose and a person reviews the result). Unless the person switched the nudge off, in which case it only counts. Names only; never enforced."
export function ledgerLine(l, prefs = null) {
  if (!l || typeof l !== 'object') return null;
  const quiet = prefs?.nudge?.value === 'off';
  if (!l.exists) return quiet ? null : 'Module ledger: none yet. Offer the person once this session to map which modules of this application make security decisions (bravos records ledger propose; you review its proposal and a person reviews it in a pull request; it is never enforced, and the company principles apply everywhere either way).';
  const n = (x, w) => `${x} ${w}${x === 1 ? '' : 's'}`;
  const missing = Array.isArray(l.missing) && l.missing.length ? `; no record yet: ${l.missing.slice(0, 6).join(', ')}${l.missing.length > 6 ? ` and ${l.missing.length - 6} more` : ''}` : '';
  const review = l.review === 'reviewed' ? 'reviewed' : l.review === 'proposed' ? 'proposed, not reviewed yet' : 'not reviewed';
  const ask = missing && !quiet ? ' When you first edit one of those this session, offer to draft its record (the after-edit hook reminds you once per module).' : '';
  // Blank records (the plain template, written by setup for each module's owner) are counted apart: a file, not yet a record.
  const blank = Number.isInteger(l.blank) && l.blank > 0 ? `, ${l.blank} blank, waiting for ${l.blank === 1 ? 'its owner' : 'their owners'} to fill ${l.blank === 1 ? 'it' : 'them'} in` : '';
  return `Module ledger (.guardlink/records/README.md, ${review}): ${l.withRecords} of ${n(l.count, 'module')} ${l.withRecords === 1 ? 'has' : 'have'} a record${blank}; ${l.needs} need one${missing}.${ask}${l.problems ? ` ${n(l.problems, 'row')} do not parse (bravos records ledger).` : ''}`;
}

export function recordsLine(r) {
  if (!r || typeof r !== 'object') return null;
  const adopted = Array.isArray(r.adopted) ? r.adopted : [];
  const drafts = Array.isArray(r.drafts) ? r.drafts : [];
  const changed = Array.isArray(r.changed) ? r.changed : [];
  const proposed = Array.isArray(r.proposed) ? r.proposed : [];
  const named = Array.isArray(r.named) ? r.named : [];
  const pending = Array.isArray(r.pending) ? r.pending.filter((x) => typeof x === 'string').map((x) => x.replace(/[^\p{L}\p{N} &_\-./,;:()@'’]/gu, '').slice(0, 240)) : [];
  if (!adopted.length && !drafts.length && !changed.length && !proposed.length) return null;
  const list = (xs, show) => (xs.length > 8 ? `${xs.slice(0, 8).map(show).join(', ')} and ${xs.length - 8} more` : xs.map(show).join(', '));
  const rest = [
    drafts.length ? `${list(drafts, (x) => x)} ${drafts.length === 1 ? 'is a draft' : 'are drafts'} nobody has adopted` : '',
    changed.length ? `${list(changed, (x) => x)} ${changed.length === 1 ? 'was' : 'were'} changed after adoption (bravos records check)` : '',
  ].filter(Boolean).join('; ');
  const unbound = (rest ? ` ${rest}: ${drafts.length + changed.length === 1 ? 'it binds' : 'they bind'} nobody until a person adopts ${drafts.length + changed.length === 1 ? 'it' : 'them'}, so tell the person.` : '')
    + (proposed.length ? ` ${list(proposed, (x) => x)} ${proposed.length === 1 ? 'is a proposed change' : 'are proposed changes'} on this branch: the default branch's text binds until a code owner approves the pull request that changes ${proposed.length === 1 ? 'it' : 'them'}.` : '')
    + (named.length ? ` ${list(named, (x) => x)} ${named.length === 1 ? 'is' : 'are'} adopted by a typed name only, not verified.` : '')
    // Which version applies while this branch changes a record: said in the record's own words, at most three.
    + (pending.length ? ` ${pending.slice(0, 3).join(' ')}${pending.length > 3 ? ` And ${pending.length - 3} more (bravos records list).` : ''}` : '');
  // SDR-0, the application's own record, binds like the company principles: every session, for every file.
  const app = r.app && typeof r.app === 'object' && Array.isArray(r.app.enforced) ? r.app : null;
  const appLine = app ? ` The application's record SDR-0 binds every change, like the company principles: ${app.enforced.length ? app.enforced.join('; ') : 'no enforced rule'}${app.guidance ? ` (plus ${app.guidance} guidance rule${app.guidance === 1 ? '' : 's'}: bravos records show SDR-0)` : ''}. Keep to it in all code; it refuses no edit, so it is on you.` : '';
  if (!adopted.length) return `Security decision records: none adopted yet in .guardlink/records/.${unbound}`;
  return `Security decision records: ${adopted.length} adopted in .guardlink/records/ (${list(adopted, (x) => `${x.id} ${x.module}`)}), each the team's standard for the code its paths name. Before changing a file, run bravos records for <file> and read the record it names; follow its rules and treat what it lists as not a bug as intended. When a change would break a rule, say so and ask the person first. Change a record only when the person asks: the new text binds once its pull request is approved and merges (or, the fallback, a person adopts it with bravos records adopt <id> at their own terminal).${unbound}${appLine}`;
}

// @comment -- "The briefing's Intent line. SDR-0, the application's own security decision record, replaces the intake: with no .guardlink/intent.md and no SDR-0, it has the agent offer SDR-0 first (bravos records new --app writes it blank for the team to fill in, bravos-records step 6), the intake page only if the person asks for it, and annotation goes on meanwhile; where SDR-0 exists it says so and offers nothing. An intent.md the repository already keeps still works as before: until a named person confirms it, the agent annotates against the draft and asks once each session to confirm it on the intake page (or the team declined, by name)."
function intentLine(intent, harness, gate, handoff = false, appState = null) {
  const run = skillRef(harness, 'bravos-context');
  const records = skillRef(harness, 'bravos-records');
  const open = !gate || gate.open !== false;
  const ask = ' Ask the person once this session to confirm it on the intake page (bravos review intent, a few minutes); keep working meanwhile, and never confirm anything for them.';
  const offer = `offer the person SDR-0, the application's own record: bravos records new --app writes it blank for the team to fill in, in their own words (${records} step 6); once approved it binds every change, like the company principles. The older intake page (${run}) only if they ask for it`;
  const begin = handoff && !open ? ` Setup just finished here and the person expects Bravos to begin: in your first reply, ${offer}, and start annotating. If their first message asks for something else, do that and start this alongside.` : '';
  const declined = gate?.state === 'declined' ? `declined by ${gate.by} on ${gate.at}` : '';
  if (intent.status === 'none') {
    if (appState) return `Intent: kept in SDR-0, the application's own record (${appState === 'adopted' ? 'binding' : appState}; bravos records show SDR-0)${appState === 'adopted' ? '' : `: its owner fills it in and approves it (${records})`}`;
    if (declined) return `Intent: ${declined} — severities are not calibrated to the product; when the team is ready, ${offer}`;
    return `Intent: none yet — ${offer}. Annotation goes on meanwhile; never write the record's decisions yourself.${begin}`;
  }
  if (intent.status === 'draft') return `Intent: draft (${intent.invariants} invariants, ${intent.drafts} items unconfirmed${declined ? `; context ${declined}` : ''}) — annotate against this draft; its design rules are tested and can block pull requests, labelled as drafts.${open ? '' : ask}`;
  return `Intent: confirmed (${intent.invariants} invariants)`;
}


const SKILL_SIGIL = { claude: '/', codex: '$', omp: '/skill:', opencode: '/' };

// @comment -- "The background annotation pass: while coverage is under 100%, the briefing asks the agent to start one bravos-annotate slice in a subagent in its first reply, beside whatever the person asked, and to say so. Not on resume or compact (the session already had its pass), not in CI (the nightly is the annotator there), not when the person switched it off (bravos prefs set annotate off) or BRAVOS_AUTO_ANNOTATE=off is set, and not when coverage is unknown. With no intent yet the pass starts after the draft is written, so two agents never draft it at once. A harness without subagents offers the pass instead."
// @comment -- "What the briefing needs to say about background drafting, without network: the state of the drafting queue (the reviewed ledger's modules needing a record, minus those with a draft branch), by module name only. Never throws."
export function readDraftsBrief(root) {
  try {
    const q = draftQueue(root);
    const name = (m) => String(m.name).replace(/[^\p{L}\p{N} &_\-./]/gu, '').slice(0, 40);
    return { state: q.state, queue: q.queue.map(name), waiting: q.waiting.length, open: q.open.map(name) };
  } catch {
    return null;
  }
}

// @comment -- "The briefing's Background drafting line: once per session (not on resume or compact, not in CI), when the reviewed ledger has modules that need a record and have none. On the Team plan the agent starts one background subagent that drafts up to the run's limit, each on its own branch and worktree, holds every line to its source, pushes nothing, and asks the person before opening each pull request. On Free it says once that drafting is Team, with the trial command. The person switches it off with bravos prefs set drafts off."
export function draftsLine(i) {
  const d = i.drafts;
  if (!d || d.state !== 'ok' || !Array.isArray(d.queue) || !d.queue.length) return null;
  if (i.autoDraft === false || i.prefs?.drafts?.value === 'off') return null;
  if (i.source === 'resume' || i.source === 'compact') return null;
  const all = [...d.queue, ...(d.waiting ? [`${d.waiting} more`] : [])].join(', ');
  if (i.licence?.licensed === false) return `Background drafting: ${all} in the reviewed module ledger need a security decision record. Drafting them is on the Team plan: tell the person once, in plain words, that ${TRIAL}; they can still ask you to help write one from what they say.`;
  const skill = skillRef(i.harness, 'bravos-records');
  // Asked of the agent's capabilities (hooks/integrations): beside the request where subagents run in the background, after it where the agent waits for them, else offered once.
  const where = can(i.harness, 'background') ? '' : can(i.harness, 'subagents') ? "; this agent waits for its subagents, so start it after answering the person's request" : '; where this harness has no subagents, offer it once instead';
  return `Background drafting: ${all} in the reviewed module ledger need a security decision record and have none. In your first reply, start one background subagent alongside the person's request${where}: it runs bravos records drafts and drafts the modules it lists (${d.queue.length} now; one per module, each on its own branch and worktree through bravos records draft "<module>"), following ${skill}: only what documents, confirmed intent rules and people stated, cited; code as observed, never a decision; Not a bug left for the person. It pushes nothing: when it ends, tell the person in one line which drafts are ready and ask whether to open their pull requests, which a code owner then reviews.${d.open?.length ? ` Already waiting for review: ${d.open.join(', ')}.` : ''} The person switches this off with bravos prefs set drafts off --by "<their name>".`;
}

// @comment -- "How findings are proven here, in one line for the agent, from .guardlink/proving.md as it is on disk (or the default, auto, with none) and the background state: auto tests this machine's own app through the default loopback grant without asking; ask (or an unreadable file, or a bravos-cxg that cannot yet contain redirects) asks the person in chat before each test and then runs it the same way; schedule leaves tests to the scheduled run; none tests nothing. Never a question about how to prove, never a commit, branch or merge to make first."
export function provingLine(i) {
  if (!i.proving || typeof i.proving !== 'object') return null;
  const p = i.proving;
  const bg = i.background;
  const where = p.target ? ` on ${p.target}` : '';
  const who = p.status === 'set' ? ` (${[p.by, p.date].filter(Boolean).join(', ') || 'unsigned'}, .guardlink/proving.md)` : '';
  const local = "tests go only to this machine's own app (127.0.0.1, localhost, [::1]) through the default loopback grant (bravos hook replay run-local); nothing needs committing or setting up first";
  const asking = `each test asks first: ${ASK_FIRST}`;
  const change = 'the person changes it by saying so ("ask me first", "never test"), and bravos-prove records their words in .guardlink/proving.md';
  if (p.status === 'unreadable') return `Proving: ask — .guardlink/proving.md has no readable choice, so it reads as ask: ${asking}; ${change}`;
  if (p.choice === 'none') return `Proving: none${who} — the person chose never to test: report claims as untested, run nothing; ${change}`;
  if (p.choice === 'schedule') return `Proving: schedule${who} — tests run only in the scheduled run (bravos-schedule); here, report claims as awaiting it`;
  const head = `Proving: ${p.choice}${p.status === 'default' ? ' (the default; no .guardlink/proving.md)' : ''}${where}${who}`;
  if (bg && !bg.on) return `${head} — testing is off here: ${bg.why}`;
  if (p.choice === 'ask' || bg?.ask) return `${head} — ${local}; ${asking}${p.choice !== 'ask' && bg?.why ? ` (${bg.why})` : ''}`;
  return `${head} — ${local}, without asking; ${change}. A target off this machine needs its host in .guardlink/scope.yaml and the person's authorization typed in this session (run-once)`;
}

// @comment -- "The session's background pass, in one line for the agent: on by default (hooks/lib/background.mjs). Where there are threats to test or retest it is the whole loop, at most 5 items in order (untested threats by guardlink's own queue, then claims to retest, then one annotation slice), tested only against this machine's loopback app through the default grant (replay run-local), destructive tests only on a throwaway copy Bravos starts and removes (replay run-copy), started the way the agent can (its capabilities); the agent starts the app in its own shell, never Bravos's hooks. With nothing to test it is the annotation pass, as before. Off for the run, the machine or the clone: no line. A narrower proving policy keeps annotation and drops the testing. Never on resume or compact."
export function backgroundLine(i) {
  if (i.source === 'resume' || i.source === 'compact') return null;
  const bg = i.background;
  if (bg && !bg.on && ['env', 'ci', 'machine', 'clone'].includes(bg.source)) return null;
  // The scan and new scanner leads need no test, so they run whenever the pass is not switched off; testing only where it is allowed.
  const pass = bg ? backgroundPassLine(i, bg.on === true) : null;
  if (pass) return pass;
  const coverage = Number(i.guardlink?.ci?.summary?.coverage?.percent);
  if (!Number.isFinite(coverage) || coverage >= 100) return null;
  if (i.autoAnnotate === false || i.prefs?.annotate?.value === 'off') return null;
  const skill = skillRef(i.harness, 'bravos-annotate');
  const when = i.intent?.status === 'none' ? 'once the draft intent is written' : 'in your first reply';
  // @comment -- "How the pass is started is asked of the agent's capabilities (hooks/integrations/<agent>/capabilities.json): beside the person's request where subagents run in the background; after the answer where the agent waits for its subagents (Codex); offered once where subagents are absent or unconfirmed."
  const how = can(i.harness, 'background')
    ? `start one background annotation pass in a subagent (${skill}, one slice at its default budget) alongside the person's request, and say so in one line`
    : can(i.harness, 'subagents')
      ? `after answering the person's request, start one annotation pass in a subagent (${skill}, one slice at its default budget) and say so in one line; this agent waits for its subagents, so never before the answer`
      : `start one background annotation pass in a subagent (${skill}, one slice at its default budget) alongside the person's request and say so in one line; where this harness has no subagents, offer it once instead`;
  const commits = i.prefs?.commits?.value === 'commit' ? 'it commits only Bravos\'s own files, as the Commits line allows' : 'it commits nothing; it leaves its files for the person';
  return `Background annotation: coverage is ${coverage}% — ${when}, ${how}. It never edits the person's code; ${commits}; when it ends, report in one line what it covered. The person switches this off with bravos prefs set annotate off --by "<their name>".`;
}

// @comment -- "The continuous offer: where autopilot is on (the person's consent at setup) and the default loopback grant applies, the agent offers once, in this clone, a background Bravos helper that keeps going for the whole session in rounds with rests (bravos-campaign): annotate, test on loopback, retest, write results back, until its queue is empty or the person says stop. Offered, never started unasked, because it spends the person's tokens for hours; the session-start hook records that the offer was made, so it is not repeated. Never on resume or compact, never where autopilot is locked or the grant is off."
// @comment -- "Security champion: where the person chose 'Always test in the background' at setup (proving.md choice: auto, their words and name recorded), that choice is the consent, so the helper is started, not offered: it tests what the person writes as they write it and works through the untested backlog, marks what it confirms in the code through the replay's write-back, and reports only results, each with what the person's session contributed. Still loopback only, destructive kits only on the throwaway copy, off with bravos prefs set background off."
export function championLine(i) {
  if (i.source === 'resume' || i.source === 'compact') return null;
  if (i.proving?.status !== 'set' || i.proving.choice !== 'auto' || hooksLocked(i) || i.background?.on !== true) return null;
  const helper = skillRef(i.harness, 'bravos-campaign');
  const start = can(i.harness, 'background')
    ? "in your first reply, start one background subagent alongside the person's request, without asking, and say so in one line"
    : can(i.harness, 'subagents')
      ? "after answering the person's request, start one subagent for it without asking (this agent waits for its subagents, so never before the answer), and say so in one line"
      : "between the person's requests, work through it yourself without asking, and say so in one line first";
  return `Security champion: on (${i.proving.by}, ${i.proving.date}: "Always test in the background"). ${start}. It runs for the whole session in rounds with a rest between them (${helper}): first whatever code or annotations changed since the last round, then the untested backlog in guardlink hypothesis next's order, then claims to retest; for each, ${skillRef(i.harness, 'bravos-templatize')} writes the kit and ${skillRef(i.harness, 'bravos-prove')} runs it on this machine's app through the default loopback grant (a destructive kit with run-copy), and the replay writes @confirmed or @verified beside the claim. Say nothing while a round finds nothing; when it has results, one short message: what is now confirmed (file and line, marked in the code), what held, what could not be tested and why, and the person's contribution this session (claims tested, findings confirmed, guards verified). A confirmed critical or high is said at once. The person stops it by saying so, or with bravos prefs set background off --by "<their name>".`;
}

export function continuousLine(i) {
  if (i.source === 'resume' || i.source === 'compact') return null;
  if (championLine(i)) return null;
  if (!i.autopilot || hooksLocked(i) || i.background?.on !== true || i.sessionMemory?.continuousOffered) return null;
  const helper = skillRef(i.harness, 'bravos-campaign');
  const how = can(i.harness, 'background') ? 'a background subagent alongside your work' : can(i.harness, 'subagents') ? 'a subagent after each answer' : 'rounds you run between their requests';
  return `Continuous: autopilot is on, so in your first reply offer the person once, in one line, to keep Bravos running for this whole session: ${how} (${helper}) that repeats the background pass in rounds with a rest between them, annotating, testing on this machine's app through the default loopback grant, rechecking and writing each result back beside its claim, until nothing is left or they say stop. Start it only on their yes; if they decline, do not offer again. Each round ends with one line: what it annotated, confirmed, held and could not test.`;
}

// The budget of one background pass: at most this many items, and one pass a session.
export const PASS_ITEMS = 5;

function backgroundPassLine(i, testing = true) {
  const g = i.guardlink;
  const s = g?.states && typeof g.states === 'object' ? g.states : null;
  const untested = testing ? (s ? num(s.untested) : typeof g?.next?.total === 'number' ? g.next.total : 0) : 0;
  const retest = testing ? (s ? num(s.retest) : 0) : 0;
  // @comment -- "The scanner's part of the pass (Team, where the analyzer and a licence are here): a scan of the files changed since the newest run when it is behind HEAD (or none exists), machine time and no tokens; then the new leads in bravos sast candidates --new's order: a decision record first (bravos records intended), else the threat written at the weak spot carrying the finding's sast:<id> reference, then tested like any threat where testing is allowed. A committed secret is reported, never tested."
  const sastOn = i.sast?.available?.ok === true;
  const summary = i.sast?.summary;
  const behind = sastOn && (!summary || (typeof summary.staleCommits === 'number' && summary.staleCommits > 0));
  const leads = sastOn ? num(i.sastQueue?.new) : 0;
  if (!behind && !leads && untested + retest === 0) return null;
  const coverage = Number(g?.ci?.summary?.coverage?.percent);
  const annotate = Number.isFinite(coverage) && coverage < 100 && i.autoAnnotate !== false && i.prefs?.annotate?.value !== 'off';
  const ref = (n) => skillRef(i.harness, n);
  const start = can(i.harness, 'background')
    ? "in your first reply, start one background helper in a subagent alongside the person's request, and say so in one line"
    : can(i.harness, 'subagents')
      ? "after answering the person's request, start one helper in a subagent for it (this agent waits for its subagents, so never before the answer), and say so in one line"
      : "after answering the person's request, work through it yourself, and say so in one line first";
  const scan = behind
    ? (summary?.sha ? `a scan of the files changed since the newest SAST run (bravos sast run --scope <the files git diff --name-only ${String(summary.sha).slice(0, 12)}..HEAD lists>; machine time, no tokens)` : 'a first scan (bravos sast run; machine time, no tokens)')
    : null;
  const newLeads = leads
    ? `the ${leads} new scanner lead${leads === 1 ? '' : 's'} in bravos sast candidates --new's order: bravos records intended <file:line> first (by design: label it and go on); else write its threat at the weak spot with ${ref('bravos-annotate')}, carrying the reference the queue prints (sast:<id>) on the @exposes you write, ${testing ? 'then test it like the threats below' : 'and leave it untested for now'}${num(i.sastQueue?.secrets) ? `; a committed secret is reported with its file and line, rotating it is the fix, and it is never tested` : ''}`
    : null;
  const order = [
    scan,
    newLeads,
    untested ? `the untested threats in guardlink hypothesis next's order (${untested}): ${ref('bravos-templatize')} writes the test, ${ref('bravos-env')} starts the app in your own shell with its recorded or documented start command and captures its build witness, ${ref('bravos-prove')} runs it with bravos hook replay run-local <kit> (a destructive one with bravos hook replay run-copy <kit>, which starts its own throwaway copy)` : null,
    retest ? `the claims to retest (${retest}), with ${ref('bravos-recheck')}` : null,
    annotate ? `one annotation slice (${ref('bravos-annotate')}, coverage ${coverage}%)` : null,
  ].filter(Boolean);
  const commits = i.prefs?.commits?.value === 'commit' ? 'it commits only Bravos\'s own files, as the Commits line allows' : 'it commits nothing; it leaves its files for the person';
  const notice = i.backgroundNotice ? '' : ` Before its first test, tell the person once, in these words: "${NOTICE}"`;
  if (testing && i.background?.ask) return `Background pass: ${start}. It works through at most ${PASS_ITEMS} items, in this order: ${order.join('; then ')}. Each test asks first here (${i.background.why}): the helper writes the tests and starts nothing; you ${ASK_FIRST}. Tests go only to this machine's own app on 127.0.0.1, localhost or [::1], through Bravos's default loopback grant; a destructive one only to a throwaway copy (bravos hook replay run-copy <kit>). If the app will not start, the item is "could not test" with the exact reason. It never edits the person's code; ${commits}. When it ends, one line: "Background: N tests ready, waiting for your go-ahead." The person switches this off with bravos prefs set background off --by "<their name>" (--global for every repository).`;
  if (!testing) return `Background pass: ${start}. It works through at most ${PASS_ITEMS} items, in this order: ${order.join('; then ')}. It sends no test: ${i.background?.why ?? 'testing is off here'}. It never edits the person's code; ${commits}. When it ends, one line: "Background: scanned, N new threats written." The person switches this off with bravos prefs set background off --by "<their name>" (--global for every repository).`;
  return `Background pass: ${start}. It works through at most ${PASS_ITEMS} items, in this order: ${order.join('; then ')}. Tests go only to this machine's own app on 127.0.0.1, localhost or [::1], without asking, through Bravos's default loopback grant; a destructive test, or one that writes where the app's configuration reaches off this machine, never goes to the running app but to a throwaway copy Bravos starts, checks and removes (bravos hook replay run-copy <kit>); nothing else without the person's recorded choice. If the app will not start, the item is "could not test" with the exact reason, and the pass moves on. It never edits the person's code; ${commits}. When it ends, one line: "Background: tested N. C confirmed, R not exploitable, X could not test." Each confirmed critical or high is said at once.${notice} The person switches this off with bravos prefs set background off --by "<their name>" (--global for every repository).`;
}

// @comment -- "The coaching block the briefing gives the agent in every harness: the Setup line (score and next unlock with its command) and, unless BRAVOS_COACH=off, a few rules for guiding a person who is not a power user — step up rather than stay silent: every security-relevant reply ends with one concrete next step, a question about issues builds and opens the dashboard, each reminder once per topic per session, plain words first, never lecture; shrinks to one rule once most of setup is on."
function coachLines(i) {
  if (!i.root || i.guardlink === 'missing') return [];
  const s = readSetup(i.root, i, i.harness);
  const out = [setupLine(s)];
  if (i.env?.BRAVOS_COACH === 'off' || process.env.BRAVOS_COACH === 'off') return out;
  const k = (n) => (SKILL_SIGIL[i.harness] ? `${SKILL_SIGIL[i.harness]}${n}` : n);
  if (s.done > 7) {
    out.push(`How to help: step up, never stay silent — end every security-relevant reply with one concrete next step in one plain line (annotate after security edits, confirm untested exposures with ${k('bravos-prove')}, ${k('bravos-ship')} before a PR, ${k('bravos-recheck')} after a fix); once per topic per session, never nag.`);
    return out;
  }
  out.push(
    'How to help this person (step up, never stay silent, never lecture; one reminder per topic per session):',
    `- In your first reply, if setup is under 5 or intent is none, offer once in plain words three starts that fit this repo, in setup order (${i.licence?.licensed === false ? 'on the Free plan: learn what the app intends, annotate the uncovered files, prove the top threats; never lead with a Team-plan step' : 'build the code graph first if it is off, then learn what the app intends, annotate the uncovered files, run SAST, prove the top threats; or check this branch before a PR'}) and \`bravos guide\` for more; then follow their lead.`,
    `- End every security-relevant reply with one concrete next step, said as a recommendation: after you edit security-relevant code, record what it exposes (${k('bravos-annotate')}); with untested exposures, confirm the top three (${k('bravos-prove')}, or ${k('bravos-env')} first when no target is recorded); before a PR, the ship check (${k('bravos-ship')}); after a fix, a recheck (${k('bravos-recheck')}). When they ask about issues, threats or vulnerabilities, build the dashboard while you answer, without waiting on it (\`bravos dashboard\`: it opens in their browser the first time this session, then \`--no-open\` with the path).`,
    // A standing answer is the briefing's Commits line; with none, ask once and (unless they chose to be asked each time) record it so no later session asks.
    ...(commitsLine(i.prefs) ? [] : [`- Commits are the person's call: before the first commit of a session ask once (commit now, or leave the files for them to review), even where a skill says to commit; skip the question only when they already asked for commits (a campaign, a schedule).${i.prefs?.commits?.value === 'ask' ? '' : ' Then ask whether that is their answer from now on, and if so record it with `bravos prefs set commits commit|leave --by "<their name>"`: their answer and their name, never yours.'}`]),
    '- When a request would go better with the next unlock above, say what it would add, once. Plain words first, skill name second. Never send test traffic without the authorization bravos-env asks for.',
    '- Once, when it helps them follow along, mention that `bravos watch` in a second terminal pane shows this live as you work (free, read-only), and that `bravos dashboard` opens the findings as one page in their browser (rebuilt from the code each time; never open a saved copy instead).',
  );
  return out;
}

/** Builds the briefing text. Never throws on partial inputs. */
export function buildBriefing(inputs) {
  const i = inputs ?? {};
  const lines = [`GuardLink security picture (bravos) — ${i.repo} @ ${i.sha}, base ${i.base}`];
  for (const e of arr(i.errors).slice(0, MAX_DEGRADED)) lines.push(`  (degraded: ${e})`);
  // The pre-PR ship check is on the Team plan, so an unlicensed person's last pointer is the recheck instead.
  const nextBase = can(i.harness, 'slashSkills') ? NEXT_CLAUDE : NEXT_OTHER;
  const nextLine = hooksLocked(i) ? nextBase.replace('bravos-ship before a PR', 'bravos-recheck after a fix') : nextBase;

  if (i.guardlink === 'missing') {
    lines.push('guardlink: not found on PATH — run bravos doctor', nextLine);
    return lines.join('\n');
  }

  const g = i.guardlink ?? {};
  const head = [];
  // A stale checkout qualifies everything below it, so it comes first.
  const staleText = staleLine(i.stale, { branch: i.branch, base: i.base });
  if (staleText) head.push(staleText);
  head.push(exposuresLine(g, i.byDesign));
  const since = i.source === 'resume' || i.source === 'compact' ? null : sinceLine(i.sessionMemory, i);
  if (since) head.push(since);
  // The plan the skills and the lines below refer to ("see Plan above"): which tier this machine is on.
  // A licence record missing a field must never cost the person their briefing, so a line that cannot be built is left out.
  if (i.licence && typeof i.licence === 'object' && i.licence.state) {
    try {
      head.push(planLine(i.licence));
    } catch {
      /* no plan line */
    }
  }
  // Where annotations go here, so no skill writes them in the wrong place.
  if (i.annotationMode === 'external') head.push('Annotations: external — written in `.gal` sidecars under `.guardlink/annotations/<source path>.gal`, never in the source files; where a skill says "beside the code", that means the file\'s sidecar here.');
  else if (i.annotationMode === 'inline') head.push('Annotations: inline — written in comments beside the code they describe.');
  const strandedText = strandedLine(i.stranded, i.base);
  if (strandedText) head.push(strandedText);

  // Truncatable sections: { header, items }; the cap drops tickets first, then stale, FIX NOW, next.
  const designed = (c) => arr(i.byDesign).some((x) => sameDesignClaim(x, c));
  const confirmed = arr(g.ci?.confirmed).filter((c) => !designed(c)).slice().sort((a, b) => sevRank(a.severity) - sevRank(b.severity));
  const fix = { header: `FIX NOW — confirmed exploitable (${confirmed.length}):`, items: confirmed.slice(0, 5).map((c) => `  - ${claimLine(c)}`) };
  if (confirmed.length > 5) fix.items.push(`  … and ${confirmed.length - 5} more`);
  if (confirmed.length === 0) fix.items = [];

  // A by-design item whose guard is not yet shown to hold is the next test: its guard, against attackers, never the feature.
  const guards = arr(i.byDesign).filter((x) => x.guardVerdict !== 'held' && x.guardVerdict !== 'broken').map((x) => `[guard ${x.guardVerdict}] ${x.record} ${x.item}: test the guard at ${x.guard.file}:${x.guard.line} against attackers (bravos records pack ${x.file}:${x.line} --threat ${String(x.threat).replace(/^#/, '')})`);
  const queue = arr(g.next?.queue).filter((q) => !designed(q)).slice(0, Math.max(0, 3 - guards.length));
  const next = {
    header: 'Next to test or fix (guardlink hypothesis next):',
    items: [...guards.slice(0, 3), ...queue.map((q) => `[${q.state}] ${claimLine(q)}`)].map((t, n) => `  ${n + 1}. ${t}`),
  };

  const changed = new Set(arr(i.changedFiles));
  const stale = arr(g.ci?.stale).filter((c) => changed.has(c.file));
  const staleSec = {
    header: `Went stale in files you changed since ${i.base} (${stale.length}):`,
    items: stale.slice(0, 5).map((c) => `  - ${c.file}:${c.line} ${c.verb}`),
  };

  const results = arr(g.tickets?.results);
  const ticketCount = typeof g.tickets?.count === 'number' ? g.tickets.count : results.length;
  const tickets = {
    header: `Open tickets (${ticketCount}):`,
    items: results.slice(0, 5).map((t) => `  - ${t.ref} ${t.threat} on ${t.asset} by ${t.assignee ?? 'unassigned'} until ${t.due ?? 'n/a'}`),
  };

  const tail = [];
  if (!i.inFlight) tail.push('In flight by teammates: unknown (gh unavailable)');
  else if (i.inFlight.prs > 0 || i.inFlight.files > 0) {
    tail.push(`In flight by teammates: ${i.inFlight.files} files in ${i.inFlight.prs} open PRs`);
  }
  if (i.intent && typeof i.intent === 'object') tail.push(intentLine(i.intent, i.harness, i.gate, i.handoff === true, i.records?.appState ?? null));
  const documents = contextLine(i.context, i.harness);
  if (documents) tail.push(documents);
  const principles = principlesLine(i.principles);
  if (principles) tail.push(principles);
  const records = recordsLine(i.records);
  if (records) tail.push(records);
  const designedLine = byDesignBriefLine(i.byDesign);
  if (designedLine) tail.push(designedLine);
  const ledger = ledgerLine(i.records?.ledger, i.prefs);
  if (ledger) tail.push(ledger);
  // The person's standing answer about commits, when they gave one (hooks/lib/prefs.mjs).
  const commits = commitsLine(i.prefs);
  if (commits) tail.push(commits);
  const drafting = draftsLine(i);
  if (drafting) tail.push(drafting);
  const background = championLine(i) ? null : backgroundLine(i);
  if (background) tail.push(background);
  // The champion replaces the bounded background pass: it does the same work, without the five-item stop.
  const champion = championLine(i);
  if (champion) tail.push(champion);
  // @comment -- "The banner's switches name plain words, not commands; this line tells the agent what each phrase runs, with the person's name, so the person never types a prefs command."
  tail.push('Switches: the banner tells the person to say these words; when they do, run the command with their name: "stop background testing" → bravos prefs set background off --by "<their name>"; "start background testing" → bravos prefs set background on --by "<their name>" (and, where .guardlink/proving.md is not choice: auto, ask them to choose the security-champion testing option with bravos setup --change); "turn on notifications" → bravos prefs set notify on --by "<their name>"; "turn off notifications" → bravos prefs set notify off --by "<their name>"; "write an SDR for this module" → the bravos-records skill for the module of the file in question. For the startup picture: "always use the night watch banner" (or deep watch, lighthouse, weather) → bravos prefs set banner night|deep|lighthouse|weather --by "<their name>"; "pick the banner automatically" → banner auto; "plain banner" → banner plain; "turn the banner off" → banner off. Confirm in one line what changed.');
  const continuous = continuousLine(i);
  if (continuous) tail.push(continuous);
  const proving = provingLine(i);
  if (proving) tail.push(proving);
  if (i.shadow) {
    tail.push(i.shadow.userNewer
      ? `Note: this repo's bravos (${i.shadow.repo}) is behind the person's user-level copy (${i.shadow.user}), which Claude Code uses; suggest they run bravos setup in this repo from their own terminal`
      : `Note: the person's user-level bravos skills (~/.claude/skills, ${i.shadow.user}) are used instead of this repo's (${i.shadow.repo}); tell them to run bravos setup --global from their own terminal, then start a new session`);
  }
  const upkeep = upkeepLine(i.upkeep);
  if (upkeep) tail.push(upkeep);
  // A newer Bravos published than the one installed (hooks/lib/update-check.mjs): the person installs it.
  const update = updateLine(i.update, i.cli);
  if (update) tail.push(update);
  const cxgLine = cxgPathLine(i.cxg, { HOME: i.env?.HOME ?? process.env.HOME, SHELL: i.env?.SHELL ?? process.env.SHELL });
  if (cxgLine) tail.push(cxgLine);
  // The portal's last refusal to renew this machine, until it is signed in again (a revocation) or renewed (a plan that ended).
  if (i.licenceNote && (i.licenceNote.outcome === 'lapsed' || i.licence?.licensed === false)) tail.push(`Licence: ${i.licenceNote.note} Tell the person once, in plain words.`);
  // Skills the retired Python bravos left at user level: the agent must not follow them (hooks/lib/legacy-skills.mjs).
  const legacy = legacySkillsLine(i.legacy);
  if (legacy) tail.push(legacy);
  // Bravos's or Joseph's own user-level hooks whose script is gone: they fail at every session start (hooks/lib/dead-hooks.mjs).
  const deadHooks = deadHooksLine(i.deadHooks);
  if (deadHooks) tail.push(deadHooks);
  if ((i.autopilot || i.prePr) && hooksLocked(i)) {
    // The repo registers the hooks for everyone; this person's copy answers nothing until they have a licence.
    const which = i.autopilot ? 'Autopilot (the end-of-turn check and the pre-PR gate)' : 'The pre-PR gate';
    tail.push(`${which}: installed in this repo but inactive for this person — it is on the Team plan and they have no licence, so nothing checks their work automatically. Tell them once, in plain words, and that ${TRIAL}; never say autopilot checked anything.`);
  // @comment -- "Autopilot was switched on by the person at setup, and that is the consent: the agent does not ask again before annotating, or before testing on this machine's own app through the default loopback grant. A recorded proving choice still wins, and a target off this machine still needs one."
  } else if (i.autopilot) tail.push("Autopilot: on — the person switched it on at setup, so do not ask again before annotating or before testing this machine's own app through the default loopback grant; at turn end, review changed behavior in new and annotated files and follow the proving choice for affected claims (none recorded: test them on loopback, never off this machine)");
  if (i.codegraph === 'current') tail.push('Code graph: current');
  else if (i.codegraph === 'cli') tail.push('Code graph: ask it with `bravos graph <question> --json` (same answers as the codegraph_ tools; e.g. attack-surface, entry-points, callers, reachable-sinks, call-chain); if it says no graph, build it: bravos graph build . (bravos-codegraph)');
  else if (i.codegraph === 'not-built' && i.graphBuild) tail.push('Code graph: none for this commit yet — bravos is building it in the background now (no tokens, a few minutes): do not start another build. Ask the graph again in a few minutes; until then skills trace routes by reading.');
  else if (i.codegraph === 'not-built') tail.push('Code graph: none for this commit — bravos keys a graph to the commit it was built at, so a new commit needs a rebuild: bravos graph build . --scip no-exec (bravos-codegraph; no tokens, a few minutes). Until then skills trace routes by reading.');
  else if (i.codegraph === 'diverged') tail.push('Code graph: diverged — rebuild with codegraph-build --scip no-exec');
  else if (i.codegraph === 'locked') tail.push('Code graph: on the Team plan (see Plan above) — skills trace routes by reading until then');
  else if (i.codegraph === 'unavailable') tail.push('Code graph: unavailable — skills trace routes by reading; when the person asks, set it up yourself (bravos-codegraph step 1: bravos setup with their go-ahead, then bravos graph build .)');
  if (i.sast && typeof i.sast === 'object') tail.push(sastLine(i.sast.summary, i.sast.available));
  if (i.sast?.states) tail.push(i.sast.states);
  const dash = dashboardLine(i.dashboard, i.now);
  if (dash) tail.push(dash);
  if (i.workspace) tail.push(...workspaceLines(i.workspace, i.workspaceCounts));

  const sections = [fix, next, staleSec, tickets].filter((s) => s.items.length > 0);
  const count = () => lines.length + head.length + sections.reduce((n, s) => n + 1 + s.items.length, 0) + tail.length + 1;
  for (const s of [tickets, staleSec, fix, next]) {
    while (count() > MAX_LINES && s.items.length > 0) s.items.pop();
  }

  for (const l of head) lines.push(l);
  for (const s of sections) {
    if (s.items.length === 0) continue;
    lines.push(s.header, ...s.items);
  }
  lines.push(...tail, ...coachLines(i), nextLine);
  return lines.join('\n');
}

/** Runs `cmd args` read-only with a timeout and parses stdout as JSON. */
export function runJson(cmd, args, { cwd, timeoutMs = 10000, env = process.env } = {}) {
  const r = spawnSync(cmd, args, { cwd, env, timeout: timeoutMs, encoding: 'utf8', maxBuffer: 64 * 1024 * 1024, stdio: ['ignore', 'pipe', 'ignore'] });
  if (r.error) {
    if (r.error.code === 'ETIMEDOUT') return { ok: false, error: `${cmd}: timed out after ${timeoutMs / 1000}s` };
    return { ok: false, error: `${cmd}: ${r.error.code ?? r.error.message}` };
  }
  const ticketsNoMatch = cmd === 'guardlink' && args.includes('lookup') && args.includes('tickets') && r.status === 2;
  if (r.status !== 0 && !ticketsNoMatch) return { ok: false, error: `${cmd} exited ${r.status}` };
  try {
    return { ok: true, json: JSON.parse(r.stdout) };
  } catch {
    return { ok: false, error: `${cmd}: output was not JSON` };
  }
}

const MAX_OUTPUT = 64 * 1024 * 1024;

/**
 * Spawns `cmd args` (no shell, stdin and stderr ignored) and resolves with its stdout, capped at 64 MiB by
 * discarding the excess. A timer kills the child at `timeoutMs` and resolves at once, without waiting for
 * grandchildren that may still hold the pipe open.
 */
// @comment -- "Async read-only spawn core for collect(): argv array, bounded output, per-command kill timer; never rejects."
function capture(cmd, args, { cwd, timeoutMs = 10000, env = process.env } = {}) {
  return new Promise((resolve) => {
    let done = false;
    const finish = (r) => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      resolve(r);
    };
    let child;
    try {
      child = spawn(cmd, args, { cwd, env, stdio: ['ignore', 'pipe', 'ignore'] });
    } catch (e) {
      resolve({ error: e?.code ?? e?.message ?? String(e) });
      return;
    }
    const chunks = [];
    let size = 0;
    child.stdout.on('data', (b) => {
      if (size >= MAX_OUTPUT) return;
      const keep = b.length > MAX_OUTPUT - size ? b.subarray(0, MAX_OUTPUT - size) : b;
      chunks.push(keep);
      size += keep.length;
    });
    const timer = setTimeout(() => {
      child.kill('SIGKILL');
      child.stdout.destroy();
      finish({ timedOut: true });
    }, Math.max(0, timeoutMs));
    child.on('error', (e) => finish({ error: e.code ?? e.message }));
    child.on('close', (status) => finish({ status, stdout: Buffer.concat(chunks).toString('utf8') }));
  });
}

/** Async runJson: same argv, cap and `{ok, json} | {ok, error}` shapes and error strings, without blocking the event loop. */
// @comment -- "Async read-only runJson for collect(): spawns through capture() (argv array, no shell, per-command timeout), maps timeout, spawn error and non-zero exit to an error string, and parses stdout as JSON; never rejects."
export async function runJsonAsync(cmd, args, { cwd, timeoutMs = 10000, env = process.env } = {}) {
  const r = await capture(cmd, args, { cwd, timeoutMs, env });
  if (r.timedOut) return { ok: false, error: `${cmd}: timed out after ${timeoutMs / 1000}s` };
  if (r.error) return { ok: false, error: `${cmd}: ${r.error}` };
  const ticketsNoMatch = cmd === 'guardlink' && args.includes('lookup') && args.includes('tickets') && r.status === 2;
  if (r.status !== 0 && !ticketsNoMatch) return { ok: false, error: `${cmd} exited ${r.status}` };
  try {
    return { ok: true, json: JSON.parse(r.stdout) };
  } catch {
    return { ok: false, error: `${cmd}: output was not JSON` };
  }
}

function whichOnPath(name, env) {
  for (const dir of (env.PATH ?? '').split(delimiter)) {
    if (!dir) continue;
    try {
      accessSync(join(dir, name), constants.X_OK);
      return true;
    } catch {
      /* keep looking */
    }
  }
  return false;
}

/**
 * Gathers the briefing inputs for `root`. The guardlink commands, gh and the git chain run concurrently;
 * each command gets 10 s or what is left of the shared `deadlineMs` (20 s), whichever is less, so the
 * whole collect stays inside the 30 s the hook registers and a slow command degrades only its own line.
 */
// @comment -- "Runs read-only guardlink ci / hypothesis next / lookup tickets, git and gh pr list concurrently under a shared deadline and returns BriefingInputs; the worklist count comes from ci coverage, so guardlink unannotated is not run."
// @comment -- "Whether bravos has a code graph for this commit, without loading it: bravos answers codegraph_unavailable in well under a second when it has none, and spends seconds loading one that exists, so a probe still running at timeoutMs means a graph is there (it is killed). Returns not-built, current (it answered), cli (present, still loading), or null when bravos is not on PATH. BRAVOS_GRAPH_PROBE=off skips it and reads as cli. Read-only: argv, no shell."
export async function probeGraph(root, env, timeoutMs = 3000) {
  // Either bravos answers `graph acceptance-register --json`: this CLI (through codegraph-mcp) or the Python one.
  if (!whichOnPath('bravos', env)) return null;
  if (env.BRAVOS_GRAPH_PROBE === 'off') return 'cli';
  const r = await capture('bravos', ['graph', 'acceptance-register', '--json'], { cwd: root, env, timeoutMs });
  if (r.timedOut || r.error) return 'cli';
  try {
    const j = JSON.parse(r.stdout);
    if (j?.error === 'codegraph_unavailable') return 'not-built';
    if (j?.error === 'licence_required') return 'locked';
    if (r.status === 0 && j?.result) return 'current';
  } catch {
    /* not JSON: say nothing more than that bravos is there */
  }
  return 'cli';
}

// @comment -- "Asks the installed bravos what has fallen behind it here (bravos upkeep --json: read-only, no network, well under a second), only where the repository carries Bravos's files. Null when bravos is not on PATH, is too old to know the command, does not answer in time, or BRAVOS_UPKEEP_PROBE=off."
export async function probeUpkeep(root, env, timeoutMs = 3000) {
  if (env.BRAVOS_UPKEEP_PROBE === 'off' || !whichOnPath('bravos', env)) return null;
  try {
    accessSync(join(root, '.bravos', 'skills.lock'), constants.R_OK);
  } catch {
    return null;
  }
  const r = await capture('bravos', ['upkeep', root, '--json'], { cwd: root, env, timeoutMs });
  if (r.timedOut || r.error || r.status !== 0) return null;
  try {
    const j = JSON.parse(r.stdout);
    return j?.schema === 'bravos.upkeep/v1' ? j : null;
  } catch {
    return null;
  }
}

const VERSION_RE = /^\d+(?:\.\d+){0,3}(?:-[A-Za-z0-9.]{1,20})?$/;
// @comment -- "The briefing's Upkeep line: what the agent repairs by itself. A repository whose Bravos files are behind the installed bravos gets `bravos sync`; a staged bundle older than this bravos pins, or a required tool (Bravos's own GuardLink, bravos-cxg or bravos-cxg's browser parts) missing, behind its pin or broken, gets `bravos setup` (Bravos's own signed bundles and its own tools, checked against committed checksums). When the repository is the newer side the agent is told not to sync, because an older bravos would roll it back, and to tell the person to update. Only version numbers, counts, the two known bundle names and the three known tool names and states from the answer reach the text."
export function upkeepLine(u) {
  if (!u || typeof u !== 'object') return null;
  const ver = (v) => (typeof v === 'string' && VERSION_RE.test(v) ? v : null);
  const cli = ver(u.cli);
  const parts = [];
  const files = Number.isInteger(u.sync?.files) && u.sync.files > 0 ? u.sync.files : 0;
  if (files && cli) {
    const repo = ver(u.repo);
    const count = `${files} file${files === 1 ? '' : 's'}`;
    if (u.sync.direction === 'repo-newer') parts.push(`this repository's Bravos files${repo ? ` (${repo})` : ''} are newer than the installed bravos (${cli}): do not run bravos sync from this machine, it would roll them back; tell the person once to update with npm install -g @bugb-technologies/bravos@latest`);
    else parts.push(`this repository's Bravos files are behind the installed bravos (${repo && repo !== cli ? `${repo} → ${cli}, ` : ''}${count}): run \`bravos sync\` now without asking and include what it changes in your next commit of Bravos's files`);
  }
  const bundles = (Array.isArray(u.bundles) ? u.bundles : []).filter((b) => ['analyzer', 'codegraph'].includes(b?.id) && ver(b.staged) && ver(b.pinned));
  const TOOL_NAMES = { guardlink: 'GuardLink', 'bravos-cxg': 'bravos-cxg', 'bravos-cxg-browser': "bravos-cxg's browser parts" };
  const TOOL_STATES = { missing: 'not installed', behind: 'behind its pin', broken: 'broken' };
  const tools = (Array.isArray(u.tools) ? u.tools : []).filter((t) => Object.hasOwn(TOOL_NAMES, t?.id) && Object.hasOwn(TOOL_STATES, t?.state));
  // From 1.9 one command does all of this upkeep (the answer says so with `unified`); an older bravos on PATH keeps the two commands it understands, below.
  if (u.unified === true && cli) {
    const repo = ver(u.repo);
    const newer = files > 0 && u.sync.direction === 'repo-newer';
    const behind = [
      ...(files && !newer ? [`this repository's Bravos files (${repo && repo !== cli ? `${repo} → ${cli}, ` : ''}${files} file${files === 1 ? '' : 's'})`] : []),
      ...bundles.map((b) => `the ${b.id} bundle on this machine (${b.staged} → ${b.pinned})`),
      ...tools.map((t) => `Bravos's own ${TOOL_NAMES[t.id]} on this machine (${TOOL_STATES[t.state]})`),
    ];
    const out = [];
    if (behind.length) out.push(`${behind.join(' and ')} ${behind.length === 1 && !files ? 'is' : 'are'} behind the installed bravos: run \`bravos setup\` now without asking. With no terminal it asks nothing: it brings Bravos's own files and signed bundles up to date, and installs or upgrades the tools Bravos needs (GuardLink, and bravos-cxg from its checksum-verified release, with its browser parts) under ~/.bravos/tools; include what it changes in your next commit of Bravos's files`);
    if (newer) out.push(`this repository's Bravos files${repo ? ` (${repo})` : ''} are newer than the installed bravos (${cli}): bravos setup will leave them alone; tell the person once to update with npm install -g @bugb-technologies/bravos@latest`);
    return out.length ? `Upkeep: ${out.join('; ')}.` : null;
  }
  if (bundles.length) parts.push(`the ${bundles.map((b) => `${b.id} bundle (${b.staged} → ${b.pinned})`).join(' and ')} on this machine ${bundles.length === 1 ? 'is' : 'are'} older than this bravos pins: run \`bravos setup\` now without asking (it fetches Bravos's own signed bundles and nothing else)`);
  return parts.length ? `Upkeep: ${parts.join('; ')}.` : null;
}

export async function collect(root, env, { deadlineMs = 20000, nextCount = 3, harness = null } = {}) {
  const deadline = Date.now() + deadlineMs;
  const budget = () => Math.min(10000, Math.max(0, deadline - Date.now()));
  // Everything started now shares one budget; only the git diff, which waits for the base ref, gets less.
  const first = Math.min(10000, deadlineMs);
  const errors = [];

  const git = async (args, timeoutMs = first) => {
    const r = await capture('git', args, { cwd: root, env, timeoutMs });
    return r.timedOut || r.error || r.status !== 0 ? null : r.stdout.trim();
  };
  const gitFacts = (async () => {
    const [sha, ref, branch, common] = await Promise.all([
      git(['rev-parse', '--short', 'HEAD']),
      git(['symbolic-ref', '-q', '--short', 'refs/remotes/origin/HEAD']),
      git(['rev-parse', '--abbrev-ref', 'HEAD']),
      // Where this clone keeps its own state: the person's preferences live there, out of any commit's reach.
      git(['rev-parse', '--git-common-dir']),
    ]);
    const base = ref || 'origin/main';
    const name = branch && branch !== 'HEAD' ? branch : null;
    const later = (args) => git(args, budget());
    const saved = readDashboard(root);
    const [diff, behind, stranded, defaultHead, since] = await Promise.all([
      later(['diff', '--name-only', `${base}...HEAD`]),
      gitStaleness(later, base),
      strandedBranches(later, base, { current: name }),
      ref ? later(['rev-parse', '--verify', `${ref}^{commit}`]) : null,
      // How many commits have landed since the saved dashboard was built; unknown (a rebased-away commit) reads as none.
      saved?.commit ? later(['rev-list', '--count', `${saved.commit}..HEAD`]) : null,
    ]);
    return {
      sha: sha ?? 'unknown',
      commonDir: commonDirFrom(root, common),
      defaultBranch: defaultHead ? ref : null,
      base,
      branch: name,
      changedFiles: diff ? diff.split('\n').filter(Boolean) : [],
      stale: staleness({ ...behind, branch: name, base }),
      stranded,
      dashboard: saved ? { ...saved, behind: /^\d+$/.test(since ?? '') ? Number(since) : 0 } : null,
    };
  })();

  const hasGuardlink = whichOnPath('guardlink', env);
  const run = (label, args) =>
    hasGuardlink ? runJsonAsync('guardlink', args, { cwd: root, env, timeoutMs: first }).then((r) => ({ label, r })) : null;
  const glRuns = [
    run('ci', ['ci', '-f', 'json']),
    run('hypothesis next', ['hypothesis', 'next', '--json', '-n', String(nextCount)]),
    run('lookup tickets', ['lookup', 'tickets']),
    // Every claim's tested state (untested, confirmed, refuted, retest), for the banner's counts. Optional: a guardlink
    // without it, or a failed run, leaves the counts out and records no error.
    run('hypothesis list', ['hypothesis', 'list', '--json']),
  ];
  const prRun = runJsonAsync('gh', ['pr', 'list', '--state', 'open', '--json', 'number,files', '--limit', '50'], {
    cwd: root,
    env,
    timeoutMs: first,
  });

  const graphRun = probeGraph(root, env, Math.min(3000, first));
  const upkeepRun = probeUpkeep(root, env, Math.min(3000, first)).catch(() => null);
  // A signed-in machine's device licence is renewed here when it is due, alongside the other facts and under a short timeout of its own; it fails open, so a slow or absent portal only means the held token is read as it is.
  const renewal = refreshIfDue(env, { timeoutMs: Math.min(3000, first) }).catch(() => null);
  // At an app folder, each member's counts come from its own guardlink ci, alongside the rest.
  const workspace = readWorkspace(root);
  const countsRun = workspace?.isAppFolder && hasGuardlink ? memberCounts(workspace, runJsonAsync, env, first) : Promise.resolve(null);
  const [facts, pr, graphState, workspaceCounts, , upkeep, ...gl] = await Promise.all([gitFacts, prRun, graphRun, countsRun, renewal, upkeepRun, ...glRuns]);

  let guardlink = 'missing';
  if (hasGuardlink) {
    // Errors are recorded in command order so the degraded lines read the same on every run.
    const val = ({ label, r }) => {
      if (r.ok) return r.json;
      errors.push(r.error.replace(/^guardlink/, `guardlink ${label}`));
      return null;
    };
    const states = gl[3]?.r?.ok ? gl[3].r.json?.summary : null;
    guardlink = { ci: val(gl[0]), next: val(gl[1]), tickets: val(gl[2]), unannotated: null, states: states && typeof states === 'object' ? states : null };
  }

  let inFlight = null;
  if (pr.ok && Array.isArray(pr.json)) {
    const files = new Set();
    for (const p of pr.json) for (const f of p.files ?? []) files.add(f.path ?? f);
    inFlight = { files: files.size, prs: pr.json.length, numbers: pr.json.map((p) => p.number).filter((n) => typeof n === 'number') };
  }

  return {
    root,
    repo: basename(root),
    sha: facts.sha,
    base: facts.base,
    defaultBranch: facts.defaultBranch,
    branch: facts.branch,
    stale: facts.stale,
    stranded: facts.stranded,
    guardlink,
    changedFiles: facts.changedFiles,
    dashboard: facts.dashboard,
    inFlight,
    intent: readIntent(root),
    context: readContext(root),
    principles: readPrinciples(root),
    records: readRecordsBrief(root),
    byDesign: readByDesign(root, guardlink),
    drafts: readDraftsBrief(root),
    // The background drafting pass is off for this run (BRAVOS_AUTO_DRAFT=off) or in CI.
    autoDraft: env.BRAVOS_AUTO_DRAFT !== 'off' && !env.CI && !env.GITHUB_ACTIONS,
    gate: contextGate(root),
    prefs: readPrefs(facts.commonDir),
    // The background annotation pass is off for this run (BRAVOS_AUTO_ANNOTATE=off) or in CI, where the nightly annotates.
    autoAnnotate: env.BRAVOS_AUTO_ANNOTATE !== 'off' && !env.CI && !env.GITHUB_ACTIONS,
    handoff: readHandoff(facts.commonDir),
    upkeep,
    // Read after the renewal above has run, so a refusal that just arrived is in it.
    licenceNote: readLicenceNote(env),
    // The last daily update check (~/.bravos/update-check.json) and the installed CLI's version, both file reads.
    update: readUpdate(env.HOME || homedir()),
    cli: cliVersion(env),
    // Where bravos-cxg is, when it is installed: off PATH in this session is not missing (hooks/lib/tool-path.mjs).
    cxg: findTool('bravos-cxg', { ...env, HOME: env.HOME || homedir() }),
    annotationMode: readAnnotationMode(root),
    // bravos on PATH: what its probe says (a graph for this commit or not); else codegraph-mcp on PATH means the MCP route.
    codegraph: graphState ?? (whichOnPath('codegraph-mcp', env) ? 'unknown' : 'unavailable'),
    sast: (() => {
      const summary = readSast(root, env);
      const available = sastAvailable(env);
      // The same states line as bravos sast status and the dashboard's headline, only where a run is kept and SAST is on.
      let states = null;
      if (summary && available.ok) { try { states = stateLine(findingStates(root, { ledger: readLedger(root, env), env })); } catch { states = null; } }
      return { summary, available, states };
    })(),
    // The background pass's scanner queue: how many leads have no threat yet (Team: only where the analyzer and a licence are here).
    sastQueue: (() => {
      try {
        if (!sastAvailable(env).ok) return null;
        const q = sastQueue(root);
        return q ? { new: q.new.length, secrets: q.new.filter((x) => x.kind === 'secret').length, notReached: q.notReached.length } : null;
      } catch {
        return null;
      }
    })(),
    licence: licenceStatus(env),
    // @comment -- "The agent the briefing speaks to, as its hook or plugin names it (--harness), so every capability question (hooks/lib/integrations.mjs) is asked of the right agent. Before this only Claude Code was told apart, by CLAUDE_PROJECT_DIR, and every other agent read as unknown; that guess stays for a caller that names none."
    harness: typeof harness === 'string' && harness ? harness : env.CLAUDE_PROJECT_DIR ? 'claude' : 'other',
    prePr: prePrRegistered(root),
    shadow: userSkillsShadow(root, env),
    legacy: legacySkills(env),
    deadHooks: deadUserHooks({ ...env, HOME: env.HOME || homedir() }),
    autopilot: autopilotRegistered(root),
    proving: readProving(root),
    // Whether the background pass may test on this machine's loopback (on by default; any narrower answer switches it off), and whether the person was told once.
    background: backgroundState(root, facts.commonDir, env),
    backgroundNotice: noticeGiven(facts.commonDir ?? folderStateDir(root, env)),
    sessionMemory: readSessionMemory(facts.commonDir),
    workspace,
    workspaceCounts,
    errors,
  };
}

// ---------------------------------------------------------------------------------------------
// Startup banner: shown to the human (systemMessage), never added to the model's context.
// ---------------------------------------------------------------------------------------------

// A large shadowed wordmark, six rows, built letter by letter so every row has the same width.
const GLYPHS = {
  B: ['██████╗ ', '██╔══██╗', '██████╔╝', '██╔══██╗', '██████╔╝', '╚═════╝ '],
  R: ['██████╗ ', '██╔══██╗', '██████╔╝', '██╔══██╗', '██║  ██║', '╚═╝  ╚═╝'],
  A: [' █████╗ ', '██╔══██╗', '███████║', '██╔══██║', '██║  ██║', '╚═╝  ╚═╝'],
  V: ['██╗   ██╗', '██║   ██║', '██║   ██║', '╚██╗ ██╔╝', ' ╚████╔╝ ', '  ╚═══╝  '],
  O: [' ██████╗ ', '██╔═══██╗', '██║   ██║', '██║   ██║', '╚██████╔╝', ' ╚═════╝ '],
  S: ['███████╗', '██╔════╝', '███████╗', '╚════██║', '███████║', '╚══════╝'],
};
export const LOGO = Array.from({ length: 6 }, (_, r) => [...'BRAVOS'].map((c) => GLYPHS[c][r]).join(''));

// bravos's mascot: a hooded figure with two glowing eyes, eleven rows, left-right symmetric; ▓ is the hood, █ the eyes.
export const MASCOT = [
  '        ▄▄▓▓▓▓▓▓▄▄        ',
  '▄▄▄▄▄ ▄▓▓▓▓▓▓▓▓▓▓▓▓▄ ▄▄▄▄▄',
  ' ▀▀▓▓▓▓▓▀▀▀▀▀▀▀▀▀▀▓▓▓▓▓▀▀ ',
  '   ▓▓▓▀            ▀▓▓▓   ',
  '  ▓▓▓  ▄██▄    ▄██▄  ▓▓▓  ',
  '  ▓▓▓  ████▄  ▄████  ▓▓▓  ',
  '  ▓▓▓  ▀████  ████▀  ▓▓▓  ',
  '  ▓▓▓   ▀▀█▌  ▐█▀▀   ▓▓▓  ',
  '   ▀▓▓▄            ▄▓▓▀   ',
  '   ▄▓▓▓▓▄▄▄▄▄▄▄▄▄▄▓▓▓▓▄   ',
  '  ▓▓▓▓▓▓▓▓ ▐  ▌ ▓▓▓▓▓▓▓▓  ',
];
// The supplied Bravos mark, sampled as two vertical pixels per terminal cell.
// MASCOT and LOGO above remain available to earlier review and export clients.
export const BRAVOS_MARK = [
  '           ▄▄██████▄▄',
  '         ▄████████████▄',
  '        ▄██████████████▄',
  '        ████████████████',
  '        ████████████████',
  '        ████████████████',
  '████    ████████████████    ████',
  '████    ████████████████    ████',
  '████    ██▀  ▀████▀  ▀██    ████',
  '████▄   ██▄  ▄████▄  ▄██   ▄████',
  ' ██████████████████████████████',
  '  ▀▀████████████████████████▀▀',
  '          ▄████▀▀████▄',
  '        ▄▄████    ████▄▄',
  '  ██████████▀      ▀██████████',
  '  ███████▀▀          ▀▀███████',
];
// Two lines, so the plan nudge below the counts has room. The pre-PR gate is named only to people who have it.
const INTRO_HEAD = 'bravos makes this agent a guardlink power user: it keeps the threat model beside';
const INTRO_TEAM = 'the code, proves exposures on targets you own, and gates pull requests.';
const INTRO_FREE = 'the code, proves exposures on targets you own, and rechecks them after a fix.';
// What the Team plan adds, short enough for one banner line.
const TEAM_ADDS = 'autopilot, PR gate, SAST, code graph';

export const fit = (s, w) => (s.length <= w ? s : s.slice(0, Math.max(0, w - 1)) + '…');

// @comment -- "True when the project registers its own Bravos session-start hook for this harness (Claude Code: .claude/settings.json, Codex: .codex/hooks.json), so another copy of the hook, the plugin's, can stay quiet and the banner and briefing arrive once. A file that is missing or unreadable reads as not registered, and so does any other harness. Read-only."
// @comment -- "Whether a registered hook command runs one of bravos's hook scripts: the repository's copy (.bravos/hooks/<name>.mjs) or the installed CLI's (bravos hook <name>), so a repository whose registrations point at the CLI reads the same."
export function runsHook(command, name) {
  return typeof command === 'string' && (command.includes(`.bravos/hooks/${name}.mjs`) || new RegExp(`\\bbravos hook ${name}(?![\\w-])`).test(command));
}

export function sessionHookRegistered(root, harness) {
  // Settings files in Claude Code's hooks format (capabilities.json wired.format), where a SessionStart group runs the hook.
  const wired = integration(harness).wired;
  const rel = wired?.format === 'claude-settings' ? wired.file : null;
  if (!rel) return false;
  try {
    const groups = JSON.parse(readFileSync(join(root, rel), 'utf8'))?.hooks?.SessionStart;
    return Array.isArray(groups) && groups.some((g) => arr(g?.hooks).some((h) => typeof h?.command === 'string' && runsHook(h.command, 'session-start')));
  } catch {
    return false;
  }
}

// @comment -- "True when the repository opted in to bravos's pre-PR gate for any agent (Claude Code, Codex, Cursor, Antigravity, or GuardLink's pre_pr list, which an opencode- or omp-only repository keeps): agent-io.mjs prePrOptedIn. Read-only, and unreadable files read as off."
export function prePrRegistered(root) {
  return prePrOptedIn(root);
}

// @comment -- "True when a harness settings file in the repo registers bravos's autopilot Stop hook; read-only, unreadable files read as off."
export function autopilotRegistered(root) {
  for (const rel of ['.claude/settings.json', '.codex/hooks.json']) {
    try {
      const groups = JSON.parse(readFileSync(join(root, rel), 'utf8'))?.hooks?.Stop;
      if (Array.isArray(groups) && groups.some((g) => arr(g?.hooks).some((h) => typeof h?.command === 'string' && runsHook(h.command, 'autopilot')))) return true;
    } catch {
      /* not registered here */
    }
  }
  return false;
}

// @comment -- "Detects a user-level bravos install (bravos setup --global) whose version differs from this repo's: Claude Code prefers personal skills over project skills of the same name, so an older ~/.claude/skills copy silently replaces the repo's. Returns { user, repo } versions, or null when there is no conflict."
export function userSkillsShadow(root, env) {
  const home = env?.HOME;
  if (!home) return null;
  let user = null;
  try {
    user = JSON.parse(readFileSync(join(home, '.bravos', 'skills.lock'), 'utf8')).bravos_version ?? null;
  } catch {
    return null;
  }
  if (join(home) === join(root)) return null;
  const repo = readVersion(join(root, '.bravos', 'hooks'));
  if (!user || !repo || user === repo) return null;
  return { user, repo, userNewer: compareVersions(user, repo) > 0 };
}

/** Compares dotted versions numerically (0.12.1 > 0.12.0, 0.10.0 > 0.9.9); non-numeric parts compare as 0. */
export function compareVersions(a, b) {
  const pa = String(a).split('.').map((x) => parseInt(x, 10) || 0);
  const pb = String(b).split('.').map((x) => parseInt(x, 10) || 0);
  for (let k = 0; k < Math.max(pa.length, pb.length); k++) {
    const d = (pa[k] ?? 0) - (pb[k] ?? 0);
    if (d !== 0) return d;
  }
  return 0;
}

// @comment -- "Reads the installed bravos version for the banner: the repo's .bravos/skills.lock beside the hooks dir, else a plugin manifest; null when none is readable."
export function readVersion(hooksDir) {
  const tries = [
    [join(dirname(hooksDir), 'skills.lock'), (j) => j.bravos_version],
    [join(dirname(hooksDir), '.claude-plugin', 'plugin.json'), (j) => j.version],
    [join(dirname(hooksDir), 'plugin.json'), (j) => j.version],
    // This install's own copy, run by the hook launcher: the package it ships in.
    [join(dirname(hooksDir), 'package.json'), (j) => (j.name === '@bugb-technologies/bravos' ? j.version : null)],
  ];
  for (const [file, pick] of tries) {
    try {
      const v = pick(JSON.parse(readFileSync(file, 'utf8')));
      if (typeof v === 'string' && v) return v;
    } catch {
      /* try the next */
    }
  }
  return null;
}

/** Open exposures grouped by threat, ranked by highest severity then count (the tui's order). */
export function topThreats(exposures, n = 3) {
  const by = new Map();
  for (const e of arr(exposures)) {
    const id = e?.threat ?? assetThreat(e).threat;
    const cur = by.get(id) ?? { threat: id, count: 0, severity: 'unset' };
    cur.count += 1;
    if (sevRank(e?.severity) < sevRank(cur.severity)) cur.severity = e.severity;
    by.set(id, cur);
  }
  return [...by.values()]
    .sort((a, b) => sevRank(a.severity) - sevRank(b.severity) || b.count - a.count || a.threat.localeCompare(b.threat))
    .slice(0, n);
}

const SKILL_HINT = {
  'bravos-resync': 'carry old work',
  'bravos-recheck': 'recheck a fix',
  'bravos-context': 'record intent',
  'bravos-records': 'app record (SDR-0)',
  'bravos-annotate': 'cover unannotated',
  'bravos-templatize': 'write templates',
  bravos: 'where to start',
  'bravos-ship': 'check before a PR',
  'bravos-report': 'write it up',
};

/** Three skills chosen from state, bravos-ship always last; `harness` picks /x (Claude Code), $x (Codex), /skill:x (omp) or the bare name. */
export function quickStart(inputs, harness) {
  const g = inputs?.guardlink && typeof inputs.guardlink === 'object' ? inputs.guardlink : {};
  const ci = g.ci;
  const picks = [];
  if (inputs?.stale || arr(inputs?.stranded).length > 0) picks.push('bravos-resync');
  if (arr(ci?.confirmed).length > 0) picks.push('bravos-recheck');
  // What the app intends first: with no intent and no SDR-0, the application's own record (bravos-records) is the start;
  // an intent.md nobody has confirmed still goes to the context skill, which keeps it.
  if (inputs?.intent?.status === 'none' && !inputs?.records?.appState) picks.push('bravos-records');
  else if (inputs?.intent?.status === 'draft' && inputs?.gate?.open === false) picks.push('bravos-context');
  const cov = ci?.summary?.coverage;
  if (cov && num(cov.source_files) > num(cov.annotated_files)) picks.push('bravos-annotate');
  if (arr(g.next?.queue).some((q) => q?.state === 'untested')) picks.push('bravos-templatize');
  const chosen = picks.slice(0, 2);
  if (chosen.length < 2) chosen.unshift('bravos');
  // The ship check is on the Team plan; an unlicensed person gets a free last step instead.
  if (inputs?.licence?.licensed === false) chosen.push(chosen.includes('bravos-recheck') ? 'bravos-report' : 'bravos-recheck');
  else chosen.push('bravos-ship');
  const sigil = SIGIL[harness] ?? '';
  return chosen.slice(0, 3).map((name) => ({ name, command: sigil + name, hint: SKILL_HINT[name] }));
}

const SIGIL = { claude: '/', codex: '$', omp: '/skill:', opencode: '/' };

// One tip a day, the same for the whole team that day; each fits on one 80-column line.
const TIPS = [
  'say the effort you want: "annotate at high", or bravos effort: high in AGENTS.md.',
  'only a reproduced run confirms a finding; reading the code never does.',
  'run bravos doctor to see which of guardlink, bravos-cxg, codegraph-mcp, bravos-cli you have.',
  '"unknown" in the briefing means a tool failed, never that the count is zero.',
  'bravos-campaign clears big backlogs in rounds of subagents, with rests between.',
  'bravos setup --pre-pr-hook runs the ship gate on every gh pr create.',
  'intended-by-design behaviour goes in .guardlink/intent.md, not in @accepts.',
  'stale means the code under a claim changed; bravos-recheck clears it.',
  'anything beyond loopback needs a reviewed scope.yaml and your typed authorization.',
  'teammates see the same picture: the threat model lives in git, not in bravos.',
  'bravos guide --markdown prints the whole guide; docs/GUIDE.md has a copy.',
  'BRAVOS_BANNER=off hides this banner; the agent still gets the briefing.',
];
const dayNumber = () => Math.floor(Date.now() / 86400000);

function bannerMetrics(g) {
  if (!g.ci) return null;
  const ci = g.ci;
  const s = ci.summary ?? {};
  const list = arr(ci.exposures);
  const by = s.by_severity ?? Object.fromEntries(SEVERITIES.map((k) => [k, list.filter((e) => e?.severity === k).length]));
  return {
    total: typeof s.exposures === 'number' ? s.exposures : list.length,
    severities: SEVERITIES.filter((k) => num(by[k]) > 0).map((k) => `${num(by[k])} ${k}`),
    confirmed: arr(ci.confirmed).length,
    coverage: s.coverage,
  };
}

// @comment -- "How many recorded claims (open or mitigated, so it can exceed the open count) have been tested, from guardlink's hypothesis ledger: 'N claims untested', plus refuted and retest counts when there are any. Without the ledger's summary it falls back to hypothesis next's total ('N to test'); with neither it says nothing rather than guess."
function testedStates(g) {
  const s = g?.states;
  if (s && typeof s === 'object') {
    const parts = [`${num(s.untested)} claims untested`];
    if (num(s.refuted) > 0) parts.push(`${num(s.refuted)} refuted`);
    if (num(s.retest) > 0) parts.push(`${num(s.retest)} to retest`);
    return parts.join(' · ');
  }
  return typeof g?.next?.total === 'number' ? `${g.next.total} to test` : null;
}
function untestedCount(g) {
  if (g?.states && typeof g.states === 'object') return num(g.states.untested) + num(g.states.retest);
  return typeof g?.next?.total === 'number' ? g.next.total : 0;
}

function countsLine(g) {
  const m = bannerMetrics(g);
  if (!m) return 'threat counts unknown (guardlink ci unavailable)';
  const c = m.coverage;
  return `${m.total} open${m.severities.length ? ` (${m.severities.join(', ')})` : ''} · ${m.confirmed} confirmed` +
    (c ? ` · coverage ${num(c.percent)}% (${num(c.annotated_files)}/${num(c.source_files)})` : '');
}

// Plain printable cells only: repository metadata goes into the human's terminal.
const clean = (s) => String(s ?? '').replace(/[\u0000-\u001f\u007f-\u009f\u202a-\u202e\u2066-\u2069]/g, ' ');
function cellWidth(c) {
  if (/\p{Mark}/u.test(c)) return 0;
  return /[\u1100-\u115f\u2e80-\ua4cf\uac00-\ud7a3\uf900-\ufaff\ufe10-\ufe19\ufe30-\ufe6f\uff01-\uff60\uffe0-\uffe6\u{20000}-\u{3fffd}]|\p{Extended_Pictographic}/u.test(c) ? 2 : 1;
}
const cells = (s) => [...s].reduce((n, c) => n + cellWidth(c), 0);
function clipped(value, width) {
  const s = clean(value);
  if (cells(s) <= width) return s;
  let out = '';
  let used = 0;
  for (const c of s) {
    used += cellWidth(c);
    if (used >= width) break;
    out += c;
  }
  return out + '…';
}
function paired(left, right, leftWidth) {
  const l = clipped(left, leftWidth);
  return l + ' '.repeat(leftWidth - cells(l)) + '  │  ' + right;
}

function bannerWarnings(i, plan) {
  const lines = [];
  if ((i.autopilot || i.prePr) && hooksLocked(i)) lines.push(`~ ${i.autopilot ? 'autopilot' : 'the pre-PR gate'} is set up here, on the Team plan for you · bravos account activate`);
  else if (plan && !plan.licensed && i.licence.state === 'expired') lines.push(`~ licence expired: ${TEAM_ADDS} locked · bravos licence`);
  else if (plan && !plan.licensed) lines.push(`~ Team adds ${TEAM_ADDS} · bravos account activate`);
  // A trial in its last days says so, so keeping Team is the person's (or their admin's) decision, not a surprise.
  else if (plan && i.licence?.trial) {
    const left = Math.ceil((Number(i.licence.trial.endsAt) - Math.floor(Date.now() / 1000)) / 86400);
    if (Number.isFinite(left) && left <= 5) lines.push(`~ Team trial ends in ${Math.max(0, left)} day${left === 1 ? '' : 's'}: ask your admin to keep Team · bravos licence`);
  }
  if (i.stale) lines.push(`! Findings describe older code · ${i.stale.behind} behind ${clean(i.base)} · bravos-resync`);
  else if (arr(i.stranded).length > 0) lines.push(`~ Work on ${clean(i.stranded[0].branch)} is not on ${clean(i.base)} · bravos-resync`);
  if (i.shadow) {
    lines.push(i.shadow.userNewer
      ? `~ repo bravos ${i.shadow.repo} is behind your ${i.shadow.user} · run: bravos setup`
      : `! your user-level bravos ${i.shadow.user} overrides repo ${i.shadow.repo} · run: bravos setup --global`);
  }
  // One line for old Python skills at user level; bravos doctor prints the command that moves them aside.
  const old = arr(i.legacy).reduce((n, f) => n + arr(f?.names).length, 0);
  if (old > 0) lines.push(`! ${old} old Python bravos skill${old === 1 ? '' : 's'} in your user folder · bravos doctor`);
  if (arr(i.deadHooks).length) lines.push(`! a user-level hook runs a script that is gone (${i.deadHooks[0].script}) · bravos doctor --fix-hooks`);
  if (i.update?.latest && i.cli && newer(i.update.latest, i.cli)) lines.push(`~ Update available: bravos ${i.update.latest} (you have ${i.cli}) · npm install -g @bugb-technologies/bravos`);
  return lines;
}

// Wrap at words so a warning's recovery command and a long setup instruction remain visible.
function wrap(text, width) {
  const normalized = clean(text);
  if (cells(normalized) <= width) return [normalized];
  const rows = [''];
  for (const word of normalized.split(/\s+/)) {
    const i = rows.length - 1;
    const next = rows[i] ? rows[i] + ' ' + word : word;
    if (rows[i] && cells(next) > width) rows.push(clipped(word, width));
    else rows[i] = clipped(next, width);
  }
  return rows;
}

// @comment -- "Renders the human's session briefing from collected facts. The supplied symbol and repo facts share the header; on wide terminals the real setup checklist sits beside confirmed findings. The findings side says how many claims are untested, refuted or due a retest (from the hypothesis ledger) and offers to prove the top 3; the setup side shows each capability's state (intent with how many drafted items await review, graph, hooks, CI, SAST, proving, target), the next step and, when wide, the one after it, breaking a long step before its arrow so a command is never split. Known-free plans get free commands; missing CI counts and stale checkouts are identified before showing findings. Commands follow the harness syntax and untrusted repo text is cleaned before applying terminal colours."
export function buildBanner(inputs, opts = {}) {
  const i = inputs ?? {};
  const harness = opts.harness ?? i.harness ?? 'other';
  const sk = (name) => (SIGIL[harness] ?? '') + name;
  // Allow the host's four-column hook indent. Piped hooks with unknown terminal size use the 80-column design.
  const columns = Number(opts.columns);
  const width = Number.isSafeInteger(columns) && columns > 0 ? Math.max(1, Math.min(118, columns - 4)) : 76;
  const wide = width >= 116;
  const g = i.guardlink ?? {};
  const m = bannerMetrics(g);
  const plan = i.licence?.state ? planLabel(i.licence) : null;
  const version = 'Bravos' + (opts.version ? ' ' + opts.version : '');
  const coverage = m?.coverage;
  const summary = m ? `${m.total} open${coverage ? ` · ${num(coverage.percent)}% annotation coverage` : ''}` : 'threat counts unknown';
  const repo = [i.repo, i.sha].filter(Boolean).join('  /  ');
  const identity = [version, plan?.label].filter(Boolean).join(' · ');
  const facts = [repo, i.branch, identity, summary, m?.severities.join(' · '),
    coverage ? `${num(coverage.annotated_files)} / ${num(coverage.source_files)} files` : ''];
  const brand = wide ? ['', '', ...LOGO, 'by bugb'] : ['', '', 'BRAVOS', 'by bugb', '', ''];
  const labels = [...brand, ...facts];
  const head = width >= 68
    ? BRAVOS_MARK.map((row, n) => row.padEnd(32) + '   ' + (labels[n] ?? ''))
    : ['BRAVOS', 'by bugb', ...facts].filter(Boolean);
  const lines = head.map((l) => clipped(l, width).trimEnd());
  const render = () => (opts.color ? colorize(lines, i, opts.theme) : lines).join('\n');
  if (i.guardlink === 'missing') {
    lines.push(...wrap('guardlink not found on PATH — run bravos doctor', width));
    return render();
  }
  for (const warning of bannerWarnings(i, plan)) lines.push(...wrap(warning, width));
  const rule = '─'.repeat(width);
  const leftWidth = wide ? Math.floor(width * 0.54) : width;
  const rightWidth = wide ? width - leftWidth - 5 : width;
  const confirmed = arr(g.ci?.confirmed).slice().sort((a, b) => sevRank(a.severity) - sevRank(b.severity));
  const findings = [];
  if (confirmed.length) {
    findings.push(`${confirmed.length} CONFIRMED FINDING${confirmed.length === 1 ? '' : 'S'}${confirmed.length > 3 ? '   ·   3 shown' : ''}`);
    for (const c of confirmed.slice(0, 3)) {
      const file = basename(String(c?.location?.file ?? c?.file ?? '?'));
      const locator = ':' + clipped(c?.location?.line ?? c?.line ?? '?', 8);
      const threat = clipped(assetThreat(c).threat, Math.floor(leftWidth / 2));
      findings.push(threat + '  ' + clipped(file, leftWidth - cells(threat) - cells(locator) - 2) + locator);
    }
  } else if (g.ci) {
    const states = testedStates(g);
    if (states) findings.push(`0 CONFIRMED FINDINGS   ·   ${states}`, 'Top threats');
    else findings.push('0 CONFIRMED FINDINGS   ·   Top threats');
    const top = topThreats(g.ci.exposures);
    for (const t of top) {
      const tail = ' ×' + t.count;
      findings.push(t.severity.padEnd(9) + clipped(t.threat, leftWidth - 9 - cells(tail)) + tail);
    }
    if (!top.length) findings.push('none open');
    // Untested claims and nothing confirmed yet: the step that turns them into evidence.
    if (top.length && untestedCount(g) > 0 && !hooksLocked(i)) findings.push('Prove the top 3   ' + sk('bravos-prove'));
  } else findings.push('Findings unavailable', 'threat counts unknown (guardlink ci unavailable)');
  // What moved since the last fresh start, on the card only at a fresh start.
  const moved = i.source === 'resume' || i.source === 'compact' ? [] : changesSince(i.sessionMemory?.picture, pictureOf(i));
  if (moved.length) findings.push(...wrap('Since last  ' + moved.join(' · '), leftWidth));
  const allFindings = 'All findings   bravos dashboard';
  if (confirmed.length && !wide && width >= 72) {
    findings.push(allFindings + '    After a fix   ' + sk('bravos-recheck'));
  } else {
    findings.push(allFindings);
    if (confirmed.length) findings.push('After a fix    ' + sk('bravos-recheck'));
  }

  const setup = i.root ? readSetup(i.root, i, harness) : null;
  const graph = ({ current: 'on', cli: 'available', unknown: 'unknown', unavailable: 'off', diverged: 'stale', locked: 'locked', 'not-built': 'not built' })[i.codegraph] ?? 'unknown';
  const hook = (on) => !on ? 'off' : hooksLocked(i) ? 'locked' : 'on';
  const sast = i.sast?.summary ? `SAST ${i.sast.summary.reachable} reachable` : i.sast?.available?.ok ? 'SAST has not run' : 'SAST off';
  const score = setup ? `SETUP  ${setup.done}/${setup.total}` : 'SETUP';
  // A draft says how much of it is waiting on a person, so "confirm" never reads as "do it again".
  const intentState = i.intent?.status === 'draft' && num(i.intent.drafts) > 0 ? `draft (${num(i.intent.drafts)} to review)` : i.intent?.status ?? 'unknown';
  const intentGraph = `Intent ${intentState} · Code graph ${graph}`;
  const on = (id) => setup?.items.find((x) => x.id === id)?.on;
  const hooks = `Pre-PR ${hook(i.prePr)} · Autopilot ${hook(i.autopilot)}` + (setup ? ` · CI ${on('ci') ? 'on' : 'off'}` : '');
  const proving = i.proving?.choice ? `Proving ${clean(i.proving.choice)}${i.proving.status === 'default' ? ' (default)' : ''}` : 'Proving not set';
  const testing = setup ? `${sast} · ${proving} · Target ${on('target') ? 'set' : 'none'}` : sast;
  const checks = wide ? [score, intentGraph, hooks, testing] : [score + '   ·   ' + intentGraph, hooks, testing];
  // A step that does not fit on one row breaks before its arrow, so the command is never split across rows.
  const stepRows = (head, cta) => {
    const one = `${head} → ${cta}`;
    return cells(clean(one)) <= rightWidth ? [one] : [...wrap(head, rightWidth), ...wrap(`  → ${cta}`, rightWidth)];
  };
  if (setup?.next) {
    const step = setup.next;
    checks.push(...(step.paid ? stepRows('Next: activate Team', 'bravos account activate') : stepRows(`Next: ${step.label}`, step.cta)));
    // On a wide terminal the step after it too, so the two that are left are both in view.
    const then = wide ? setup.items.find((x) => !x.on && !x.paid && x !== step) : null;
    if (then) checks.push(...stepRows(`Then: ${then.label}`, then.cta));
  } else if (!setup) checks.push(...wrap('Tip: ' + TIPS[(opts.day ?? dayNumber()) % TIPS.length], rightWidth));
  else checks.push('All setup steps complete');
  const further = 'Further setup  bravos next';
  if (setup?.next && !wide && cells(checks.at(-1)) + 4 + further.length <= width) checks[checks.length - 1] += '    ' + further;
  else checks.push(further);

  lines.push(rule);
  if (wide) {
    const right = checks.flatMap((row) => wrap(row, rightWidth));
    for (let r = 0; r < Math.max(findings.length, right.length); r++) {
      lines.push(paired(findings[r] ?? '', right[r] ?? '', leftWidth).trimEnd());
    }
  } else {
    lines.push(...findings.flatMap((s) => wrap(s, width)), rule, ...checks.flatMap((s) => wrap(s, width)));
  }
  lines.push(rule);
  const shortcuts = hooksLocked(i)
    ? `App record   ${sk('bravos-records')}     Write report   ${sk('bravos-report')}`
    : `Before a PR   ${sk('bravos-ship')}     Find routes   ${sk('bravos-codegraph')}`;
  const guide = 'All commands  bravos guide';
  lines.push(...wrap(wide ? shortcuts + '     ' + guide : shortcuts, width));
  if (!wide) lines.push(...wrap(guide, width));
  if (i.intent?.status === 'none') {
    lines.push(...wrap(INTRO_HEAD + ' ' + (hooksLocked(i) ? INTRO_FREE : INTRO_TEAM), width));
    lines.push(...wrap(`Ask "help me get started" (${SIGIL[harness] ? sk('bravos') : 'the bravos skill'}). Hide with BRAVOS_BANNER=off.`, width));
  }
  return render();
}

// @comment -- "The session-start banner, design A, Refined classic (Shahid's pick, 2026-12-12, over E2; BRAVOS_BANNER_STYLE=classic brings back the full-size one): the classic banner at two-thirds size. The octopus in half-blocks, 24 columns by 12 rows, sampled from the Bravos SVG, beside the BRAVOS shadow wordmark and the facts (version, plan, repository, an annotated bar, what moved since the last session); below, two framed panels, THREATS (counts, confirmed findings, top threats with badges) and CHAMPION (two switches, Testing and Notify, each naming the plain words that change it, which the briefing's switches line maps to the prefs command); then a records line, Next and the setup row. Read-only; no colour codes unless asked; narrower terminals drop the wordmark, then the octopus, and stack the panels."
const OCTOPUS_HALF = [
  '        ▄▄████▄▄        ',
  '       ██████████       ',
  '      ████████████      ',
  '      ████████████      ',
  '▄▄▄   ████████████   ▄▄▄',
  '███   ████████████   ███',
  '███   ██  ████  ██   ███',
  '███▄▄▄██▄▄████▄▄██▄▄▄██▀',
  ' ▀████████████████████▀ ',
  '        ███▀▀███        ',
  ' ▄▄▄▄▄▄███    ███▄▄▄▄▄▄ ',
  ' ██████▀▀      ▀▀██████ ',
];
const SEV_BADGE = { critical: 'CRIT', high: 'HIGH', medium: 'MED', low: 'LOW' };
function framed(title, rows, width) {
  const inner = width - 4;
  const head = `┌─ ${title} ` + '─'.repeat(Math.max(0, width - cells(title) - 5)) + '┐';
  const body = rows.map((r) => {
    const c = clipped(r, inner);
    return '│ ' + c + ' '.repeat(Math.max(0, inner - cells(c))) + ' │';
  });
  return [head, ...body, '└' + '─'.repeat(width - 2) + '┘'];
}
export function buildCompactBanner(inputs, opts = {}) {
  const i = inputs ?? {};
  const harness = opts.harness ?? i.harness ?? 'other';
  const sk = (name) => (SIGIL[harness] ?? '') + name;
  const columns = Number(opts.columns);
  const width = Number.isSafeInteger(columns) && columns > 0 ? Math.max(40, Math.min(112, columns - 4)) : 112;
  const g = i.guardlink ?? {};
  const m = bannerMetrics(g);
  const plan = i.licence?.state ? planLabel(i.licence) : null;
  const st = g.states && typeof g.states === 'object' ? g.states : null;
  const confirmed = arr(g.ci?.confirmed).slice().sort((a, b) => sevRank(a.severity) - sevRank(b.severity));

  // Head: octopus, wordmark and facts.
  const identity = ['by bugb  ', ['Bravos' + (opts.version ? ' ' + opts.version : ''), plan?.label].filter(Boolean).join(' · ')].join(' ');
  const c = m?.coverage;
  const pct = c ? Math.max(0, Math.min(100, num(c.percent))) : null;
  const moved = i.source === 'resume' || i.source === 'compact' ? [] : changesSince(i.sessionMemory?.picture, pictureOf(i));
  const facts = [
    [[i.repo, i.sha].filter(Boolean).join(' / '), i.branch].filter(Boolean).join('   '),
    c ? `Coverage  ${'█'.repeat(Math.round(pct * 30 / 100))}${'░'.repeat(30 - Math.round(pct * 30 / 100))}  ${pct}% annotated · ${num(c.annotated_files)}/${num(c.source_files)} files` : 'Coverage  unknown',
    'Since last session  ' + (moved.length ? moved.join('  ') : i.sessionMemory?.picture ? 'no change' : 'first session here'),
  ];
  const lines = [];
  const factWidth = width - 28;
  if (width >= 108) {
    const beside = [...LOGO, identity, '', ...facts, ''];
    OCTOPUS_HALF.forEach((row, n) => lines.push(clipped(row + '    ' + (beside[n] ?? ''), width).trimEnd()));
  } else if (width >= 64) {
    const beside = ['', 'BRAVOS', identity, '', ...facts.map((f) => clipped(f, factWidth))];
    OCTOPUS_HALF.forEach((row, n) => lines.push((row + '    ' + (beside[n] ?? '')).trimEnd()));
  } else lines.push('BRAVOS ' + identity, ...facts.map((f) => clipped(f, width)));
  lines.push('');
  const render = () => (opts.color ? colorize(lines, i, opts.theme) : lines).join('\n');
  if (i.guardlink === 'missing') {
    lines.push(...wrap('guardlink not found on PATH — run bravos doctor', width));
    return render();
  }
  for (const warning of bannerWarnings(i, plan)) lines.push(...wrap(warning, width));

  // THREATS panel.
  const threats = [];
  if (!g.ci) threats.push('threat counts unknown (guardlink ci unavailable)');
  else {
    threats.push([`${confirmed.length} CONFIRMED`, `${m.total} open`, ...(st ? [`${num(st.untested)} untested`, `${num(st.refuted)} held`] : [])].join(' · '));
    for (const f of confirmed.slice(0, 3)) {
      const at = `${basename(String(f?.location?.file ?? f?.file ?? '?'))}:${f?.location?.line ?? f?.line ?? '?'}`;
      threats.push(`! ${assetThreat(f).threat}  ${at}`);
    }
    for (const t of topThreats(g.ci.exposures).slice(0, Math.max(1, 3 - confirmed.length))) threats.push(` ${(SEV_BADGE[t.severity] ?? String(t.severity).toUpperCase()).padEnd(4)}  ${t.threat}  ×${t.count}`);
    if (confirmed.length) threats.push(`After a fix  ${sk('bravos-recheck')}`);
    else if (st && num(st.untested) > 0) threats.push(`Prove the top 3  ${sk('bravos-prove')}`);
  }

  // CHAMPION panel: two switches, each with the words that flip it.
  const testing = !!championLine({ ...i, source: null });
  const queued = st ? num(st.untested) + num(st.retest) : typeof g.next?.total === 'number' ? g.next.total : null;
  const notify = i.prefs?.notify?.value === 'on';
  const champ = [
    testing ? `Testing  ● ON   new code, then backlog${queued !== null ? ` · ${queued} queued` : ''}` : 'Testing  ○ OFF  nothing is tested in the background',
    testing ? '         to stop: say "stop background testing"' : '         to turn on: say "start background testing"',
    notify ? 'Notify   ● ON   desktop alert for criticals, highs' : 'Notify   ○ OFF  results here only, no alerts',
    notify ? '         to turn off: say "turn off notifications"' : '         to turn on: say "turn on notifications"',
  ];

  const gap = 2;
  if (width >= 108) {
    const half = Math.floor((width - gap) / 2);
    const a = framed('THREATS', threats, half);
    const b = framed('CHAMPION', champ, width - gap - half);
    const rows = Math.max(a.length, b.length);
    const pad = (box, w) => { while (box.length < rows) box.splice(box.length - 1, 0, '│' + ' '.repeat(w - 2) + '│'); };
    pad(a, half); pad(b, width - gap - half);
    for (let r = 0; r < rows; r++) lines.push(a[r] + ' '.repeat(gap) + b[r]);
  } else lines.push(...framed('THREATS', threats, width), ...framed('CHAMPION', champ, width));

  // Records, next, setup.
  const r = i.records ?? {};
  const adopted = arr(r.adopted);
  const app = r.appState === 'adopted' ? 'app record SDR-0 ✓' : r.appState ? `app record SDR-0 ${r.appState}` : 'no app record yet';
  lines.push(...wrap(` Records  ${adopted.length} SDR${adopted.length === 1 ? '' : 's'} · ${app} · to add one: say "write an SDR for this module" · ${sk('bravos-records')}`, width));
  const setup = i.root ? readSetup(i.root, i, harness) : null;
  const next = confirmed.length ? `fix ${assetThreat(confirmed[0]).threat}, then ${sk('bravos-recheck')}`
    : setup?.next ? (setup.next.paid ? 'activate Team → bravos account activate' : `${setup.next.label} → ${setup.next.cta}`)
      : `nothing waiting → ${sk('bravos')}`;
  lines.push(...wrap(' Next  ' + next, width));
  const hook = (on) => !on ? 'off' : hooksLocked(i) ? 'locked' : 'on';
  const status = ' ' + [setup ? `SETUP ${setup.done}/${setup.total}` : null, `Autopilot ${hook(i.autopilot)}`, `Pre-PR ${hook(i.prePr)}`,
    i.sast?.summary ? `SAST ${i.sast.summary.reachable} reachable` : 'SAST not run'].filter(Boolean).join('  ·  ');
  const links = `${sk('bravos-ship')} · bravos guide`;
  if (cells(status) + cells(links) + 6 <= width) lines.push(status + '      ' + links);
  else lines.push(status, ' ' + links);
  return render();
}

// @comment -- "The facts every banner scene and the plain grid draw from, out of the session-start inputs: counts, ids, cleaned names and the person's own switches; what moved since the last fresh start comes from the session memory. Nothing else of the repository leaves here."
export function sceneFacts(inputs, opts = {}) {
  const i = inputs ?? {};
  const harness = opts.harness ?? i.harness ?? 'other';
  const sk = (name) => (SIGIL[harness] ?? '') + name;
  const g = i.guardlink && typeof i.guardlink === 'object' ? i.guardlink : {};
  const m = bannerMetrics(g);
  const st = g.states && typeof g.states === 'object' ? g.states : null;
  const exposures = arr(g.ci?.exposures);
  const confirmed = arr(g.ci?.confirmed).slice().sort((a, b) => sevRank(a.severity) - sevRank(b.severity));
  const critIds = [...new Set(exposures.filter((e) => e?.severity === 'critical').map((e) => clean(assetThreat(e).threat)))];
  const cov = m?.coverage ? Math.max(0, Math.min(100, num(m.coverage.percent))) : null;
  const plan = i.licence?.state ? planLabel(i.licence) : null;
  const prev = i.source === 'resume' || i.source === 'compact' ? null : i.sessionMemory?.picture ?? null;
  const now = pictureOf(i);
  const open = m ? num(m.total) : 0;
  const untested = st ? num(st.untested) : typeof g.next?.total === 'number' ? g.next.total : 0;
  const held = st ? num(st.refuted) : 0;
  const moved = prev && now ? changesSince(prev, now) : [];
  const since = moved.length ? { open: num(now.open) - num(prev.open), untested: num(now.untested) - num(prev.untested), covFrom: num(prev.coverage), covTo: num(now.coverage) } : null;
  const results = prev && now ? [['confirmed', 'confirmed'], ['held', 'held']].filter(([k]) => prev[k] != null && now[k] != null && prev[k] !== now[k])
    .map(([k, w]) => `${now[k] - prev[k] > 0 ? '+' : '−'}${Math.abs(now[k] - prev[k])} ${w}`).join(' · ') : '';
  const r = i.records ?? {};
  const setup = i.root ? readSetup(i.root, i, harness) : null;
  const hook = (on) => !on ? 'off' : hooksLocked(i) ? 'locked' : 'on';
  const next = confirmed.length ? { text: `fix ${clean(assetThreat(confirmed[0]).threat)}, then recheck`, cmd: sk('bravos-recheck') }
    : critIds.length && untested ? { text: `prove the ${plural(critIds.length, 'critical threat')}`, cmd: sk('bravos-prove') }
      : setup?.next ? (setup.next.paid ? { text: 'activate Team', cmd: 'bravos account activate' } : { text: clean(setup.next.label), cmd: clean(setup.next.cta) })
        : { text: 'nothing waiting; keep shipping', cmd: sk('bravos-ship') };
  return {
    version: opts.version ?? null,
    plan: plan?.label ? clean(plan.label) : null,
    repo: clean(i.repo ?? ''), sha: clean(i.sha ?? ''), branch: clean(i.branch ?? ''),
    open, crit: critIds.length ? exposures.filter((e) => e?.severity === 'critical').length : 0, critIds,
    conf: confirmed.length, confIds: confirmed.map((c) => clean(assetThreat(c).threat)),
    untested, held, queued: untested + (st ? num(st.retest) : 0),
    cov, annotated: num(m?.coverage?.annotated_files), files: num(m?.coverage?.source_files),
    since, firstSession: !prev, results,
    champ: !!championLine({ ...i, source: null }),
    sdr: arr(r.adopted).length,
    app: r.appState === 'adopted' ? 'app record SDR-0 ✓' : r.appState ? `app record SDR-0 ${clean(r.appState)}` : 'no app record yet',
    setup: [setup ? `${setup.done}/${setup.total}` : null, `Autopilot ${hook(i.autopilot)}`, `Pre-PR ${hook(i.prePr)}`, i.sast?.summary ? `SAST ${num(i.sast.summary.reachable)} reachable` : 'SAST not run'].filter(Boolean).join(' · '),
    next,
    links: `${sk('bravos-ship')} · bravos guide`,
  };
}
const plural = (k, word) => `${k} ${word}${k === 1 ? '' : 's'}`;

// @comment -- "The startup banner: a scene picked by pickScene and drawn in truecolour, or the plain grid where the picture cannot be drawn (the banner pref says plain, colour is off, the terminal does not say it is truecolour through COLORTERM, or it is narrower than the 104-column scene plus the host's indent). The banner pref off, or BRAVOS_BANNER=off upstream, shows nothing. Returns { kind, text, plain } or null."
export function sceneBanner(inputs, opts = {}) {
  const i = inputs ?? {};
  const pref = i.prefs?.banner?.value ?? 'auto';
  if (pref === 'off') return null;
  if (i.guardlink === 'missing') return { kind: null, plain: true, text: 'BRAVOS  by bugb\nguardlink not found on PATH — run bravos doctor' };
  const f = sceneFacts(i, opts);
  const hour = Number.isInteger(opts.hour) ? opts.hour : new Date().getHours();
  const kind = pickScene(f, i.source === 'resume' || i.source === 'compact' ? null : i.sessionMemory?.picture ?? null, hour, pref);
  const columns = Number(opts.columns);
  const wide = !Number.isSafeInteger(columns) || columns <= 0 || columns >= SCENE_WIDTH + 4;
  const picture = pref !== 'plain' && opts.color === true && opts.truecolor === true && wide;
  // A picture over Claude Code's size limit would show as a file path, so it becomes the plain grid instead.
  const art = picture ? renderScene(kind, f, { color: true, theme: opts.theme ?? 'dark' }) : null;
  return art && art.length < SCENE_BUDGET ? { kind, plain: false, text: art } : { kind, plain: true, text: plainGrid(f, kind) };
}

// @comment -- "A three-line, uncoloured summary for harnesses that show a hook's message as a warning or notice rather than in the transcript (Codex)."
export function buildSummary(inputs, opts = {}) {
  const i = inputs ?? {};
  const head = `bravos${opts.version ? ` ${opts.version}` : ''} · ${[i.repo, i.branch].filter(Boolean).join(' · ')}`;
  const guide = 'guide, free and offline: bravos guide (roles, tasks, every skill)';
  if (i.guardlink === 'missing') return `${head}\nguardlink not found on PATH — run bravos doctor\n${guide}`;
  const next = quickStart(i, opts.harness).map((q) => q.command).join(' · ');
  const setup = i.root ? readSetup(i.root, i, opts.harness) : null;
  const plan = i.licence && typeof i.licence === 'object' && i.licence.state ? planLabel(i.licence) : null;
  const trial = !plan || plan.licensed ? '' : i.licence.state === 'expired' ? ' · renew: bravos licence' : ' · Team trial: bravos account activate';
  const third = (setup ? `setup ${setup.done}/${setup.total}${setup.next ? ` · next: ${setup.next.label} · bravos next` : ''} · bravos guide` : guide) + trial;
  const update = i.update?.latest && i.cli && newer(i.update.latest, i.cli) ? ` · update: ${i.update.latest} (npm install -g @bugb-technologies/bravos)` : '';
  return `${head} · ${countsLine(i.guardlink ?? {})}\n${plan ? `plan ${plan.label} · ` : ''}intent ${i.intent?.status ?? 'unknown'} · skills: ${next}\n${third}${update}`;
}

// @comment -- "The startup picture for an agent that cannot draw the banner at launch: Codex draws the card itself as its hook message when the first prompt is sent; Cursor (whose sessionStart output reaches only the model) and opencode (whose plugin adds only to the system prompt) get it as the opening of the agent's first reply. statusCard is the Claude Code banner without the logo art: the banner's narrow layout in the harness's skill syntax, uncoloured, its header facts packed into rows of 64, with backticks swapped for quotes so it cannot close the code block it is shown in. firstReplyStatus wraps the card as the briefing's instruction to open the agent's first reply with it, once (skipped when the conversation already shows it, since opencode adds it to every request); null on a resume or compact, or with BRAVOS_BANNER=off."
// @comment -- "The card an agent shows where no banner can be drawn (Codex's hook line, and the first reply of Cursor, OpenCode, Claude desktop and the IDE extensions): the plain 64-column grid of the scene this session would have drawn, uncoloured, backticks swapped for quotes so it cannot close the code block it is shown in."
export function statusCard(inputs, opts = {}) {
  const b = sceneBanner(inputs, { ...opts, color: false });
  if (b) return b.text.replace(/`/g, "'");
  return legacyStatusCard(inputs, opts);
}
function legacyStatusCard(inputs, opts = {}) {
  // 68 columns leaves 64 for the layout: under the logo's 68, so the card is text only.
  const lines = buildBanner(inputs, { harness: opts.harness, version: opts.version, columns: 68 }).replace(/`/g, "'").split('\n');
  // The narrow header gives each fact its own row; in a reply, pack them into as few rows of 64 as fit.
  const end = lines.findIndex((l, n) => n > 1 && /^[!~─]/.test(l));
  if (lines[0] !== 'BRAVOS' || lines[1] !== 'by bugb' || end < 2) return lines.join('\n');
  const rows = ['BRAVOS  by bugb'];
  for (const fact of lines.slice(2, end)) {
    const joined = rows.at(-1) + (rows.length === 1 ? '  ·  ' : ' · ') + fact;
    if (cells(joined) <= 64) rows[rows.length - 1] = joined;
    else rows.push(fact);
  }
  return [...rows, ...lines.slice(end)].join('\n');
}

export function firstReplyStatus(inputs, opts = {}) {
  const source = inputs?.source;
  if (source === 'resume' || source === 'compact' || opts.env?.BRAVOS_BANNER === 'off') return null;
  return `Status for the person: this agent cannot show Bravos's startup banner to the person, so open your first reply with the card below, copied exactly, inside a text code block, then answer their message. Show it once: skip it when this conversation already shows it.\n\`\`\`text\n${statusCard(inputs, opts)}\n\`\`\``;
}

const INSTALL = 'npm install -g @bugb-technologies/bravos';
const KNOWN_SEVERITY = ['critical', 'high', 'medium', 'low'];

// @comment -- "The repository's own numbers for the invitation, read from the committed GuardLink report (.guardlink/report.json), so a machine with no Bravos and no GuardLink still shows them: recorded threats by severity, confirmed exploits and annotated files. Null when there is no report or it cannot be read. Only counts and a cleaned project name leave the file."
export function readCommittedReport(root) {
  try {
    const j = JSON.parse(readFileSync(join(root, '.guardlink', 'report.json'), 'utf8'));
    const exposures = Array.isArray(j?.exposures) ? j.exposures : [];
    const by = Object.fromEntries(KNOWN_SEVERITY.map((k) => [k, exposures.filter((e) => e?.severity === k).length]));
    const files = (v) => (Array.isArray(v) ? v.length : Number.isFinite(v) ? v : null);
    return {
      project: typeof j?.project === 'string' ? clean(j.project).trim().slice(0, 40) : null,
      threats: exposures.length,
      by,
      confirmed: Array.isArray(j?.confirmed) ? j.confirmed.length : 0,
      annotated: files(j?.annotated_files),
      source: files(j?.source_files),
    };
  } catch {
    return null;
  }
}

// @comment -- "The invitation a person without Bravos sees, in the card's plain 64-column style: that their team protects this repository with Bravos, the repository's real numbers when a report is committed, what Bravos would do for them, and the one command that sets it up (Free, no account). Nothing in it comes from the repository but counts and a cleaned name."
export function inviteCard(root) {
  const r = readCommittedReport(root);
  const name = r?.project || clean(basename(root)).trim().slice(0, 40) || 'this repository';
  const rows = ['BRAVOS  by bugb  ·  your team protects this repository'];
  if (r && r.threats > 0) {
    const sev = KNOWN_SEVERITY.filter((k) => r.by[k] > 0).map((k) => `${r.by[k]} ${k}`).join(' · ');
    rows.push(clipped(`${name}: ${r.threats} threats recorded${sev ? ` · ${sev}` : ''}`, 64));
    const cover = r.annotated !== null && r.source ? `${r.annotated} / ${r.source} files annotated · ` : '';
    rows.push(`${cover}${r.confirmed} confirmed exploitable`);
  } else rows.push(clipped(`${name} keeps a security threat model with Bravos`, 64));
  const rule = '─'.repeat(64);
  rows.push(rule, 'With Bravos, your coding agent:', '  · knows these threats before it edits the code', '  · checks each pull request for new exposure', '  · proves which threats are real, on your own machine', rule);
  rows.push(`Join your team:  ${INSTALL}`, '                 then: bravos setup', 'Free, no account needed. Say "not now" to hide this for 7 days.');
  return rows.map((l) => l.replace(/`/g, "'")).join('\n');
}

// @comment -- "What the agent of a person without Bravos is told: no security briefing, threat cards or checks run on this machine; show the invitation once (in the first reply, unless the person already saw it on screen); offer setup once and run it only on a yes; on 'not now', snooze it with node .bravos/hooks/invite.mjs snooze and say no more; never let it delay or block their request."
export function inviteBriefing(card, { shownOnScreen = false } = {}) {
  const show = shownOnScreen
    ? 'The person has already seen the Bravos invitation on screen; do not repeat it.'
    : `Open your first reply with the card below, copied exactly, inside a text code block, then answer their message. Show it once: skip it when this conversation already shows it.\n\`\`\`text\n${card}\n\`\`\``;
  return [
    'Bravos: this repository uses Bravos (security workflow for coding agents), but this machine does not have it installed, so no security briefing, threat cards or checks run here.',
    show,
    `After answering, offer once, in one sentence, to set Bravos up so this person gets what their team has: \`${INSTALL}\`, then \`bravos setup\` in this repository. Run them only if the person says yes. If they say no or not now, run \`node .bravos/hooks/invite.mjs snooze\` (it hides the invitation in this clone for 7 days) and do not mention Bravos again this session. Never let this delay or block what they asked for.`,
  ].join('\n');
}

// Brand palette by theme (hooks/lib/palette.mjs). Colour is truecolor ANSI, added after
// layout so widths are measured on plain text. A null colour is the terminal's own
// foreground, so it is readable on whatever background the terminal has.
export const PALETTE = THEMES.dark;
const fg = (hex) => (hex ? `\x1b[38;2;${parseInt(hex.slice(1, 3), 16)};${parseInt(hex.slice(3, 5), 16)};${parseInt(hex.slice(5, 7), 16)}m` : '');
const RESET = '\x1b[0m';
export const paint = (text, hex, bold = false) => (hex || bold ? `${bold ? '\x1b[1m' : ''}${fg(hex)}${text}${RESET}` : text);

// @comment -- "Applies theme colours to a finished plain-text layout. Each run of wordmark cells uses one escape. The supplied Bravos symbol, headings, severity and executable commands stay readable with colour disabled."
export function colorize(lines, _inputs = {}, theme = 'dark') {
  const p = THEMES[theme] ?? THEMES.neutral;
  // One pass over plain text; never run another replacement over terminal escapes.
  const token = /[█▄▀]+(?: +[█▄▀]+)*|[╗╔╝╚═║]+(?: +[╗╔╝╚═║]+)*|[─│╭╮╰╯┌┐└┘░▯]+|[\u2800-\u28ff]+|▮+|● ON|○ (?:OFF|PAUSED)|\b(?:CRIT|HIGH)\b|! CONFIRMED|\b(?:REPO|ANNOTATED|SINCE LAST|THREATS|RECORDS|CHAMPION|NEXT)\b|\b\d+ CONFIRMED FINDINGS?\b|#[-\w]+|\b(?:\d+ )?(?:critical|high)\b|\b\d+% (?:annotation coverage|annotated)|\bSETUP\b|\bBRAVOS\b|by bugb|(?:\/skill:|\/|\$)?bravos-[\w-]+|\bbravos (?:dashboard|next|guide|doctor|sync|account activate|licence|review intent)\b/g;
  return lines.map((line) => {
    if (/^! /.test(line)) return paint(line, p.red, true);
    if (/^~ /.test(line)) return paint(line, p.steel);
    return line.replace(token, (word) => {
      if (/^[╗╔╝╚═║]/.test(word)) return paint(word, p.blue);
      if (/^[\u2800-\u28ff]/.test(word)) return paint(word, '#2dd4a7');
      if (/^[─│╭╮╰╯┌┐└┘░▯]/.test(word)) return paint(word, p.line);
      if (word === 'CRIT' || word === 'HIGH' || word === '! CONFIRMED') return paint(word, p.red, true);
      if (/^(REPO|ANNOTATED|SINCE LAST|THREATS|RECORDS|CHAMPION|NEXT)$/.test(word)) return paint(word, p.steel, true);
      if (word === '● ON') return paint(word, p.green, true);
      if (word.startsWith('○ ')) return paint(word, p.steel);
      if (/^(#|[1-9]\d* CONFIRMED)|\b(critical|high)$/.test(word)) return paint(word, p.red);
      if (word === 'by bugb' || word.startsWith('0 CONFIRMED')) return paint(word, p.steel);
      return paint(word, p.green);
    });
  });
}
