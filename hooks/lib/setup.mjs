// @comment -- "bravos's setup score: which of the nine capabilities are switched on in this repo (intent, coverage, autopilot, pre-PR gate, code graph, proving preference, test target, CI, SAST), what each unlocks, how to switch it on in the harness's own words, and the next one to unlock. Pure over inputs collect() already gathered plus two file checks; read-only, no model."
import { existsSync } from 'node:fs';
import { join } from 'node:path';

export const SETUP_SCHEMA = 'bravos.setup/v1';
const SIGIL = { claude: '/', codex: '$', omp: '/skill:', opencode: '/' };

/** A skill the person can invoke: /bravos-x, $bravos-x, /skill:bravos-x, or "the bravos-x skill" elsewhere. */
const skill = (name, harness) => (SIGIL[harness] ? `${SIGIL[harness]}${name}` : `the ${name} skill`);

/** How a person without a licence starts one; the same words the plan line uses. */
export const TRIAL = 'bravos account activate starts a 30-day Team trial, no card';

// @comment -- "True when this person's licence is known and does not cover the paid hooks (autopilot, pre-PR gate): a repo can register them for everyone, but each one checks the licence of whoever runs it, so for this person they do nothing. An unknown licence (inputs without one) is not locked, which keeps older callers' readings."
export function hooksLocked(i) {
  return i?.licence?.licensed === false;
}

// @comment -- "Builds the nine setup items in dependency order: the code graph first (a machine step every later skill reads), then intent (people), coverage (annotate reads intent and the graph), SAST (reads the annotations), how findings are proven and a test target (needed to test), then the gates (autopilot, pre-PR, CI). Each has its done-state, what it unlocks and how, with skills in the harness syntax. A drafted intent whose questions are on disk is sent to the intake page (bravos review intent), since only a person can confirm it. bravos assumes a licensed bravos-cli, so a missing one is a to-do, not 'not available'."
export function readSetup(root, i = {}, harness = 'other') {
  const coverage = Number(i.guardlink?.ci?.summary?.coverage?.percent);
  const reviewable = i.intent?.status === 'draft' && existsSync(join(root, '.guardlink', 'intent-draft.json'));
  const items = [
    {
      id: 'graph',
      on: i.codegraph === 'current' || i.codegraph === 'unknown' || i.codegraph === 'cli',
      label: i.codegraph === 'not-built' ? 'rebuild the code graph for this commit' : 'build the code graph',
      cta: `say "build the code graph"`,
      unlocks: 'every later step reads it: real routes for intent, reach for annotate, call paths for templates, callers for rechecks',
      how: i.codegraph === 'not-built' && i.graphBuild ? 'bravos is building it in the background now (no tokens, a few minutes): nothing to run; ask the graph again shortly' : `${i.codegraph === 'not-built' ? 'bravos has no graph for this commit (it keys a graph to the commit it was built at); ' : ''}ask "build the code graph" (${skill('bravos-codegraph', harness)}): the agent builds it with bravos graph build . --scip no-exec (no tokens, a few minutes; bravos setup first if bravos is missing, with your go-ahead) and asks it through bravos graph, no reconnect needed`,
    },
    {
      id: 'intent',
      // Done when a named person confirmed the intent, or declined. A draft nobody confirmed is not done: annotation
      // goes on against the draft meanwhile, and this item keeps asking a person to confirm it. Callers that do not
      // pass the gate (older ones) keep the earlier reading: any intent at all.
      // SDR-0, the application's own record, replaces the intake: once approved it counts, like a confirmed intent.
      on: (i.records?.appState === 'adopted') || (i.gate && typeof i.gate.open === 'boolean' ? i.gate.open : !!(i.intent?.status && i.intent.status !== 'none')),
      label: i.intent?.status === 'draft' ? 'confirm what the app intends' : i.records?.appState ? 'approve the application\'s record (SDR-0)' : 'record what the app intends',
      // A draft with its questions on disk is the person's to review on the intake page; drafting again would not
      // confirm anything. With no intent at all, SDR-0 is the start (bravos records new --app); the intake only on request.
      cta: reviewable ? 'bravos review intent' : i.intent?.status === 'draft' ? skill('bravos-context', harness) : i.records?.appState ? 'bravos records show SDR-0' : 'bravos records new --app',
      unlocks: 'severities judged against what the software is meant to do and which attackers are in scope',
      how: reviewable
        ? `the agent drafted it; confirm or correct the drafted answers on the intake page: bravos review intent (a few minutes; the agent never confirms for you)`
        : i.intent?.status === 'draft'
          ? `ask "learn what this app intends" (${skill('bravos-context', harness)})`
          : i.records?.appState
            ? `SDR-0 is written (${i.records.appState}); its owner fills it in and approves it through a pull request (${skill('bravos-records', harness)})`
            : `bravos records new --app writes SDR-0, the application's own record, blank for the team to fill in (${skill('bravos-records', harness)}); ask "write the application's record"`,
    },
    {
      id: 'coverage',
      on: Number.isFinite(coverage) && coverage >= 80,
      label: `cover the code${Number.isFinite(coverage) ? ` (now ${coverage}%)` : ''}`,
      cta: skill('bravos-annotate', harness),
      unlocks: 'the agent sees the security facts of the files it touches; SAST reads them',
      how: `ask "annotate the uncovered files" (${skill('bravos-annotate', harness)}, or ${skill('bravos-campaign', harness)} for all of it)`,
    },
    {
      id: 'sast',
      on: !!i.sast?.summary,
      label: 'run SAST',
      cta: skill('bravos-sast', harness),
      unlocks: 'dependency CVEs, secrets and request-to-sink taint feed annotate, templatize and prove',
      how: i.sast?.available?.ok ? `ask "run SAST" (${skill('bravos-sast', harness)}), after annotating so it reads the threat model` : `ask "set up SAST" (${skill('bravos-sast', harness)}): the agent installs bravos-cli with your go-ahead (bravos setup); activate your licence with bravos account activate`,
    },
    {
      id: 'proving',
      // Automatic proving on this machine's own app is the default, so a folder with no proving.md has it; only a file whose choice cannot be read is not on.
      on: i.proving?.status === 'set' || i.proving?.status === 'default',
      label: 'choose how findings are proven',
      cta: 'say "prove the top 3"',
      unlocks: '"prove the top 3" runs the way you chose: on this machine\'s own app, by default without asking',
      how: `say how you want proving handled ("ask me first", "never test"); the agent records your words in .guardlink/proving.md (${skill('bravos-prove', harness)})`,
    },
    {
      id: 'target',
      on: existsSync(join(root, '.guardlink', 'scope.yaml')) || !!i.proving?.target,
      label: 'set up a test target',
      cta: skill('bravos-env', harness),
      unlocks: 'exposures can be tested for real instead of argued about',
      how: `ask "bring up a test target" (${skill('bravos-env', harness)}); bravos setup --scope writes the loopback-only starter`,
    },
    {
      id: 'autopilot',
      // Registered in the repo is not on for this person: without a licence the hook answers nothing.
      on: !!i.autopilot && !hooksLocked(i),
      label: 'turn on autopilot',
      cta: i.autopilot && hooksLocked(i) ? 'bravos account activate' : 'bravos setup --autopilot',
      unlocks: 'annotations and rechecks happen at the end of each turn without being asked',
      how: i.autopilot && hooksLocked(i) ? `installed in this repo, but on the Team plan for you: ${TRIAL}` : 'bravos setup --autopilot (cheap; fine to switch on early)',
    },
    {
      id: 'prepr',
      on: !!i.prePr && !hooksLocked(i),
      label: 'turn on the pre-PR gate',
      cta: i.prePr && hooksLocked(i) ? 'bravos account activate' : 'bravos setup --pre-pr-hook',
      unlocks: 'no pull request goes out with undisclosed exposure or a confirmed exploit',
      how: i.prePr && hooksLocked(i) ? `installed in this repo, but on the Team plan for you: ${TRIAL}` : 'bravos setup --pre-pr-hook (autopilot turns it on too)',
    },
    {
      id: 'ci',
      on: existsSync(join(root, '.github', 'workflows', 'bravos-pr-gate.yml')),
      label: 'add the CI gate and nightly',
      cta: 'bravos setup --ci',
      unlocks: 'the whole team is gated, and upkeep runs while laptops are closed',
      how: 'bravos setup --ci, then commit .github/workflows/',
    },
  ].map((x) => ({ ...x, on: !!x.on }));
  // Paid steps on an unlicensed machine say so in their `how` and are never the next step: the score
  // counts what the person can do today, and the plan line (briefing, doctor, watch) says how to change it.
  const licensed = !!i.licence?.licensed;
  const paid = { graph: 'the code graph', sast: 'SAST', autopilot: 'autopilot', prepr: 'the pre-PR gate', ci: 'the CI gate and nightly' };
  for (const x of items) {
    if (!licensed && x.id in paid && !x.on) {
      x.paid = true;
      x.how = `${paid[x.id]} is on the Team plan: bravos account activate starts a 30-day trial (no card), then ${x.cta}`;
    }
  }
  const done = items.filter((x) => x.on).length;
  const next = items.find((x) => !x.on && !x.paid) ?? items.find((x) => !x.on) ?? null;
  return { schema: SETUP_SCHEMA, done, total: items.length, items, next, plan: i.licence ? { licensed, state: i.licence.state, tier: i.licence.tier } : null };
}

/** The one Setup line the briefing gives the agent and the banner shows the person. */
export function setupLine(s) {
  if (!s) return null;
  return s.next ? `Setup ${s.done}/${s.total} — next: ${s.next.label} (${s.next.unlocks}): ${s.next.how}` : `Setup ${s.done}/${s.total} — everything bravos can use here is on`;
}
