// @comment -- "The jobs the Bravos desktop app can send a coding agent, and the one place their words are written. A job is a kind from JOBS plus arguments that each pass a fixed check (numbers, enum words, threat-model ids, a repository-relative path, a git branch name); renderJob turns them into the prompt. The hook that delivers a job (hooks/lib/inbox.mjs) renders it here from the arguments and never reads text from the job file, and the desktop app renders the same function to show the person what will be sent and to fill Copy prompt. Nothing a job carries is free text: a PR title, a claim's description or a finding's message is left out, and the agent reads them from the repository itself."
// @mitigates #agent-inbox against #inbox-prompt-injection using #fixed-job-inbox -- "renderJob writes every word the model reads from Bravos's own templates; a job's arguments are refused unless each passes its pattern, so a file dropped into the inbox can choose a job and point it at an id, a path or a branch, never add instructions"

const INT = (min, max) => (v) => (Number.isInteger(v) && v >= min && v <= max ? v : undefined);
const MATCH = (re) => (v) => (typeof v === 'string' && re.test(v) ? v : undefined);
const ONE_OF = (...words) => (v) => (words.includes(v) ? v : undefined);

/** A threat-model id or name: #ids, dotted asset paths, plain words. */
const ID = MATCH(/^#?[A-Za-z0-9][A-Za-z0-9_.:@/-]{0,119}$/);
/** A path inside the repository: relative, no parent step, ordinary characters. */
const FILE = (v) => (typeof v === 'string' && /^[A-Za-z0-9_.@+/ -]{1,300}$/.test(v) && !v.startsWith('/') && !v.split('/').includes('..') ? v : undefined);
/** A git branch name as git would take it on a command line. */
const BRANCH = (v) => (typeof v === 'string' && /^[A-Za-z0-9._/-]{1,200}$/.test(v) && !v.startsWith('-') && !v.includes('..') && !v.endsWith('.lock') ? v : undefined);
const NAME = MATCH(/^[A-Za-z0-9][A-Za-z0-9._ -]{0,79}$/);
const SERVICES = (v) => (Array.isArray(v) && v.length >= 1 && v.length <= 32 && v.every((s) => NAME(s) !== undefined) ? v : undefined);
const SEVERITY = ONE_OF('critical', 'high', 'medium', 'low', 'info', 'unset');
/** An analyzer rule id, an advisory id (GHSA, CVE) or a test kit's id. */
const RULE = MATCH(/^[A-Za-z0-9][A-Za-z0-9_.:@/+-]{0,199}$/);
/** A package name as npm, PyPI, Go, Maven or crates.io write it. */
const PACKAGE = MATCH(/^@?[A-Za-z0-9][A-Za-z0-9_.:@/+-]{0,213}$/);
const VERSION = MATCH(/^[A-Za-z0-9][A-Za-z0-9_.+~-]{0,63}$/);
const COUNT = INT(0, 1_000_000);

/** Arguments every job may carry: what the repository is called, and the services of a multi-repository app. */
const COMMON = { name: NAME, services: SERVICES };
/** Sent as free by an app on Bravos Free, to the jobs whose words name a Team feature: they then leave it out, so an
 *  agent never starts by running a command that refuses. It words the job and grants nothing: the CLI checks the plan. */
const PLAN = ONE_OF('free');
const EXPOSURE = { asset: ID, threat: ID, severity: SEVERITY, file: FILE, line: INT(1, 10_000_000) };
const PR = { number: INT(1, 100_000_000), branch: BRANCH, base: BRANCH };
const FINDING = { rule: RULE, file: FILE, line: INT(1, 10_000_000), severity: SEVERITY, kind: ONE_OF('code', 'iac', 'dependency', 'secret'), cwe: MATCH(/^CWE-\d{1,5}$/) };
const DEPENDENCY = { ...FINDING, package: PACKAGE, version: VERSION, fixed: VERSION, advisory: RULE };
const KIT = { test: RULE, file: FILE, threat: ID, asset: ID };
/** A security decision record: its id, its file under .guardlink/records/, and the module it covers. */
const RECORD = { record: MATCH(/^SDR-\d{1,5}$/), file: FILE, module: MATCH(/^[A-Za-z0-9][A-Za-z0-9._ /-]{0,79}$/) };
/** One rule of a record, by its id (R6, SDR-1.R6): the agent reads the rule's words from the record, never from the job. */
const RULE_OF = { ...RECORD, rule: MATCH(/^[A-Za-z0-9][A-Za-z0-9_.:-]{0,39}$/), line: INT(1, 10_000_000) };
/** A path or a glob the module ledger names, such as web/app/auth.py or cli/**. */
const GLOB = (v) => (typeof v === 'string' && /^[A-Za-z0-9_.@+*?()[\]{},/ -]{1,300}$/.test(v) && !v.startsWith('/') && !v.split('/').includes('..') ? v : undefined);
const LIST = (check, max) => (v) => (Array.isArray(v) && v.length >= 1 && v.length <= max && v.every((x) => check(x) !== undefined) ? v : undefined);
/** A module of the module ledger: its name, the paths it covers and the records that govern it. */
const MODULE = { module: RECORD.module, paths: LIST(GLOB, 24), records: LIST(RECORD.record, 16) };
/** A pentest run kept under .bravos/pentest/<run>/. */
const RUN = { run: MATCH(/^[A-Za-z0-9][A-Za-z0-9_.-]{0,79}$/) };
/** A GitHub Actions run: its number and id, the workflow file, the branch and the owner/name it ran in. */
const CI = { number: INT(1, 100_000_000), runId: INT(1, 1e13), workflow: FILE, branch: BRANCH, repo: MATCH(/^[A-Za-z0-9][A-Za-z0-9_.-]{0,99}\/[A-Za-z0-9][A-Za-z0-9_.-]{0,99}$/) };

/**
 * Each job: the arguments it takes (each checked on its own; an argument that fails is dropped, a required one that
 * fails refuses the job), whether it stays in the conversation because it asks the person, and its words.
 */
export const JOBS = {
  annotate: { args: { annotated: COUNT, source: COUNT, percent: INT(0, 100) }, text: ({ where, a }) => {
    const coverage = a.percent !== undefined && a.annotated !== undefined && a.source !== undefined ? `${a.percent}% (${a.annotated} of ${a.source} files)` : 'not measured yet';
    return [
      `Use the bravos-annotate skill on ${where}.`,
      `Coverage is ${coverage}. Pick the next budgeted slice of unannotated files, entry points first, and write annotations that meet the evidence bar.`,
      'Run the lint gate until it is clean, then tell me the coverage before and after and the new exposures you recorded.',
      'Never write @accepts or @entitles: those are my decisions.',
    ];
  } },
  hunt: { args: { plan: PLAN }, text: ({ where, a }) => [
    `Use the bravos-threat-hunt skill on ${where}.`,
    a.plan === 'free'
      ? 'Start from the entry points you can read in the code. SAST and the code graph are on the Team plan, so skip both. Record each threat as a threat-model claim before reporting it.'
      : "Start from the code graph's attack surface and entry points, then SAST, and record each threat as a threat-model claim before reporting it.",
    'Give me the top five open exposures with file and line at the end. The Bravos app redraws its dashboard from the model on its own, so do not build an HTML dashboard.',
  ] },
  sast: { args: {}, text: ({ where }) => [
    `Use the bravos-sast skill on ${where}.`,
    "Run bravos-cli over the repository, read each finding's join to the threat-model claims and its reachability, and list the reached critical and high findings that no claim covers yet.",
    'For each one, write the exposure into the threat model or tell me why it is not reachable.',
  ] },
  prove: { asks: true, args: { open: COUNT, untested: COUNT }, text: ({ where, a }) => [
    `Use bravos-templatize and then bravos-prove on ${where}.`,
    `There are ${a.open ?? 0} open exposures and ${a.untested ?? 0} have never been tested. Start with the highest severity.`,
    'Test only against my app running on this machine (loopback), with bravos-cxg scan on templates you write here, and show me each template before it runs.',
    "Ask me before you start the app or capture a session. Record \"could not test\" when a test is not possible; never mark an exposure confirmed without the run's evidence.",
  ] },
  pentest: { asks: true, args: {}, text: ({ where }) => [
    `Run a one-off end-to-end pentest of ${where} with the bravos-pentest skill.`,
    'First ask me to agree the time budget and the effort level, in my own words, and record that agreement with bravos pentest start.',
    'Keep every test on this machine, record each phase, and end with the chains you found and the decision record rules they break.',
  ] },
  records: { args: { intent: ONE_OF('none', 'some') }, text: ({ where, a }) => [
    `Use the bravos-records skill on ${where}.`,
    a.intent === 'none'
      ? 'There is no SDR-0 yet. Draft it with bravos records new --app from the code and any design documents you find, and ask me only the scope decisions you cannot read from them.'
      : 'Map the modules that make security decisions (the module ledger) and draft a record for the most important one that has none.',
    'A record binds only once a code owner approves its pull request: leave approval to us.',
  ] },
  recheck: { args: { stale: COUNT }, text: ({ where, a }) => [
    `Use the bravos-recheck skill on ${where}.`,
    a.stale ? `${a.stale} claims are stale. Re-read each one against the code beneath it and re-verify it.` : 'List the claims my latest changes made stale and re-verify them.',
    'Replay the retest kits of confirmed threats against my app on this machine, and check the fix added no new exposure.',
  ] },
  ship: { args: {}, text: ({ where }) => [
    `Use the bravos-ship skill on ${where} before I open a pull request.`,
    "Validate the threat model, lint this branch's new claims against the base, fail on any new exposure, annotate the change's gaps, and refuse to ship a confirmed-exploitable claim on a changed path.",
    'Tell me what to put in the pull request body.',
  ] },
  'test-exposure': { asks: true, args: EXPOSURE, required: ['threat'], text: ({ where, a }) => [
    `Prove it: use bravos-templatize and then bravos-prove on ${where} for ${claimOf(a)}.`,
    'Read the claim at that line first: its description says what to test.',
    'Write one bravos-cxg template for this claim alone, show it to me before it runs, and run it only against my app on this machine (loopback).',
    "Ask me before you start the app or capture a session. Record the outcome on this claim: confirmed only with the run's evidence, otherwise held or could not test.",
  ] },
  'fix-exposure': { args: EXPOSURE, required: ['threat'], text: ({ where, a }) => [
    `In ${where}, fix ${claimOf(a)} with the bravos-fix skill.`,
    'Read the claim, what already protects it and the team\'s notes first. If the choice is the team\'s, set out the options and stop; otherwise make the smallest fix with a test that fails without it.',
    'Write the matching @mitigates beside the code that now holds and an @audit beside the exposure naming the fix. Tell me what you changed.',
  ] },
  'recheck-exposure': { asks: true, args: EXPOSURE, required: ['threat'], text: ({ where, a }) => [
    `Recheck it: use the bravos-recheck skill on ${where} for ${claimOf(a)}, which a test confirmed.`,
    'Re-read the claim against the code beneath it now, then replay its retest kit only against my app on this machine (loopback). With no kit, write one with bravos-templatize and show it to me first.',
    'Ask me before you start the app or capture a session. Say whether it still reproduces, with the evidence, and record that on the claim.',
  ] },
  'check-control': { asks: true, args: EXPOSURE, required: ['threat'], text: ({ where, a }) => [
    `Check the control holds: in ${where}, ${claimOf(a)} is recorded as mitigated.`,
    'Read the @mitigates that covers it and the control\'s code, then use bravos-templatize and bravos-prove to attack that control with one template, shown to me before it runs, only against my app on this machine (loopback).',
    'Ask me before you start the app or capture a session. Record the outcome on the claim: refuted with the run\'s evidence when the control held, confirmed only with the run\'s evidence when it did not.',
  ] },
  'review-acceptance': { readOnly: true, args: EXPOSURE, required: ['threat'], text: ({ where, a }) => [
    `In ${where}, review the accepted risk on ${claimOf(a)}. Change nothing.`,
    'Read the @accepts: who accepted it, until when, and why. Then read the code beneath it now and the flows into it, and tell me whether the reason still holds, whether the acceptance has lapsed, and what has changed since.',
    'Only a person writes or removes @accepts: if it should go, tell me and I will decide.',
  ] },
  'explain-exposure': { readOnly: true, args: { ...EXPOSURE, plan: PLAN }, required: ['threat'], text: ({ where, a }) => [
    `In ${where}, tell me more about ${claimOf(a)}. Change nothing.`,
    `Use ${a.plan === 'free' ? 'the code itself and the threat model (the code graph is on the Team plan, so skip it)' : 'the code graph (bravos-codegraph) and the threat model'}: which routes or entry points reach this code, what data and sinks it touches, which controls already sit near it, and who last changed it (git log on that file).`,
    'Then say in a few lines how an attacker would reach it, how bad it would be, and whether testing or fixing it should come first.',
  ] },
  'check-pr': { args: PR, required: ['number', 'branch'], text: ({ where, a }) => [
    `In ${where}, check pull request #${a.number} (branch ${a.branch}) with the bravos-ship skill against origin/${a.base ?? 'main'}.`,
    worktree(a),
    'Validate the threat model, lint the claims this branch adds, list the exposure it adds and any confirmed finding on a path it changes, and annotate the gaps in the change.',
    'Do not push, open or comment on anything. Tell me what you found and what you changed.',
  ] },
  'fix-pr': { args: PR, required: ['number', 'branch'], text: ({ where, a }) => [
    `In ${where}, fix what the Bravos gate finds on pull request #${a.number} (branch ${a.branch}).`,
    worktree(a),
    `There, run \`guardlink diff origin/${a.base ?? 'main'}\`. For each exposure it adds, add the missing control and its @mitigates, or an @audit when no control fits. Annotate the security relevant code it changes, and make the bravos-ship gate pass.`,
    'Commit there only. Do not push, open or comment on anything. Never write @accepts. Tell me what you changed and where the worktree is.',
  ] },
  'prove-finding': { asks: true, args: FINDING, required: ['rule', 'file'], text: ({ where, a }) => [
    `Prove it: in ${where}, judge the ${a.rule} finding at ${at(a)}${a.cwe ? ` (${a.cwe})` : ''} with the bravos-codegraph skill: is it reached from an entry point, and with input an attacker controls?`,
    'If it is reached, record it in the threat model as an @exposes with its @audit (bravos-annotate), then use bravos-templatize and bravos-prove to test it only against my app on this machine (loopback), showing me the template first.',
    'If it is not reached, or is a false positive, record that as an @audit naming why. Ask me before you start the app or capture a session.',
  ] },
  'fix-finding': { args: FINDING, required: ['rule', 'file'], text: ({ where, a }) => [
    `In ${where}, fix the ${a.rule} finding at ${at(a)}${a.cwe ? ` (${a.cwe})` : ''} with the bravos-fix skill: the smallest fix, with a test that fails without it.`,
    'Write the matching @mitigates beside the control, and run the bravos-sast skill again to show the finding is gone. Tell me what you changed.',
  ] },
  'check-secret': { asks: true, args: FINDING, required: ['file'], text: ({ where, a }) => [
    `Is it live: in ${where}, check the ${a.rule ?? 'secret'} found at ${at(a)}.`,
    "Use the bravos-sast skill to re-run the analyzer's own key check for it, which asks only the provider's read-only verify call. Ask me first, and never call the provider yourself any other way, print the value, or copy it anywhere.",
    'Find every place the code reads it, and tell me whether it works now, what it gives access to, and whether it is also in git history. Record it as an @exposes with its @audit naming the verdict.',
  ] },
  'remove-secret': { args: FINDING, required: ['file'], text: ({ where, a }) => [
    `In ${where}, remove the ${a.rule ?? 'secret'} at ${at(a)} from the source and read it from the environment or the secret store the project already uses.`,
    'Tell me exactly how to rotate it at its provider and how to deal with any copy in git history. Do not rotate, call or print anything yourself.',
    'Write the @mitigates for the change. Tell me what you changed.',
  ] },
  'check-dependency': { args: DEPENDENCY, required: ['package'], text: ({ where, a }) => [
    `Does it matter: in ${where}, judge the ${a.package}${a.version ? ` ${a.version}` : ''} advisory${a.advisory ? ` ${a.advisory}` : ''}.`,
    "Read the advisory for the vulnerable function, then use the bravos-codegraph skill to see whether this repository imports the package and calls that function from an entry point, and whether it is a dev-only dependency.",
    'Record a reached one as an @exposes with its @audit, and an unreached one as an @audit naming why. Tell me how much it matters and what to upgrade to.',
  ] },
  'upgrade-dependency': { args: DEPENDENCY, required: ['package'], text: ({ where, a }) => [
    `In ${where}, upgrade ${a.package}${a.version ? ` from ${a.version}` : ''} to ${a.fixed ?? 'the fixed version its advisory names'} and fix what the upgrade breaks, running the test suite.`,
    'Run the bravos-sast skill again to show the advisory is gone, write the @mitigates for it, and tell me what you changed.',
  ] },
  'replay-test': { asks: true, args: KIT, required: ['test', 'file'], text: ({ where, a }) => [
    `Prove it again: in ${where}, use the bravos-prove skill to run the test ${a.test} (${a.file})${a.threat ? ` for ${a.threat}${a.asset ? ` on ${a.asset}` : ''}` : ''}.`,
    'Run it only against my app on this machine (loopback), ask me before you start the app or capture a session, and record the outcome on its claim with the evidence.',
  ] },
  'prove-sast': { asks: true, args: {}, text: ({ where }) => [
    `Prove the SAST findings: use the bravos-sast skill on ${where}, then the bravos-codegraph skill on each reached critical and high finding no test covers yet.`,
    'Record each reached one in the threat model, then use bravos-templatize and bravos-prove to test them one at a time, highest severity first, only against my app on this machine (loopback), showing me each template first.',
    'Ask me before you start the app or capture a session. Record not reached or false positive as an @audit naming why.',
  ] },
  'check-secrets': { asks: true, args: {}, text: ({ where }) => [
    `Check every secret: use the bravos-sast skill on ${where} to re-run the analyzer's own key checks, which ask only each provider's read-only verify call. Ask me first.`,
    'Never call a provider any other way, print a value, or copy one anywhere. List the keys that work now, what each gives access to, and whether git history holds a copy, worst first.',
    'Record each live one as an @exposes with its @audit, and tell me what to rotate first.',
  ] },
  'rank-dependencies': { args: {}, text: ({ where }) => [
    `Which dependencies matter: in ${where}, read the dependency advisories of the last bravos-sast run.`,
    'For each critical and high one, use the bravos-codegraph skill to see whether a vulnerable function is reached from an entry point, and whether it is dev only.',
    'Rank them by what is reached, record the reached ones as an @exposes with its @audit, and tell me the five upgrades to make first.',
  ] },
  'link-tickets': { args: { open: COUNT }, text: ({ where, a }) => [
    `Link tickets: in ${where}, find the issue tracker this repository already uses (GitHub issues through gh, or a tracker the docs name) and the tickets it holds for security work.`,
    `For each open exposure${a.open ? ` (${a.open} now)` : ''} that a ticket clearly tracks, write a @ticket line beside its @exposes: @ticket <threat> on <asset> <ticket id or https link>, with by <owner> and until <YYYY-MM-DD> only when the ticket itself says so.`,
    'Read tickets only. Never create, edit, comment on or close one. When a match is not exact, list it and ask me instead of writing the line.',
  ] },
  'map-reach': { args: {}, text: ({ where }) => [
    `Map agent reach: in ${where}, find every place the code hands an LLM agent a tool, an MCP server, file, shell or database access, or an internal method.`,
    'Declare each agent with @actor in the definitions file, write @agents on the registration, @effects on the code that acts, and @gates on any approval step, using the capability tokens the code itself names. Use @reaches for a principal that is no agent.',
    'For a capability that looks intended, propose an entitlement with guardlink entitle --propose, citing the authorization check as file:line; write nothing for one that does not. Never write @entitles or @agents for the coding agents configured in this repository.',
  ] },
  'explain-record': { readOnly: true, args: RECORD, required: ['record'], text: ({ where, a }) => [
    `Help me understand ${recordOf(a)} in ${where}. Change nothing.`,
    'Use the bravos-records skill to read it. Tell me in plain words what it decided and why, each rule and what it asks the code to do, and what looks like a bug in that module but is a choice.',
    'Then show me where the code holds each rule and where it might not, with file and line, and anything the record leaves undecided that it should decide.',
  ] },
  'draft-record': { args: RECORD, required: ['record'], text: ({ where, a }) => [
    `Use the bravos-records skill on ${where}: ${recordOf(a)} is blank, so it decides nothing yet.`,
    'Draft what it should decide from the code it covers, the application\'s own record (SDR-0) and any design documents you find: the decisions, the rules that follow and what looks like a bug but is not. Ask me only the decisions you cannot read from the code.',
    'Write the draft on a new branch in a separate git worktree, never in my working tree, and ask me before you push it or open the pull request. Only its code owner approves or adopts a record: leave that to them.',
  ] },
  'explain-rules': { readOnly: true, args: {}, text: ({ where }) => [
    `What are our rules? In ${where}, use the bravos-records skill to read every security decision record. Change nothing.`,
    'List the rules they set, grouped by module, each in one plain sentence, and say whether the record is binding, proposed, a draft or blank.',
    'Then tell me which rules the code looks to break (bravos records check), which modules have no record, and the three records most worth writing or filling in next.',
  ] },
  'check-record': { readOnly: true, args: RECORD, required: ['record'], text: ({ where, a }) => [
    `In ${where}, use the bravos-records skill to check the code against ${recordOf(a)}. Change nothing.`,
    'For each of its rules, find the code that has to hold it and tell me whether it does, with the file and line. Run bravos records check and say what it reports for this record.',
    'End with the rules the code breaks, worst first, and what fixing each would take.',
  ] },
  'follow-record': { args: RECORD, required: ['record'], text: ({ where, a }) => [
    `In ${where}, make the code follow every rule of ${recordOf(a)}.`,
    'Use the bravos-records skill to read it. Fix each place that breaks a rule, add a test that pins each control you add, and run bravos records check until this record passes.',
    'Do not edit, approve or adopt the record itself: a code owner does that in a pull request. Tell me what you changed.',
  ] },
  'amend-record': { args: RECORD, required: ['record'], text: ({ where, a }) => [
    `In ${where}, the code ${recordOf(a)} covers changed since the base branch. Use the bravos-records skill to read the record and those changes.`,
    'Tell me which of its decisions and rules the changes affect. Where the record no longer says what the code does, draft the amendment it needs, and where the code broke a rule, tell me rather than amending the rule away.',
    'Write any draft on a new branch in a separate git worktree, never in my working tree, and ask me before you push it or open the pull request. Only its code owner approves a record: leave that to them.',
  ] },
  'check-rule': { readOnly: true, args: { ...RULE_OF, plan: PLAN }, required: ['record', 'rule'], text: ({ where, a }) => [
    `In ${where}, check rule ${a.rule} of ${recordOf(a)}${a.file && a.line ? `, starting at ${at(a)}` : ''}. Change nothing.`,
    'Read the rule\'s words from the record itself. Use '
      + (a.plan === 'free' ? 'the bravos-records skill and the code itself' : 'the bravos-records and bravos-codegraph skills')
      + ' to find every place in the code that has to hold it, and tell me whether each one does, with the file and line.',
  ] },
  'fix-rule': { args: RULE_OF, required: ['record', 'rule'], text: ({ where, a }) => [
    `In ${where}, make the code hold rule ${a.rule} of ${recordOf(a)}${a.file && a.line ? `, starting at ${at(a)}` : ''}.`,
    'Read the rule\'s words from the record itself. Fix each place that breaks it, add a test that pins the control (@validates), and run bravos records check until the rule holds.',
    'Do not edit the record itself. Tell me what you changed.',
  ] },
  'explain-rule': { readOnly: true, args: RULE_OF, required: ['record', 'rule'], text: ({ where, a }) => [
    `Help me understand rule ${a.rule} of ${recordOf(a)} in ${where}. Change nothing.`,
    'Read it from the record. Tell me in plain words what it asks the code to do and why the record decided it, what would break it, and where the code holds it or might not, with file and line.',
  ] },
  'check-module': { readOnly: true, args: MODULE, required: ['module'], text: ({ where, a }) => [
    `In ${where}, check the ${a.module} module${a.paths ? ` (${a.paths.join(', ')})` : ''} against ${a.records ? a.records.join(' and ') : 'the security decisions it should have'}. Change nothing.`,
    'Use the bravos-records and bravos-codegraph skills. Tell me which security decisions its code makes, whether a record covers each, and where the code breaks a rule, with file and line.',
  ] },
  'fix-module': { args: MODULE, required: ['module', 'records'], text: ({ where, a }) => [
    `In ${where}, make the ${a.module} module${a.paths ? ` (${a.paths.join(', ')})` : ''} follow every rule of ${a.records.join(' and ')}.`,
    'Use the bravos-records skill to read each record. Fix each place that breaks a rule and add a test that pins each control you add. Do not edit, approve or adopt a record: a code owner does that in a pull request.',
    'Tell me what you changed.',
  ] },
  'draft-module': { args: MODULE, required: ['module'], text: ({ where, a }) => [
    `Use the bravos-records skill on ${where} to draft a security decision record for the ${a.module} module${a.paths ? ` (${a.paths.join(', ')})` : ''}, adding it to the module ledger first if it is not there.`,
    'Draft what it should decide from the code it covers, the application\'s own record (SDR-0) and any design documents you find. Ask me only the decisions you cannot read from the code.',
    'Write the draft on a new branch in a separate git worktree, never in my working tree, and ask me before you push it or open the pull request. Only its code owner approves or adopts a record: leave that to them.',
  ] },
  'explain-run': { readOnly: true, args: RUN, required: ['run'], text: ({ where, a }) => [
    `In ${where}, read pentest run ${a.run} (kept in .bravos/pentest/${a.run}/) and explain it to me. Change nothing.`,
    'Tell me what was agreed, what each phase did, the chains it confirmed with their evidence, the decision record rules they break, and what it could not test.',
  ] },
  'rerun-run': { asks: true, args: RUN, required: ['run'], text: ({ where, a }) => [
    `Use the bravos-recheck skill in ${where} on pentest run ${a.run} (kept in .bravos/pentest/${a.run}/).`,
    'Replay the retest kit of every chain it confirmed, against my app on this machine only, and tell me which ones still reproduce.',
    'Ask me before you start the app or capture a session. Record each outcome with its evidence.',
  ] },
  'fix-run': { args: RUN, required: ['run'], text: ({ where, a }) => [
    `In ${where}, read pentest run ${a.run} (.bravos/pentest/${a.run}/) and fix what it confirmed.`,
    'For each confirmed chain, add the missing control at the code it names and write the matching @mitigates beside it, then add a test that pins the control (@validates).',
    'Tell me what you changed, and replay the chain with the bravos-recheck skill when I ask.',
  ] },
  'explain-ci': { readOnly: true, args: CI, required: ['number'], text: ({ where, a }) => [
    `In ${where}, read CI run #${a.number}${a.workflow ? ` of ${a.workflow}` : ''}${a.repo && a.runId ? ` (gh run view ${a.runId} --repo ${a.repo} --log-failed)` : ''} with gh, read only. Change nothing.`,
    `Tell me what it checks and how it ended. If it failed, tell me what failed and why, with the file and line where the failure starts${a.branch ? `, and whether the same checks fail locally on ${a.branch}` : ''}.`,
  ] },
  'fix-ci': { args: CI, required: ['number', 'branch'], text: ({ where, a }) => [
    `In ${where}, fix what made CI run #${a.number}${a.workflow ? ` of ${a.workflow}` : ''} fail on ${a.branch}.`,
    worktree(a),
    `There, read its logs with gh${a.repo && a.runId ? ` (gh run view ${a.runId} --repo ${a.repo} --log-failed)` : ''}, fix the cause, and run the same checks locally until they pass. If the Bravos gate failed, use the bravos-ship skill.`,
    'Commit there only. Do not push, open or comment on anything. Tell me what you changed and where the worktree is.',
  ] },
  'draft-modules': { args: { modules: LIST(RECORD.module, 24) }, required: ['modules'], text: ({ where, a }) => [
    `Use the bravos-records skill on ${where} to draft a security decision record for each module that has none: ${a.modules.join(', ')}. Add any that are missing to the module ledger first.`,
    'Draft each from the code it covers, the application\'s own record (SDR-0) and any design documents you find, and ask me only the decisions you cannot read from them.',
    'Write the drafts on a new branch in a separate git worktree, never in my working tree, and ask me before you push it or open the pull request. Only a code owner approves a record: leave that to them.',
  ] },
  'create-records': { asks: true, readOnly: true, args: {}, text: ({ where }) => [
    `Use the bravos-records skill on ${where} to create blank security decision records, one for each module that makes security decisions.`,
    'Find the modules from what the code does: its entry points, who may reach them, and the data and outside services they touch (the bravos-codegraph skill answers this when the code graph is built). A module is a part of the product, such as billing, sign in or exports, never a folder such as lib, components or scripts. Show me the list with the paths each one covers, and what you left out, and let me change it before you write anything.',
    'Then add them to the module ledger and write each record in the set format: bravos records new --app for the application\'s own record when there is none, and bravos records new "<module>" --paths "<globs>" for each module.',
    'Leave every record blank. Write no rule and decide nothing: each module\'s owner fills in their own. Change no code and no existing record, and leave the new files uncommitted for me to read.',
  ] },
  'audit-records': { args: {}, text: ({ where }) => [
    `Use the bravos-records skill on ${where}. Run bravos records audit against the base branch and tell me which records the changes since then affect.`,
    'Draft the amendments and new records it lists, on a new branch in a separate git worktree, never in my working tree, and ask me before you push it or open the pull request for the code owners to review.',
  ] },
  'add-ci': { args: {}, text: ({ where }) => [
    `Use the bravos-cicd skill on ${where}. Add the bravos PR gate, and tell me which licensed jobs (nightly, pentest, SAST) are worth adding and which secrets they need.`,
    'Write the workflow on a new branch in a separate git worktree, never in my working tree, and ask me before you push it or open the pull request.',
  ] },
  'schedule-pentest': { asks: true, readOnly: true, args: {}, text: ({ where }) => [
    `Use the bravos-schedule skill to set up a recurring pentest for ${where}.`,
    'Ask me which windows and effort to use, in my own words, and record my agreement before scheduling anything.',
  ] },
  'write-report': { readOnly: true, args: { kind: ONE_OF('assessment', 'retest', 'brief', 'threat-model', 'audit') }, text: ({ where, a }) => [
    `Use the bravos-report skill on ${where} to write ${REPORT_WORDS[a.kind] ?? REPORT_WORDS.assessment}.`,
    `Gather the facts with bravos report data --kind ${a.kind ?? 'assessment'}, write the report from those facts only, with every claim of proof citing its evidence and its evidence level as computed, and say plainly what was never exercised at runtime.${a.kind === 'threat-model' ? ' Pick the framework that fits this application as the skill says, and name it.' : ''}`,
    'Run bravos report check until it passes, then bravos report export with md, html and pdf, and tell me where the files are. Change no code and no annotation for this.',
  ] },
};

const REPORT_WORDS = { assessment: 'a full assessment', retest: 'a retest report', brief: 'an executive brief', 'threat-model': 'a complete threat model report', audit: 'a security audit report' };

function recordOf(a) {
  return `${a.record}${a.module ? `, the security decision record for ${a.module}` : ''}${a.file ? ` (${a.file})` : ''}`;
}

/** The jobs that stay in the conversation, because they ask the person for scope and typed authorization. */
export const ASKS_THE_PERSON = new Set(Object.entries(JOBS).filter(([, j]) => j.asks).map(([k]) => k));

/** The jobs worded for the plan, so the app knows which ones to send with it. */
export const WORDED_BY_PLAN = new Set(Object.entries(JOBS).filter(([, j]) => 'plan' in j.args).map(([k]) => k));

function at(a) {
  return `${a.file}${a.line ? `:${a.line}` : ''}`;
}

function claimOf(a) {
  const sev = a.severity && a.severity !== 'unset' ? `${a.severity} ` : '';
  return `the ${sev}exposure ${a.asset ? `of ${a.asset} ` : ''}to ${a.threat}${a.file ? ` declared at ${at(a)}` : ''}`;
}

/**
 * The step every job that changes or tests something ends with: the desktop app and every gate read the threat
 * model, so a job that leaves the annotations behind leaves the dashboard behind.
 */
export const KEEP_THE_MODEL = 'Before you finish, bring the threat model up to date for everything this job touched: the claim\'s state after a test (@confirmed only with the run\'s evidence), a @mitigates for each control you added, an @exposes with its @audit for each risk you found with no control, and annotations on security relevant code you changed. Never write @accepts or @entitles. Then run guardlink validate . and guardlink lint . until they are clean, and refresh .guardlink/report.json if this repository keeps one, so the Bravos app shows the change at once.';

function worktree(a) {
  return `Do it in a separate git worktree (git fetch origin ${a.branch}, then git worktree add with that branch), never in my working tree, so what I am doing here is not disturbed.`;
}

/** A job's arguments, each checked; null when the kind is unknown or a required argument is missing or fails. */
export function checkArgs(kind, args) {
  const spec = Object.prototype.hasOwnProperty.call(JOBS, kind) ? JOBS[kind] : null;
  if (!spec) return null;
  const given = args && typeof args === 'object' && !Array.isArray(args) ? args : {};
  const out = {};
  for (const [k, check] of Object.entries({ ...COMMON, ...spec.args })) {
    if (!Object.prototype.hasOwnProperty.call(given, k)) continue;
    const v = check(given[k]);
    if (v !== undefined) out[k] = v;
  }
  for (const k of spec.required ?? []) if (out[k] === undefined) return null;
  return out;
}

/**
 * The prompt for one job, or null when the job is not one Bravos sends. `repo` is where it runs: its folder, and
 * the name to call it by when the arguments carry none.
 */
export function renderJob(kind, args, repo) {
  const a = checkArgs(kind, args);
  if (!a) return null;
  const name = a.name ?? repo.name;
  const where = a.services
    ? `the ${name} application, whose services are ${a.services.join(', ')} (I am in its app folder, ${repo.path})`
    : `this repository, ${name} (${repo.path})`;
  const lines = JOBS[kind].text({ where, a }).filter(Boolean);
  if (!JOBS[kind].readOnly) lines.push(KEEP_THE_MODEL);
  return lines.join('\n');
}
