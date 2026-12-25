---
name: bravos
description: "Start here in any repo bravos is installed in: reads the security picture, explains the evidence loop in five lines, and routes to bravos-threat-hunt, bravos-annotate, bravos-codegraph or bravos-ship. Use when asked where to start on security, what is open or confirmed, what to fix next, or whenever a task touches security-relevant code."
---
<!-- bravos:generated -->
# Bravos: where this repo stands and what to do next

## When

- The user asks where to start on security, what is open, what is confirmed exploitable, or what to fix next.
- A task touches security-relevant code: endpoints, authn/authz, validation, queries, file I/O, external calls, crypto, process spawning, config parsing.
- You are about to pick one of the other bravos skills and are not sure which.
- The user is new or asks how to get started: "help me get started", "what can bravos do here?", "I'm new", or runs this skill with no task.

## Do

1. If the user is new or asks how to start, give the guided start and stop there: read the briefing's `Setup n/9` line (or run `bravos next --json`); say in three sentences what bravos does here; show what is on and the next step with its exact command and what it unlocks; offer three things to try now that fit the repo and the plan, in setup order. On the Free plan (the briefing's `Plan:` line) offer only free steps: intent none → learn what the app intends; low coverage → annotate the top files; untested exposures → prove the top 3; mention the Team plan once, in one sentence, only if they ask what else there is. On Team the code graph comes first because every later step reads it (graph off → build it with `bravos graph build . --scip no-exec`; intent none → learn what the app intends; low coverage → annotate the top files; then SAST, which reads the annotations; untested exposures → prove the top 3; a branch with changes → the ship check). Say each in plain words with the skill named second; point to `bravos guide roles`, and mention once that `bravos watch` in a second terminal pane shows all of this live while they work. Run a setup command that changes config or hooks only after the person agrees. Otherwise read the session-start briefing. It opens with `GuardLink security picture (bravos) — <repo> @ <sha>, base <base>`. If none is in context (a harness that ran no hook), run `bravos hook session-start --briefing` once: it prints the briefing as plain text. Pull out: the `Open exposures:` line (severity counts, coverage, worklist), `FIX NOW — confirmed exploitable`, `Next to test or fix (guardlink hypothesis next)`, `Went stale in files you changed since <base>`, `Open tickets`, `In flight by teammates`, the `Code graph:` state, and the `Intent:` line (none means nothing says yet what the app is for: offer SDR-0, the application's own record, through bravos-records; old intent.md means the retired intake left one: offer `bravos records new --app --from-intent` to carry it into SDR-0). `Open exposures: unknown (guardlink ci unavailable)` means the picture is unknown, not empty. bravos keeps no state of its own (`.bravos/` holds only the hook and the skills lock); when the briefing says a tool is unavailable, `bravos doctor` reports which tools are present. When the briefing has a `Workspace:` line, this repo is one service of a larger app: changes belong in the service's own repo, questions across services go to the app folder it names, and `bravos workspace show` lists the services, their URLs and the calls between them.
2. Explain the evidence loop in five lines when the user is new to it or asks what a finding means:
   claim (an annotation says code is exposed or mitigated) → testable template → authorized run against a target the user owns → verified outcome → recheck when the code changes.
   Three states are independent of each other: open / mitigated / accepted · untested / confirmed / refuted · verified / stale. A mitigated claim can still be untested; a confirmed one can go stale.
3. Route the request:
   no SDR-0 yet, business logic, "what matters here", "is this intended?", learning the app, security rules or standards for the team → bravos-records: offer SDR-0, the application's own record, first (`bravos records new --app` writes it blank for the team to fill in, bravos-records step 6; where the retired intake left `.guardlink/intent.md` or adopted principles, `--from-intent` carries their rules in); annotation goes on meanwhile. The intake page, the design-document store and company principles were retired: never offer them.
   "identify / find / list all the threats or vulnerabilities", a security review or audit, "threat-model this codebase", "what could an attacker do here" → bravos-threat-hunt: the code graph and SAST first, every finding recorded in the threat model, then the dashboard and a report drawn from what was recorded. Never answer such a request from reading alone.
   a security decision, rule or standard for one module or feature, code that carries a comment naming a record (`SDR-n`), a request that goes against a module's adopted rule, something reported as a bug that a record lists as intended, a failing `bravos records check` → bravos-records (before changing a file it asks `bravos records for <file>`; a person adopts a record at their own terminal).
   coverage, annotating, a worklist in the briefing → bravos-annotate.
   reachability, blast radius, "is this live", tracing a handler to sinks → bravos-codegraph.
   before a PR, push for review, or marking a draft ready → bravos-ship.
   pentest templates, a retest kit, making a claim testable → bravos-templatize.
   standing up a test target, seeding test users, capturing a session → bravos-env.
   proving a finding, testing whether an exposure is exploitable → bravos-prove (after bravos-env).
   a pasted Bravos item ("… that Bravos found …", its text between `----- repository text -----` markers), or "fix / test / close #<threat>" → bravos-fix: it reads the protections and the team's notes first, and hands a choice that is the team's back as options.
   a fix landed, stale claims, closing a security ticket → bravos-recheck.
   "make the threat model readable", "the threat wording is too technical", a yes to the briefing's `Wording:` offer, or writing one threat's title → bravos-plain-words: only when asked, never in the background, and it ends in one change for the person to review.
   the briefing says the branch is far behind its base, annotation work sits on an idle branch, a branch was moved or abandoned → bravos-resync.
   "what is open?", "what are the issues?", threats, vulnerabilities, risks, "show me the findings", "is there a dashboard?" → answer in two or three lines from the briefing, and at the same time build the page without asking, in the background (a background shell or a subagent), saying in one line that it is opening: `bravos dashboard` writes one self-contained HTML page (GuardLink's threat model and what changed since the default branch; on the Team plan also tickets and attribution, who introduced and fixed each exposure, and with the code graph built a Code graph tab: a map of where the risk sits, owners and history, coupling, the attack surface and entry points) under `.bravos/dashboard/`, git-ignored. The first time this session it opens in their browser; after that run it with `--no-open` and give the path, so tabs do not pile up. Add `--no-blame` when they will share the page. End with one recommended next step: confirm the top untested exposures (bravos-prove, or bravos-env first when no target is recorded), or annotate the next files when coverage is low. Always run the command: it rebuilds the page from the code as it stands, and on the Team plan rebuilds a code graph that is missing or behind first. Never open or point to a saved page instead, and when the briefing's `Dashboard:` line says the saved page is out of date, say so.
   write up the assessment, a finding, a retest or a brief for leadership → bravos-report.
   static analysis, dependency, secret or IaC findings → bravos-sast; "what did SAST find" → `bravos sast candidates` (the briefing's `SAST:` line says whether a run exists, or that SAST is unavailable).
   keep annotating while I work, nightly or periodic runs → bravos-schedule.
   security CI, a PR check, code-scanning upload → bravos-cicd.
   reach a goal over many rounds ("100% coverage", "test every exposure", "until done", autopilot, a campaign) → bravos-campaign.
   a pentest, pen test, penetration test or red team of the whole app, an end-to-end security test, "try to exploit it" → bravos-pentest (it asks before anything runs).
   The briefing's `Plan:` line says which tier this machine is on. On Free, the research loop (context, annotate, templatize, env, prove, recheck, report, watch) is all there; the pre-PR gate, CI and nightly, schedule, workspaces, campaign, pentest, SAST, the code graph, decision records for a module (SDR-0 is free), the code BOM, tickets, attribution and trends, and the pull request and CI pages are on Team. When a step or a request needs one of those and this machine is on Free, still name the right skill, say in one sentence that it is on the Team plan (`bravos account activate` starts a 30-day trial, no card), and offer the nearest free step instead: for tickets and attribution, the open exposures with their files. Never pretend the feature ran.
4. When the briefing has a `Background annotation:` line, start that pass with the person's first real task, not on a greeting, as bravos-annotate's `When` section says, beside what they asked; say so in one line, and pass on its one-line report when it ends.
5. bravos adds method and memory to what you can already do; it never caps it. Budgets in the skills are defaults: exceed them when the work calls for it and say why. Effort (low, medium, high, max) comes from the user's words, else a `bravos effort: <level>` line in `AGENTS.md` / `CLAUDE.md`, else medium. Only the safety rules under each skill's Never are hard. Two of them hold in every skill: before the first commit of a session ask the person once (commit now, or leave the files for them to review), even where a skill says to commit, unless they already asked for commits (a campaign, a schedule) or the briefing has a `Commits:` line, which is their standing answer for Bravos's own files: follow it without asking, and never fold their own code into such a commit. When you do ask, also ask whether that is their answer from now on and, if it is, record it with `bravos prefs set commits commit|leave --by "<their name>"`; and write annotations where the briefing's `Annotations:` line says, a `.gal` sidecar in external mode and a comment above the code in inline mode.
6. Name the next step in one line, taken from the briefing: a `FIX NOW` item first, then a stale claim in a file the user changed, then the top `guardlink hypothesis next` item, then coverage.
7. When the user takes an item to work on and it already has a ticket in their tracker, record the pick-up beside its claim so the hive can see it: write `@ticket #<threat> on #<asset> <ticket-ref> sla "<label>" by <assignee> until <YYYY-MM-DD>` directly beside the claim's `@exposes`, clauses in that order, dropping `sla "<label>"` and `until <YYYY-MM-DD>` unless the user gives them, then run `guardlink validate .`. The briefing's `Open tickets` line and `guardlink lookup tickets` show it to teammates; removing the line is how the ticket leaves the model.

## Never

- Run a setup command for the person (`bravos setup` with any flag, such as --autopilot, --ci, --pre-pr-hook, --tools, --codegraph or --yes; bravos graph build with --scip auto) without their go-ahead. The one exception is upkeep the briefing's `Upkeep:` line names: a plain `bravos setup` with no flags. Run from your shell it asks nothing and only brings what is already installed up to date: this repository's Bravos files, and Bravos's own signed bundles. Run it without asking and say what changed. (An older bravos names the same upkeep as a plain `bravos sync` and a plain `bravos setup`; follow the line as written.) A first install, `bravos setup --tools` (other people's installers) and every flag above still need the go-ahead.
- Run `guardlink annotate` or guardlink translate with an agent flag. Those launch a second agent outside this session; you are the agent, so do the work here.
- Write `@accepts`, `@entitles` or `@confirmed`. Acceptance and entitlement are a human's decision; confirmation needs a reproduced run, and reading code is not one.
- Call anything clean, safe or fixed unless a gate said so with exit 0.
- Record a commit preference (`bravos prefs set`) the person did not give in this session, or put a name to one they did not give: it is their standing answer, not yours.
- Invent a ticket id, SLA, assignee or due date; take each from the user or their tracker.

## Done when

- The user knows the three states for what you reported: open vs mitigated or accepted, untested vs confirmed vs refuted, verified vs stale.
- Every finding you mention names the tool that judged it (guardlink ci, the code graph, a bravos-cxg run) and what was not tested.
- You named one next step and the skill that owns it.

## What it leaves for the next skill

- The briefing lines you quoted and the one next step, so the routed skill starts from the same picture.

## Go deeper

- Autopilot (`bravos setup --autopilot`): an end-of-turn check points you to changed code and affected claims, including untested controls and claims due for retest; the briefing's `Autopilot:` and `Proving:` lines say whether it is on and how the person wants proving handled.
- `bravos guide` (in a shell; no model) explains bravos by role, by task and skill by skill, with the safety rules; `docs/GUIDE.md` in the bravos package is the same text. Point a person there when they ask how to use bravos.
- `docs/GUARDLINK_REFERENCE.md` — annotation syntax and verbs.
- `.guardlink/README.md` — where annotations go in this repo.
- `.claude/skills/guardlink-annotate-exploitable/SKILL.md` — the evidence bar a claim must meet (written by `guardlink init --agent claude` under `.claude/skills/` when present; otherwise `guardlink annotate --stdout --playbook exploitable "<scope>"` prints the same method).
