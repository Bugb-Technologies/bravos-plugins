---
name: bravos-schedule
description: "Set up recurring security upkeep with each harness's own mechanism: an in-session /loop driven by a committed .claude/loop.md while the user works, the nightly GitHub Actions workflow for work while the laptop is closed, a Claude Code cloud scheduled task the user creates, or a whole-application pentest on a schedule, on GitHub or on this machine. The nightly can also replay retest kits against a target the repository's scope file authorizes, under a scheduled proving choice; loops never test. Use when asked to keep annotating while I work, run something nightly or on a schedule, schedule a pentest, or check the threat model periodically."
---
<!-- bravos:generated -->

> Paths that start with `SKILL_DIR/` are files in this skill's own folder, the folder that holds this SKILL.md.
# Bravos schedule: recurring upkeep, on the harness's own clock

## When

- The user asks to keep annotating or checking while they work.
- The user asks for nightly, overnight, weekly or periodic security work.
- The team wants the worklist to shrink without spending interactive sessions on it.

## Do

**Plan check first.** Scheduled upkeep is on the Team plan. Run `bravos licence --json` once per session (the briefing's `Plan:` line says the same); if `licensed` is false, tell the person in two sentences what this skill would do here and that it needs a Team licence — `bravos account activate` starts a 30-day trial with no card, or https://account.bugb.io/pricing — then stop, and do nothing else from this skill. A licence in grace still counts.

1. If the user wants a goal reached in rounds with rests ("100% coverage", "every exposure", subagents per round), that is bravos-campaign; hand it over. Otherwise map the intent to one mechanism and say which: while this session is open → an in-session loop; while the laptop is closed, any harness → the nightly GitHub Actions workflow; while the laptop is closed, Claude Code with a cloud account → a cloud scheduled task the user creates.
2. In-session loop (Claude Code only): copy `SKILL_DIR/loop.md` to `.claude/loop.md`, adjust the steps to the user's request, and commit it. Tell the user to start it with a bare `/loop`, which reads that file; it runs only while the session is open, stops when it exits, and expires after seven days. Codex has no equivalent; offer the nightly workflow instead.
3. Nightly workflow: run `bravos setup --ci`: it writes the nightly for the agents set up in the repository (`bravos-nightly-claude.yml` for Claude Code, `bravos-nightly-codex.yml` for Codex), and `--workflows nightly-claude` or `--workflows nightly-codex` picks one. A nightly the team deleted stays deleted when setup runs again. A team on GitHub Copilot uses `bravos setup --workflows nightly-copilot` instead: it opens an issue each night and assigns it to Copilot's cloud agent, which needs the secret `COPILOT_ASSIGN_TOKEN` (a Copilot user's personal access token) and `BRAVOS_LICENCE` as an Agents secret. Tell the user the secret it needs (`CLAUDE_CODE_OAUTH_TOKEN` for Claude Code, made once with `claude setup-token` so the run uses their Claude plan, or `OPENAI_API_KEY` for Codex) and to allow GitHub Actions to create pull requests in the repo settings.
4. Cloud scheduled task: a skill cannot create one. Give the user the prompt to paste into `/schedule`: follow bravos-annotate in slice mode on the next unannotated files, run its lint gate, and open one pull request whose body carries bravos-ship's Security gate section. Tell them the task clones the default branch and runs at most hourly.
5. A whole-application pentest on a schedule (bravos-pentest's "Schedule it instead"): record their consent first as in step 8, then `bravos setup --workflows pentest-claude` (add `--pentest-schedule monthly` for once a month). Each run it replays the reviewed kits, then Claude Code runs bravos-pentest in scheduled mode with no target (annotates, writes and binds kits, records chains from what the replay confirmed, writes the assessment) and opens one pull request; the kits it wrote run in the next scheduled run after that pull request is merged. It needs `BRAVOS_LICENCE` and `CLAUDE_CODE_OAUTH_TOKEN`, and the variable `BRAVOS_PENTEST_MINUTES` sets its budget (default 240).
6. A whole-application pentest on a schedule on this machine (bravos-pentest's "Schedule it instead", "on my machine"): follow `SKILL_DIR/local-pentest.md`. Ask the person for the windows in their own local time (such as Thursday and Friday 12:00 to 17:00), say that the machine must be on and awake then and that each run spends their own agent plan or credits, and record their answer with `bravos pentest schedule set`. Then use the harness's own scheduler where it has one (Claude Desktop, the Codex app, Hermes, OpenCode), and otherwise write the runner with `bravos pentest schedule job` and show the operating system entry it prints. Install that entry only after they say yes. It can sit beside the GitHub schedule: each run checks its own window and skips while another run is open on this machine.
7. State the spend before the user starts any of them: files per run (the default slice is five) times runs per day, and that each run spends model tokens.
8. For the Claude Code and Codex nightlies and the scheduled pentest on GitHub, record scheduled proving in `.guardlink/proving.md` (`choice: schedule`, the person's words and name) and review the scope and exact target with them. The nightly runs on the repository GitHub checks out, so it sees the files that are pushed there; when and what to push is the person's choice. Only bound JavaScript kits are eligible. Configure BRAVOS_SCAN_TARGET and BRAVOS_APP_START for the disposable local build and the identities each kit requires. Keep session state in CI secrets. A disabled or ask-only policy skips the scan. Report missing prerequisites, partial executions and unrecorded results separately. Copilot schedules annotation only.

## Never

- Create, enable or change a schedule the user did not ask for, or at a faster cadence than they agreed.
- Schedule a live test from a loop, or add a nightly scan the user did not ask for. The nightly scan never generates probes, never uses `--destructive-ok`, and never runs without the scope's human-written attestation.
- Install a scheduler entry, create a harness's scheduled task, or record a local schedule the person did not agree to in their own words, or record windows wider than they said.
- Write an API key, token or session into a file or a workflow; secrets live in the repo's secret store.
- Let a loop push, open a pull request, or write `@accepts`, `@entitles` or `@confirmed`.

## Done when

- The user knows which mechanism was set up, how to start or stop it, what it spends, and when it expires.
- `.claude/loop.md` or the workflow file is committed, and any secret it needs is named but not written.
- You said whether the nightly scan is on, what authorizes it, and that loops never test.
- For a local scheduled pentest: `bravos pentest schedule` shows the windows, the person installed or created the scheduler entry (or chose not to), and they know how to remove both.

## What it leaves for the next skill

- The loop file or workflow path, and the secrets and settings the user still has to add, for bravos-cicd.

## Go deeper

- `SKILL_DIR/loop.md` — the default iteration for a bare `/loop`.
- `SKILL_DIR/local-pentest.md` — scheduling the pentest on this machine, per harness.
- `SKILL_DIR/../bravos-cicd/SKILL.md` — the workflows themselves.
