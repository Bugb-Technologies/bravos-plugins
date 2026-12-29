---
name: bravos-cicd
description: "Audit and write the repo's security CI: the bravos PR gate (validate, lint since the merge base, undisclosed new exposure, confirmed exploits on changed paths, SARIF to code scanning), the nightly annotation workflow, and optional licensed SAST, fixing broken guardlink calls and script-injection risks in existing workflows. Use when asked to add or review security CI, a PR gate, code-scanning upload or a nightly job, or when a workflow calls guardlink with flags it does not have."
---
<!-- bravos:generated -->

> Paths that start with `SKILL_DIR/` are files in this skill's own folder, the folder that holds this SKILL.md.
# Bravos CI/CD: the gate and the nightly job as workflows

## When

- The user asks to add, fix or review security CI, a PR check or code-scanning upload.
- bravos-schedule chose the nightly workflow.
- An existing workflow calls guardlink or bravos-cxg, or interpolates pull-request text into a shell step.

## Do

**Plan check first.** CI and nightly workflows are on the Team plan. Run `bravos licence --json` once per session (the briefing's `Plan:` line says the same); if `licensed` is false, tell the person in two sentences what this skill would do here and that it needs a Team licence — `bravos account activate` starts a 30-day trial with no card, or https://account.bugb.io/pricing — then stop, and do nothing else from this skill. A licence in grace still counts.

1. Audit `.github/workflows/*.yml`. For each guardlink or bravos-cxg call, check every flag against that command's `--help`; a `guardlink diff` call with `--from`/`--to` flags is the known broken pattern, since diff takes one positional ref. Flag any `github.event.pull_request`, issue or comment field, or `github.head_ref`, expanded straight into a `run:` line: that text is attacker-controlled and runs as shell.
2. Write bravos's workflows with `bravos setup --ci`: `bravos-pr-gate.yml` plus the nightly variants. Delete the nightly variant for the harness the team does not use. A workflow someone edited by hand is kept and reported; never overwrite it.
3. Check the PR gate job does what bravos-ship does: `guardlink validate .`, `guardlink lint . --since <base>` against the merge base, `guardlink diff <base> --fail-on-new --markdown` (passing when the PR body discloses new exposure in a Security gate section), a block on confirmed claims in changed files, and `guardlink sarif . --profile github -o guardlink.sarif` uploaded to code scanning.
4. Fix what the audit found in workflows bravos did not write: replace a broken guardlink call with the form above, and pass event text through `env:` and quote it in the shell. Show each change to the user before committing it.
5. SAST in CI comes with the PR workflow: its `scan` job installs the Bravos version the base branch records (`.bravos/skills.lock`), fetches the analyzer with the repo secret `BRAVOS_LICENCE`, runs `bravos sast run` with `.bravos/` and the scanners' settings taken from the base branch, and judges exactly that run with `bravos sast gate --base <merge base> --run <its name> --github`, the pre-PR gate's rule with one difference: by default a critical or high code finding the PR introduces that is untested is a warning naming its file and line and its reach (can be reached, out of reach, or not known), to annotate and test on a laptop, not a block (`ci.pullRequest.codeFindings`: `warn`; `block`, or `bravos setup --code-findings block`, makes it block). A code finding a test confirmed, a key, workflow script injection, an agent setting and a package fail it: a package the PR adds that is malicious, whose flawed part the code calls, or that the code imports where Bravos could not tell whether it uses the flawed part and a fixed version exists (`ci.undecidedPackages`: `block`, the default; `warn`, or `bravos setup --undecided-packages warn`, makes that last kind a warning on every event and on the laptop's pre-PR check, which reads the key from the base commit, never the branch); findings already there are reported, never failing it. It uploads SARIF under the `bravos-sast` category. Without the secret (a fork's or Dependabot's PR, or none set up), or with a licence that ended or was revoked, it passes and says nothing was scanned. Never add a hand-written `bravos-cli analyze` step; in a workflow Bravos did not write, copy the scan job, which runs nothing from the pull request while it holds the licence.
6. What runs where is the team's settings, `ci` in `.bravos/config.json`, read from the default branch: each of the threat model, the code scan and the test kits is off, report or block on a pull request (`bravos-pr-gate.yml`, `bravos-pr-app.yml`), and off, report or fail after a merge and on the schedule (`bravos-main.yml`, the nightlies), with the scan's blocking rule, what a scan that cannot finish does and the app (`ci.app`). The pentest runs only on the schedule (`bravos-pentest-claude.yml`): its agent's kits go to a pull request for review before anything runs them, so never add a pentest to a pull-request or after-merge workflow. Change them with `bravos setup --ci` (it asks in a terminal) or its flags (`--ci-preset`, `--on-pr`, `--on-main`, `--on-schedule`, `--block-at`, …), never by editing a workflow. Tell the person that checks after a merge cannot stop it, and that the scheduled pentest uses their own model account. A change to the settings is a pull request like any other, and applies once merged.
   The workflows also save results for the Bravos server as Actions artifacts (`bravos-results-v1-code-scan`, `bravos-results-v1-pentests`, kept 3 days, named fields only): on a private repository by default, on a public one only with `ci.resultsArtifact` set to `on`. Do not add steps that upload other run output.
7. Validate the workflows: run `actionlint` on them if it is installed; otherwise parse each as YAML. Fix every error.
8. Name the secrets and settings the user must add (`CLAUDE_CODE_OAUTH_TOKEN` for the Claude nightly, which runs on the user's Claude plan and comes from `claude setup-token`, or `OPENAI_API_KEY` for the Codex one, or for the Copilot nightly `COPILOT_ASSIGN_TOKEN` plus `BRAVOS_LICENCE` as an Agents secret; `BRAVOS_AUTH_STATE` or `BRAVOS_AUTH_STATES` for test kits that sign in; `BRAVOS_LICENCE` for the scan job and the nightlies, which must be a CI licence from account.bugb.io (Licence, CI licences), not the licence of someone's own machine, and which renews itself in each job while the plan or trial runs, so it needs no replacing; permission for Actions to create pull requests) without writing any value.
9. Ship the workflow changes as a pull request through bravos-ship.

## Never

- Write a secret, token, licence or session into a workflow or any committed file.
- Interpolate pull-request, issue or comment text, or a branch name, directly into a `run:` line.
- Use `guardlink validate . --strict` as a PR gate on a repo with recorded legacy exposures; it fails on every one of them, not on what the PR adds.
- Add live testing to a workflow by hand, or aim it at an address a pull request supplies. Live testing runs only from the workflows Bravos writes, when the team's settings turn it on, against the app the default branch's settings name, under a scheduled proving choice and the scope file's human-written attestation. On a pull request the app runs only in the isolated container those workflows start, with no secret. Check that disabling the policy stops replay before any target contact.
- Delete or rewrite a workflow bravos did not write without the user's go-ahead.
- Write `@accepts`, `@entitles` or `@confirmed`.

## Done when

- Every guardlink and bravos-cxg call in the repo's workflows uses only flags that command has, and no workflow writes event text into a shell line.
- `actionlint` (or a YAML parse) reports no error on any workflow you wrote or changed.
- The user has the list of secrets and settings to add, and the change is in a pull request.

## What it leaves for the next skill

- The workflow files, the audit findings in workflows bravos did not write, and the secrets still to add, for bravos-ship.

## Go deeper

- `SKILL_DIR/../bravos-ship/SKILL.md` — the gate these workflows run.
- `SKILL_DIR/../bravos-schedule/SKILL.md` — choosing between a loop, a nightly job and a cloud task.
