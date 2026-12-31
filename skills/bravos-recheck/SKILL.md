---
name: bravos-recheck
description: "Keep findings from going stale after code changes: list the claims a change made stale, re-read and re-verify them, replay the retest kits of confirmed threats against an authorized target, check the fix added no new exposure, and re-read what to test next. Use after a security fix lands, when the briefing lists stale claims, when asked whether a fix held, and before closing a security ticket."
---
<!-- bravos:generated -->

> Paths that start with `SKILL_DIR/` are files in this skill's own folder, the folder that holds this SKILL.md.
# Bravos recheck: a fix is not done until the claim is current

## When

- A fix for a confirmed or open exposure has been written, by hand or after bravos-fix changed code.
- The briefing's `Went stale in files you changed since <base>` line is not empty.
- The user asks whether a fix held, or wants to close a security ticket.

## Do

1. Find the base: `git symbolic-ref -q --short refs/remotes/origin/HEAD` prints `origin/<base>` (if empty, use `main`), then `git merge-base HEAD origin/<base>`. Read the effort: the user's words ("at high"), else a `bravos effort: <level>` line in `AGENTS.md` / `CLAUDE.md`, else medium. It sets a starting budget, not a limit; go beyond it when the work needs it and say why in one line. Starting budget — low: stale claims in the change only; medium: also confirmed threats on changed files; high: every confirmed threat; max: everything, then send annotation gaps to bravos-annotate.
2. List what went stale: for each file in `git diff --name-only <base>...HEAD` that holds claims, ask `bravos graph security-review <file> --json` (bravos-codegraph step 1): its `stale` items are the claims whose test no longer describes the code, its `confirmed` items are the threats to replay, `testing_now` is a replay already running (wait for it), and `rules` are the record rules the file must keep. With many changed files, `guardlink ci -f json` and its `stale[]` entries in those files give the same list in one call. Then widen it past the changed files. With the code graph (its MCP tools, or `bravos graph <question> --json` — same answers; see bravos-codegraph) (briefing `Code graph:` says `current`; rebuild with `no-exec` when `diverged`): `codegraph_impact` on each changed symbol, and `codegraph_callers` where a control moved, give the code whose path runs through the change; add the claims in those files to the list. A fix that removes the only route to a sink (`codegraph_entry_reach` now says unreachable) is a reason to replay its kit and refute it with a run, never a refutation by itself. Read `verdict` and `confidence` first. Without the graph, say "code graph unavailable; rechecking the changed files only". When SAST is available and a run exists, rerun it on the changed files (bravos-sast, `--scope <file>` for each) and compare with `bravos-cli diff <new>.json <old>.json`: a finding that is gone is a reason to replay its kit and refute it with a run, never a refutation by itself. With SAST unavailable, say so and skip it.
3. For each stale claim, re-read the code beneath it and decide whether the claim still says what the code does. If it does not, fix the annotation in this session with bravos-annotate's rules (write an `@audit` beside a claim you did not write rather than editing it).
4. Re-lock only the claims you re-read and still hold: preview with `guardlink verify <file:line> --dry-run`, then run `guardlink verify <file:line>`. Never re-lock a claim you did not read.
5. Use `guardlink hypothesis list --json` to select the affected exposure keys, including retest and previously tested claims whose result expired. Resolve a sidecar declaration against the logical application source in the model. Include affected callers and shared controls even when the route itself did not move. Take design rules first: `bravos rules --json` lists each rule the team's design states with its status and the files it is enforced in; a rule that is `broken` or `retest-due`, or one with a file this change touched (a role table or policy file counts, not only the check), is retested before anything else, because its "held" result no longer describes the code.
6. Follow bravos-prove with the previously bound kit and original positive control. Check the effective proving choice (the briefing's `Proving:` line; `.guardlink/proving.md` as it is on disk, auto by default) and, for a target off this machine, `.guardlink/scope.yaml`; nothing needs committing first. Rebuild or restart the authorized target from the changed code before replay. If no matching kit exists, use bravos-templatize. Replaying with the same test bytes gives a comparable result.
7. Confirm the ledger records this run on the intended claim. A previously reproduced exploit that no longer triggers is still pending until the engine supplies conclusive evidence that the control held: the replay records it as held (refuted) when the kit that confirmed it runs unchanged and the engine's own observation shows no break; a down app, a changed login or a probe that never reached the code stays inconclusive. Pass the sign-ins the kit names in `BRAVOS_SCAN_AUTH`, as the replay says when one is missing. Report partial, refused and unrecorded outcomes individually. Preserve the earlier reproduction in history. Recheck does not record a unit test as a Bravos test: a passing unit test is the team's regression guard, and only a run through bravos-prove goes in the ledger.
8. Check the fix added nothing: `guardlink diff <base> --fail-on-new --markdown`, then `guardlink lint . --since <base> --json`, applying each `fix` only to lines this session wrote.
9. Re-read the queue with `guardlink hypothesis next --json` and name the next item.

## Never

- Re-lock a stale claim with `guardlink verify --stale` or `--all` in bulk; each re-lock asserts a control still holds, so it needs the code read first.
- Remove or edit a `@confirmed` line. When the kit that wrote it runs again unchanged and the attack is refused, the replay replaces it with `@verified` itself; one a person or another kit wrote stays for the human to remove.
- Call a fix verified because the code changed, because a scan found nothing, or because a run was killed or refused.
- Replay against a host off this machine that `.guardlink/scope.yaml` does not list, or without the human's typed authorization when it is not loopback.
- Write `@accepts` or `@entitles`.

## Done when

- Every stale claim in the change was re-read and either re-locked, corrected, or reported.
- Every annotation the fix made untrue was corrected in the same change: a `@mitigates` for the control the fix added, a claim moved with the code it describes, and a replay's result line left as the replay wrote it. `guardlink validate .` exits 0 and `guardlink lint . --since <base>` reports 0 errors.
- Every confirmed threat on a changed path was replayed, or you said why it was not.
- `guardlink diff <base> --fail-on-new --markdown` exits 0, or each new exposure it lists is reported as open.
- You named the three states for each claim you touched and what was not tested.
- You rebuilt the dashboard from the code (`bravos dashboard`, run in the background): opened in their browser if it has not been opened this session, else with `--no-open` and its path given.
- When the person asked for this, you ended with one recommended next step, in plain words and as something you will do on their yes, never a command to type: a fix that held → prove the next three untested exposures (bravos-prove) or run the ship check (bravos-ship); one that did not hold → fix it, naming the file.

## What it leaves for the next skill

- The re-locked, corrected and still-confirmed claims, and the replay run directory, for bravos-ship, and for a bravos-report retest report that records the outcome beside the original finding.

## Go deeper

- `SKILL_DIR/../bravos-prove/SKILL.md` — how a run's report is read.
- `SKILL_DIR/../bravos-annotate/SKILL.md` — the rules for correcting a claim.
