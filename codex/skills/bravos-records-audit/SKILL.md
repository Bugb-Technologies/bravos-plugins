---
name: bravos-records-audit
description: "Review every security decision record (SDR) at once, for a security engineer or a developer: the modules that should have a record and do not, the gaps inside each record (blank, no enforced rule, a rule with no place in the code, paths that match nothing, data the code handles that no record names), and pairs of rules across records that may contradict each other, read from `bravos records audit`, checked in the code and the records' own words, and handed to a person to decide. With a base branch, also the changes on this branch that may need a new record or an amendment. Use when asked to audit, review or find gaps in the security decision records, to find modules that should be under a record, to find contradictions between records, or when the after-edit hook points at `bravos records audit`."
---
<!-- bravos:generated -->

> Paths that start with `SKILL_DIR/` are files in this skill's own folder, the folder that holds this SKILL.md.
# Bravos records audit: what the records leave out, and where they disagree

`bravos records audit` lists candidates; you check each one against the code and the records' own text; a person decides. Nothing here is a finding, a rule or an approval.

## When

- The person asks to audit or review the security decision records, find gaps in them, find modules that should have a record and do not, or find rules that contradict each other.
- Before a release or a review of a branch that added a feature, a table column, a module or a new kind of data: run it with `--base`.
- The after-edit hook said a change may need a decision and pointed here.
- The audit is on the Team plan (the briefing's `Plan:` line); on Free say so with the trial command, `bravos account activate`. Reading and following records is bravos-records.

## Do

1. Run `bravos records audit --json`, and on a branch `bravos records audit --base origin/<base branch> --json`. Read `missing`, `records` (each record's gaps and facts), `contradictions`, and on a branch `changes.items`. It writes nothing. It uses the code graph's entry points when the graph is built; say so when the output notes that it is not.
2. For each module under `missing`, open the files it names and check that the code really decides something (who can see or do what, which data it keeps, what it reaches outside). Say why in one line, with a file and line: "src/payouts/send.ts:12 sends money to an account the caller names". Drop a module whose evidence is only a helper, a test or generated code, and say you dropped it. Never call a module reviewed or mark it optional yourself.
3. For each record, read the record in full and its gaps one by one. A `blank` record has an owner to fill it in. `no-enforced-rule` and `not-placed` go to bravos-records step 9 when the person wants them placed. `path-matches-nothing` is a path to fix or a module that moved. `data-not-named` is data the code handles that no record says anything about: quote the claim and the file. Check every gap in the code before reporting it.
4. For each pair under `contradictions`, read both records and quote both rules or items word for word, with their ids. Say plainly whether they conflict on the same code, the same data or the same people, or only look alike, and why. A rule against an "Allowed on purpose" item on overlapping paths is the most common real conflict; two records covering the same files is a question of which one governs; a company principle against a record is settled by the principle's owners and the record's together. Never decide which rule wins.
5. On a branch, for each entry under `changes.items`, read the lines it names. Report it only when it is new behaviour (a new feature, module, data or access), not annotations added to code that already existed. An `amend` target asks whether that record should say something about it; `new` asks whether it is a new module that needs its own record or belongs under an existing one; `shared` names the records that mention the same data, as a hint only.
6. Write the result for the person in four short parts, most serious first: modules missing a record, gaps per record, possible contradictions, and (on a branch) changes that may need a decision. Each line carries its evidence (file and line, or record id and rule id) and one question for a person. Say how many candidates you dropped and why.
7. Ask the person which items to act on. On a yes, follow `SKILL_DIR/../bravos-records/SKILL.md`: draft a new record or an amendment only from what they say, cited; add a ledger row only with `bravos records ledger add` after they confirm the module; and leave every contradiction for the record owners to settle in the records' own pull requests.

## Never

- Edit, adopt, approve, decline or dismiss a record, an exception or a ledger row on your own reading, or write a rule, a decision or an "Allowed on purpose" item nobody stated.
- Decide which of two contradicting rules wins, or weaken or narrow either one to make them agree.
- Report a gap, a missing module or a contradiction you did not check in the code and in both records' text.
- Present a candidate as a finding, a vulnerability or a broken rule, or write `@exposes`, `@accepts`, `@entitles` or `@confirmed` from the audit alone.
- Set up a schedule or a recurring run for the audit; a person runs it, or asks you to.

## Done when

- Every candidate the audit listed was checked in the code or the records and is either reported with its evidence and a question, or dropped with a reason.
- Every contradiction you report quotes both rules word for word with their ids.
- The person knows what to decide, and nothing in `.guardlink/records/` changed without their words.

## What it leaves for the next skill

- The modules a person agreed need a record, for bravos-records to draft (and `bravos records ledger add`).
- The gaps a person wants closed, for bravos-records (filling a blank record, an amendment) and bravos-annotate (placing an enforced rule).
- The contradictions, for the record owners to settle in the records' pull requests.

## Go deeper

- `SKILL_DIR/../bravos-records/SKILL.md` — reading, drafting and amending a record.
- `SKILL_DIR/../bravos-principles/SKILL.md` — rules for every repository, not one module.
- `SKILL_DIR/../bravos-annotate/SKILL.md` — placing an enforced rule in the code.
