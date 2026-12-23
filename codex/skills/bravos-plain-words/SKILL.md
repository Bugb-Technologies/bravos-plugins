---
name: bravos-plain-words
description: "Write the words people read about a threat in plain language: a GuardLink @threat's name becomes a title of about 8 words saying what could go wrong, and its description one plain sentence, then ' Technical: ' and the technical text kept word for word; an @exposes gets a title for its one place the same way, beside its class. Use when writing or renaming a @threat (bravos-annotate, bravos-records and the other skills send you here), when a record rule's threat still has the placeholder bravos records annotate printed, when someone says the threat wording is too technical, and when the person asks to make the threat model readable: then it rewrites every threat and titles every exposure in batches, keeps each id, severity and reference, proves it with bravos wording check, and ends in one change for a person to review. Free."
---
<!-- bravos:generated -->

> Paths that start with `SKILL_DIR/` are files in this skill's own folder, the folder that holds this SKILL.md.
# Bravos plain words: threats anyone can read

The Bravos dashboard shows a threat's name as the issue title and the part of its description before ` Technical: ` as the sentence under it. Managers and developers read them with nothing else beside them, so write for someone with no security training. Short sentences, everyday words, one word for one thing (ASD-STE100 Simplified Technical English). Write as the company that makes the product: "we", "our".

The contract (Bravos, GuardLink and the dashboard all read it; do not change its shape):

```
// @threat A customer could see the invoices of another customer (#invoice-idor) [high] cwe:CWE-639 -- "Anyone signed in could read every other customer's invoices by changing the number in the link. Technical: GET /invoices/:id loads the invoice by id in getInvoice() without checking the organisation"
// @threat Sales staff could open the margin report (#sdr-3-r1) [high] record:SDR-3 -- "SDR-3 R1: Someone in sales could see the profit we make on every deal. Technical: only admins open the margin report"
```

- **Name = the title.** What could go wrong, one event, about 8 words and 10 at most, sentence case. Letters and spaces only, with a hyphen between words where needed: GuardLink's name grammar refuses apostrophes, quotes, digits at the start of a word and other punctuation, so write "the invoices of another customer", not "another customer's invoices".
- **Description = one plain sentence** of 25 words or fewer, then ` Technical: ` (a space each side), then the technical text with every code reference kept (functions, routes, files, settings). A description may hold any character except a double quote.
- **A threat for a security rule** of a decision record opens `SDR-n Rk: ` before the plain sentence, and the rule's own words follow ` Technical: `. Bravos joins the threat to its rule by that opening: never change it.
- Keep the `(#id)`, the severity and every reference (`cwe:`, `record:`, `sast:`) exactly as they are. Everything else in the model points at them.
- `@mitigates`, `@audit` and the other claims keep describing the real code. A threat without the plain part stays valid everywhere; the dashboard then shows its technical name.

A threat is a class of problem, and one class can occur in many places. So each `@exposes` carries a title for its own place, the way a vulnerability report titles a finding. It opens the description, and nothing else on the line changes:

```
// @exposes #billing to #missing-auth [critical] cwe:CWE-306 -- "Opening the invoice page without signing in could expose every customer invoice. Technical: GET /invoices/:id reaches loadInvoice() in invoices.ts:22 with no session check"
```

- **The title** is one plain sentence, about 15 words and 25 at most: what someone could do in this place, and what it leads to when the code shows it. No attack names, acronyms, files or functions. The threat (`#missing-auth`), severity and `cwe:` stay on the line and name the class; the dashboard shows them beside the title.
- **Two places of one class get two titles.** Name the page, the action or the data that is particular to each. When you cannot tell them apart in plain words, say so in your report.
- An exposure without a title stays valid; the dashboard then shows its threat's title and its technical text.

The common words are in `SKILL_DIR/GLOSSARY.md`. Use its word wherever it has one.

## When

- You are writing or renaming a `@threat`, or writing an `@exposes`, for any skill: bravos-annotate, bravos-records, bravos-threat-hunt, bravos-fix and bravos-pentest send the wording here. Write it once, right, then go back.
- `bravos records check` or `bravos wording` says a threat still has the placeholder title (`Write the harm in plain words`) or sentence that `bravos records annotate` printed.
- The person asks to make the threat model readable, says the threat wording is too technical, or says yes to the briefing's `Wording:` offer. That is the whole-model rewrite, steps 6 to 11.
- Not for finding threats (bravos-threat-hunt), or for the technical text of claims on code (bravos-annotate).

## Do

1. Learn this product's own words before you write. Read SDR-0, the application's own record (`bravos records show SDR-0`), and the README: the names of its parts, roles, keys and what its customers buy come from there, not from the glossary. A component keeps its exact name from the code (`Billing.Invoices`); never rename it. When a word is unusual, explain it in passing in the sentence ("our job key, the password that starts our scheduled jobs"), and list each word you had to choose for your report.
2. Understand the harm. Read the technical text; when it does not show who is hurt, read the code it points at, and what the code shows counts as support. Done when you can say who acts, what goes wrong, and who is hurt. For a security rule's threat the harm is what breaking the rule would do ("Only admins open the margin report" → sales staff could see our profit on every deal).
3. Write the title. Name the harm, not the broken mechanism: "Staff status could live in the wrong place" says where a flag is kept; "A customer could edit the staff list" says what goes wrong. Write "could": whether it is open or fixed is shown elsewhere.

   | Technical text | Title | Plain sentence |
   | --- | --- | --- |
   | A public-schema table without RLS is one GRANT from being world-readable | Private data could become public | One wrong setting could let anyone read a customer database table. |
   | Concurrent assignments hand out more seats than were bought | A team could use more seats than bought | Two people assigning seats at the same moment could give out more than the customer paid for. |
   | A forged X-Forwarded-For moves the per-IP rate-limit bucket | Someone could get around our request limits | An attacker could flood the contact form by pretending to be many people. |
   | Rule: the audit log is never edited or deleted | The activity history could be edited or deleted | Someone could hide what they did, so we could no longer tell who changed what. |

4. Write the sentence: the consequence, in 25 words or fewer. It names its subject and makes sense on its own, so it never starts with "This" or "It". Say what "could" happen, not "if". Give the worst realistic harm and no more: if people could change data as well as see it, say both. When the sentence only repeats the title, say who notices and what they see. When the harm seems larger or smaller than the severity, keep the true harm, leave the severity alone, and report the mismatch. When neither the text nor the code shows who is hurt, say what changes and report the gap.
5. Add ` Technical: ` and the technical text: the old description word for word when the threat had one (after its `SDR-n Rk: ` opening, which stays first), else the technical facts with every code reference. Replace only the name and the description on the `@threat` line; the id, severity and references stay as they are. Run `guardlink validate .`. For one threat, you are done: go back to the skill that sent you.
6. The whole model, only when the person asked for it. Start on a clean tree (`git status --short` prints nothing; otherwise ask the person, and never stash) and note `git rev-parse HEAD` as `<base>`. Run `bravos wording status --json`: every row with `hasPlain` false, or with `problems`, is the work, each with its file and line; so is every row of `exposures.rows` with no `title`. Do the threats first, then the exposures, whose titles build on them. Tell the person how many, and that it ends in one change for them to review.
7. Work in batches: 20 threats per batch on a large model, 10 on a small or fast one, or when the descriptions are long. For each threat in the batch do steps 2 to 5, editing the `@threat` line in place and nothing else in the file. For an exposure, read the code at its place, then add its title and ` Technical: ` in front of the description it has, on the same line (in the `.gal` sidecar where the repository keeps its claims there). Leave a threat defined in a file a teammate has in an open pull request (the briefing's `In flight` line), and list it.
8. Read all the titles together after each batch. Name the specific thing each one protects, and give each thing the same name everywhere. When two threats still mean the same to a reader, do not invent a difference: leave them and report the overlap.
9. Test each batch on a blind reader. Give a fresh subagent only the titles and plain sentences, shuffled and numbered, with no ids, no technical text and no other context. Ask, for each: who could be hurt, how, which words a new person in sales would not know, and how sure it is. A large model can read the whole batch at once; give a small one 10 at a time. Compare each answer with the technical text yourself. Rewrite each one the reader got wrong, or was unsure about the harm of (unsure about how it happens is fine), then test only those again, with a new reader. After two retests, stop and list what is still unclear. Where the harness has no subagents, ask the person whether they want to be the reader for 10 items; otherwise say the blind read was not done.
10. Check with the command, not by eye: `bravos wording check --base <base>`. It compares GuardLink's model before and after, and fails when anything but a threat's name and description or an exposure's title changed, when an id, severity, reference, record opening or technical text moved, when the test results, replay kits or record links no longer join, or when the new wording breaks the contract. When it says a test result no longer lands on a claim after you titled a tested exposure, this GuardLink is too old to keep the two together: take the title off that exposure again and list it in your report. Fix each line marked ✗ and run it again until it prints `ok: only wording changed.` Then run `guardlink validate .`.
11. End in one change for a person to review. Ask before the first commit, as the briefing's `Commits:` line says; with their go-ahead, commit only the files whose wording you rewrote, in one commit: `threats: plain titles and sentences (<n>)`. Otherwise leave the files for them. Never push or open a pull request unless asked. Report: how many threats were rewritten and exposures titled, five before-and-after pairs, the overlaps, the words you chose that the glossary does not list, what the blind reader still found unclear, any severity that does not match the harm, and the last output of `bravos wording check`.

## Never

- Rewrite threats the person did not ask for, or in a background pass, a hook, a schedule or a campaign. The briefing's `Wording:` line is an offer to make once, not a task.
- Change a threat's `(#id)`, severity, references or `SDR-n Rk: ` opening, or drop, shorten or reword its technical text.
- Change an `@exposes` beyond the title in front of its description, or reword an `@mitigates`, `@audit` or any other claim.
- Rename a component, a role or a product word the code or SDR-0 uses.
- Claim a harm the technical text and the code do not support, or make a serious one sound mild.
- Put a double quote in a description, or an apostrophe or other punctuation in a title.
- Write `@accepts`, `@entitles` or `@confirmed`.
- Stash the person's work, or commit anything but the rewritten wording.

## Done when

- Every threat you wrote has a title of about 8 words, one plain sentence of 25 words or fewer, then ` Technical: ` and the technical text, and its id, severity and references unchanged.
- Every exposure you wrote or titled opens with a title for its own place, with its class, severity, references and technical text unchanged.
- `guardlink validate .` exits 0.
- For the whole model: `bravos wording check --base <base>` printed `ok: only wording changed.`, the blind reader saw every batch (or you said it could not), and the person has one change and your report.

## What it leaves for the next skill

- Plain titles and sentences the dashboard shows as they are (`bravos dashboard` rebuilds it), and the same ids, severities, references, test results and record links as before.

## Go deeper

- `SKILL_DIR/GLOSSARY.md`: the common words, the same as the dashboard's.
- `bravos wording --help`: the contract and what `bravos wording check` proves.
- `SKILL_DIR/../bravos-records/SKILL.md`: the threats that stand for security rules.
