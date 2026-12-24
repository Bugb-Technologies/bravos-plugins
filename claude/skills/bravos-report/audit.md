# Security audit template

For someone who checks claims against evidence: precision over narrative. Every control, exposure and acceptance the model records, mapped to its evidence and its owner, then the gaps. Keep the eight `##` headings as written (the numbers are optional); `bravos report check` reads them in this order. A row that says a control held or an exposure reproduced cites the evidence id that shows it, with the bundle's computed label.

```markdown
# <Application> security audit — <month year>

## 1. Audit summary

<One paragraph: the overall result, the counts (exposures open, mitigated, accepted, reproduced; controls; decision records), coverage with its denominator, and the three gaps that matter most.>

## 2. Scope and criteria

<The repository, branch and commit; the sources read (GuardLink annotations, the hypothesis ledger, bravos-cxg runs, SAST, decision records, SDR-0); the criteria (each exposure mapped to CWE and OWASP where the model names one; a control counts only where an annotation says it mitigates a named threat; evidence counts only where a run or a ledger record holds it); what was out of scope.>

## 3. Control register

<A table, one row per control (CTL-n): the control, where it is implemented (file:line), the threats and assets it covers, and its evidence: declared only, established by code or configuration review, or control held at runtime with the run id.>

## 4. Exposure register

<A table, one row per exposure (EXP-n): severity, threat, asset, state (open, mitigated, accepted, reproduced), its status label, CWE and OWASP, the owning team where `@owns` names one, and file:line. Sort by severity. Group repeated root causes and say so.>

## 5. Accepted risks

<Every acceptance (ACC-n): what is accepted, by whom, why, until when, and whether the reason still holds given the evidence. An expired acceptance is listed as open.>

## 6. Decision records

<Every security decision record: its module, state, approver, and each rule with whether the code keeps it (cite the conflict when it does not). Modules that make security decisions with no record are listed here too. When the bundle has by-design items, a "### By design" part listing each with its record item.>

## 7. Evidence

<The runs and records the audit relied on: each run id with its date, target and outcome counts; SAST with its run id and what was reachable; what was never exercised at runtime and why (not-run causes).>

## 8. Gaps and actions

<Numbered actions, most important first: each names the gap, the owner where known, the fix, and how an auditor would check it is closed. Include gaps in the model itself: assets with no owner, exposures with no CWE, threats with no test, modules with no record.>
```
