# Threat model template

A complete threat model of the application, written from the evidence bundle and the threat model GuardLink parsed, in the framework that fits the application best. Keep the eight `##` headings as written (the numbers are optional); `bravos report check` reads them in this order. A threat that cites a test result uses the same `**Status:**` labels a finding does; one with no test is `suspected, awaiting validation` or `established by code or configuration review`.

## Pick the framework first

Read SDR-0 (the bundle's `intent.text`), the assets and the flows, then choose one framework and say why in Scope and method. Use it for the whole of Threats; do not mix two.

- **STRIDE**, per element of the data flow diagram: the default for a web app, an API or a service. Spoofing, tampering, repudiation, information disclosure, denial of service, elevation of privilege.
- **LINDDUN**, alongside STRIDE's elevation and tampering rows: when the application's main assets are personal data (accounts, health, payments, location). Linking, identifying, non-repudiation, detecting, data disclosure, unawareness, non-compliance.
- **OWASP Top 10 for LLM applications and agentic AI**: when the bundle or the model's agent reach shows an LLM agent with tools, an MCP server, or a coding agent with write access. Prompt injection, insecure output handling, excessive agency, tool misuse, memory and context poisoning, supply chain.
- **PASTA**, stages 1 to 3 only: when the reader is the business and the decisions are about which risks to fund. Business objectives, technical scope, application decomposition, then the threats in the chosen terms.

For an application that is several of these (an API with an embedded agent), use STRIDE for the elements and add an agentic subsection under Threats for the agent's tools. Map every threat to its CWE where the model names one.

```markdown
# <Application> threat model — <month year>

## 1. Overview

<Three to five sentences: what the application does, who uses it, the most important assets, the single most serious open threat, and how much of it was tested rather than read. Name the framework.>

## 2. Scope and method

<The repository, branch and commit; the framework and why it fits; what the model was built from (GuardLink annotations, the code graph, SAST, bravos-cxg runs, SDR-0); coverage with denominators (annotated files out of source files, threats with a test out of declared); what was out of scope and the bundle's gaps.>

## 3. System model

<The system as a data flow: a fenced mermaid flowchart or a short list of components, data stores, external services and the flows between them, each flow naming its protocol. Mark where a flow crosses a trust boundary. Only flows the model or the code graph records; say where the picture is incomplete.>

## 4. Assets and trust boundaries

<A table of assets: name, what it holds (classify personal, secret, financial, internal), its owner if `@owns` names one, and its open exposures. Then each trust boundary: its two sides, which side is less trusted, and what crosses it.>

## 5. Threats

<The framework's categories as `###` subsections, in its own order. Under each: every threat that falls in it as a row or a short paragraph with its id (EXP-n), the asset, the attacker's starting position (from SDR-0), the severity with its reason in this application's context, its CWE, its status label and the file:line the claim sits on. Say "none recorded" for an empty category rather than dropping it: an empty category is a finding about the model's coverage.>

<When the bundle has agent reach or the model declares agents: a "### Agents and tools" part, one row per agent capability that is not approved or changes something with no gate.>

## 6. Controls

<Every control the model records (CTL-n): what it is, where it is implemented, which threats it mitigates, and whether a test exercised it (control held at runtime) or it was only read. Accepted risks (ACC-n) here too, with who accepted them and until when; only a person writes an acceptance.>

## 7. Open risks

<The threats nothing mitigates, most serious first: what an attacker gets, what they need, how likely it is in this deployment, and the recommended control with how to check it once built. Keep severity and remediation priority apart.>

## 8. What this rests on

<The evidence ids the report cites, the runs it read, what was never exercised at runtime, and how to rebuild the model (guardlink parse, bravos report data --kind threat-model).>
```
