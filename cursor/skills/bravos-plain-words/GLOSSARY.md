# Glossary

One word for one thing. The first column is what people read; the last is what it replaces. These are the common security words, the same ones the Bravos dashboard uses. A product's own words (the names of its parts, its roles, its keys, what its customers buy) come from SDR-0 and the README, not from here.

| Say | Meaning | In place of |
| --- | --- | --- |
| issue, security issue | Something that could let harm happen | exposure, weakness, finding, vulnerability |
| threat, what could go wrong | A harm that could happen | attack vector, abuse case |
| part of the product | In general talk only. A component keeps its exact name from the code (`Billing.Invoices`); say once what it does ("where customers download their invoices") | asset, component, surface |
| protection | What stops the harm | control, mitigation, safeguard |
| fixed, marked as fixed | The team says it is fixed | mitigated, remediated, resolved |
| security test case | A test that shows the fix holds. With none, say "No security test case" | verified, proven, validated, "not tested yet" |
| accepted risk | A person agreed to live with a weakness that is not fixed, until a date | acceptance, waiver |
| exception | The team's permission not to follow a security rule for now; it ends, or it can be closed | an acceptance on a fixed weakness |
| security rule | A rule the code must always follow. Always both words | SDR rule, binding rule, invariant |
| Security Decision Record (SDR) | The document that holds the security rules of one part of the product | decision record, ADR |
| possible rule break | The code may not follow a security rule; a person should look | discrepancy, conflict, candidate |
| last checked | The version of the code read last | snapshot, revision, observed |
| how requests reach this part | The way data or a request travels to it | data flow, flow |
| checked here | Where the product checks who is asking | trust boundary |
| customer | A company or person that uses the product | tenant, organisation, principal, caller |
| team, team member, owner | The people inside one customer, and the one in charge | member, org admin |
| visitor | Someone who has not signed in | anonymous, unauthenticated client |
| staff | People who work for the company that makes the product | operator, admin user, privileged user |
| attacker | Someone trying to cause harm | adversary, threat actor, malicious client |
| sign-in | Proving who you are | authentication, session, OTP |
| work account | Signing in with a company login | SSO, SAML, IdP |
| role | A person's job in the product, such as owner or viewer | |
| permission | What a role lets someone do | authorization, entitlement, grant |
| secret key | A password that software uses. Name which one by what it does, in the product's own word for it; keep "secret key" for several kinds together, or for a key to another company's service | credential, token, bearer, API key |
| signing key | Proves that something really came from us | private key |
| activity history | The record of who did what | audit log, audit trail |
| internet address | The number that identifies a device online | IP address |
| our server, a web browser | Our server checks every change. A browser is under the visitor's control, so nothing it sends can be trusted | server-side, client |
| scheduled job | Work that runs on a timer | cron, worker |
| request | One ask sent to the product | API call, endpoint hit |
| payment company | The company that takes payments for us | payment provider, gateway, PSP |
| team chat | Slack, Teams | channel, webhook target |
| trick our server into fetching | Our server could be made to fetch an address someone else chose | SSRF |
| guess a link or number to see the data of someone else | | IDOR |
| run as a formula or as code | Text someone typed could be run | injection, XSS, RCE |
| pretend to be someone else | | spoofing, impersonation, forgery |
