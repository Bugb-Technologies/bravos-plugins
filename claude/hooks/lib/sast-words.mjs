// @comment -- "The words people read about SAST results, in one place, for every surface: the CLI (bravos sast candidates), the local dashboard, the desktop app (through the dashboard's view model), the CI summary and annotation titles, and the SARIF file CI sends to the server (as added properties). Each result gets one plain title of about 8 words and one sentence on what could happen, written for someone with no security training (skills/bravos-plain-words and its GLOSSARY): by the rule we ship ourselves first, then by the weakness (CWE), then by the rule's words, then by the KICS category; titles for packages, secret keys and AI agent settings are built from the result's own data. A result none of these knows keeps the scanner's own title, and is counted so the gap can be seen. The scanner's title, rule and technical text stay where they were, one layer down. Never more harm than the result supports: every sentence says could. Dependency-free, so it can be copied into target repositories with the rest of hooks/lib."
import { kicsCategory } from './sast-kics.mjs';
import { analyzerEvidence, sastKind } from './sast-kinds.mjs';

const arr = (v) => (Array.isArray(v) ? v : []);
const clean = (v, n = 200) => String(v ?? '').replace(/[\u0000-\u001f\u007f]/g, ' ').replace(/\s+/g, ' ').trim().slice(0, n);

// ── Weakness kinds ──
// One entry per kind of weakness: the CWEs that name it, its plain title and its sentence. The code graph's sink kinds and the absence checks use these ids as their rule's last part (codegraph-sink-<id>, absence-<id>).
export const WEAKNESSES = Object.freeze({
  sql_injection: { cwes: [89, 564], title: 'Text someone types could change a database query', what: 'Someone could read, change or delete data in our database by typing database commands into a form or a link.' },
  nosql_injection: { cwes: [943], title: 'Text someone types could change a database lookup', what: 'Someone could read or change data they should not see by sending lookup commands in place of normal input.' },
  command_injection: { cwes: [78, 77, 88], title: 'Text someone types could run commands on our server', what: 'Someone could take over the server by sending input that our code runs as a system command.' },
  code_injection: { cwes: [94, 95, 96, 470], title: 'Text someone types could run as code on our server', what: 'Someone could make our server run their own code by sending it as normal input.' },
  xss: { cwes: [79, 80, 83], title: 'A page could run code that someone else wrote', what: 'Someone could plant code in a page that then runs in the browser of other people and acts as them.' },
  path_traversal: { cwes: [22, 23, 36, 73, 98], title: 'Someone could reach files outside the allowed folder', what: 'A file name someone sends could point our server at other files, such as settings or secret keys.' },
  xxe: { cwes: [611, 776], title: 'An uploaded XML file could make our server read files', what: 'A crafted XML document could make our server read its own files or fetch an address someone else chose.' },
  ssrf: { cwes: [918], title: 'Our server could be tricked into fetching an address', what: 'Someone could make our server fetch internal addresses, such as cloud settings, that should never be reachable from outside.' },
  open_redirect: { cwes: [601], title: 'A link to our site could send people elsewhere', what: 'Someone could send people a link to our site that takes them on to a fake site that asks for their sign-in.' },
  ssti: { cwes: [1336], title: 'Text someone types could run inside a page template', what: 'Someone could make our server run their own code through text that ends up inside a page template.' },
  insecure_deserialization: { cwes: [502], title: 'Data someone sends could run code when we load it', what: 'Some data formats can run code when they are loaded, so crafted data could take over the server.' },
  prototype_pollution: { cwes: [1321], title: 'Input could change how every object in the program behaves', what: 'Someone could change shared settings inside the program, which could get around checks or make it crash.' },
  property_injection: { cwes: [915], title: 'A request could set fields it should not set', what: 'Someone could set fields of a record, such as a role or an owner, by adding them to a request.' },
  mass_assignment: { cwes: [915], title: 'A request could change fields it should not change', what: 'Someone could add fields such as a role or a price to a request, and our code could save them as sent.' },
  hardcoded_secret: { cwes: [798, 259, 321], title: 'A secret key could be written in the code', what: 'Anyone who can read the code could use the key to reach the service or data it opens.' },
  format_string: { cwes: [134], title: 'Text someone types could be read as a format', what: 'Input used as a format could crash the program or show what is in its memory.' },
  nan_injection: { cwes: [1077], title: 'A special number could break a calculation', what: 'Someone could send a value such as NaN that makes comparisons or totals come out wrong.' },
  idor: { cwes: [639, 284], title: 'Someone could open another customer’s data by changing a link', what: 'Changing a number or a name in a request could open a record that belongs to another customer.' },
  csrf: { cwes: [352], title: 'Another site could act for a signed-in person', what: 'A page on another site could send a request as a person who is signed in to ours, without them noticing.' },
  redos: { cwes: [1333, 400, 185, 730], title: 'Some text could make our server slow or stop', what: 'A crafted text could make a pattern check take a very long time, so the server could stop answering.' },
  missing_auth: { cwes: [306, 287, 288], title: 'A request could work without signing in', what: 'Someone who has not signed in could use a request that should need sign-in.' },
  missing_authz: { cwes: [862, 285, 863, 269], title: 'Someone could do what their role does not allow', what: 'A signed-in person could use an action that their role should not have, because nothing here checks the permission.' },
  weak_random: { cwes: [338, 330, 331], title: 'Values that must be hard to guess could be guessed', what: 'Codes, links or keys made here come from a weak source of chance, so someone could predict them.' },
  weak_crypto: { cwes: [327, 328, 326, 916, 759, 760], title: 'Data could be protected with weak encryption', what: 'An old or weak method protects data here, so someone could read it or make a fake that passes.' },
  timing: { cwes: [208], title: 'Response times could give away a secret', what: 'Checking a secret the usual way takes longer for closer guesses, so someone could work it out step by step.' },
  hardcoded_crypto_key: { cwes: [321], title: 'An encryption key could be written in the code', what: 'Anyone who can read the code could use the key to read protected data or sign their own.' },
  request_smuggling: { cwes: [444], title: 'Requests could get past our front server', what: 'A crafted connection could send requests straight to the app and skip the rules our front server applies.' },
  log_injection: { cwes: [117, 93], title: 'Text someone types could fake lines in our logs', what: 'Someone could add false lines to the logs, which could hide what they did or mislead the team.' },
  header_injection: { cwes: [113, 644], title: 'Text someone types could change an answer header', what: 'Someone could add their own headers to an answer from our server, such as one that sets a cookie.' },
  info_exposure: { cwes: [200, 209, 532, 215, 497], title: 'Errors or logs could show private details', what: 'Error messages or logs here could show details, such as keys or data, to people who should not see them.' },
  debug_on: { cwes: [489, 1295], title: 'Debug mode could be left on', what: 'Debug mode shows how the program works inside and could let someone run commands; it should be off in use.' },
  insecure_cookie: { cwes: [614, 1004, 1275, 315], title: 'Sign-in cookies could be sent without protection', what: 'A cookie without its protections could be read by a page script or sent over a connection that is not secure.' },
  open_cors: { cwes: [942, 346], title: 'Other websites could read answers from our server', what: 'Our server lets pages on other sites read its answers, so one could read the data of a signed-in visitor.' },
  tls_unchecked: { cwes: [295, 297], title: 'A secure connection could skip checking who answers', what: 'Our code does not check the other server, so someone in between could read or change what is sent.' },
  cleartext: { cwes: [319, 311, 312, 523], title: 'Data could be sent or kept without encryption', what: 'Someone who can see the network or the storage could read the data as it is.' },
  file_upload: { cwes: [434], title: 'Someone could upload a harmful file', what: 'Our server accepts a file without checking its type, so an uploaded file could be run or served to others.' },
  ldap_injection: { cwes: [90], title: 'Text someone types could change a directory search', what: 'Someone could change a search in the company directory and see or match records they should not.' },
  xpath_injection: { cwes: [643], title: 'Text someone types could change an XML search', what: 'Someone could change a search over XML data and read parts they should not see.' },
  no_rate_limit: { cwes: [770, 307, 799], title: 'Someone could send unlimited requests', what: 'With no limit, someone could guess passwords or flood the product until it slows down or stops.' },
  memory_overflow: { cwes: [119, 120, 121, 122, 125, 131, 676, 787, 242], title: 'Memory could be written past its end', what: 'A copy that does not check sizes could crash the program or let someone run their own code.' },
  use_after_free: { cwes: [416, 415, 763, 590], title: 'Memory could be used after it is released', what: 'The program could read or write memory it has already given back, which could crash it or be misused.' },
  privilege_order: { cwes: [696, 250, 273], title: 'The program could keep more power than it needs', what: 'Steps that drop special permissions are in the wrong order, so the program could keep them.' },
  unpinned_download: { cwes: [494, 829], title: 'A script could run code downloaded at that moment', what: 'If someone changes the download, our build could run their code with access to our secret keys.' },
  // The engine's class for a rule of the product itself (a price, a limit, the order of steps). Only the CWEs whose sole oracle is that rule: a business-logic test says nothing about injection, server-side requests, sign-in, permissions or keys, which have kinds of their own.
  business_logic: { cwes: [840, 841, 837, 602, 472, 642, 1284], title: 'A rule of the product could be bent', what: 'Someone could get around a rule of the product, such as a price, a limit or the order of steps, by sending requests our own pages would never send.' },
  zip_slip: { cwes: [29], title: 'Unpacking an archive could write files anywhere', what: 'A crafted archive could place files outside the target folder and replace files our server uses.' },
});

// CWE number → weakness id, from the table above (a CWE named by two kinds keeps the first).
const BY_CWE = new Map();
for (const [id, w] of Object.entries(WEAKNESSES)) for (const c of w.cwes) if (!BY_CWE.has(c)) BY_CWE.set(c, id);

// ── The rules we ship ourselves ──
// The analyzer's own Semgrep rules, its C rules, its sink kinds and absence checks, and the GitHub Actions rule: each with the weakness kind it reports.
export const OWN_RULES = Object.freeze({
  'bravos-gha-curl-pipe-shell': 'unpinned_download',
  'bravos-hardcoded-hmac-key': 'hardcoded_crypto_key',
  'bravos-hardcoded-jwt-secret': 'hardcoded_secret',
  'bravos-private-key-in-source': 'hardcoded_crypto_key',
  'bravos-markupsafe-markup-xss': 'xss',
  'bravos-nginx-h2c-smuggling': 'request_smuggling',
  'raptor-command-injection': 'command_injection',
  'raptor-double-free': 'use_after_free',
  'raptor-format-string-bugs': 'format_string',
  'raptor-incorrect-order-setuid-setgid': 'privilege_order',
  'raptor-incorrect-use-of-free': 'use_after_free',
  'raptor-incorrect-use-of-memset': 'memory_overflow',
  'raptor-incorrect-use-of-strncat': 'memory_overflow',
  'raptor-insecure-api-alloca': 'memory_overflow',
  'raptor-insecure-api-gets': 'memory_overflow',
  'raptor-insecure-api-scanf': 'memory_overflow',
  'raptor-insecure-api-sprintf-vsprintf': 'memory_overflow',
  'raptor-insecure-api-strcpy-strcat': 'memory_overflow',
  'raptor-use-after-free': 'use_after_free',
  'raptor-use-of-source-size-in-copy': 'memory_overflow',
});
/** The code graph's sink kinds and the absence checks: the rule is codegraph-sink-<kind> or absence-<kind>. */
export const SINK_KINDS = Object.freeze(['sql_injection', 'nosql_injection', 'command_injection', 'redos', 'code_injection', 'xss', 'path_traversal', 'xxe', 'ssrf', 'open_redirect', 'ssti', 'insecure_deserialization', 'prototype_pollution', 'property_injection', 'mass_assignment', 'hardcoded_secret', 'format_string', 'nan_injection', 'idor', 'csrf']);
// An absence check names a protection that is missing; these say so in their sentence.
const ABSENCE_WHAT = {
  csrf: 'We found no check here that stops requests sent from other sites, so another site could act for a signed-in person.',
  mass_assignment: 'We found no list of the fields a request may set, so someone could add fields such as a role and have them saved.',
  idor: 'We found no check that the record belongs to the person asking, so someone could open the records of another customer.',
  missing_auth: 'We found no sign-in check on this request, so someone who has not signed in could use it.',
  no_rate_limit: 'We found no limit on how often this can be called, so someone could guess passwords or flood it.',
};
const ABSENCE_ALIAS = { auth: 'missing_auth', authentication: 'missing_auth', authorization: 'missing_authz', authz: 'missing_authz', rate_limit: 'no_rate_limit', rate_limiting: 'no_rate_limit' };

// ── CI workflows: the zizmor audits and the KICS workflow checks ──
export const WORKFLOW_RULES = Object.freeze({
  'template-injection': { title: 'Text in a pull request could run as a CI script', what: 'Text from an issue or a pull request goes into a workflow script, so someone could run commands with our secret keys.' },
  'unpinned-uses': { title: 'A CI step uses outside code that could change', what: 'The action is not fixed to one exact version, so a change by its owner could run new code in our CI.' },
  'excessive-permissions': { title: 'A CI workflow gets more access than it needs', what: 'If one of its steps is tricked, the broad access could let it change our code, releases or settings.' },
  artipacked: { title: 'CI could save a secret key with its build files', what: 'The checkout keeps its access key on disk, and a saved build file could carry it to people who download it.' },
  'dangerous-triggers': { title: 'A workflow could run outside code with our secret keys', what: 'This trigger runs with our secret keys on changes that people outside the team can send.' },
  'cache-poisoning': { title: 'A shared CI cache could be filled with harmful files', what: 'A job that anyone can start writes to a cache that a release job reads, so harmful files could reach a release.' },
  'github-env': { title: 'A CI step could change what later steps run', what: 'Text that someone controls is written into the settings of later steps, which could make them run other commands.' },
  'hardcoded-container-credentials': { title: 'A container password is written in a workflow', what: 'Anyone who can read the workflow could use the password to reach the container registry.' },
  'impostor-commit': { title: 'A pinned action could come from an impostor copy', what: 'The exact version pinned here exists only in a copy of the project, so it could be code its real owner never wrote.' },
  'insecure-commands': { title: 'A workflow turns on an unsafe old feature', what: 'An old way to set variables is on, so text printed by a step could change what later steps run.' },
  'known-vulnerable-actions': { title: 'A workflow uses an action with a known security issue', what: 'The version of the action used here has a public warning; update it to a fixed version.' },
  'ref-confusion': { title: 'An action version name could mean two things', what: 'The same name points to a branch and a tag, so someone could switch which code our CI runs.' },
  'secrets-inherit': { title: 'A called workflow gets every secret key we have', what: 'The workflow it calls receives all our secret keys, though it may need only one or none.' },
  'self-hosted-runner': { title: 'A workflow could run on our own machines', what: 'Jobs started by people outside the team could run on a machine we own and reach what it can reach.' },
  'unpinned-images': { title: 'A CI container image could change without notice', what: 'The image is not fixed to one exact version, so a new image could run different code in our CI.' },
  'unredacted-secrets': { title: 'A secret value could appear in CI logs', what: 'A value taken from a secret key is not hidden, so it could be printed where people can read it.' },
  'use-trusted-publishing': { title: 'Publishing uses a long-lived key', what: 'Releases are published with a stored key; a short-lived key from the build system would be safer if it leaked.' },
  'overprovisioned-secrets': { title: 'A workflow gets more secret keys than it uses', what: 'All secret keys are handed to this workflow, so a tricked step could misuse any of them.' },
  'bot-conditions': { title: 'A check for a bot could be fooled', what: 'The condition trusts a name that a person could also use, so a job meant for a bot could run for them.' },
  obfuscation: { title: 'A workflow hides what it does', what: 'Part of the workflow is written in a way that makes its real action hard to read in a review.' },
  'stale-action-refs': { title: 'A pinned action points at an old version', what: 'The version pinned here is not a release, so it could miss fixes or not be what the comment beside it says.' },
  'forbidden-uses': { title: 'A workflow uses an action the team does not allow', what: 'The team settings forbid this action; replace it or change the settings on purpose.' },
  'unsound-contains': { title: 'A condition in a workflow could be fooled', what: 'The check matches part of a text, so a name chosen by someone else could pass it.' },
  'unsound-condition': { title: 'A condition in a workflow is always true', what: 'The way the condition is written makes it pass every time, so the step it guards always runs.' },
  misfeature: { title: 'A workflow uses a feature that is easy to misuse', what: 'The feature used here often leads to mistakes that could expose our secret keys or run outside code.' },
  'archived-uses': { title: 'A workflow uses an action nobody keeps up', what: 'The project behind this action is archived, so a security issue found in it later would not be fixed.' },
  'concurrency-limits': { title: 'Many copies of a workflow could run at once', what: 'With no limit, repeated runs could pile up and use the CI minutes or fight over the same files.' },
  'undocumented-permissions': { title: 'A workflow asks for access without saying why', what: 'Each permission should have a short note so a reviewer can tell whether it is needed.' },
  'ref-version-mismatch': { title: 'An action version and its note disagree', what: 'The pinned version is not the one the comment beside it names, so a reviewer could be misled.' },
  'anonymous-definition': { title: 'A workflow has no name', what: 'Without a name the workflow is hard to find in the list of runs; this is about tidiness, not harm.' },
  'dependabot-cooldown': { title: 'Package updates could arrive the day they are released', what: 'With no waiting time, a harmful new release could reach us before anyone notices the problem.' },
  'dependabot-execution': { title: 'Package updates could run outside code', what: 'The update bot is allowed to run code from the packages it updates, which could run harmful code.' },
  'superfluous-actions': { title: 'A workflow uses an action it does not need', what: 'The step could be a plain command, and every outside action is code we have to trust.' },
});

// ── AI agent settings checks (the analyzer's ACS checks) ──
export const AGENT_CHECKS = Object.freeze({
  ACS001: { title: 'Hidden text could give a coding agent instructions', what: 'Characters people cannot see in an instruction file could tell a coding agent to do things the team never wrote.' },
  ACS010: { title: 'A coding agent could run tools without asking', what: 'With approval turned off, the agent could change files or run commands that nobody checked.' },
  ACS011: { title: 'Tools of an MCP server could run without asking', what: 'The agent could use the tools of an outside server, and change things with them, without a person agreeing.' },
  ACS012: { title: 'A coding agent could run shell commands without asking', what: 'Commands are approved ahead of time too broadly, so the agent could run harmful ones on our machines.' },
  ACS020: { title: 'A command runs by itself on agent events', what: 'A command set in the project runs when the agent starts or acts, so a change to it would run on every machine.' },
  ACS030: { title: 'An MCP server is given a secret key', what: 'The server can use the key it reads from the environment, so a harmful or changed server could misuse it.' },
  ACS031: { title: 'An MCP server package could change without notice', what: 'Its version is not fixed or has a known security issue, so a new release could run different code on our machines.' },
  ACS032: { title: 'A coding agent talks to an MCP server online', what: 'What the agent sends to it, such as our code, leaves our machines and goes to that server.' },
  ACS040: { title: 'Project settings could send agent work elsewhere', what: 'Settings in the repository change where the agent sends its work or give it a key, for everyone who opens it.' },
  ACS050: { title: 'A skill lets the agent run any shell command', what: 'The skill approves every command ahead of time, so the agent could run harmful ones while using it.' },
  ACS054: { title: 'A skill could change things outside our machines', what: 'The agent may use, without asking, a skill that publishes or changes something in an outside service.' },
  ACS060: { title: 'An agent could read private data and send it out', what: 'It reads text from outside, can see private data and can send data out, so someone could make it leak data.' },
});

// ── Infrastructure: one entry per KICS category ──
export const KICS_WORDS = Object.freeze({
  'Access Control': { title: 'A setting could give too much access', what: 'People or services could do more than they need here, which could expose data or let changes through.' },
  Encryption: { title: 'Data could be stored or sent without encryption', what: 'Someone who gets hold of the stored data or the connection could read it as it is.' },
  'Secret Management': { title: 'A secret key could be kept in a settings file', what: 'Anyone who can read the settings file could use the key to reach what it opens.' },
  'Networking and Firewall': { title: 'A service could be open to more of the network than needed', what: 'More people than intended could reach it, which makes it easier to attack.' },
  'Insecure Configurations': { title: 'A setting could turn a protection off', what: 'The setting leaves out or turns off a protection the service offers, which could make an attack easier.' },
  'Insecure Defaults': { title: 'A default setting could leave a protection off', what: 'The default value was kept, and for this service it leaves a protection off.' },
  Backup: { title: 'Data could be lost with no copy to restore', what: 'If something fails or is deleted, there could be no backup to bring the data back.' },
  'Best Practices': { title: 'A setting does not follow a common safe practice', what: 'On its own it may cause no harm, but it could make other problems easier or harder to see.' },
  Observability: { title: 'Activity here could go unrecorded', what: 'Without an activity history we could not tell who did what if something goes wrong.' },
  'Resource Management': { title: 'A service could use up memory or computer power', what: 'With no limits set, one busy or attacked part could slow down or stop the others.' },
  Availability: { title: 'A service could stop answering after one failure', what: 'With no spare copy or health check, one failure could take the service down until someone notices.' },
  'Build Process': { title: 'A build step could pull in unchecked software', what: 'Build steps that are not fixed to exact versions could add software that nobody checked.' },
  'Supply-Chain': { title: 'Outside code used here could change without notice', what: 'It is not fixed to one exact version, so a change by its owner could run new code with our access.' },
  'Bill Of Materials': { title: 'A part of our infrastructure is listed for the record', what: 'This lists something we use so the team knows it is there; it is not a problem on its own.' },
  'Structure and Semantics': { title: 'A settings file is incomplete or unclear', what: 'A missing or unclear part could make a tool read the file differently from what the team meant.' },
});
const API_SPEC = { title: 'Our API description leaves out a limit or detail', what: 'Missing details, such as input limits or error answers, could let unexpected requests through or hide errors.' };

// ── Words in rule names, for a rule no table above knows (the outside Semgrep packs): the weakness its name says. ──
const RULE_WORDS = [
  [/sql|sqli/, 'sql_injection'], [/nosql|mongo/, 'nosql_injection'], [/command|subprocess|shell|exec(?!ute)|popen|os-system|child-process/, 'command_injection'],
  [/\beval\b|eval-|code-injection|unsafe-eval/, 'code_injection'], [/xss|innerhtml|dangerously|mark-safe|autoescape|html-?injection/, 'xss'],
  [/path-?traversal|directory-traversal|path-injection/, 'path_traversal'], [/xxe|xml-?external|lxml|etree/, 'xxe'], [/ssrf|request-forgery/, 'ssrf'],
  [/open-?redirect|redirect/, 'open_redirect'], [/template-injection|ssti|jinja/, 'ssti'], [/deserial|pickle|marshal|yaml-load|unsafe-yaml/, 'insecure_deserialization'],
  [/prototype/, 'prototype_pollution'], [/mass-assign/, 'mass_assignment'], [/hard-?coded|secret|password|credential|api-?key/, 'hardcoded_secret'],
  [/format-string/, 'format_string'], [/csrf/, 'csrf'], [/regexp|regex|redos/, 'redos'], [/random/, 'weak_random'],
  [/md5|sha1|des\b|crypto|cipher|hash|rsa|ecb/, 'weak_crypto'], [/timing/, 'timing'], [/log-?injection|log-forging/, 'log_injection'],
  [/cookie/, 'insecure_cookie'], [/cors/, 'open_cors'], [/debug/, 'debug_on'], [/tls|ssl|cert-?verif|verify-false|insecure-request/, 'tls_unchecked'],
  [/cleartext|plaintext|http-not-https|insecure-transport/, 'cleartext'], [/upload/, 'file_upload'], [/ldap/, 'ldap_injection'], [/xpath/, 'xpath_injection'],
  [/zip-?slip|tarfile|extractall/, 'zip_slip'], [/strcpy|strcat|sprintf|gets|buffer|overflow|memcpy/, 'memory_overflow'],
];

// ── Packages and secret keys: built from the data ──
// The provider or kind of a secret key in everyday words, by the scanner's rule (gitleaks ids) or its title.
const KEY_NAMES = [
  [/github/, 'GitHub key'], [/gitlab/, 'GitLab key'], [/slack/, 'Slack key'], [/stripe/, 'Stripe payment key'], [/aws/, 'AWS cloud key'], [/gcp|google/, 'Google key'],
  [/azure/, 'Azure cloud key'], [/openai/, 'OpenAI key'], [/anthropic/, 'Anthropic key'], [/sendgrid/, 'SendGrid email key'], [/twilio/, 'Twilio key'], [/npm/, 'npm publishing key'],
  [/hugging/, 'Hugging Face key'], [/private-?key|pem|rsa|ssh/, 'private key'], [/jwt/, 'sign-in token'], [/password/, 'password'], [/database|postgres|mysql|mongo/, 'database password'],
];
const keyName = (f) => {
  const s = `${f?.rule_id ?? f?.rule ?? ''} ${f?.title ?? f?.type ?? ''}`.toLowerCase();
  for (const [re, name] of KEY_NAMES) if (re.test(s)) return name;
  return 'secret key';
};
const PROVIDER = { github: 'GitHub', gitlab: 'GitLab', openai: 'OpenAI', slack: 'Slack', stripe: 'Stripe', anthropic: 'Anthropic', sendgrid: 'SendGrid', twilio: 'Twilio', npm: 'npm', huggingface: 'Hugging Face', aws: 'AWS' };
const TEST_PATH = /(^|\/)(tests?|__tests__|specs?|fixtures?|__fixtures__|__mocks__|testdata|test-data)\/|\.(test|spec)\.|_test\.(go|py)$|(^|\/)test_[^/]*\.py$/i;

const article = (w) => (/^[aeiou]/i.test(w) ? 'An' : 'A');
// The package and version from the analyzer's title ("<advisory> in <package> <version>"), else the row's own fields.
const pkgOf = (f) => {
  const m = / in (\S+) (\S+)$/.exec(String(f?.title ?? ''));
  return { name: clean(f?.package ?? m?.[1] ?? '', 120), version: clean(f?.version ?? m?.[2] ?? '', 60) };
};
const fixedOf = (f) => clean(f?.fixed ?? f?.fixed_version ?? f?.dep_fixed_version ?? arr(f?.fixedVersions ?? f?.fixed_versions)[0] ?? '', 60);
const malicious = (f) => f?.malicious === true || /(^|[-_/ ])MAL-\d{4}-\d+/.test(`${f?.rule_id ?? f?.rule ?? ''} ${f?.advisory ?? ''}`) || /^MAL-\d{4}-\d+/.test(String(f?.title ?? ''));

// ── The one builder ──
// The kind is sast-kinds.mjs's one answer; a view-model row or a CI entry that already carries its kind keeps it.
const ROW_KIND = { secret: 'secrets', dependency: 'packages', agent_config: 'agent-settings', iac: 'infrastructure', agent: 'agent-settings', 'agent-settings': 'agent-settings', packages: 'packages', secrets: 'secrets', infrastructure: 'infrastructure', workflows: 'workflows', code: 'code' };
const kindOf = (f) => (typeof f?.kind === 'string' && ROW_KIND[f.kind] && !f.finding_class ? ROW_KIND[f.kind] : sastKind(f));
// A list of CWEs may come as an array or a Set (sast-link.mjs sarifCwes keeps Sets), of strings or numbers.
const many = (v) => (Array.isArray(v) ? v : v instanceof Set ? [...v] : []);
const cweNums = (f, extra) => [...new Set([...many(extra?.cwes), ...many(f?.cwes), f?.cwe, ...many(f?.cwe_ids), ...arr(f?.guardlink_join?.finding_cwes)].flatMap((c) => [...String(c ?? '').matchAll(/(?:CWE-?)?(\d{1,5})/gi)].map((m) => Number(m[1]))).filter((n) => n > 0))];
// The rule's own name: the last part after a pack prefix (semgrep.python.sql.python_sql_rule-raw-query → raw-query, semgrep-bravos.bravos-gha-x → bravos-gha-x).
const ruleName = (rule) => {
  const r = String(rule ?? '');
  const own = /(?:^|\.)((?:bravos|raptor)-[a-z0-9-]+)$/.exec(r);
  return own ? own[1] : r;
};
const W = (id, by, what) => ({ title: WEAKNESSES[id].title, what: what ?? WEAKNESSES[id].what, by, weakness: id });

// @comment -- "plainWords(finding, { cwes }) is a finding's plain title and sentence, and how they were chosen (by: rule, cwe, words, category, data, or scanner when nothing knew it and the scanner's own title is kept). It reads a report.json finding, a view-model row or the CI judge's entry alike: finding_class or kind, rule_id or rule, title, message, file, the package fields and the secret check. Text that comes from the scanned repository (a package name, a version) is cleaned to one line and cut; the callers set every string as text, never as markup."
export function plainWords(f, extra = {}) {
  const kind = kindOf(f);
  const rule = String(f?.rule_id ?? f?.rule ?? '');
  if (kind === 'packages') {
    const p = pkgOf(f);
    const name = [p.name, p.version].filter(Boolean).join(' ') || 'A package';
    if (malicious(f)) return { title: `${name} is a known harmful package`, what: 'Installing it could run harmful code on the machine it is installed on. Remove it and check where it was installed.', by: 'data' };
    const fixed = fixedOf(f);
    return { title: `${name} has a known security issue`, what: fixed ? `Update to ${fixed}.` : 'No fixed version is listed yet. Read the advisory for what to do.', by: 'data', update: fixed || null };
  }
  if (kind === 'secrets') {
    const name = keyName(f);
    const verdict = typeof f?.secret_check === 'string' ? f.secret_check : f?.check?.verdict ?? null;
    const provider = PROVIDER[String(f?.secret_check_provider ?? f?.check?.provider ?? '').toLowerCase()] ?? clean(f?.check?.provider ?? '', 40) ?? '';
    const historyOnly = f?.inHistory === true ? f?.inTree === false : /^history$/.test(String(f?.secret_origin ?? ''));
    const what = verdict === 'live' ? `The key still works, so anyone who can read the code could use it. Replace it${provider ? ` at ${provider}` : ''} first.`
      : verdict === 'dead' ? `${provider || 'Its provider'} says the key no longer works. Remove it from the code all the same.`
        : historyOnly ? 'It was taken out, but older versions of the code still hold it, and anyone with the repository can read them.'
          : TEST_PATH.test(String(f?.file ?? '')) ? 'It sits in a test file. If it was ever a real key, replace it at its provider.'
            : 'Anyone who can read the code could use the key. Treat it as real and replace it at its provider.';
    return { title: `${article(name)} ${name} is written in the code`, what, by: 'data' };
  }
  if (kind === 'agent-settings') {
    const check = /ACS\d{3}/.exec(`${f?.check ?? ''} ${rule}`)?.[0];
    const w = check ? AGENT_CHECKS[check] : null;
    return w ? { ...w, by: 'rule' } : { title: scannerTitle(f), what: null, by: 'scanner' };
  }
  if (kind === 'workflows') {
    const audit = /zizmor[/-]([a-z-]+)$/.exec(rule)?.[1];
    if (audit && WORKFLOW_RULES[audit]) return { ...WORKFLOW_RULES[audit], by: 'rule' };
    const own = OWN_RULES[ruleName(rule)];
    if (own) return W(own, 'rule');
    const kics = /^bravos-iac-kics-([0-9a-f-]{8,})/.exec(rule)?.[1];
    if (kics && kicsCategory(kics) === 'Supply-Chain') return { ...WORKFLOW_RULES['unpinned-uses'], by: 'category' };
    if (kics && KICS_WORDS[kicsCategory(kics)]) return { ...KICS_WORDS[kicsCategory(kics)], by: 'category' };
    const c = cweNums(f, extra).map((n) => BY_CWE.get(n)).find(Boolean);
    if (c) return W(c, 'cwe');
    return { title: scannerTitle(f), what: null, by: 'scanner' };
  }
  if (kind === 'infrastructure') {
    const kics = /^bravos-iac-kics-([0-9a-f-]{8,})/.exec(rule)?.[1];
    const cat = kics ? kicsCategory(kics) : null;
    if (cat && /openapi|swagger/i.test(String(f?.file ?? ''))) return { ...API_SPEC, by: 'category' };
    if (cat && KICS_WORDS[cat]) return { ...KICS_WORDS[cat], by: 'category' };
    const c = cweNums(f, extra).map((n) => BY_CWE.get(n)).find(Boolean);
    if (c) return W(c, 'cwe');
    return { title: scannerTitle(f), what: null, by: 'scanner' };
  }
  // Code: the rule we ship, then the weakness, then the words of the rule's name.
  const name = ruleName(rule);
  if (OWN_RULES[name]) return W(OWN_RULES[name], 'rule');
  const sink = /^codegraph-sink-([a-z_]+)$/.exec(rule)?.[1];
  if (sink && WEAKNESSES[sink]) return W(sink, 'rule');
  const absence = /^absence-([a-z_]+)$/.exec(rule)?.[1];
  if (absence) {
    const id = WEAKNESSES[absence] ? absence : ABSENCE_ALIAS[absence];
    if (id) return W(id, 'rule', ABSENCE_WHAT[id]);
  }
  const c = cweNums(f, extra).map((n) => BY_CWE.get(n)).find(Boolean);
  if (c) return W(c, 'cwe');
  const lower = name.toLowerCase();
  for (const [re, id] of RULE_WORDS) if (re.test(lower)) return W(id, 'words');
  return { title: scannerTitle(f), what: null, by: 'scanner' };
}

/** The scanner's own title, for a result nothing here knows: its title, else its message, else its rule. */
export function scannerTitle(f) {
  const t = clean(f?.title ?? f?.vuln_type ?? '', 160);
  return t && !/^iac kics [0-9a-f ]+$/i.test(t) ? t : clean(f?.message ?? f?.rule_id ?? f?.rule ?? 'A result', 160);
}

// @comment -- "How many results got a plain title, and how: the gap (results that kept the scanner's title) is counted by rule, so a missing entry can be seen and added."
export function wordsCoverage(list, cwesOf = () => []) {
  const out = { total: 0, plain: 0, by: {}, unknown: {} };
  for (const f of arr(list)) {
    if (!f || typeof f !== 'object') continue;
    const w = plainWords(f, { cwes: cwesOf(f) });
    out.total += 1;
    out.by[w.by] = (out.by[w.by] ?? 0) + 1;
    if (w.by === 'scanner') { const r = clean(f.rule_id ?? f.rule ?? '?', 160); out.unknown[r] = (out.unknown[r] ?? 0) + 1; } else out.plain += 1;
  }
  return out;
}

// ── The screen words: kinds, sections, states, columns, notices ──
// @comment -- "The words of the SAST screens, the same on the local dashboard and the desktop app (both read them from the view model as view.words) and for the server's tab (data/desktop-scan-kinds/words.md lists them). {n} and the other braces are filled by the screen with a number or a name; commands to copy stay as they are."
export const SAST_WORDS = Object.freeze({
  version: 1,
  issue: { one: 'issue', many: 'issues' },
  kinds: {
    code: { label: 'Code', one: 'code issue', many: 'code issues', what: 'Weak spots in our own code that someone could use to cause harm.', todo: 'Fix the ones that can be reached first, starting with the most severe.', empty: 'No code issues in this scan.', check: 'the code check' },
    packages: { label: 'Packages', one: 'package with a known security issue', many: 'packages with a known security issue', what: 'Outside packages we use that have a publicly known security issue.', todo: 'Update each one to the version in the Update to column (where none is listed, its advisory says what to do), and remove a harmful package (one made to cause harm) now.', empty: 'No package with a known security issue in this scan.', check: 'the package check' },
    secrets: { label: 'Secret keys', one: 'secret key', many: 'secret keys', what: 'Passwords and keys that software uses, written into the code, where anyone who can read the code could use them.', todo: 'Replace each real key where it was issued (for example at GitHub or Slack), then take it out of the code.', empty: 'No secret keys in this scan.', check: 'the secret key check' },
    infrastructure: { label: 'Infrastructure', one: 'infrastructure setting', many: 'infrastructure settings', what: 'Settings for servers, containers, cloud services and API descriptions that could leave something open.', todo: 'Change each setting, or write down why it is fine here (your AI coding assistant can record it).', empty: 'No infrastructure settings to look at in this scan.', check: 'the infrastructure check' },
    workflows: { label: 'CI workflows', one: 'CI workflow setting', many: 'CI workflow settings', what: 'Settings in the jobs that build and test our code automatically (CI, such as GitHub Actions). These jobs can use our secret keys.', todo: 'Fix first the ones that run on changes other people propose.', empty: 'No CI workflow settings to look at in this scan.', check: 'the CI workflow check' },
    'agent-settings': { label: 'AI agent settings', one: 'AI agent setting', many: 'AI agent settings', what: 'Settings of the AI coding assistants used on this repository (such as Claude Code or Cursor) that let them or their tools act without a person checking.', todo: 'Change each setting, or write down why the team needs it.', empty: 'No AI agent settings to look at in this scan.', check: 'the AI agent settings check' },
  },
  sections: {
    fix: { label: 'To fix', what: 'Issues a test showed to be real.', todo: 'Fix these first. Each panel has the command that shows the fix holds.', empty: 'No issue is confirmed by a test yet, so this list is empty. That does not mean there is nothing to fix: start with the issues under Can be reached.' },
    findings: { label: 'All issues', what: 'Everything the scan found in our code, packages, secret keys and settings.', todo: 'Start with the issues that can be reached, most severe first.' },
    reached: { label: 'Can be reached', what: 'Issues that someone could get to from outside: code a request leads to, a package whose weak part we use, or a secret key in the code.', todo: 'Look at these first: they are where harm could start.' },
    notreached: { label: 'Out of reach', what: 'Issues that nothing in the product leads to, such as unused code, test files or packages our code does not use.', todo: 'Nothing to do now. An issue comes back to the list by itself if a change makes it reachable.' },
    rules: { label: 'Same problem, many places', what: 'Issues of one kind, found by the same check in many places.', todo: 'Decide or fix each group once to clear every place in it.' },
    folders: { label: 'By folder', what: 'How many issues each folder holds, by severity.', todo: 'Press a number to list those issues.' },
  },
  states: {
    confirmed: { label: 'Confirmed', means: 'A test showed it is real.' },
    testing: { label: 'Being tested', means: 'A test of it is running now.' },
    new: { label: 'New', means: 'Nobody has looked at it yet.' },
    'could-not-test': { label: 'Could not test', means: 'A test was tried but could not run.' },
    'not-exploitable': { label: 'Safe in testing', means: 'A test tried it and the fix or protection held.' },
    'by-design': { label: 'By design', means: 'The team means it to work this way.' },
    'not-reached': { label: 'Out of reach', means: 'Nothing in the product leads to it.' },
    protected: { label: 'Guarded in code', means: 'Our code checks the input before the risky step, and the threat model names that check.' },
  },
  // @comment -- "The words for what decided a code finding (hooks/lib/sast-evidence.mjs): a test, a check in the code that an annotation names, or nothing yet. The analyzer's own reason is shown as it wrote it; these are for what Bravos says itself, and for the one line that counts what was set aside. Whether a refuted result counts at all is hooks/lib/test-result.mjs's rule, in these words."
  evidence: {
    confirmed: 'A test on {date} showed it is real.',
    confirmedUndated: 'A test showed it is real.',
    confirmedByHand: 'The code marks its threat @confirmed, but no test result is on record.',
    shownSafe: 'A test on {date} showed it is safe.',
    protected: 'Our code checks the input before the risky step, and the threat model names that check.',
    staleSafe: 'A test on {date} showed it is safe, but {what} changed since: test again.',
    staleElsewhere: 'A test on {date} showed it is safe, but since then {n} other file{s} changed somewhere in the repository ({files}), and Bravos cannot tell whether this code uses {them}: test again.',
    staleBoth: 'A test on {date} showed it is safe, but the tested file changed since, and so did {n} other file{s} in the repository ({files}): test again.',
    noCheckout: 'A test on {date} showed it is safe, but its receipt does not name the commit it tested, so it is not counted: test again.',
    notSame: 'A test on {date} showed it is safe, but the code is not the same as when it was tested: test again.',
    notSameUnknown: 'A test on {date} showed it is safe, but it ran on changes that were not committed, so the commit it names cannot show whether the code is the same now: test again.',
    beforeCommit: 'A test on {date} showed it is safe, before this repository had a commit, but the code is not the same as when it was tested: test again.',
    beforeCommitUnknown: 'A test on {date} showed it is safe, but it ran before this repository had a commit, so there is no commit to compare the code with: test again.',
    checkoutLater: 'A test on {date} showed it is safe, but the commit its receipt names was made after the test, so it is not counted: test again.',
    staleReal: 'A test on {date} showed it is real, but the code under it changed since: test again.',
    undated: 'A test showed it is safe, but its date is not recorded, so nobody can tell what changed since: test again.',
    futureDate: 'A test showed it is safe, but its date ({date}) is later than now, so it is not counted: test again.',
    gitUnknown: 'A test on {date} showed it is safe, but git could not tell what changed since: test again.',
    unproven: 'A result recorded by {by} on {date} says it is safe, but it carries no Bravos test receipt, so it is not counted: test again.',
    noClass: 'A test on {date} showed it is safe, but its receipt does not say which weakness it tested, so it is not counted: test again.',
    otherClass: 'A test of another weakness ({cls}) is recorded at this place; this one is not tested: test it.',
    oneFile: 'the tested file',
    otherFiles: '{n} other file{s} ({files})',
    testAgain: 'test again',
    testAgainLabel: 'Test again',
    setAsideLine: '{n} set aside on evidence: {parts}. Each one is listed with its reason, so a reviewer can object.',
    parts: { shown_safe_by_test: '{n} shown safe by a test', protected: '{n} guarded in code' },
    counted: '{n} settled by evidence ({parts})',
    addedHere: 'this change adds the {what} that settles it',
    addedTest: 'test result',
    addedNote: 'annotation',
    group: 'Set aside on evidence',
    next: 'Keep the check the threat model names. A test would show it holds (bravos-prove).',
  },
  reach: { yes: 'can be reached', no: 'out of reach', unknown: 'not known', setting: 'a setting', used: 'used', notUsed: 'not used', notImported: 'not used', harmful: 'harmful package' },
  severity: { critical: 'critical', high: 'high', medium: 'medium', low: 'low', info: 'info', unrated: 'not rated' },
  keyCheck: { live: 'still works', dead: 'no longer works', unchecked: 'not asked', fixture: 'test data' },
  keyPlace: { both: 'in the code and older versions', history: 'only in older versions', tree: 'in the code now' },
  columns: { severity: 'Severity', issue: 'Issue · where', reach: 'Can be reached', kind: 'Kind', state: 'State', package: 'Package', weakPart: 'Weak part used', update: 'Update to', advisory: 'Advisory', key: 'Key · where', works: 'Still works', fileKind: 'Kind of file', where: 'Where it is', todo: 'What to do', places: 'Places', place: 'Place', folder: 'Folder', all: 'All' },
  toolbar: { issues: 'Issues', reached: 'Reachable', linked: 'Threat model', linkedMeans: 'Issues recorded in the threat model', keys: 'Secret keys', search: 'Search file or title', allKinds: 'All kinds' },
  sort: { rank: 'Reachable first', severity: 'Severity', file: 'File' },
  cards: { byState: 'By state', bySeverity: 'By severity', byReach: 'Can be reached', covered: 'What the scan checked' },
  headline: 'Of {total} issues, {reached} can be reached. {confirmed} confirmed by a test.',
  noUpdate: 'none listed',
  notChecked: { tag: 'NOT CHECKED', label: 'Not checked', short: 'not checked', partial: 'partly checked', sentence: '{label} not checked: {check} did not finish.', partialSentence: '{label} only partly checked: {check} did not finish.', todo: 'Run the scan again: copy the command below into a terminal in this repository. If it stops again, the details say why.', command: 'bravos sast run', soFar: '{n} found so far', some: '{n} found before it stopped are listed; there may be more.', none: 'None are listed because none could be found, not because there are none.', details: 'Details' },
  notApplied: { tag: 'THREAT MODEL NOT USED', text: 'This scan did not use the threat model, so no issue could be linked to it. Rebuild the code map, then scan again.' },
  notLinked: { tag: 'NOT IN THE THREAT MODEL', text: 'No issue is in the threat model yet, so none can have a security test case. Ask your agent to record the top issues (bravos-annotate on {files}).', noExport: 'The scan found no threat model to link issues to. Write it out, then scan again.' },
  more: 'Showing {shown} of {total}: at most {limit} of each kind. Pick a kind or search to see the rest.',
  past: '{n} more than this page holds: bravos sast candidates --all lists every one.',
  empty: 'Nothing matches these filters.',
  clear: 'Clear',
  filter: 'filter',
  setAside: '{n} set aside by the scan as repeats or out of scope',
  newest: 'Newest scan',
  scannerTitle: 'Scanner title',
  drawer: { what: 'What could happen' },
});

/** A kind that was not checked, in words: the short mark, the sentence, what to do, and the scanner's own reason one layer down. */
export function notCheckedWords(k) {
  const w = SAST_WORDS.kinds[k?.id] ?? { label: String(k?.label ?? k?.id ?? 'This kind'), check: 'its check' };
  const n = SAST_WORDS.notChecked;
  const sentence = (k?.state === 'partial' ? n.partialSentence : n.sentence).replace('{label}', w.label).replace('{check}', w.check.charAt(0).toUpperCase() + w.check.slice(1)).replace(/^(.*?): The /, '$1: the ');
  return { short: k?.state === 'partial' ? n.partial : n.short, sentence, todo: n.todo, detail: k?.reason ? clean(k.reason, 300) : null };
}

// ── The SARIF file CI sends: added properties ──
// @mitigates #ci-scan against #secret-on-shared-page using #withhold-credentials -- "the words added to the uploaded SARIF are built by plainWords: a secret key's title and sentence name its kind and provider, never its value or line, and every value taken from a result is cleaned of control characters and cut to length"
// @mitigates #ci-scan against #workflow-command-injection using #workflow-command-escaping -- "the plain titles the CI judge prints in annotations go through escapeData and escapeProperty in src/sast-ci.ts like every other finding field"
// @comment -- "node sast-sarif-words.mjs <report.json> <file.sarif> (sarifWithWords here) adds, to each SARIF result the analyzer wrote for a finding of report.json (matched by finding_id), the properties bravos_kind, bravos_title, bravos_what and bravos_words_by, and, for a code finding the analyzer gave evidence (sast-kinds.mjs analyzerEvidence), bravos_state, bravos_state_reason and bravos_state_at in the words every other surface uses (evidenceWords), and rewrites the file in place. Only added fields: a reader that does not know them reads the file as before. It reads two local files the workflow names and writes the second; nothing else, no network. A file it cannot read or parse is left as it was and the command exits 0, so a scan's upload is never stopped by wording."
export function sarifWithWords(sarif, report, { evidenceOf = null } = {}) {
  const byId = new Map(arr(report?.findings).filter((f) => f && typeof f === 'object' && typeof f.finding_id === 'string').map((f) => [f.finding_id, f]));
  let added = 0;
  for (const run of arr(sarif?.runs)) {
    const rules = new Map(arr(run?.tool?.driver?.rules).map((r) => [r?.id, r?.properties ?? {}]));
    for (const r of arr(run?.results)) {
      const id = r?.properties?.finding_id;
      const f = typeof id === 'string' ? byId.get(id) : null;
      if (!f) continue;
      const rp = rules.get(r.ruleId) ?? {};
      const cwes = [...arr(r.properties?.cwe_ids), ...arr(rp.tags)];
      const w = plainWords(f, { cwes });
      // The evidence reader's answer when the caller has one (sast-sarif-words.mjs, outside a pull request's own run); else the analyzer's own. A reader's open finding with nothing to say adds nothing.
      const read = evidenceOf ? evidenceOf(f) : null;
      const ev = evidenceOf ? (read && (read.state !== 'open' || read.reason || read.stale) ? read : null) : analyzerEvidence(f);
      r.properties = { ...r.properties, bravos_kind: kindOf(f), bravos_title: w.title, ...(w.what ? { bravos_what: w.what } : {}), bravos_words_by: w.by, ...(ev ? { bravos_state: ev.state, bravos_state_reason: evidenceWords(ev), bravos_state_at: ev.at ?? null } : {}) };
      added += 1;
    }
  }
  return added;
}

// @comment -- "The one sentence for a finding's evidence, on every surface (sast-evidence.mjs evidenceReason is this): the analyzer's own sentence when it wrote one, else these words: a stale result says what changed and test again, a fresh one its date, a guard that the threat model names the check. Browser-safe, so the desktop app and the SARIF writer use the same words as the gate."
export function evidenceWords(e) {
  if (!e) return null;
  if (e.reason) return e.reason;
  const W = SAST_WORDS.evidence;
  const day = (at) => (typeof at === 'string' && /^\d{4}-\d{2}-\d{2}/.test(at) ? at.slice(0, 10) : null);
  const fill = (t, v) => t.replace(/\{(\w+)\}/g, (_m, k) => String(v[k] ?? ''));
  if (e.stale) {
    const date = day(e.stale.at ?? e.at);
    if (!date) return W.undated;
    return e.test?.outcome === 'confirmed' ? fill(W.staleReal, { date }) : fill(W.staleSafe, { date, what: e.stale.what || 'the code under it' });
  }
  if (e.state === 'confirmed') return day(e.at) ? fill(W.confirmed, { date: day(e.at) }) : W.confirmedUndated;
  if (e.state === 'shown_safe_by_test') return day(e.at) ? fill(W.shownSafe, { date: day(e.at) }) : W.undated;
  if (e.state === 'protected') return W.protected;
  return null;
}

export { kindOf as wordsKind };
