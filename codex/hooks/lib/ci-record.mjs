// @comment -- "What the CI licence exchange decided for this job, so a job of several steps and processes asks the account portal once. The exchange (./ci-exchange.mjs) runs in the first process that needs the licence; every later process in the job, including one a later step starts with only the job's environment, finds the decision here. The record lives in the runner's per-job temporary folder ($RUNNER_TEMP, else the system temp folder), sealed with AES-256-GCM under a key derived (HKDF-SHA256) from the pasted BRAVOS_LICENCE secret and the job's identity, and named by a second key from the same derivation. The renewed licence is plaintext only in memory: the file holds ciphertext that only a holder of the pasted secret can open, and a holder of the pasted secret can ask the portal for a renewed copy anyway, so the file gives no one more than they already have. Code under test that runs without the secret (replay starts the app with env -i) reads nothing it can use. Nothing here is logged, cached or written to the workspace. Dependency-free (node builtins only) because licence.mjs reads it on every find()."
import { createCipheriv, createDecipheriv, createHmac, hkdfSync, randomBytes } from 'node:crypto';
import { chmodSync, readFileSync, renameSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { isAbsolute, join } from 'node:path';

export const RECORD_VERSION = 1;
/** A decision that is not a renewed licence (refused, or the portal could not be reached) is kept for one hosted job at most. */
export const RECORD_MAX_SECONDS = 6 * 3600;
const RECORD_PREFIX = 'bravos-ci-licence-';
const INFO = 'bravos ci licence exchange record v1';
const MAX_RECORD_BYTES = 32 * 1024;
const KINDS = ['renewed', 'refused', 'unavailable'];

// @comment -- "Whether this process runs in CI: CI=true (or 1, yes), which GitHub Actions, GitLab CI, Buildkite, CircleCI and most others set, or GITHUB_ACTIONS=true. Only CI exchanges a CI licence; a laptop with BRAVOS_LICENCE set keeps today's behaviour."
export const inCi = (env = process.env) => /^(true|1|yes)$/i.test(String(env.CI ?? '').trim()) || env.GITHUB_ACTIONS === 'true';

// @comment -- "The job this process belongs to, as the CI system names it: GitHub Actions run, attempt and job; GitLab's job id; Buildkite's and CircleCI's job ids; Jenkins' build tag. A re-run is a new attempt and so a new record. A CI system with none of these gets the empty identity, and the record's own age limit is then what ends it."
export function jobIdentity(env = process.env) {
  if (env.GITHUB_RUN_ID) return ['github', env.GITHUB_REPOSITORY ?? '', env.GITHUB_RUN_ID, env.GITHUB_RUN_ATTEMPT ?? '', env.GITHUB_JOB ?? ''].join('\u001f');
  if (env.CI_JOB_ID) return ['gitlab', env.CI_PROJECT_ID ?? '', env.CI_JOB_ID].join('\u001f');
  if (env.BUILDKITE_JOB_ID) return ['buildkite', env.BUILDKITE_JOB_ID].join('\u001f');
  if (env.CIRCLE_WORKFLOW_JOB_ID) return ['circleci', env.CIRCLE_WORKFLOW_JOB_ID].join('\u001f');
  if (env.BUILD_TAG) return ['jenkins', env.BUILD_TAG].join('\u001f');
  return 'ci';
}

/** The folder the record lives in: the runner's per-job temporary folder when the CI system gives one, else the system's. */
export function recordDir(env = process.env) {
  const runnerTemp = String(env.RUNNER_TEMP ?? '').trim();
  return runnerTemp && isAbsolute(runnerTemp) ? runnerTemp : tmpdir();
}

const keysFor = (secret, job) => {
  const okm = Buffer.from(hkdfSync('sha256', Buffer.from(String(secret), 'utf8'), Buffer.from(job, 'utf8'), Buffer.from(INFO, 'utf8'), 64));
  return { seal: okm.subarray(0, 32), name: okm.subarray(32, 64) };
};

/** The record's file for this secret and this job. The name is a keyed hash, so it says nothing about either. */
export function recordPath(env, secret) {
  const job = jobIdentity(env);
  const { name } = keysFor(secret, job);
  return join(recordDir(env), RECORD_PREFIX + createHmac('sha256', name).update('record').digest('hex').slice(0, 32));
}

// @exposes #ci-licence-exchange to #ci-licence-exposure [medium] cwe:CWE-312 -- "The day's licence is left on the runner for the job's later steps, where the code under test could look for it. Technical: Entry: writeRecord() after the exchange. Input: the day's licence from the portal. Sink: writeFileSync in $RUNNER_TEMP (else the system temp folder), which every process of the runner's user can read, the code under test included."
// @mitigates #ci-licence-exchange against #ci-licence-exposure using #sealed-job-record -- "AES-256-GCM under HKDF(pasted secret, job identity); the file name is a keyed hash; mode 0600; nothing in the workspace"
// @comment -- "Seals and writes the decision for this job: {kind: renewed, token, until} | {kind: refused, code, upgrade} | {kind: unavailable}, with the time. AES-256-GCM, a fresh 96-bit nonce, the job identity as additional data; written 0600 through a temporary sibling and a rename, so a reader never sees half of it. Best effort: a record that cannot be written only means a later process asks the portal again."
export function writeRecord(env, secret, record, now = Math.floor(Date.now() / 1000)) {
  if (!KINDS.includes(record?.kind)) throw new Error(`not a CI licence record kind: ${record?.kind}`);
  const job = jobIdentity(env);
  const { seal } = keysFor(secret, job);
  const iv = randomBytes(12);
  const c = createCipheriv('aes-256-gcm', seal, iv);
  c.setAAD(Buffer.from(job, 'utf8'));
  const body = Buffer.concat([c.update(JSON.stringify({ v: RECORD_VERSION, ...record, at: now }), 'utf8'), c.final()]);
  const file = recordPath(env, secret);
  const tmp = `${file}.tmp-${process.pid}-${randomBytes(4).toString('hex')}`;
  try {
    writeFileSync(tmp, Buffer.concat([iv, c.getAuthTag(), body]).toString('base64') + '\n', { mode: 0o600, flag: 'wx' });
    try {
      chmodSync(tmp, 0o600);
    } catch {
      /* best effort on platforms without modes */
    }
    renameSync(tmp, file);
    return file;
  } catch {
    try {
      rmSync(tmp, { force: true });
    } catch {
      /* nothing to remove */
    }
    return null;
  }
}

// @comment -- "Reads this job's decision, or null: a missing, unreadable, foreign (another secret or another job: the key does not open it), tampered (GCM refuses it), malformed or stale record is no record, and the caller then behaves as if no exchange had run. A renewed licence is returned for the caller to verify; a refusal or an unreachable portal is kept for RECORD_MAX_SECONDS. Never throws."
export function readRecord(env, secret, now = Math.floor(Date.now() / 1000)) {
  try {
    const job = jobIdentity(env);
    const { seal } = keysFor(secret, job);
    const raw = readFileSync(recordPath(env, secret), 'utf8').trim();
    if (!raw || raw.length > MAX_RECORD_BYTES) return null;
    const buf = Buffer.from(raw, 'base64');
    if (buf.length < 12 + 16 + 2) return null;
    const d = createDecipheriv('aes-256-gcm', seal, buf.subarray(0, 12));
    d.setAAD(Buffer.from(job, 'utf8'));
    d.setAuthTag(buf.subarray(12, 28));
    const rec = JSON.parse(Buffer.concat([d.update(buf.subarray(28)), d.final()]).toString('utf8'));
    if (!rec || typeof rec !== 'object' || rec.v !== RECORD_VERSION || !KINDS.includes(rec.kind) || typeof rec.at !== 'number') return null;
    if (rec.at > now + 60) return null;
    if (rec.kind === 'renewed') return typeof rec.token === 'string' && rec.token ? rec : null;
    if (now - rec.at > RECORD_MAX_SECONDS) return null;
    return rec;
  } catch {
    return null;
  }
}
