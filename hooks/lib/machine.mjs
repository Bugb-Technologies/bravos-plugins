// @comment -- "A one-way fingerprint of this machine for the account portal: sha256 of a fixed label and the operating system's own machine id (macOS IOPlatformUUID, Linux /etc/machine-id, Windows MachineGuid), so the portal can tell one machine from another for the one-free-trial rule without ever learning the id. The raw id never leaves this function. No dependency, no shell; null with a reason when the id cannot be read or would be shared (a container, a CI runner), because a shared id would wrongly refuse real people."
//
// Used by `bravos account activate` (src/account.ts) and the licence refresh
// (hooks/lib/refresh.mjs). Never throws.
//
// NULL IS AN ANSWER. The portal treats "no fingerprint" as allowed and flagged,
// never as refused, so every doubtful case below says null rather than guessing:
//   - a container (/.dockerenv, /run/.containerenv, or a container cgroup): base
//     images often ship ONE /etc/machine-id, so every container from an image
//     would look like the same machine;
//   - a CI runner (CI=true): the same, for every job on a shared image;
//   - an id that is empty, all zeros, or the wrong shape.

import { createHash } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { existsSync, readFileSync } from 'node:fs';

export const MACHINE_LABEL = 'bravos-machine-v1:';
const ID_RE = /^[0-9a-fA-F-]{16,64}$/;

const readText = (file) => {
  try {
    return readFileSync(file, 'utf8').trim();
  } catch {
    return null;
  }
};

/** Whether this process runs in a container, from the markers the common runtimes leave. */
export function inContainer({ exists = existsSync, read = readText } = {}) {
  if (exists('/.dockerenv') || exists('/run/.containerenv')) return true;
  const cgroup = read('/proc/1/cgroup') ?? '';
  return /docker|kubepods|containerd|libpod|lxc/.test(cgroup);
}

/** The operating system's own machine id, unhashed, or null. Kept inside this module. */
export function osMachineId({ platform = process.platform, read = readText, exec = execFileSync } = {}) {
  try {
    if (platform === 'darwin') {
      const out = String(exec('/usr/sbin/ioreg', ['-rd1', '-c', 'IOPlatformExpertDevice'], { encoding: 'utf8', timeout: 2000, stdio: ['ignore', 'pipe', 'ignore'] }));
      return out.match(/"IOPlatformUUID"\s*=\s*"([^"]+)"/)?.[1] ?? null;
    }
    if (platform === 'linux') return read('/etc/machine-id') || read('/var/lib/dbus/machine-id') || null;
    if (platform === 'win32') {
      const out = String(exec('reg', ['query', 'HKLM\\SOFTWARE\\Microsoft\\Cryptography', '/v', 'MachineGuid'], { encoding: 'utf8', timeout: 2000, stdio: ['ignore', 'pipe', 'ignore'], windowsHide: true }));
      return out.match(/MachineGuid\s+REG_SZ\s+(\S+)/)?.[1] ?? null;
    }
    return null;
  } catch {
    return null;
  }
}

let cached = null;

/**
 * This machine's fingerprint: { key, reason }. `key` is 64 lowercase hex or
 * null; `reason` says why it is null ('container', 'ci', 'unreadable').
 * Memoised for the process; tests pass `deps` and bypass the cache.
 */
export function machineFingerprint(env = process.env, deps = null) {
  if (!deps && cached) return cached;
  const d = deps ?? {};
  let answer;
  if (env.CI === 'true' || env.CI === '1') answer = { key: null, reason: 'ci' };
  else if (inContainer(d)) answer = { key: null, reason: 'container' };
  else {
    const id = osMachineId(d);
    const clean = typeof id === 'string' ? id.trim() : '';
    answer =
      ID_RE.test(clean) && !/^[0-]+$/.test(clean)
        ? { key: createHash('sha256').update(MACHINE_LABEL + clean.toLowerCase()).digest('hex'), reason: null }
        : { key: null, reason: 'unreadable' };
  }
  if (!deps) cached = answer;
  return answer;
}
