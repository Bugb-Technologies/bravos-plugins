// @comment -- "Who is in this session, for what the hooks show and do: a machine without Bravos (none: a teammate who cloned a repository that uses it), Free, a Team trial, a Team seat, or an expired licence. Installed means the Bravos CLI is on PATH, a licence is on this machine, or the Claude Code or Codex plugin is installed; a Bravos folder alone does not count, since older hooks wrote one for anyone. CI always counts as installed: Bravos's own workflows run the agents there. Read-only, dependency-free."
import { mkdirSync, readdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { cliVersion } from './update-check.mjs';
import { status as licenceStatus } from './licence.mjs';

const SNOOZE_DAYS = 7;

// @comment -- "True when the Claude Code or Codex plugin cache holds a Bravos plugin: someone installed it from a marketplace without the npm CLI."
function pluginInstalled(home) {
  if (!home) return false;
  for (const cache of [join(home, '.claude', 'plugins', 'cache'), join(home, '.codex', 'plugins', 'cache')]) {
    let entries = [];
    try {
      entries = readdirSync(cache, { withFileTypes: true });
    } catch {
      continue;
    }
    for (const e of entries) {
      if (!e.isDirectory()) continue;
      if (/^bravos/i.test(e.name)) return true;
      try {
        if (readdirSync(join(cache, e.name)).some((n) => /^bravos/i.test(n))) return true;
      } catch {
        /* unreadable marketplace folder */
      }
    }
  }
  return false;
}

// @comment -- "Whether this machine has Bravos: CI, the CLI on PATH, a licence, or a plugin install. BRAVOS_AUDIENCE=installed or none states it outright (tests, mirrors)."
export function bravosInstalled(env = process.env, licence = licenceStatus(env)) {
  if (env.BRAVOS_AUDIENCE === 'installed') return true;
  if (env.BRAVOS_AUDIENCE === 'none') return false;
  if (env.CI || env.GITHUB_ACTIONS) return true;
  if (cliVersion(env)) return true;
  if (licence && licence.state && licence.state !== 'absent') return true;
  return pluginInstalled(env.HOME);
}

// @comment -- "The audience: { kind: none | free | trial | team | expired, licence, daysLeft }. daysLeft is set for a trial."
export function audience(env = process.env, now = Math.floor(Date.now() / 1000)) {
  const licence = licenceStatus(env);
  if (!bravosInstalled(env, licence)) return { kind: 'none', licence };
  if (licence.licensed) {
    if (licence.trial) return { kind: 'trial', licence, daysLeft: Math.max(0, Math.ceil((Number(licence.trial.endsAt) - now) / 86400)) };
    return { kind: 'team', licence };
  }
  if (licence.state === 'expired') return { kind: 'expired', licence };
  return { kind: 'free', licence };
}

// @comment -- "Whether the invitation may show in this clone: the team can switch it off in the committed .bravos/config.json (\"invite\": \"off\"), and a person can snooze it for seven days (<git-common-dir>/bravos/invite.json, which no commit can write). BRAVOS_BANNER=off hides it as it hides the banner."
export function inviteAllowed(root, commonDir, env = process.env, now = Date.now()) {
  if (env.BRAVOS_BANNER === 'off') return false;
  try {
    const cfg = JSON.parse(readFileSync(join(root, '.bravos', 'config.json'), 'utf8'));
    if (cfg && cfg.invite === 'off') return false;
  } catch {
    /* no team setting: on */
  }
  if (!commonDir) return true;
  try {
    const j = JSON.parse(readFileSync(inviteFile(commonDir), 'utf8'));
    const at = Date.parse(j?.snoozedAt);
    if (j?.schema === 'bravos.invite/v1' && Number.isFinite(at) && at <= now + 60000 && now - at < SNOOZE_DAYS * 86400000) return false;
  } catch {
    /* never snoozed */
  }
  return true;
}

export const inviteFile = (commonDir) => join(commonDir, 'bravos', 'invite.json');

// @comment -- "Records that the person said 'not now' to the invitation, for seven days, in this clone's git directory. The agent runs it through hooks/invite.mjs, since a person without Bravos has no bravos command."
export function snoozeInvite(commonDir, now = new Date()) {
  if (!commonDir) return null;
  const file = inviteFile(commonDir);
  mkdirSync(join(file, '..'), { recursive: true, mode: 0o700 });
  writeFileSync(file, JSON.stringify({ schema: 'bravos.invite/v1', snoozedAt: now.toISOString() }) + '\n', { mode: 0o600 });
  return file;
}
