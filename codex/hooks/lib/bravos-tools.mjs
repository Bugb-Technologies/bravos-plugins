// @comment -- "Where Bravos keeps the tools it runs itself, and the environment that makes everything it starts use them: GuardLink (an exact-version npm dependency of the bravos package, linked here by bravos setup), bravos-cxg (the pinned release binary, its checksum verified, or a cargo build where no binary exists), and bravos-cxg's browser parts (a Python environment of Bravos's own with Playwright's Chromium). All of it sits under $BRAVOS_HOME/tools, never in the developer's own folders, so a guardlink, bravos-cxg or bravos-cxg the developer installed is neither touched nor preferred. The hooks' copy of src/bravos-tools.ts: dependency-free, file checks only, nothing is run."
import { accessSync, constants, existsSync, readFileSync, statSync } from 'node:fs';
import { homedir } from 'node:os';
import { delimiter, join } from 'node:path';
import { envKey, pathOf, withPath } from './proc.mjs';

const envKeyOfPath = (env) => envKey(env, 'PATH');

const WIN = process.platform === 'win32';

export const toolsHome = (env = process.env) => join(env.BRAVOS_HOME || join(env.HOME || homedir(), '.bravos'), 'tools');
export const toolsBin = (env = process.env) => join(toolsHome(env), 'bin');
export const cxgPythonDir = (env = process.env) => join(toolsHome(env), 'cxg-python');
export const cxgPython = (env = process.env) => join(cxgPythonDir(env), WIN ? join('Scripts', 'python.exe') : join('bin', 'python'));
export const browsersDir = (env = process.env) => join(toolsHome(env), 'playwright');
export const manifestFile = (env = process.env) => join(toolsHome(env), 'manifest.json');

const executable = (file) => {
  try {
    if (!statSync(file).isFile()) return false;
    accessSync(file, constants.X_OK);
    return true;
  } catch {
    return false;
  }
};

// @comment -- "Bravos's own copy of a tool, by its full path in $BRAVOS_HOME/tools/bin (a link bravos setup keeps current), or null when setup has not put it there. On Windows the link is a .cmd or .exe beside it."
export function ownTool(name, env = process.env) {
  const dir = toolsBin(env);
  // Windows runs only a .exe or .cmd; npm's extensionless sh shim beside them cannot run there.
  for (const file of WIN ? [`${name}.exe`, `${name}.cmd`] : [name]) {
    if (executable(join(dir, file))) return join(dir, file);
  }
  return null;
}

/** What setup recorded about the tools it installed (versions, where each came from), or {} when it has not run. */
export function readManifest(env = process.env) {
  try {
    const m = JSON.parse(readFileSync(manifestFile(env), 'utf8'));
    return m && typeof m === 'object' ? m : {};
  } catch {
    return {};
  }
}

// @comment -- "The environment for anything Bravos starts: its own tools folder first on PATH, so a hook, a replay or a script that runs guardlink or bravos-cxg by name gets Bravos's copy and never the developer's; CXG_PYTHON and PLAYWRIGHT_BROWSERS_PATH pointed at Bravos's own Python environment and Chromium when setup installed them, so bravos-cxg's browser runs use those. The Python folder itself is never put on PATH: python3 there would shadow the developer's for everything else a run starts."
// @mitigates #own-tools against #tool-substitution using #own-tool-copies -- "Bravos's tools folder goes in front of PATH for every process it starts, so a guardlink or bravos-cxg earlier on the developer's PATH is not the one Bravos runs"
export function withBravosTools(env = process.env) {
  const bin = toolsBin(env);
  const rest = pathOf(env).split(delimiter).filter((d) => d && d !== bin);
  const out = withPath(env, [bin, ...rest].join(delimiter));
  if (existsSync(cxgPython(env))) out.CXG_PYTHON = cxgPython(env);
  if (existsSync(browsersDir(env))) out.PLAYWRIGHT_BROWSERS_PATH = browsersDir(env);
  return out;
}

// @comment -- "Puts Bravos's own tools in front for this process and everything it starts (process.env, in place). Each hook entry and each script Bravos runs as a program calls it first thing, so the bare guardlink and bravos-cxg calls throughout the hooks resolve to Bravos's copies. Named prefer…, never use…: these files are linted by the repository's own ESLint, and React's rules-of-hooks fails any call to a use* function outside a component (it broke a Next.js app's CI as useBravosTools)."
export function preferBravosTools(env = process.env) {
  const next = withBravosTools(env);
  for (const k of [envKeyOfPath(next), 'CXG_PYTHON', 'PLAYWRIGHT_BROWSERS_PATH']) if (next[k] !== undefined) env[k] = next[k];
  return env;
}
