# Bravos plugins

Bravos 1.37.0 for the coding agent you already use. Each plugin carries the same 20
skills and the guardlink MCP registration. The plugin ships hook scripts where
supported; the session-start briefing loads by itself where the agent supports it. In Claude Code, Codex and Antigravity the plugin also
reads a security decision record before the first edit to the code it covers, and
shows threat and record cards after an edit.

**External toolchain required.** The plugin registers `bravos guardlink mcp` over stdio;
it does not bundle the GuardLink server executable. The plugin installer installs
only the skills, hook scripts and MCP registration, not Bravos or its external
CLIs. You install Bravos separately (`npm install -g @bugb-technologies/bravos`),
then run `bravos setup`: it installs Bravos's own GuardLink and bravos-cxg under
`~/.bravos/tools` (bravos-cxg from its release binary, checked against a pinned SHA-256),
which is what the hooks and the MCP launchers run. The code graph, when used, is a separate Bravos-managed bundle installed by
`bravos setup` (or a manual `codegraph-mcp` on PATH); it is not bundled in the
plugin. This plugin registers only GuardLink; repository setup can additionally
register bravos-cxg and the code graph when installed.

**Claude Code version:** requires Claude Code >=2.1.328. The manifest declares
this minimum in `engines.claude-code` and includes `network.hosts`, introduced
in that version. This allowed-domain list is disclosure metadata, not a firewall:
it neither allows nor blocks traffic. The manifest lists concrete default hosts,
including loopback test targets. User-authorized remote test targets, custom
model/registry/account endpoints and artifact download URLs returned by the portal
cannot be enumerated in this static list. Claude rejects a bare `*` host entry.
The list is therefore not an exhaustive inventory of configured destinations.
It does not authorize requests to any host. Non-loopback testing still requires
the scope and typed authorization described below.

**First, install the CLI** (Node 20 or newer). The skills drive it:

```bash
npm install -g @bugb-technologies/bravos
```

Then install the plugin for your agent:

| Agent | Install |
| --- | --- |
| Claude Code | `claude plugin marketplace add Bugb-Technologies/bravos-plugins` then `claude plugin install bravos@bravos` |
| Codex | `codex plugin marketplace add Bugb-Technologies/bravos-plugins` then `/plugins` in Codex and install Bravos |
| GitHub Copilot CLI | `copilot plugin marketplace add Bugb-Technologies/bravos-plugins` then `copilot plugin install bravos@bravos` |
| VS Code (agent plugins) | add `Bugb-Technologies/bravos-plugins` to `chat.plugins.marketplaces`, then install Bravos from the Agent Customizations view |
| Gemini CLI | `gemini extensions install https://github.com/Bugb-Technologies/bravos-plugins` |
| Antigravity | `agy plugin install https://github.com/Bugb-Technologies/bravos-plugins` |
| Cursor (Teams and Enterprise) | Dashboard → Plugins → Import from Repo → `https://github.com/Bugb-Technologies/bravos-plugins` |

You do not need a plugin: `bravos setup` in a repository installs the same skills,
hooks and MCP wiring for every agent it finds, and commits them with the code.

## Where data goes

Bravos runs on your machine. Its skills, its session hook and the CLI they call
can reach these destinations (some features are optional):

- **account.bugb.io:**
  - `bravos account activate` signs this machine in once, in the browser. The
    portal records the machine under its name (its hostname), so you and your
    team's owners and admins can see it and sign it out.
  - While the machine is signed in, Bravos renews its licence there automatically,
    every few days: the session hook or the CLI sends the machine's secret, and the
    portal records the time, your CLI version and a one-way digest of your IP
    address. Licences for CI and licences imported from a file are never renewed.
  - `bravos setup` downloads the SAST analyzer and the code graph with your licence,
    using artifact download URLs returned by the portal.

  Your licence and machine details go there; your code does not.
- **GitHub (github.com and api.github.com by default):** the session briefing uses
  `gh`, if it is installed and signed in, to list open pull requests in your repository. The CI workflows `bravos setup --ci`
  writes run on GitHub Actions in your own repository.
- **A test target you own:** `bravos-prove` and `bravos-recheck` send test
  requests through bravos-cxg. Loopback by default; any other host only with a reviewed
  `.guardlink/scope.yaml` and your own typed authorization naming it. Loopback
  includes `localhost`, `127.0.0.1` and `[::1]`; authorized targets can have any host.
- **A model API, only if you agree:** GuardLink's optional model-provider defaults
  are `api.anthropic.com`, `api.openai.com`, `generativelanguage.googleapis.com`,
  `openrouter.ai` and `api.deepseek.com`. Local models and custom base URLs are
  configurable. Bravos runs bravos-cxg for scans only and never asks it to generate probes
  with a model.
  The skill asks before it spends; requests can include code or threat-model context.
- **Installing Bravos's own tools (`bravos setup`, which you or your agent run):**
  - GuardLink comes with the bravos package from `registry.npmjs.org`, which the
    session briefing also checks for Bravos updates.
  - bravos-cxg's release binary comes from `github.com` (served from
    `release-assets.githubusercontent.com`) and is kept only if its SHA-256 matches
    the pinned one. Where the release has no binary for your platform, bravos-cxg is built
    with cargo from `crates.io`, `index.crates.io` and `static.crates.io`.
  - bravos-cxg's browser parts, about 800 MB once per bravos-cxg release: the Python packages in
    Bravos's lock, each checked by SHA-256, from `pypi.org` and
    `files.pythonhosted.org`, and Playwright's Chromium from `cdn.playwright.dev`
    (or its mirror `playwright.download.prss.microsoft.com`). `BRAVOS_NO_FETCH`
    skips these downloads; GuardLink needs none.
- **Optional desktop notifier:** with notifications enabled on macOS, Bravos setup
  downloads its signed notifier from `pub-e89c47f816b54f5c8e6c54335574be9b.r2.dev`.

Configured registries, GitHub Enterprise, account origins, model base URLs and
artifact mirrors can use other hosts. None of these dependencies is installed by
the plugin installer itself.

The threat model, test results and reports stay in your repository. Bugb keeps
nothing from your sessions.

## Plans

The research loop is free for one researcher, in any number of repositories. The pre-PR gate
and autopilot, CI and nightly workflows, scheduled upkeep, workspaces, campaigns,
pentests, SAST, the code graph, decision records for each module, and tickets and
attribution in the dashboard are on the Team plan: `bravos account activate` starts a
30-day trial with no card. See [how licensing works](https://docs.bugb.io/bravos/concepts/how-licensing-works/).

## Docs

[docs.bugb.io/bravos](https://docs.bugb.io/bravos/)

## Licence

Bravos Software Licence: see [LICENSE](LICENSE). This repository is generated from
the Bravos release; changes go into Bravos itself, not here.
