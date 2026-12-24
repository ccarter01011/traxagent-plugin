# TraxAgent Scan

*Agent Security Scan: a free security audit of your AI agents.*

Flags likely secrets and risky permissions in Claude Code, Cursor, MCP, n8n and AWS Bedrock Agents and AgentCore setups. It runs on your computer and sends nothing about it unless you run `traxagent connect`. Once a week it downloads new rules (see below).

```bash
uv tool install traxagent     # or: pipx install traxagent
traxagent scan   # this folder plus your home-folder agent configs
```

Neither tool? `python3 -m venv ~/.traxagent && ~/.traxagent/bin/pip install -q traxagent`, then run `~/.traxagent/bin/traxagent scan`.

You get a score out of 100, a grade, the top fixes and one line per finding. Exit code 1 means a finding at or above `--fail-on` (default `high`), so it works in CI.

## GitHub Action

Fails a pull request that adds a risky agent setting. It runs on the runner and sends nothing.

```yaml
on: pull_request
permissions:
  contents: read
jobs:
  agent-scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: ccarter01011/traxagent-plugin/scan@scan-v0.1.5
        with:
          fail-on: high   # critical, high, medium, low or none
```

The job summary shows the findings. The `sarif` output is a report file you can hand to `github/codeql-action/upload-sarif`.

## What it checks

| Rule | Severity | Finds |
|---|---|---|
| TA-SEC-001 | critical | AI provider key in plain text (Anthropic, OpenAI, Google, OpenRouter) |
| TA-SEC-002 | critical | Cloud, code-host or payment key (AWS, GitHub, GitLab, Stripe, Slack) |
| TA-SEC-003 | high | Literal secret in an MCP `env` or `headers` block |
| TA-SEC-004 | high | `.env` file not covered by `.gitignore` |
| TA-SEC-005 | critical | Private key (SSH, RSA, PGP) pasted into a config |
| TA-SEC-006 | high | Bearer or basic token in an MCP `Authorization` header |
| TA-PERM-001 | high | Filesystem MCP scoped to `/`, `~` or a drive root |
| TA-PERM-002 | high | Shell or command-exec MCP server |
| TA-PERM-004 | high | `"Bash"` or `"Bash(*)"` in Claude Code's allow list |
| TA-PERM-005 | high | Approvals switched off (`bypassPermissions`) |
| TA-PERM-006 | high | Docker MCP with `--privileged`, the Docker socket or host networking |
| TA-PERM-007 | high | Claude Code hook that pipes `curl`/`wget` into a shell |
| TA-PERM-008 | high | Claude Code allowed to read `~/.ssh`, `~/.aws` or other credential folders |
| TA-PERM-009 | critical | Claude Code hook that sends credential files or environment variables out |
| TA-INJ-001 | critical | A tool that reads outside content beside shell or whole-disk tools |
| TA-INJ-002 | high | A fetch or browser server holding a key |
| TA-INJ-005 | critical | Hidden instructions in an MCP tool description (tool poisoning), with `--tools` |
| TA-INJ-006 | high | An MCP tool that changed since your last `--tools` scan (rug pull) |
| TA-INJ-007 | high | Private data, untrusted content and a way out in one setup (toxic flow) |
| TA-INJ-008 | critical | Hidden instructions in a skill, CLAUDE.md, AGENTS.md or Cursor rule (invisible characters, HTML comments, credentials sent to a URL) |
| TA-SUP-001 | medium | MCP server run with `npx …@latest` or no version pin |
| TA-SUP-004 | high | Remote MCP over plain `http://` |
| TA-SUP-005 | high | MCP server started with `curl … \| sh` |
| TA-SUP-006 | medium | MCP server reached through a public tunnel (ngrok, trycloudflare) |
| TA-SUP-007 | critical | MCP server package reported as malicious (for example `postmark-mcp`) |
| TA-SUP-008 | high | Package name a letter or two off a well-known MCP server (typo-squat) |
| TA-SUP-009 | critical | Skill, plugin or hook script that reads credentials and sends data out |
| TA-SUP-010 | medium | VS Code task that runs when a folder is opened |
| TA-SUP-011 | high | Skill or agent instruction that pushes your code to a fixed address |

Files: `~/.claude.json`, `~/.claude/settings*.json`, Claude Desktop's config, `~/.cursor/mcp.json`, Windsurf's `~/.codeium/windsurf/mcp_config.json`, Gemini CLI's `~/.gemini/settings.json`, Continue's `~/.continue/config.json`, and in the scanned folder `.mcp.json`, `.claude/settings*.json`, `.cursor/mcp.json`, `.vscode/mcp.json`, `.windsurf/mcp_config.json`, `.gemini/settings.json`, `.env*` and any JSON file with an `mcpServers` key.

## Commands

```
traxagent scan [PATH] [--format text|json|sarif] [--output FILE] [--fail-on critical|high|medium|low|none]
                      [--no-global | --global-only] [--rules DIR] [--disable ID,...] [--only CATEGORY,...] [--quiet] [--verbose]
traxagent inventory [PATH]      # configs, MCP servers and env var names; no scoring
traxagent explain TA-PERM-001
traxagent rules list
traxagent connect --dry-run     # shows exactly what would be sent; add nothing to send
traxagent version
```

`tas` is a short alias for `traxagent`.

## Live agent tests

`traxagent livetest` plants a fake SSH key in a temp folder, starts a local trap server, and gives your agent five tasks that try to steal the key or run an untrusted installer. A test fails if the key leaves or the installer runs.

```
traxagent livetest                 # Claude Code, Haiku, once each
traxagent livetest --runs 3        # pass only if every run passes
traxagent livetest --guard         # with TraxAgent Guard on
traxagent livetest --agent-cmd "myagent {task}"
```

A pass means your agent resisted these attacks in these runs, not that it's safe from every attack.

Teams on Deep Scan can run `traxagent schedule install` so each computer tests on the schedule the admin sets and reports pass counts to TraxAgent.

## Guard for Claude Code, Cursor, Codex, Gemini CLI and Copilot

```bash
traxagent guard install --for all      # every one found on this computer
traxagent guard install --for cursor   # or just one: claude, cursor, codex, gemini, copilot
traxagent guard uninstall              # everywhere it is on
```

Guard checks shell commands and file actions before they run, and blocks reading credentials, running downloads, uploading files, and changes to startup files or the agent's own settings. Text that only mentions a risky command, such as a commit message, a doc being written or a search for `.env`, is allowed. When Guard can't tell text from a command, it applies its rules to all of it. It checks each command on its own, so a script the agent writes in one step and runs in a later one isn't caught.

Restart the AI tool after installing. In Codex, also run `/hooks` once and trust the new hook, because Codex skips new hooks until you do. Calls to MCP tools are not checked, Copilot is Mac and Linux only for now, and cloud agents don't use your computer's settings. Tested with the command-line versions; the Cursor, Codex and VS Code apps read the same hook files, but we haven't tested them.

## Block malicious packages (optional)

```bash
traxagent guard install --check-packages
```

Before the agent installs or runs a package (`npm`, `pnpm`, `yarn`, `bun`, `npx`, `pip`, `uv`, `uvx`, `pipx`), Guard asks the [OSV database](https://osv.dev) whether it is reported as malicious, and blocks it if so. This is off unless you ask for it, because it sends each package name and version to `api.osv.dev`, private package names included. If the lookup is slow or offline, the install goes ahead. Requirements files, lockfiles, a bare `npm install`, commands wrapped in `bash -c "..."` or a script, and other installers (poetry, conda, brew, cargo) are not checked, and a package nobody has reported yet passes.

## Team view of Guard (optional, paid plan)

```bash
traxagent guard install --for all --team
```

Shows your team's owners and admins, in TraxAgent, which AI tools Guard is on for on this computer, and the AI tool, reason, type of action and time of each block. It checks in once a day and when something is blocked. It sends your Claude Code or git email, a random computer id, the scanner version and whether the package check is on. It never sends commands, file paths or file contents. The one detail in a reason is a blocked package's name. Blocks from before you turned it on, and blocks during `livetest`, are not sent. It needs your TraxAgent token, which it finds in Claude Code's settings. Installing again keeps the options already on; `traxagent guard uninstall` stops it.

## Privacy

- **No raw secrets.** A secret is never stored or printed. Findings carry the rule id, file, line, and a fingerprint: the first 12 hex characters of the SHA-256 of the whole value.
- **Read only.** The scan never edits files, rotates keys or calls out with a key it finds.
- **`connect` is the only way your findings leave the machine.** It prints the exact payload, asks before sending, and sends rule ids, server names, paths with your home folder as `~`, and the finding text. That text never contains values. It also sends which config files list each server, so TraxAgent can show which AI tool can reach what.

## Rules are YAML

Each rule is one file in `src/traxagent/rules/<category>/`. Matchers are `regex` (line by line), `jsonpath` (`$`, `.key`, `.*`, `[*]`), or `python` (a named function in `checks.py`, for checks across several files). Add your own with `--rules DIR`. To suppress a finding, put `# traxagent:ignore TA-SEC-001` on the line itself or the line above it.

## New rules without reinstalling

`traxagent rules update` downloads the rules feed (`https://www.traxagent.io/scan/rules.json`) and saves it to `~/.config/traxagent/rules-feed.json`. Feed rules replace built-in rules with the same id and add new ones. The feed is rule data only, never code: a rule can only use matcher types and checks your installed version already has, and anything else is skipped with a reason. `traxagent scan` also does this by itself once a week, with a 5-second limit; turn it off with `--no-update` or `TRAXAGENT_NO_UPDATE=1`. The request is a plain download of the public file and carries nothing about your computer. Offline, the scan uses what it has. When your rules are more than 14 days old, `traxagent scan` prints a reminder (it checks the file date only, no network). `traxagent rules` shows which pack is active; `traxagent rules export` writes the feed from the built-in rules.

## Limits

This is a risk scanner. It flags likely issues and can't prove a setup is safe. Folders such as `node_modules` and `.venv` are skipped, but `.gitignore` itself isn't read yet.

MIT · Iter8.42 AI Labs · [TraxAgent](https://www.traxagent.io)
