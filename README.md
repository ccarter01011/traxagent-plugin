# TraxAgent: AI spend and agent security for your AI tools

[![MCP Registry](https://img.shields.io/badge/MCP%20Registry-io.traxagent%2Ftraxagent-blue)](https://registry.modelcontextprotocol.io)  [![TraxAgent MCP connector](https://glama.ai/mcp/connectors/io.traxagent/traxagent/badges/score.svg)](https://glama.ai/mcp/connectors/io.traxagent/traxagent)  [![Listed on mcpservers.org](https://mcpservers.org/badge.svg)](https://mcpservers.org/servers/ccarter01011/traxagent-plugin)  [![check](https://github.com/ccarter01011/traxagent-plugin/actions/workflows/check.yml/badge.svg)](https://github.com/ccarter01011/traxagent-plugin/actions/workflows/check.yml)  [![License: MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)  ![Read-only](https://img.shields.io/badge/tools-read--only-blue)

**Two open tools for teams that build with AI.** See who spent your AI budget and what to fix, and check your agents for risky access before someone else does.

**Pick a tool.** Each has its own section below; click a badge to jump to it.

| | [![AI spend](https://img.shields.io/badge/1-AI%20SPEND-2563eb?style=for-the-badge)](#ai-spend) | [![Agent Security Scan](https://img.shields.io/badge/2-AGENT%20SECURITY%20SCAN-c2410c?style=for-the-badge)](#agent-security-scan) |
|---|---|---|
| **Answers** | Who spent our AI budget, and what should we fix? | Which of our agents can leak a key or reach too much? |
| **Covers** | Claude, OpenAI and Gemini APIs, Claude Code, Codex, Cursor, seats | Claude Code, Claude Desktop, Cursor, Windsurf, Gemini CLI, MCP, n8n, AWS Bedrock Agents and AgentCore |
| **Runs** | In Claude, ChatGPT, Cursor or VS Code, read-only | On your computer, offline; JSON and SARIF for CI |
| **Start** | `/plugin marketplace add ccarter01011/traxagent-plugin` | [Install it, or a one-line quick look](#two-ways-to-run-it) |

---

<picture><img src="https://raw.githubusercontent.com/ccarter01011/traxagent-plugin/main/assets/section-spend.svg" width="100%" alt="1. AI spend: who spent your AI budget, and what to fix first"></picture>

## AI spend

<a href="https://raw.githubusercontent.com/ccarter01011/traxagent-plugin/main/assets/demo.gif" title="Open full size"><img src="https://raw.githubusercontent.com/ccarter01011/traxagent-plugin/main/assets/demo.gif" width="440" alt="Asking Claude what each team spent on AI last week, then which cost cuts it recommends, answered by TraxAgent"></a>
<details><summary><b>＋ Enlarge</b> (click again to close ✕)</summary>

<img src="https://raw.githubusercontent.com/ccarter01011/traxagent-plugin/main/assets/demo.gif" width="100%" alt="Asking Claude what each team spent on AI last week, enlarged">

</details>

*Two questions, answered from the sample company: what each team spent last week, then which cost cuts to make first. The second answer ranks the fixes by effort, not just by size, so the safe config changes come before the ones that need a quality test.*

Your teams may pay for AI in 5 places or more: the Anthropic, OpenAI and Gemini APIs, Claude Code or Codex, Cursor, and Claude or ChatGPT seats. Each vendor's console is correct about its own slice and blind to the rest. [TraxAgent](https://www.traxagent.io/?ref=github-plugin) pulls them into one place every night, by team and by person, and an AI review tells you where you're overpaying, with the monthly cost and the exact change for each fix.

This repo is the Claude Code plugin. The same read-only server, `https://www.traxagent.io/mcp`, also works in Claude, ChatGPT, Cursor, VS Code and any MCP client: see [Use it in other AI tools](#use-it-in-other-ai-tools).

### Try it in 30 seconds, no account

After installing (below):

- **`/traxagent:spend-audit`** shows what your own Claude Code use costs at API prices, by model, project, day and session, plus your cache hit rate and what one model tier down would save. Claude reads Claude Code's local logs with its own tools and sends nothing anywhere.
- **Ask about a sample company:** "Using TraxAgent demo, what did we spend on AI last week by team?" The `ai-spend-demo` server answers from sample data with no sign-in, so you can see every tool before connecting your own.

### What you can do

- **Get a ranked savings plan.** "What cost cuts do you recommend across our AI spend?" TraxAgent groups every fix it found by kind, puts the no-risk changes first (Batch API for scheduled jobs, newer model versions at a lower price), then the bigger ones that need a check (prompt caching, a cheaper model where your own outcomes show it does as well), each with its monthly range.
- **Ask about spend in plain English.** "What did we spend on AI last week, by team?" "Which API key is using the most Opus?" "Why did spend jump on Tuesday?"
- **Ship the fixes.** "What's the biggest cost fix, and can you ship it here?" Claude pulls the fix's steps from TraxAgent, makes the change in your repo and opens a pull request that states the monthly saving.
- **Check if the pricier model is worth it.** "Does Sonnet do our code reviews as well as Opus?" Tag tasks with an outcome, and TraxAgent compares each model's success rate and cost per success by task type.
- **See spend while you work.** The spend status line shows this session's cost, your 5-hour and weekly Claude Code limit use, and, with an account, your spend cap and the day you'll reach it at your current pace.

**Behind the plugin is a full dashboard.** <sub>[Open the live demo](https://www.traxagent.io/demodashboard?ref=github-plugin)</sub> The answers come from [TraxAgent](https://www.traxagent.io/?ref=github-plugin), which also has a dashboard for your team: spend by team and person, fixes ranked in dollars, budgets and caps, an AI registry, and finance reports. [Click around the demo](https://www.traxagent.io/demodashboard?ref=github-plugin), no sign-up.

<a href="https://raw.githubusercontent.com/ccarter01011/traxagent-plugin/main/assets/platform.gif" title="Open full size"><img src="https://raw.githubusercontent.com/ccarter01011/traxagent-plugin/main/assets/platform.gif" width="440" alt="The TraxAgent dashboard on sample data: overview, recommendations, cost explorer, developers, AI registry and the AI assistant"></a>

<details><summary><b>＋ Enlarge the dashboard preview</b> (click again to close ✕)</summary>

<img src="https://raw.githubusercontent.com/ccarter01011/traxagent-plugin/main/assets/platform.gif" width="100%" alt="The TraxAgent dashboard on sample data, enlarged">

</details>

Example answer:

```
AI spend, Nov 10–16: $1,842.47 total (about $263.21/day, list prices)

| Team                 | Spend   |
|----------------------|---------|
| Backend Team         | $126.73 |
| FrontEnd Team        |  $98.10 |
| Data Science         | $214.06 |
| Viper Team           | $231.67 |
| Atlas Team           |  $11.13 |
| APIs (Prod)          | $431.28 |
| APIs (other)         | $218.42 |
| AWS Bedrock Seats    | $511.08 |

Biggest open cost fix: none right now.
```

And the savings question, on the sample company:

```
You: Using TraxAgent: what cost cuts do you recommend across our AI spend?

$9.2k–18.7k a month of $39.0k is avoidable. Ranked by effort, not size:

1. Batch API for 2 nightly Data jobs   $2.8k–4.0k   runs at 01:00 UTC, no one waits
2. Newer versions: Sonnet 4.6 → 5.5     $1.9k–3.4k   cheaper per token, same family
3. Opus → Sonnet for CI code review     $772         85% vs 86% success, half the cost
4. Prompt caching on 16 keys            $5.1k–14.1k  hit rate under 30% on most

Do the first two this week: config changes with no quality risk.
Caching is the big prize, and one key's cache broke on Nov 6.
```

#### More questions worth asking

| Ask | What you get |
|---|---|
| "What cost cuts do you recommend across our AI spend?" | Every fix grouped by kind and ranked by effort, with the monthly range and the safe ones first |
| "Which fix should we ship first, and can you do it here?" | The steps for the top fix; Claude makes the change in this repo and opens a pull request with the saving |
| "Is Opus worth it for our code reviews, or would Sonnet do?" | Success rate and cost per success for each model on that task, from your own outcomes |
| "Why did AI spend jump on Tuesday?" | The key, model and team behind the jump, and whether a cache broke or a loop ran away |
| "How much did each person spend this month, across Claude Code, Codex and Cursor?" | Spend per person, listed A to Z (not ranked), with their team and a split by tool |
| "Which AI tools have no owner or aren't approved?" | The AI registry: every key, coding agent, seat plan and app in use, with what needs a look |
| "Which API keys haven't been used in 30 days?" | Keys to revoke, from the registry's last-used dates |
| "If we moved this traffic to Sonnet 5.5, what would it cost?" | Last month's real usage replayed at the other model's list prices |

### Install in Claude Code

In Claude Code:

```
/plugin marketplace add ccarter01011/traxagent-plugin
/plugin install traxagent@traxagent
```

Then run `/mcp`, pick `plugin:traxagent:ai-spend`, choose **Authenticate** and sign in to TraxAgent in your browser. There's no token to copy. The MCP server is on TraxAgent's paid plans.

If this saved you a budget meeting, a ⭐ on this repo helps other teams find it.

No account yet? [Set one up in about 5 minutes](https://www.traxagent.io/setup?ref=github-plugin) by pasting a read-only admin key. TraxAgent is free up to $100 a month of AI spend.

### Use it in other AI tools

Every option below signs in with your TraxAgent account (OAuth). Access is read-only and there's no token to copy.

| Tool | How to add TraxAgent |
|---|---|
| **Claude** (web, desktop) | [**Open TraxAgent in Claude's connector directory**](https://claude.ai/directory/connectors/traxagent), choose Connect, then sign in. |
| **ChatGPT** | Plugins → **Add** → **Add custom MCP server**. URL: `https://www.traxagent.io/mcp`, Authentication: OAuth. Create it, sign in, then mention **@TraxAgent** in a chat. |
| **Cursor** | [**Add to Cursor**](https://cursor.com/en/install-mcp?name=traxagent&config=eyJ1cmwiOiJodHRwczovL3d3dy50cmF4YWdlbnQuaW8vbWNwIn0=), then sign in when Cursor asks. Also on [Cursor Directory](https://cursor.directory/plugins/traxagent). |
| **VS Code / GitHub Copilot** | [**Add to VS Code**](https://vscode.dev/redirect/mcp/install?name=traxagent&config=%7B%22type%22%3A%22http%22%2C%22url%22%3A%22https%3A%2F%2Fwww.traxagent.io%2Fmcp%22%7D), sign in, then use it from Copilot chat in agent mode. |
| **Gemini CLI** | `gemini extensions install https://github.com/ccarter01011/traxagent-plugin`, then sign in when asked. |
| **Codex** | `codex plugin marketplace add ccarter01011/traxagent-plugin`, then install TraxAgent from Plugins in the ChatGPT desktop app. |
| **Any MCP client** (Windsurf and others) | Add `https://www.traxagent.io/mcp` as a remote (streamable HTTP) MCP server. Clients that support OAuth sign in. Others can send a read-only API token from [API and MCP](https://www.traxagent.io/app/api). |

It's also listed in the official MCP Registry as `io.traxagent/traxagent`.

### Look first, no sign-up (about 2 minutes each)

1. [Free audit](https://www.traxagent.io/audit?ref=github-plugin): upload a usage CSV, no admin key needed. You get the findings on the spot, each with its monthly cost and the exact fix.
2. [Speed Index](https://www.traxagent.io/speed?ref=github-plugin): race your own prompt across 10 Claude and OpenAI models.
3. [Demo](https://www.traxagent.io/demo?ref=github-plugin): see the whole product on sample data.

### Spend caps

Some companies now cap each engineer's AI spend by day, week or month. If leadership asks whether your teams need one, test a cap against your own numbers before you set it. TraxAgent shows who would hit it and how often, then warns people early, before they reach it, and again at 80% and 100%.

### Claude Ship costs

[Claude Ship](https://claude.com/resources/articles/introducing-claude-ship) (`/ship`, Code Review, PR Steward and Approvals) is billed on tokens through your usage credits. Observe mode is billed too, and Anthropic has no API for this spend yet. Ask Claude *"what will our approvals policy cost?"* in a repo with `.claude/approvals.yml`, and the `check_ship_policy` tool flags the rules that start billed work.

Example with sample data. This policy:

```yaml
mode: observe
rules:
  - name: clean-review
    if: claude/code_review.findings.high == 0
    approve: true
  - name: migrations
    classifier: claude/diff
    prompt: Does this change a database migration?
    require: human
```

returns:

```text
2 rule(s) start billed model work, and custom classifiers have no budget.
The policy looks to be in observe mode, which is still billed.

line 4  if: claude/code_review.findings.high == 0
        Starts a billed Code Review (on PR open and each push when used in an if condition).
line 7  classifier: claude/diff
        Each run of claude/diff is a billed model call.
line 7  Custom classifiers that call a model are billed per run, and this policy sets no budget.
```

The tool also returns a spend-limit checklist, for example: PR Steward has no limit until you set one, and turning off usage credits doesn't stop billing.

For the numbers, the [Claude Ship page](https://www.traxagent.io/demodashboard?ref=github-plugin#ship) takes a few figures from claude.ai. With sample figures of 120 PRs a month, 4 pushes per PR and $2.50 per review, it works out:

| | Sample result |
|---|---|
| Review once vs after every push | $300 vs $1,200 a month: **save $900** |
| Spend-limit forecast ($840 spent by day 24, $1,500 limit) | Projected month $1,050, stays $450 under |
| Promo credits ($10,000 claimed 9 days ago, $2,400 used) | Needs $362 a day; at the current pace about **$2,560 expires unused** |

### What results include from TraxAgent

TraxAgent is the product behind this plugin. Results can include its own messages: "Open in TraxAgent" and "Track this fix in TraxAgent" links to the matching dashboard page, and notices that a fix is locked on the current plan, with an upgrade pointer. They are TraxAgent's own links and plan notices, not third-party ads or affiliate links, and the numbers in the answer don't depend on them.

---

<picture><img src="https://raw.githubusercontent.com/ccarter01011/traxagent-plugin/main/assets/section-scan.svg" width="100%" alt="2. Agent Security Scan: find risky access in your AI agents before someone else does"></picture>

## Agent Security Scan

*A free security audit of your AI agents: 43 checks, ranked fixes, live blocking with `traxagent guard`. Runs on your computer.*

> ### ▶ Try it now: one line, no account, nothing installed
> ```bash
> curl -fsSL https://www.traxagent.io/agent-scan.py | python3 -
> ```
> You get a **score out of 100 and a grade (A to F)**, then each risky setting by name. It runs on your computer and never prints a key.
> ```text
> Score 65 of 100 · Grade C
>   - TA-PERM-002: reddit can run shell commands (~/Library/Application Support/Claude/claude_desktop_config.json)
>   - TA-INJ-001: reddit reads outside content and can also write or run commands itself (MCP settings)
> ```
> Scored C or better? The scan prints a **badge** to paste into your own README: [![TraxAgent Scan](https://img.shields.io/badge/TraxAgent%20Scan-85%2F100%20%C2%B7%20B-green)](https://www.traxagent.io/agent-security-scan)
>
> Prefer to read the code first? Use [the install route](#two-ways-to-run-it).

**Find the risky access in your AI agents before someone else does.** Developers' Claude Code, Cursor, Windsurf, Gemini CLI and MCP settings pile up fast: a key pasted into a config, a filesystem server pointed at `/`, a shell server added for one task, approvals switched off and never switched back. Each one is a way in: a leaked credential, a prompt-injected agent running commands, a poisoned package. TraxAgent Scan checks those settings on the developer's computer for these vulnerabilities, scores the exposure, and lists the fixes, most urgent first.

<a href="assets/scan-demo-v2.svg"><img src="assets/scan-demo-v2.svg" width="760" alt="TraxAgent Scan in a terminal across 7 agents: tool poisoning, a key in plain text and a shell call in agent code; score 31/100, grade F, 5 fixes ranked by risk"></a>

<sub>Click the animation to open it full size.</sub>

<details><summary>Same output as text</summary>

```text
$ traxagent scan
TraxAgent Scan 0.1.0: 11 config file(s), 6 MCP server(s)
Score 54/100 · Grade C  critical 1  high 3

Top fixes
   1. [TA-SEC-001] Move the key to an environment variable or your OS keychain, then rotate it.
   2. [TA-PERM-001] Scope the filesystem server to the project folder.
   3. [TA-PERM-002] Remove the shell server, or limit it to an allowlist of commands.
   4. [TA-PERM-005] Remove bypassPermissions and use allow rules for commands you trust.

Findings
  CRITICAL TA-SEC-001   An Anthropic key is written in this file.  (~/.cursor/mcp.json:9)
  HIGH     TA-PERM-001  fs can read and write your whole home folder.  (~/.codeium/windsurf/mcp_config.json:4)
  HIGH     TA-PERM-002  terminal can run any shell command.  (~/.gemini/settings.json:6)
  HIGH     TA-PERM-005  permissions.defaultMode is bypassPermissions.  (~/.claude/settings.json:3)
```

</details>

### Two ways to run it

| | **Install it** (recommended) | **Quick look** |
|---|---|---|
| Checks | All 38, including your agents' code, plus `traxagent rules update` for new ones | A smaller core set (configs only), with the same score and grade |
| Needs | Python 3.9+ and git, no admin rights | Python 3 only |
| Trust | Open source you can read before running; it only changes when you update | Runs whatever traxagent.io serves at that moment |
| Extras | `guard` (blocks risky agent actions live), `explain`, `--tools` (tool poisoning), `--ai` (attack paths from Claude, opt-in), JSON and SARIF output, CI exit codes, weekly rule updates, `connect` | `--send` to your TraxAgent registry; it finds your token in Claude Code's settings |
| Use it for | Your team, security review, CI | A first try in one line |

**Install it** (from [PyPI](https://pypi.org/project/traxagent/), no sudo needed):

```bash
uv tool install traxagent     # or: pipx install traxagent
traxagent scan                # this folder plus your home-folder agent configs
```

Neither tool? `python3 -m venv ~/.traxagent && ~/.traxagent/bin/pip install -q traxagent`, then run `~/.traxagent/bin/traxagent scan`.

**Quick look** (nothing installed):

```bash
curl -fsSL https://www.traxagent.io/agent-scan.py | python3 -
```

Add `--send` to put the findings on your TraxAgent AI registry, where you can print or email the report: `curl -fsSL https://www.traxagent.io/agent-scan.py -o agent-scan.py && python3 agent-scan.py --send`

### Scan your n8n, LangGraph and AWS agents, step by step

Install it once (above), then pick the one that matches where your agents live. Each scan is read-only and sends nothing.

**n8n, live instance** (what is actually running)
1. In n8n open Settings, then n8n API, and create a key with read scope.
2. `export N8N_API_KEY=paste-the-key-here`
3. `traxagent scan --n8n-url https://your-n8n-address --n8n-only`
4. It prints "Read N workflow(s)": check N against the count in n8n. Findings come with a fix for each.

**n8n, exported files** (no key needed): export each workflow as JSON into one folder, then `traxagent scan ./that-folder --no-global`.

**LangGraph, LangChain, CrewAI, AutoGen, OpenAI and Claude Agents SDK projects**: `traxagent scan path/to/your/agent-project`. It reads the Python and JavaScript files plus the project's `.env` and MCP configs: shell commands, eval, file tools with no folder limit and keys written in code.

**AWS Bedrock Agents and AgentCore**: `traxagent scan path/to/your/infra`. It reads CloudFormation, SAM, CDK output, Terraform `.tf` files and `.bedrock_agentcore.yaml`. No AWS login is used.

**Everything at once**: run `traxagent scan` from your project root. It covers the folder plus your home-folder agent configs. Add `--n8n-url ... ` to include a live n8n in the same report.

**Send the results to your dashboard** (optional): in TraxAgent open Connections, Claude Code, and copy your token. Then `export TRAXAGENT_CC_TOKEN=paste-the-token` and run `traxagent connect` with the same options as the scan, for example `traxagent connect --n8n-url https://your-n8n --n8n-only`. Add `--dry-run` first to see exactly what would be sent: only rule ids, names and counts, never keys. Without `--dry-run` it shows the same and asks y/N before sending. The findings then appear under AI Registry & Security, Security.

**Scan on a schedule:** an admin adds targets (a live n8n, or a folder such as your LangGraph project) once in TraxAgent under AI Registry & Security, Security, with how often and an on/off switch. On each computer that should run them, run `traxagent schedule install` once. A daily check at 10:00 pulls the list, scans what is due and sends the results. Targets hold no keys: put a live n8n's read-only key in `~/.traxagent/n8n.key` (chmod 600) or `N8N_API_KEY`. `traxagent targets list` shows the list, `traxagent targets run --force` runs it now.

**`traxagent` not found?** With uv run `uv tool update-shell`, with pipx run `pipx ensurepath`, then open a new Terminal window. With the Python-only install, run `~/.traxagent/bin/traxagent`.

### Block attacks as they happen: `traxagent guard`

The scan finds weak settings. The guard stops the moves an attacker steers an agent into, the moment the agent tries them. It's a hook for Claude Code, Cursor, Codex, Gemini CLI and GitHub Copilot that checks shell commands and file actions before they run, locally, and blocks:

- reading SSH keys, cloud credentials or `.env` files (`.env.example` is fine)
- piping a download into a shell (`curl ... | bash`)
- uploading files or sending environment variables to the network
- editing startup files, git hooks or the agent's own settings, the usual ways to keep access
- deleting the home folder or the whole disk
- turning Guard off, or starting another Claude Code without it. It reads the command, not what a script does once it runs, so a script can still get around it
- optional: installing a package reported as malicious in the [OSV database](https://osv.dev)

```bash
traxagent guard install            # Claude Code: adds the hook to ~/.claude/settings.json, keeps a backup
traxagent guard install --for all  # every one of the five found on this computer; or --for cursor, codex, gemini, copilot
traxagent guard test Bash "cat ~/.ssh/id_rsa"   # see what it would block
traxagent guard install --check-packages   # also block packages reported as malicious
traxagent guard install --team             # paid plan: show your admins that Guard is on and why it blocked something
traxagent guard uninstall
```

Use `--project` to install it for one repo only. Blocks are logged to `~/.traxagent/guard.log`. When you really need a blocked action, run it yourself in a terminal, or start your AI tool with `TRAXAGENT_GUARD=off`. It sends nothing anywhere, unless you turn on `--check-packages`, which sends each package name and version to osv.dev, or `--team`, which sends the AI tool, reason, type of action and time of each block to your TraxAgent account, never commands or files.

Text that only mentions a risky command, such as a commit message, a doc being written or a search for `.env`, is allowed. When Guard can't tell text from a command, it applies its rules to all of it. It checks each command on its own, so a script the agent writes in one step and runs in a later one isn't caught.

Restart the AI tool after installing. **Codex needs one more step:** run `/hooks` in Codex and trust the new hook; it skips new hooks until you do. Limits: calls to MCP tools are not checked, Copilot is Mac and Linux only for now, and cloud agents don't use your computer's settings. Tested with the Codex, Gemini, Copilot and Cursor command-line tools; the Cursor, Codex and VS Code apps read the same hook files, but we haven't tested them.

### Know when an agent goes looking: Decoy alerts

A scan shows what an agent *could* reach. A decoy tells you when one goes looking.

Create a decoy in [TraxAgent](https://www.traxagent.io/app/decoys?ref=github-plugin) and paste the entry it gives you into a repo's `.mcp.json`. It's a fake MCP server with one tempting tool. It holds no data and returns none. If an agent or a person calls that tool, your owners and admins get an email, and a Slack message if Slack is connected, at most one alert an hour per decoy.

- Needs a free TraxAgent account; it works on every plan.
- It detects and doesn't block. For blocking, use `traxagent guard` above.
- Each use is logged for 90 days with the caller's IP address and the app name it gave, which can be faked.
- A careful reader can see that the address is on traxagent.io.

### After it runs

1. Read the score and **Top fixes**. Critical first.
2. Found a key? Move it to an environment variable or your keychain, then rotate it: anyone who saw the file has it.
3. Scope or remove the servers and permissions it flagged. `traxagent explain TA-PERM-002` says why each one matters.
4. Run `traxagent scan --tools` to also check your MCP servers' tool descriptions for hidden instructions (tool poisoning). It starts each local server, so it's opt-in.
5. Run `traxagent scan --ai` for an attacker's-eye review: Claude chains your findings into attack paths, says which fixes break the most of them, and adds hardening steps for your servers. It needs `ANTHROPIC_API_KEY` and sends only the findings, with keys and tokens removed, never whole files. `--ai-show` prints exactly what would be sent and sends nothing.
6. Run `traxagent guard install` to block risky moves as they happen (see below).
7. Run it again until the score clears. New checks arrive automatically once a week; `traxagent rules update` gets them right away.
8. Optional: `traxagent connect` sends findings (rule ids, never key values) to your [AI registry](https://www.traxagent.io/demodashboard#registry), where your coding agent (Claude Code, Codex, Cursor or another) can fix them all from one prompt.

**Need your admin?** No. It needs no admin rights, only reads config files. Once a week it downloads the public rules file (it sends nothing about your computer; `--no-update` or `TRAXAGENT_NO_UPDATE=1` turns it off). Nothing else goes online unless you run `connect`. Your company's policy on open-source tools still applies.

**Is the scan AI?** No, on purpose: fixed, open checks give the same result every time and send nothing to a model. AI comes in at the fix, where the coding agent you already use makes the changes for you to review.

### What it checks

It looks for the vulnerabilities attackers use against AI agents: credential exposure (OWASP LLM02), excessive agency and privilege escalation (LLM06), prompt injection paths to remote code execution (LLM01), and supply-chain risk (LLM03). It also reads the Python and TypeScript code of your own agents (files that use LangGraph, LangChain, CrewAI, AutoGen, an Agents SDK, MCP or a model SDK) for shell calls, eval, frameworks' dangerous modes, unbounded file tools and keys written in. It checks one line at a time; it doesn't trace a value through your functions yet.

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
| TA-CODE-001 | critical | Agent code that runs commands through a shell (`os.system`, `shell=True`, `exec`) |
| TA-CODE-002 | critical | Agent code that evaluates generated code (`eval`, `exec`, `new Function`) |
| TA-CODE-003 | high | Framework's dangerous mode on (`allow_dangerous_code`, Python REPL or shell tools, code execution outside Docker) |
| TA-CODE-004 | high | LangChain file tool without `root_dir` |
| TA-CODE-005 | critical | Key written into agent code |
| TA-N8N-001 | high | n8n Execute Command node (runs any shell command) |
| TA-N8N-002 | high | n8n webhook with no authentication, in a workflow that can run shell commands or drive an AI agent |
| TA-N8N-003 | high | Auth header typed into an n8n node, so it is saved in every export |
| TA-AWS-001 | high | Bedrock agent or AgentCore role that allows a wildcard action on all resources |
| TA-AWS-002 | medium | Bedrock agent with no guardrail |
| TA-AWS-003 | medium | Bedrock agent with the built-in code interpreter on |
| TA-AWS-004 | high | AgentCore JWT authorizer with no allowed audience or client |
| TA-SEC-007 | high | Secret written into an AWS agent template's environment |
| TA-SEC-008 | critical | Password in a database address, or in a command saved to Claude Code's allow list |

It reads `~/.claude.json`, `~/.claude/settings*.json`, Claude Desktop's config, `~/.cursor/mcp.json`, Windsurf's `~/.codeium/windsurf/mcp_config.json`, Gemini CLI's `~/.gemini/settings.json`, Continue's `~/.continue/config.json`, and in the scanned folder `.mcp.json`, `.claude/settings*.json`, `.cursor/mcp.json`, `.vscode/mcp.json`, `.windsurf/mcp_config.json`, `.gemini/settings.json`, `.env*`, any JSON file with an `mcpServers` key, exported n8n workflow JSON, and AWS Bedrock Agents and AgentCore templates (CloudFormation, SAM, CDK output as JSON or YAML, Terraform `.tf` files, and `.bedrock_agentcore.yaml`). The AWS checks read templates only: there is no AWS connection. To scan a live n8n instead of exported files, run `export N8N_API_KEY=...` then `traxagent scan --n8n-url https://your-n8n --n8n-only`: it makes read-only GET requests to that instance's `/api/v1/workflows` and sends nothing anywhere else.

### In CI

```bash
traxagent scan . --no-global --format sarif --output traxagent.sarif   # upload to GitHub code scanning
traxagent scan . --no-global --fail-on high                             # exit 1 on a high or critical finding
```

### Privacy

- **Runs offline.** The scan reads files and never edits them, rotates keys or calls out with a key it finds.
- **No key values, ever.** Findings carry the rule id, file, line and a fingerprint (the first 12 hex characters of a SHA-256 of the whole value).
- **You choose what leaves.** `traxagent connect --dry-run` prints the exact payload. `traxagent connect` asks before sending rule ids, server names, paths with your home folder as `~`, and the finding text. It also sends which config files list each server, so TraxAgent can show which AI tool can reach what.

### In TraxAgent

Sent findings show up as **Risky access** flags in your [AI registry](https://www.traxagent.io/demodashboard?ref=github-scan#registry), next to each MCP server and agent, with the fix for each and a fix prompt you can paste into Claude Code, Codex, Cursor or any coding agent. Each developer's first upload is free; rescans come with any paid plan.

The scan flags likely issues; it can't prove a setup is safe. Full options: [`scan/README.md`](scan/).

---

## About this repo

### Trust and security

- **Read-only.** TraxAgent reads usage reports with read-only admin keys. Neither the keys nor this plugin can change anything at your providers.
- **No prompts or outputs.** TraxAgent never receives what you send to models, only usage and cost.
- **OAuth sign-in.** The plugin connects with OAuth 2.1 (PKCE), using short-lived tokens. You can disconnect any app under **API and MCP → Connected apps**.
- **Open plugin.** Everything this plugin does is in this repo: two MCP server addresses, two skills and one command, all plain Markdown and JSON you can read in `plugins/traxagent/`.

More detail: [Security](https://www.traxagent.io/security?ref=github-plugin) · [Privacy](https://www.traxagent.io/privacy?ref=github-plugin) · [How it works](https://www.traxagent.io/integrations?ref=github-plugin)

### What's in this plugin

| Part | What it does |
|---|---|
| `/spend-audit` command | Local Claude Code cost report from your session logs. No account, nothing sent |
| `/connect-local` command | Connect TraxAgent without handing over an admin key: [`collector/traxagent_sync.py`](collector/) (in this repository, outside the plugin folder) reads your Anthropic and OpenAI usage on your computer and sends only counts and dollars, with an upload token. Plain Python, standard library only; add `--dry-run` to read the file before anything is sent |
| [`scan/`](scan/) | TraxAgent Scan CLI (`traxagent scan`): 40 YAML rules for keys, permissions, injection paths, agent code, unpinned servers, n8n workflows and AWS Bedrock Agents and AgentCore templates, with text, JSON and SARIF output and CI exit codes. Python, PyYAML only |
| [`collector/agent-scan.py`](collector/) | Local risky-access scan of Claude Code, Cursor and MCP settings. Runs offline; `--send` adds redacted findings (rule ids and names, never values) to your AI registry |
| `ai-spend-demo` MCP server | The same tools on a sample company, no sign-in |
| `ai-spend` MCP server | Read-only tools: `get_spend_summary`, `get_spend`, `get_people_spend`, `list_fixes`, `get_fix_prompt`, `get_task_quality`, `get_ai_registry`, `list_api_keys`, `check_ship_policy` |
| `ai-spend` skill | Tells Claude how to answer spend questions and ship fixes as pull requests |
| `spend-statusline` skill | Installs the TraxAgent status line, with your OK |

### License

MIT. Questions: [traxagent.io](https://www.traxagent.io/?ref=github-plugin)

### Security and privacy

Every tool is read-only, the plugin has no hooks, the plugin ships no scripts, and `/spend-audit` only reads local logs. TraxAgent never sees prompts or model outputs. CI checks these rules on every push. Details and how to report a problem: [SECURITY.md](SECURITY.md).
