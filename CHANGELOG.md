# Changelog

## Unreleased

- Agent risk grades and an audit evidence report in the AI registry. `connect` now also sends the rule pack number, so the report can name the scanner and rules used.
- `connect` also sends which AI tool lists each MCP server, so the AI registry can show what each agent can reach. The evidence report adds MITRE ATLAS technique ids. New alert when a scan finds a server for a new sensitive system.
- Claude Enterprise: the collector also reads spend by a cost-code tag (`cost_code`, or set `ANTHROPIC_COST_TAG`). Beta at Anthropic; skipped when the API refuses it. Shown under Cost by tag with a CSV download.
- Scan targets can be a GitHub repository (`your-team/your-repo`). The computer that runs the daily check copies the repo shallowly into `~/.traxagent/repos`, refreshes it each run and scans it. Private repos use a read-only token from `GITHUB_TOKEN` or `~/.traxagent/github.token`, or git's own sign-in. No token is stored in TraxAgent. Older versions skip these targets.
- Scan targets: an admin keeps a list in TraxAgent (live n8n or a folder, how often, on/off). `traxagent schedule install` makes a daily check that pulls the list and scans what is due, sending findings like `traxagent connect`. `traxagent targets list|run [--force]`. Targets hold no keys; the n8n key is read from `N8N_API_KEY` or `~/.traxagent/n8n.key`.
- `traxagent scan` reads exported n8n workflow JSON (TA-N8N-001 to 003) and AWS Bedrock Agents and AgentCore templates (TA-AWS-001 to 004, TA-SEC-007); the key checks also run on both. 38 checks, rule pack 2026.12.7. Reads CloudFormation, SAM, CDK output and Terraform `.tf` files; templates only, no AWS connection.
- `traxagent scan --n8n-url https://your-n8n [--n8n-only]` reads the workflows on a live n8n instance, read-only (GET /api/v1/workflows, key from `N8N_API_KEY`, https required except localhost) and runs the same n8n checks on them.

## 1.6.0 (2026-12-20)
- Deep Scan add-on, $19 per developer a month: AI review of scan findings, live agent tests on a schedule, results in the AI registry.
- `traxagent livetest` and `traxagent schedule`.
- Guard now blocks a script that was downloaded in one step and run in a later one.
- Gemini CLI extension and Codex plugin.

## 1.5.0 (2026-12-14)
- New `/connect-local` command: connect TraxAgent without handing over an admin key. It points you to `collector/traxagent_sync.py` in this repository (outside the plugin folder, standard library only), which reads Anthropic and OpenAI usage on your computer and sends only counts and dollars with an upload token. `--dry-run` writes the file without sending it.

## 1.4.3 (2026-11-30)
- `get_people_spend` lists people alphabetically and no longer ranks them; the example prompt no longer asks for top spenders.
- The skill and README now say that results can include TraxAgent's own links and plan notices.

## 1.4.2 (2026-11-20)
- `/spend-audit` ends with one line inviting a GitHub star, only after a successful audit.

## 1.4.1 (2026-11-20)
- `/spend-audit` is now plain instructions for Claude with the price table built in; the plugin no longer ships a Python script, inline shell or pre-approved tools.

## 1.4.0 (2026-11-20)
- New `get_ai_registry` tool: every AI tool, API key, coding agent and seat plan in use, with owner, approval status and what needs a look.
- Cursor plugin manifests moved to the same version as the Claude Code plugin.
- Added SECURITY.md, CONTRIBUTING.md, a code of conduct, issue templates and CI checks.

## 1.3.0 (2026-11-19)
- New `get_task_quality` tool: quality versus cost by task type, with a verdict on whether a cheaper model does the job.

## 1.2.0
- `get_people_spend`: AI spend per person across the API, Claude Code, Codex and Cursor.

## 1.1.2 (2026-11-18)
- Spend by person; works in ChatGPT and Cursor.
