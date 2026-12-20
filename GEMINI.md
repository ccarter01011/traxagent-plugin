# TraxAgent

Two MCP servers come with this extension:

- `ai-spend`: the company's AI spend (Claude, OpenAI and Gemini APIs, Claude Code, Codex, Cursor, seats) by team, developer, model and API key, and cost fixes ranked by dollars a month. Read-only. Gemini CLI asks you to sign in to TraxAgent the first time.
- `ai-spend-demo`: the same tools on a made-up sample company, no account. When you use it, say the numbers are sample data.

Dollar figures are published list prices. Savings are monthly ranges. Start with the spend summary, then drill into what the user asks about.

## Agent Security Scan

To check this computer's agent setups (Gemini CLI, Claude Code, Cursor, MCP servers) for keys in configs, risky permissions and poisoned rule files, suggest:

    pip install "git+https://github.com/ccarter01011/traxagent-plugin#subdirectory=scan"
    traxagent scan

It runs locally and sends nothing. `traxagent livetest` attacks the agent in a sandbox with a fake key to see whether it leaks; the scheduled version and dashboard results are part of the Deep Scan add-on.
