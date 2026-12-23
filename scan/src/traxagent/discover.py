"""Find agent configs: the scanned path plus known home-folder locations. Reads files only, never writes."""

import json
import os
import re
import sys
from dataclasses import dataclass, field

MAX_BYTES = 2 * 1024 * 1024
SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build", ".next", ".tox", "site-packages"}
# shortcut: fixed skip list instead of full .gitignore parsing; upgrade when users report noise from ignored folders
SOURCE_EXT = (".py", ".ts", ".js", ".mjs", ".cjs", ".tsx")
SCRIPT_EXT = SOURCE_EXT + (".sh", ".bash", ".zsh")   # scripts bundled with skills, plugins and hooks
MAX_SOURCE = 3000   # shortcut: first 3000 source files per scan; raise if big monorepos report misses
PROJECT_NAMES = {".mcp.json", "claude_desktop_config.json", "mcp.json", "mcp_config.json", ".bedrock_agentcore.yaml"}
TEMPLATE_EXT = (".json", ".yaml", ".yml", ".template", ".tf")   # n8n workflow exports and AWS agent templates live in these
N8N_MARK = ("n8n-nodes-base.", "@n8n/n8n-nodes-")
AWS_MARK = ("AWS::Bedrock::", "AWS::BedrockAgentCore::", "aws_bedrockagent")   # CloudFormation type names, and Terraform resource names
INSTRUCTION_NAMES = {"SKILL.md", "CLAUDE.md", "AGENTS.md", "GEMINI.md", ".cursorrules", ".windsurfrules", "copilot-instructions.md"}
TEST_PATH = re.compile(r"(^|/)(tests|__tests__)/|(^|/)(test_[^/]*\.py|[^/]*_test\.py|conftest\.py|[^/]*\.(test|spec)\.[cm]?[jt]sx?)$")
MAX_INSTRUCTIONS = 500   # shortcut: first 500 skill/instruction files from the home folder; raise if plugin-heavy setups report misses


def _instruction(rel, name):
    """Files an agent reads as instructions: skills, CLAUDE.md/AGENTS.md, Cursor rules, subagents and slash commands."""
    parts = rel.replace("\\", "/").split("/")
    if name in INSTRUCTION_NAMES:
        return True
    if name.endswith(".mdc") and "rules" in parts[:-1] and ".cursor" in parts:
        return True
    return name.endswith(".md") and len(parts) > 1 and parts[-2] in ("agents", "commands") and ".claude" in parts


@dataclass
class Config:
    path: str                 # absolute
    kind: str                 # mcp | claude_settings | claude_state | env | instructions | source | other
    text: str
    data: dict = field(default_factory=dict)
    servers: dict = field(default_factory=dict)
    scope: str = "project"    # project | global
    tools: dict = field(default_factory=dict)  # server -> tool list, filled only by `scan --tools`
    test: bool = False         # a test file: its risky lines are fixtures, but a key in it is still a leak


def global_paths(home):
    out = [os.path.join(home, ".claude.json"), os.path.join(home, ".claude", "settings.json"),
           os.path.join(home, ".claude", "settings.local.json"), os.path.join(home, ".cursor", "mcp.json"),
           os.path.join(home, ".codeium", "windsurf", "mcp_config.json"),   # Windsurf
           os.path.join(home, ".gemini", "settings.json"),                  # Gemini CLI
           os.path.join(home, ".continue", "config.json")]                  # Continue
    if sys.platform == "darwin":
        out.append(os.path.join(home, "Library", "Application Support", "Claude", "claude_desktop_config.json"))
    else:
        out.append(os.path.join(home, ".config", "Claude", "claude_desktop_config.json"))
    for f in (os.path.join(home, ".claude", "CLAUDE.md"), os.path.join(home, ".gemini", "GEMINI.md"), os.path.join(home, ".codex", "AGENTS.md")):
        out.append(f)
    n = scripts = 0
    for sub in ("skills", "agents", "commands", "plugins", "hooks"):
        for d, dirs, files in os.walk(os.path.join(home, ".claude", sub)):
            dirs[:] = [x for x in dirs if x not in SKIP_DIRS]
            for name in files:
                p = os.path.join(d, name)
                if n < MAX_INSTRUCTIONS and _instruction(os.path.relpath(p, home), name):
                    n += 1
                    out.append(p)
                elif scripts < MAX_INSTRUCTIONS and sub in ("skills", "plugins", "hooks") and name.endswith(SCRIPT_EXT):
                    scripts += 1
                    out.append(p)
    return out


def _wanted(rel, name):
    parts = rel.replace("\\", "/").split("/")
    if name in PROJECT_NAMES and (name != "mcp.json" or (len(parts) > 1 and parts[-2] in (".cursor", ".vscode", ".windsurf"))):
        return True
    if len(parts) > 1 and parts[-2] == ".vscode" and name == "tasks.json":
        return True
    if len(parts) > 1 and parts[-2] == ".gemini" and name == "settings.json":
        return True
    if len(parts) > 1 and parts[-2] == ".claude" and name.startswith("settings") and name.endswith(".json"):
        return True
    return name == ".env" or name.startswith(".env.") or _instruction(rel, name)


def in_skill(path):
    """A script an agent runs for itself: under .claude, or in a folder (or up to two below one) with a SKILL.md."""
    d = os.path.dirname(os.path.abspath(path))
    if ".claude" in d.split(os.sep):
        return True
    return any(os.path.isfile(os.path.join(x, "SKILL.md")) for x in (d, os.path.dirname(d), os.path.dirname(os.path.dirname(d))))


def project_paths(root):
    n = 0
    for d, dirs, files in os.walk(root):
        dirs[:] = [x for x in dirs if x not in SKIP_DIRS and not (x.startswith(".") and x not in (".claude", ".cursor", ".vscode", ".gemini", ".windsurf", ".github"))]
        for name in files:
            p = os.path.join(d, name)
            rel = os.path.relpath(p, root)
            if _wanted(rel, name):
                yield p
            elif name.endswith(SCRIPT_EXT[len(SOURCE_EXT):]) and in_skill(p):
                yield p
            elif name.endswith(SOURCE_EXT) and n < MAX_SOURCE:
                n += 1
                yield p
            elif name.endswith(TEMPLATE_EXT) and os.path.getsize(p) < MAX_BYTES:
                try:
                    with open(p, encoding="utf-8") as f:
                        head = f.read(MAX_BYTES)
                except (OSError, UnicodeDecodeError):
                    continue
                if ('"mcpServers"' in head and name.endswith(".json")) or any(m in head for m in N8N_MARK + AWS_MARK):
                    yield p


def _yaml(text):
    """YAML with CloudFormation tags (!Ref, !Sub, ...) read as plain values; None when it can't be read."""
    import yaml

    class Loader(yaml.SafeLoader):
        pass

    Loader.add_multi_constructor("!", lambda ld, suffix, node: ld.construct_scalar(node) if isinstance(node, yaml.ScalarNode) else
                                 ld.construct_sequence(node) if isinstance(node, yaml.SequenceNode) else ld.construct_mapping(node))
    try:
        return yaml.load(text, Loader=Loader)
    except yaml.YAMLError:
        return None


def load(path, scope, root):
    try:
        if os.path.getsize(path) > MAX_BYTES:
            return None
        with open(path, encoding="utf-8") as f:
            text = f.read()
    except (OSError, UnicodeDecodeError):
        return None
    name = os.path.basename(path)
    if name.endswith(SCRIPT_EXT) and (scope == "global" or not name.endswith(SOURCE_EXT)):
        return Config(path, "script", text, scope=scope)   # only the script rule reads these, not the agent code rules
    if name.endswith(SOURCE_EXT):
        rel = os.path.relpath(path, root).replace(os.sep, "/")   # relative, so a project kept under a "tests" folder is still read
        return Config(path, "source", text, scope=scope, test=bool(TEST_PATH.search(rel)))
    if name == ".env" or name.startswith(".env."):
        return Config(path, "env", text, scope=scope)
    if _instruction(os.path.relpath(path, root), name) or _instruction(path, name):
        return Config(path, "instructions", text, scope=scope)
    if name == "tasks.json" and os.path.basename(os.path.dirname(path)) == ".vscode":
        return Config(path, "vscode_tasks", text, scope=scope)   # JSON with comments, so matched as text
    if name.endswith(".tf"):
        return Config(path, "aws_agent" if any(m in text for m in AWS_MARK) else "other", text, scope=scope)
    if name.endswith((".yaml", ".yml", ".template")):
        data = _yaml(text)
        if isinstance(data, dict) and (name == ".bedrock_agentcore.yaml" or any(m in text for m in AWS_MARK)):
            return Config(path, "aws_agent", text, data, scope=scope)
        return Config(path, "other", text, scope=scope)
    try:
        data = json.loads(text)
    except ValueError:
        return Config(path, "other", text, scope=scope)
    if not isinstance(data, dict):
        return Config(path, "other", text, scope=scope)
    if isinstance(data.get("nodes"), list) and any(m in text for m in N8N_MARK):
        return Config(path, "n8n", text, data, scope=scope)
    if any(m in text for m in AWS_MARK):
        return Config(path, "aws_agent", text, data, scope=scope)
    servers = dict(data.get("mcpServers") or {})
    kind = "mcp"
    if name == ".claude.json":
        kind = "claude_state"     # Claude Code's own state: user servers plus this project's entry
        servers.update(((data.get("projects") or {}).get(os.path.abspath(root)) or {}).get("mcpServers") or {})
    elif ("permissions" in data or "hooks" in data) and name.startswith("settings"):
        kind = "claude_settings"
    return Config(path, kind, text, data, {k: v for k, v in servers.items() if isinstance(v, dict)}, scope)


def discover(root=".", include_global=True, include_project=True, home=None):
    home = home or os.path.expanduser("~")
    root = os.path.abspath(root)
    seen, out = set(), []
    paths = ([(p, "global") for p in global_paths(home)] if include_global else []) + \
            ([(p, "project") for p in project_paths(root)] if include_project else [])
    for p, scope in paths:
        rp = os.path.realpath(p)
        if rp in seen or not os.path.isfile(p):
            continue
        seen.add(rp)
        c = load(p, scope, root)
        if c:
            out.append(c)
    return out
