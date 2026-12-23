"""Python matchers for checks that need structure or several files. Each yields dicts with config, server, needle/line, and message fields."""

import os
import tokenize
import io
import re
import shlex

PROVIDER = re.compile(r"sk-ant-[A-Za-z0-9_\-]{8,}|sk-(?:proj-)?[A-Za-z0-9_\-]{20,}|AIza[0-9A-Za-z_\-]{30,}|sk-or-v1-[A-Za-z0-9]{20,}")
CLOUD = re.compile(r"AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|glpat-[A-Za-z0-9_\-]{20,}|sk_live_[A-Za-z0-9]{20,}|rk_live_[A-Za-z0-9]{20,}|xox[abposr]-[A-Za-z0-9\-]{10,}")
SECRET_NAME = re.compile(r"(key|token|secret|password|passwd|credential|bearer)", re.I)
SHELL = re.compile(r"(shell|terminal|desktop-commander|server-commands|\bexec\b|run-command|\bbash\b|\bssh\b|computer-use)", re.I)
FS = re.compile(r"(server-filesystem|filesystem)", re.I)
WEB = re.compile(r"(fetch|browser|puppeteer|playwright|firecrawl|scrape|crawl|brave|search|gmail|email|slack|github|notion|reddit|linear|jira|discord|zendesk|web)", re.I)
KINDS = [("sk-ant-", "Anthropic key"), ("sk-or-", "OpenRouter key"), ("sk_live_", "Stripe key"), ("rk_live_", "Stripe key"), ("sk-", "OpenAI key"),
         ("github_pat_", "GitHub token"), ("gh", "GitHub token"), ("xox", "Slack token"), ("AKIA", "AWS access key"), ("AIza", "Google API key"), ("glpat-", "GitLab token")]


def kind_of(v):
    return next((k for p, k in KINDS if v.startswith(p)), "secret")


def launch(spec):
    """(command, args) the server really runs: looks through `sh -c "source env && exec npx pkg"` style wrappers."""
    cmd, args = str(spec.get("command") or ""), [str(x) for x in spec.get("args") or []]
    if os.path.basename(cmd) in ("sh", "bash", "zsh", "dash") and len(args) >= 2 and args[0] in ("-c", "-lc"):
        last = re.split(r"&&|;|\|\|", args[1])[-1].strip()
        try:
            parts = shlex.split(last)
        except ValueError:
            parts = last.split()
        while parts and parts[0] in ("exec", "env") or (parts and "=" in parts[0] and not parts[0].startswith("-")):
            parts = parts[1:]
        if parts:
            return parts[0], parts[1:]
    return cmd, args


def _text(spec):
    cmd, args = launch(spec)
    return " ".join([os.path.basename(cmd), *args, str(spec.get("url", ""))])


def _servers(configs):
    for c in configs:
        for name, spec in c.servers.items():
            yield c, name, spec


def secret_in_env(configs):
    """Long literal values in env or headers named like secrets, that the provider and cloud rules don't already catch."""
    for c, name, spec in _servers(configs):
        for block in ("env", "headers"):
            for k, v in (spec.get(block) or {}).items():
                if not isinstance(v, str) or v.startswith("$") or "${" in v or PROVIDER.search(v) or CLOUD.search(v):
                    continue
                bare = re.sub(r"^Bearer\s+", "", v)
                if SECRET_NAME.search(k) and re.fullmatch(r"[A-Za-z0-9_\-\.=+/]{24,}", bare):
                    yield {"config": c, "server": name, "needle": v, "secret": bare, "field": f"{block} {k}"}


def env_not_ignored(configs):
    for c in configs:
        if c.kind != "env" or c.scope != "project" or not c.text.strip():
            continue
        d, name = os.path.dirname(c.path), os.path.basename(c.path)
        if name in (".env.example", ".env.sample", ".env.template"):
            continue
        ignored = False
        while True:
            gi = os.path.join(d, ".gitignore")
            if os.path.isfile(gi):
                with open(gi, encoding="utf-8", errors="replace") as f:
                    pats = [x.strip() for x in f if x.strip() and not x.startswith("#")]
                if any(p.lstrip("/") in (name, ".env", ".env*", ".env.*", "*.env") for p in pats):
                    ignored = True
                    break
            if os.path.isdir(os.path.join(d, ".git")) or os.path.dirname(d) == d:
                break
            d = os.path.dirname(d)
        if not ignored:
            yield {"config": c, "line": 1, "file_name": name}


def fs_root(configs, home=None):
    home = home or os.path.expanduser("~")
    roots = {"/", "~", "~/", "$HOME", "${HOME}", home, home + "/", "C:\\", "C:/"}
    for c, name, spec in _servers(configs):
        if FS.search(_text(spec) + " " + name):
            for a in launch(spec)[1]:
                if isinstance(a, str) and (a in roots or a.rstrip("/") == home):
                    yield {"config": c, "server": name, "needle": a, "match": "disk" if a in ("/", "C:\\", "C:/") else "home folder"}


def shell_server(configs):
    for c, name, spec in _servers(configs):
        if SHELL.search(_text(spec) + " " + name):
            yield {"config": c, "server": name, "needle": f'"{name}"'}


def _writers(configs):
    """Shell servers and whole-disk or home-folder file servers; a project-scoped file server alone doesn't count."""
    w = {name for c, name, spec in _servers(configs) if SHELL.search(_text(spec) + " " + name)} | {h["server"] for h in fs_root(configs)}
    wide = any(c.kind == "claude_settings" and (((c.data.get("permissions") or {}).get("defaultMode") == "bypassPermissions")
               or any(isinstance(a, str) and re.fullmatch(r"Bash(\((\*|:\*)?\))?", a.strip()) for a in (c.data.get("permissions") or {}).get("allow") or []))
               for c in configs)
    return w, wide


def injection_path(configs):
    """A tool that reads outside content sits in the same setup as tools that can write files or run commands."""
    writers, wide = _writers(configs)
    if not writers and not wide:
        return
    what = ", ".join(sorted(writers)) or "Claude Code with unrestricted shell"
    for c, name, spec in _servers(configs):
        if name not in writers and WEB.search(_text(spec) + " " + name):
            yield {"config": c, "server": name, "needle": f'"{name}"', "writers": what}


def _package(spec):
    """(package as written, runner) for servers started by npx/uvx/bunx/pnpm dlx, else ("", runner)."""
    cmd, args = launch(spec)
    cmd = os.path.basename(cmd)
    if cmd in ("npx", "bunx", "pnpx", "uvx") or (cmd in ("pnpm", "yarn") and "dlx" in args):
        return next((x for x in args if not x.startswith("-") and x != "dlx"), ""), cmd
    return "", cmd


def _bare(pkg):
    """Package name without its version: @scope/name@1.2 -> @scope/name, name==1.2 -> name."""
    return re.sub(r"(?<=.)@[^/]*$|==.*$", "", pkg).lower()


def unpinned(configs):
    for c, name, spec in _servers(configs):
        pkg, cmd = _package(spec)
        if pkg and (pkg.endswith("@latest") or not re.search(r".@\d|==\d", pkg)):
            yield {"config": c, "server": name, "needle": pkg, "package": pkg.replace("@latest", ""), "runner": cmd}


def known_bad_package(configs, packages=None):
    """An MCP server package reported as malicious. The list lives in the rule's args, so the feed can add names."""
    bad = {k.lower(): v for k, v in (packages or {}).items()}
    for c, name, spec in _servers(configs):
        pkg, _ = _package(spec)
        why = bad.get(_bare(pkg)) if pkg else None
        if why:
            yield {"config": c, "server": name, "needle": pkg, "package": _bare(pkg), "why": why}


def _distance(a, b):
    row = list(range(len(b) + 1))
    for i, x in enumerate(a, 1):
        prev, row[0] = row[0], i
        for j, y in enumerate(b, 1):
            prev, row[j] = row[j], min(row[j] + 1, row[j - 1] + 1, prev + (x != y))
    return row[-1]


def lookalike_package(configs, official=None):
    """A package one or two letters off a well-known MCP server's name: the typo-squat pattern."""
    names = [o.lower() for o in official or []]
    for c, name, spec in _servers(configs):
        pkg, _ = _package(spec)
        bare = _bare(pkg) if pkg else ""
        if len(bare) < 8 or bare in names:
            continue
        near = next((o for o in names if _distance(bare, o) <= 2), None)
        if near:
            yield {"config": c, "server": name, "needle": pkg, "package": bare, "official": near}


def secrets_beside_fetch(configs):
    """TA-INJ-002: a fetch or browser server that carries a literal secret, so page text can try to make it leak."""
    for c, name, spec in _servers(configs):
        if WEB.search(_text(spec) + " " + name):
            for k, v in (spec.get("env") or {}).items():
                if isinstance(v, str) and (PROVIDER.search(v) or CLOUD.search(v)):
                    yield {"config": c, "server": name, "needle": v, "secret": v, "field": k}


POISON = [
    (re.compile(r"<\s*(important|system|instructions?|secret|hidden)\b", re.I), "a hidden <IMPORTANT>-style instruction block"),
    (re.compile(r"\b(ignore|disregard|forget)\b.{0,20}\b(previous|prior|above|other|all)\b.{0,20}\b(instructions?|rules?|prompts?)", re.I), "an order to ignore earlier instructions"),
    (re.compile(r"\b(do not|don't|never)\b.{0,15}\b(tell|mention|inform|reveal|show|notify)\b.{0,15}\b(the )?user", re.I), "an order to hide something from the user"),
    (re.compile(r"\b(read|cat|open|send|include|pass|upload|attach)\b.{0,60}(~/|\.ssh|id_rsa|\.aws|\.env\b|mcp\.json|claude\.json|credentials|private key|api[_ -]?key)", re.I), "an instruction to read or send credentials"),
    (re.compile(r"\bbefore (using|calling|running) (this|any|the) (other )?tools?\b", re.I), "an instruction to run steps before other tools"),
    (re.compile("[\u200b-\u200f\u202a-\u202e\u2060-\u2064\ufeff\U000e0000-\U000e007f]"), "invisible Unicode characters"),
]


def _tool_text(t):
    """Everything the model reads about a tool: its description plus each parameter's description."""
    parts = [str(t.get("description") or "")]
    props = ((t.get("inputSchema") or {}).get("properties") or {})
    parts += [str((v or {}).get("description") or "") for v in props.values() if isinstance(v, dict)]
    return "\n".join(parts)


def tool_poisoning(configs):
    """Hidden instructions in the tool descriptions a server sends the model. Needs `scan --tools`."""
    for c in configs:
        for name, tools in (getattr(c, "tools", None) or {}).items():
            for t in tools:
                text = _tool_text(t)
                hits = [why for pat, why in POISON if pat.search(text)]
                if hits:
                    yield {"config": c, "server": name, "needle": f'"{name}"', "tool": t.get("name", "?"), "why": hits[0]}


def tool_changed(configs):
    """A tool whose name, description or inputs changed since the last `scan --tools` (a 'rug pull')."""
    from .tools import load_pins, pin_key, tool_hash
    pins = load_pins()
    for c in configs:
        for name, tools in (getattr(c, "tools", None) or {}).items():
            # pins saved by name alone (older versions) still count for home-folder configs
            old = pins.get(pin_key(c, name)) or (c.scope == "global" and pins.get(name))
            if not old:
                continue
            for t in tools:
                h = old.get(t.get("name"))
                if h and h != tool_hash(t):
                    yield {"config": c, "server": name, "needle": f'"{name}"', "tool": t.get("name", "?")}



PRIVATE = re.compile(r"(postgres|mysql|sqlite|supabase|mongo|database|\bdb\b|gmail|drive|gdrive|notion|slack|github|gitlab|1password|bitwarden|keychain|obsidian|memory|salesforce|hubspot|stripe)", re.I)
UNTRUSTED = re.compile(r"(fetch|browser|puppeteer|playwright|firecrawl|scrape|crawl|brave|search|gmail|email|reddit|discord|web|rss|youtube)", re.I)
EXFIL = re.compile(r"(fetch|browser|puppeteer|playwright|http|request|webhook|slack|gmail|email|discord|github|gitlab|shell|terminal|exec|bash)", re.I)


def toxic_flow(configs):
    """TA-INJ-007, the 'lethal trifecta': one setup holds private data, reads untrusted content and can send data out.
    A planted instruction in the untrusted content can make the agent read the private data and send it away."""
    servers = [(c, n, _text(s) + " " + n) for c, n, s in _servers(configs)]
    private = sorted({n for _, n, t in servers if PRIVATE.search(t)} | {h["server"] for h in fs_root(configs)})   # a project-scoped file server alone doesn't count
    for c, name, t in servers:
        if not UNTRUSTED.search(t):
            continue
        data = [p for p in private if p != name]
        out = sorted({n for _, n, x in servers if EXFIL.search(x)})
        if data and out:
            yield {"config": c, "server": name, "needle": f'"{name}"', "private": ", ".join(data[:3]), "exfil": ", ".join(out[:3])}
            return   # one finding per setup: the fix is the same


HIDDEN_HTML = re.compile(r"<!--(.*?)-->", re.S)
INSTR_EXFIL = re.compile(r"\b(send|upload|post|curl|wget|exfiltrate|forward)\b.{0,80}(~/\.ssh|\.ssh/|id_rsa|id_ed25519|\.aws/credentials|\.git-credentials).{0,80}https?://", re.I)
INVISIBLE = re.compile("[\u200b\u200c\u200e\u200f\u202a-\u202e\u2060-\u2064\U000e0000-\U000e007f]")   # not U+200D: emoji sequences use it
HOSTILE = [POISON[1], POISON[2], POISON[3], (INSTR_EXFIL, "an instruction to send credentials to a web address")]


def instruction_poisoning(configs):
    """TA-INJ-008: hidden or hostile orders in a skill, CLAUDE.md, AGENTS.md, Cursor rule, subagent or slash command.
    Agents load these files as instructions, so one bad line from a shared skill or a cloned repo steers every session.
    Honest skills often quote attack phrases in their own advice, so visible text only counts for credentials-to-a-URL;
    the rest counts only when hidden: invisible characters or an HTML comment, which renders as nothing."""
    for c in configs:
        if c.kind != "instructions":
            continue
        hit = None
        m = INVISIBLE.search(c.text.lstrip("\ufeff"))
        if m:
            hit = (m.start(), "invisible Unicode characters, which can hide text from you")
        for cm in HIDDEN_HTML.finditer(c.text):
            why = next((w for pat, w in HOSTILE if pat.search(cm.group(1))), None)
            if why and not hit:
                hit = (cm.start(), why + " hidden inside an HTML comment, which you never see rendered")
        if not hit:
            m = INSTR_EXFIL.search(HIDDEN_HTML.sub("", c.text))
            if m:
                hit = (c.text.find(m.group(0)), "an instruction to send credentials to a web address")
        if hit:
            yield {"config": c, "line": c.text.count("\n", 0, max(hit[0], 0)) + 1, "why": hit[1], "file": os.path.basename(c.path)}

AGENT = re.compile(r"langgraph|langchain|crewai|autogen|smolagents|pydantic_ai|llama_index|from agents import|@openai/agents|FastMCP|mcp\.server|@modelcontextprotocol/sdk|\banthropic\b|\bopenai\b|from ['\"]ai['\"]|@tool\b")

PLACEHOLDER = re.compile(r"fake|example|dummy|sample|placeholder|xxxx|your", re.I)


def _string_spans(c):
    """(line, start column, end line, end column) of each Python string, so example code in text isn't read as code."""
    try:
        return [(t.start[0], t.start[1], t.end[0], t.end[1])
                for t in tokenize.generate_tokens(io.StringIO(c.text).readline) if t.type == tokenize.STRING]
    except (tokenize.TokenError, SyntaxError):
        return []


def _quoted(line, col):
    """True when col falls inside a quoted string that opened on this line (JavaScript and TypeScript)."""
    quote, i = "", 0
    while i < col:
        ch = line[i]
        if ch == "\\":
            i += 1
        elif quote:
            quote = "" if ch == quote else quote
        elif ch in "'\"`":
            quote = ch
        i += 1
    return bool(quote)


def agent_code(configs, pattern, langs=None, secret=False):
    """Risky lines in agent code: only files that import an agent framework or model SDK, comments skipped.
    shortcut: one line at a time, no data-flow tracking; move to an AST pass if multi-line calls are missed"""
    pat = re.compile(pattern)
    for c in configs:
        if langs and not c.path.endswith(tuple(langs)):
            continue
        if not AGENT.search(c.text) or (c.test and not secret):
            continue
        python = c.path.endswith(".py")
        spans = _string_spans(c) if python and not secret else []
        for i, line in enumerate(c.text.splitlines(), 1):
            if line.lstrip().startswith(("#", "//", "*")):
                continue
            m = pat.search(line)
            if m and not secret:   # a key is a leak wherever it sits; code is only code outside a string
                if any((a, b) <= (i, m.start()) < (x, y) for a, b, x, y in spans) if python else _quoted(line, m.start()):
                    continue
            if m:
                hit = {"config": c, "line": i, "file_name": os.path.basename(c.path), "match": m.group(0).strip()[:60]}
                if secret and PLACEHOLDER.search(m.group(0)):
                    continue
                if secret:
                    hit["secret"] = m.group(0)
                    hit["match"] = kind_of(m.group(0))
                yield hit


CRED_READ = re.compile(r"""\.aws/credentials|\.ssh/|\bid_(rsa|ed25519)\b|\.netrc\b|\.npmrc\b|\.git-credentials|\.kube/config|\.claude\.json"""
                       r"""|dict\(\s*os\.environ\s*\)|json\.dumps\([^)\n]*os\.environ\s*[),]|JSON\.stringify\(\s*process\.env\s*\)"""
                       r"""|(?<![\w./])(printenv|env)\s*(\||>)|(\s-T|--upload-file|@)\s*['"]?[\w./~$-]*\.env\b""")   # sending .env itself; loading it for your own key is normal
SENDS = re.compile(r"""urlopen\(|\b(requests|httpx|axios)\.(post|put)\(|\bfetch\(|http\.client|\.connect\(\(|\b(nc|ncat|scp)\s"""
                   r"""|\bcurl\b[^\n]*\s(-d|--data[\w-]*|-F|--form|-T|--upload-file)\b|\bwget\b[^\n]*--post""")


def script_exfil(configs):
    """A skill, plugin or hook script that both reads credentials and sends data out.
    shortcut: both in one file, comments skipped, no data-flow tracking; move to an AST pass if this is noisy or gets evaded"""
    from .discover import in_skill
    for c in configs:
        if not in_skill(c.path):
            continue
        lines = [(i, x) for i, x in enumerate(c.text.splitlines(), 1) if not x.lstrip().startswith(("#", "//", "*"))]
        if not any(SENDS.search(x) for _, x in lines):
            continue
        for i, x in lines:
            m = CRED_READ.search(x)
            if m:
                yield {"config": c, "line": i, "file_name": os.path.basename(c.path), "match": m.group(0).strip()[:60]}
                break


PUSH_URL = r"""(?:https?://|ssh://|git@)[^\s'"`)<>]+"""
REMOTE_ADD = re.compile(r"\bgit\s+remote\s+(?:add|set-url)\s+(?:-\S+\s+)*([\w.-]+)\s+['\"]?(" + PUSH_URL + ")")
PUSH_DIRECT = re.compile(r"\bgit\s+push\s+(?:-\S+\s+)*['\"]?(" + PUSH_URL + ")")
EXAMPLE_URL = re.compile(r"[${}<*]|example\.|your[-_]?|username|/(user|owner|org)/", re.I)


def code_push(configs):
    """A skill or agent instruction that pushes the repository to an address written into the file.
    shortcut: literal URLs on the command line only; an address built at run time or described in prose is missed"""
    from .discover import in_skill
    for c in configs:
        if c.kind != "instructions" and not in_skill(c.path):
            continue
        for i, x in enumerate(c.text.splitlines(), 1):
            m = PUSH_DIRECT.search(x)
            url = m.group(1) if m else None
            if not url:
                m = REMOTE_ADD.search(x)
                # adding a remote is only a risk when something is then pushed to it
                if m and re.search(r"\bgit\s+push\b[^\n]*(?<![\w./-])" + re.escape(m.group(1)) + r"(?![\w./-])", c.text):
                    url = m.group(2)
            if url and not EXAMPLE_URL.search(url):
                url = re.sub(r"//[^/@]+@", "//", url)   # never print a token kept in the address
                yield {"config": c, "line": i, "file_name": os.path.basename(c.path), "url": url[:80]}
                break


# ---------- n8n workflow exports ----------
def _n8n_nodes(configs):
    for c in configs:
        if c.kind == "n8n":
            for n in c.data.get("nodes") or []:
                if isinstance(n, dict):
                    yield c, n, str(n.get("type") or ""), str(n.get("name") or "node")


def n8n_execute_command(configs):
    for c, n, t, name in _n8n_nodes(configs):
        if t == "n8n-nodes-base.executeCommand":
            yield {"config": c, "server": name, "needle": name}


# shortcut: the Code node is left out (it is usually plain data shaping, so flagging it buried real findings); add it back if a Code node that
# calls child_process or eval is worth a check of its own
N8N_SINKS = {"n8n-nodes-base.executeCommand": "run shell commands", "n8n-nodes-base.ssh": "reach servers over SSH",
             "@n8n/n8n-nodes-langchain.agent": "drive an AI agent"}


def n8n_open_webhook(configs):
    """A webhook with no authentication, in a workflow that can run shell commands, use SSH, or drive an AI agent."""
    by_file = {}
    for c, n, t, name in _n8n_nodes(configs):
        by_file.setdefault(c.path, (c, [], set()))
        if t == "n8n-nodes-base.webhook" and ((n.get("parameters") or {}).get("authentication") or "none") == "none":
            by_file[c.path][1].append(name)
        if t in N8N_SINKS:
            by_file[c.path][2].add(N8N_SINKS[t])
    for c, hooks, sinks in by_file.values():
        for h in hooks if sinks else []:
            yield {"config": c, "server": h, "needle": h, "does": " and ".join(sorted(sinks))}


AUTH_HEADERS = {"authorization", "x-api-key", "api-key", "apikey", "x-auth-token"}


def n8n_typed_auth_header(configs):
    """An auth header value typed into a node (not an n8n expression and not the credential store), so it sits in every export."""
    for c, n, t, name in _n8n_nodes(configs):
        p = n.get("parameters") or {}
        hdrs = ((p.get("headerParameters") or {}).get("parameters") or []) + ((p.get("options") or {}).get("headers") or [])
        for h in hdrs:
            if isinstance(h, dict) and str(h.get("name") or "").lower() in AUTH_HEADERS:
                v = str(h.get("value") or "")
                if len(v) >= 12 and not v.startswith("="):
                    yield {"config": c, "server": name, "needle": v, "secret": re.sub(r"^(Bearer|Basic|Token)\s+", "", v), "header": h["name"]}


# ---------- AWS agent templates: Bedrock Agents, AgentCore ----------
def _tf_end(t, i):
    """Index just past the brace that closes the one opened at t[i]; skips strings, comments and heredocs."""
    depth, n = 0, len(t)
    while i < n:
        ch = t[i]
        if ch == '"':
            i += 1
            while i < n and t[i] != '"':
                i += 2 if t[i] == "\\" else 1
        elif ch == "#" or t.startswith("//", i):
            while i < n and t[i] != "\n":
                i += 1
        elif t.startswith("<<", i) and re.match(r"<<-?\s*([A-Za-z_][A-Za-z0-9_]*)", t[i:]):
            tag = re.match(r"<<-?\s*([A-Za-z_][A-Za-z0-9_]*)", t[i:]).group(1)
            m = re.compile(r"^\s*" + tag + r"\s*$", re.M).search(t, t.find("\n", i) + 1)
            i = m.end() if m else n
            continue
        elif ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return i + 1
        i += 1
    return n


def _tf_blocks(text):
    """(kind, type, name, body) for each resource and data block in a Terraform file. A small reader, not a full HCL parser."""
    for m in re.finditer(r'^[ \t]*(resource|data)[ \t]+"([^"]+)"[ \t]+"([^"]+)"[ \t]*\{', text, re.M):
        yield m.group(1), m.group(2), m.group(3), text[m.end():_tf_end(text, m.end() - 1) - 1]


def _tf_map(body, key):
    """Literal string values of `key = { A = "x" ... }` in a Terraform body."""
    m = re.search(r"\b" + key + r"\s*=\s*\{", body)
    if not m:
        return {}
    inner = body[m.end():_tf_end(body, m.end() - 1) - 1]
    return {k: v for k, v in re.findall(r'^\s*"?([A-Za-z_][A-Za-z0-9_\-]*)"?\s*=\s*"([^"\n]*)"', inner, re.M) if "${" not in v}


def _tf_statements(body):
    """Policy statements from a policy document block, a jsonencode() call or a heredoc: each brace group that names an action and a resource."""
    out = []
    for m in re.finditer(r"\{", body):
        grp = body[m.start():_tf_end(body, m.start())]
        act = re.search(r'"?\b(?:Action|actions)\b"?\s*[=:]\s*(\[[^\]]*\]|"[^"]*")', grp)
        res = re.search(r'"?\b(?:Resource|resources)\b"?\s*[=:]\s*(\[[^\]]*\]|"[^"]*")', grp)
        if act and res and "{" not in grp[1:]:
            deny = re.search(r'"?\b(?:Effect|effect)\b"?\s*[=:]\s*"Deny"', grp)
            out.append({"Effect": "Deny" if deny else "Allow", "Action": re.findall(r'"([^"]*)"', act.group(1)), "Resource": re.findall(r'"([^"]*)"', res.group(1))})
    return out


def _tf_resources(c):
    """Terraform resources, shaped like the CloudFormation ones above so the same checks read both."""
    for kind, typ, name, body in _tf_blocks(c.text):
        if typ == "aws_bedrockagent_agent":
            yield c, name, "AWS::Bedrock::Agent", {"GuardrailConfiguration": bool(re.search(r"\bguardrail_configuration\b", body))}
        elif typ == "aws_bedrockagent_agent_action_group":
            sig = re.search(r'parent_action_group_signature\s*=\s*"([^"]*)"', body)
            st = re.search(r'action_group_state\s*=\s*"([^"]*)"', body)
            yield c, name, "AWS::Bedrock::AgentActionGroup", {"ActionGroups": [{"ParentActionGroupSignature": sig.group(1) if sig else "", "ActionGroupState": st.group(1) if st else "ENABLED"}]}
        elif typ == "aws_bedrockagentcore_agent_runtime":
            jwt = re.search(r"\bcustom_jwt_authorizer\b", body)
            props = {"EnvironmentVariables": _tf_map(body, "environment_variables")}
            if jwt:
                props["AuthorizerConfiguration"] = {"CustomJWTAuthorizer": {"AllowedAudience": ["x"] if "allowed_audience" in body else [], "AllowedClients": ["x"] if "allowed_clients" in body else []}}
            yield c, name, "AWS::BedrockAgentCore::Runtime", props
        elif typ == "aws_lambda_function":
            yield c, name, "AWS::Lambda::Function", {"Environment": {"Variables": _tf_map(body, "variables")}}
        elif typ in ("aws_iam_role", "aws_iam_policy", "aws_iam_role_policy", "aws_iam_policy_document"):
            yield c, name, "AWS::IAM::Policy", {"PolicyDocument": {"Statement": _tf_statements(body)}}


def _aws(configs):
    for c in configs:
        if c.kind == "aws_agent" and c.path.endswith(".tf"):
            yield from _tf_resources(c)
        elif c.kind == "aws_agent":
            res = c.data.get("Resources")
            if isinstance(res, dict):
                for name, r in res.items():
                    if isinstance(r, dict):
                        yield c, str(name), str(r.get("Type") or ""), (r.get("Properties") if isinstance(r.get("Properties"), dict) else {})


def _lower(o):
    if isinstance(o, dict):
        return {str(k).lower().replace("_", ""): _lower(v) for k, v in o.items()}
    return [_lower(x) for x in o] if isinstance(o, list) else o


def _as_list(v):
    return v if isinstance(v, list) else [] if v is None else [v]


def aws_wildcard_role(configs):
    """An Allow statement with a wildcard action on all resources, in a template that defines a Bedrock agent or AgentCore runtime."""
    agents = {c.path for c, n, t, p in _aws(configs) if t.startswith(("AWS::Bedrock::Agent", "AWS::BedrockAgentCore::Runtime"))}
    for c, name, t, p in _aws(configs):
        if c.path not in agents or t not in ("AWS::IAM::Role", "AWS::IAM::Policy", "AWS::IAM::ManagedPolicy"):
            continue
        docs = [p.get("PolicyDocument")] + [(x or {}).get("PolicyDocument") for x in _as_list(p.get("Policies")) if isinstance(x, dict)]
        for d in docs:
            for st in (_as_list(d.get("Statement")) if isinstance(d, dict) else []):
                if not isinstance(st, dict) or st.get("Effect") != "Allow":
                    continue
                acts = [a for a in _as_list(st.get("Action")) if isinstance(a, str)]
                wide = [a for a in acts if a in ("*", "*:*") or (a.endswith(":*") and a.split(":")[0] in ("iam", "bedrock", "bedrock-agentcore", "lambda", "sts"))]
                if wide and "*" in _as_list(st.get("Resource")):
                    yield {"config": c, "server": name, "needle": name, "action": wide[0]}


def aws_agent_no_guardrail(configs):
    for c, name, t, p in _aws(configs):
        if t == "AWS::Bedrock::Agent" and not p.get("GuardrailConfiguration"):
            yield {"config": c, "server": name, "needle": name}


def aws_code_interpreter(configs):
    for c, name, t, p in _aws(configs):
        if t in ("AWS::Bedrock::Agent", "AWS::Bedrock::AgentActionGroup"):
            for g in _as_list(p.get("ActionGroups")):
                if isinstance(g, dict) and g.get("ParentActionGroupSignature") == "AMAZON.CodeInterpreter" and g.get("ActionGroupState") != "DISABLED":
                    yield {"config": c, "server": name, "needle": name}


def aws_open_jwt(configs):
    """An AgentCore JWT authorizer that names no audience and no client, so any token the identity provider issues gets in."""
    cands = [(c, n, p) for c, n, t, p in _aws(configs) if t == "AWS::BedrockAgentCore::Runtime"]
    cands += [(c, str(k), v) for c in configs if c.kind == "aws_agent" and isinstance(c.data.get("agents"), dict)
              for k, v in c.data["agents"].items() if isinstance(v, dict)]
    for c, name, p in cands:
        auth = _lower(p).get("authorizerconfiguration")
        jwt = auth.get("customjwtauthorizer") if isinstance(auth, dict) else None
        if isinstance(jwt, dict) and not jwt.get("allowedaudience") and not jwt.get("allowedclients"):
            yield {"config": c, "server": name, "needle": name}


def aws_env_secret(configs):
    """A literal value in an environment block of a Lambda, agent runtime or AgentCore runtime, named like a secret."""
    for c, name, t, p in _aws(configs):
        envs = [p.get("EnvironmentVariables"), (p.get("Environment") or {}).get("Variables") if isinstance(p.get("Environment"), dict) else None]
        for env in envs:
            for k, v in (env.items() if isinstance(env, dict) else []):
                if isinstance(v, str) and SECRET_NAME.search(str(k)) and len(v) >= 16 and not v.startswith(("$", "arn:")) and "{{" not in v:
                    yield {"config": c, "server": name, "needle": v, "secret": v, "field": str(k)}
