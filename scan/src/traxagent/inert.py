"""Tells text apart from actions in a shell command, so Guard doesn't block a commit message that mentions .env.
live(cmd) returns the command with text that can't run or open anything taken out. It understands only plain shell on purpose:
at anything else it returns the command unchanged, so the rules then see everything. When unsure, add to what it refuses, not to what it reads."""

import ast
import re
import warnings

FILTERS = {"head", "tail", "wc", "sort", "uniq", "grep", "egrep", "fgrep", "rg", "sed", "cut", "tr", "cat", "jq"}
READERS = {"cat", "grep", "egrep", "fgrep", "rg", "head", "tail", "wc", "jq", "ls", "diff", "stat", "test", "["}
NAMES_ONLY = {"ls", "test", "["}      # these look at file names, never inside the file
# next to a file being written, only these are sure not to run it
HARMLESS = FILTERS | READERS | {"echo", "printf", "tee", "cd", "mkdir", "true", "pwd", "date", "sleep", "cp", "mv", "for", "done", "fi", "}", ""}
GIT_HARMLESS = {"add", "commit", "push", "status", "diff", "log", "show", "check-ignore"}
LEAD = {"if", "then", "else", "elif", "do", "while", "until", "!", "{"}
CLOSE = {"}", "done", "fi"}
# with these a name may no longer mean the program we know, or the shell reads on in its own way
UNSURE = {"case", "alias", "unalias", "function", "coproc", "setopt", "unsetopt", "shopt", "enable", "disable", "hash", "emulate", "trap", "eval", "exec", "command", "builtin", "noglob",
          "nocorrect", "zmodload", "autoload", "always", "[["}
SHELLS = {"sh", "bash", "zsh", "dash", "ksh", "fish", "source", ".", "xargs", "env", "export"}
SPAWN = re.compile(r"subprocess|\bsystem\b|popen|\bexec(?!ut)|spawn|\bpty\b|\beval\b|__import__|importlib|runpy|ctypes|getattr|globals|builtins", re.I)
GREP_FLAG = re.compile(r"-[abcHhiIlLnoqrRsvwxFGPU0-9]+|-[ABCm]\d+|--(hidden|no-ignore|count|ignore-case|line-number|recursive|files-with-matches|only-matching)|--(include|exclude|exclude-dir|color|glob)=.*")
SORT_FLAG = re.compile(r"-[bdfghiMnrsuVcz]+|-t.?|-k[\d.,a-zA-Z]*")
SED_SCRIPT = re.compile(r"(\d+|\$)?(,(\d+|\$))?[pdq]|s([/|#,:@~])((\\.|(?!\4)[^\\\n])*\4){2}[gIp\d]*")
MESSAGE = re.compile(r"\"\$\(cat <<\s*(['\"])(\w+)\1\n(.*?)^\2\n\s*\)\"", re.S | re.M)
DEFAULT = re.compile(r"\$\{\w+:?[-+=][\w./:~-]*\}")


class Unclear(Exception):
    pass


class Word:
    def __init__(self, start, end, text, runs, quoted):
        self.start, self.end, self.text, self.runs, self.quoted = start, end, text, runs, quoted   # runs: does more than stand for its text


class Part:
    """One simple command: its words, the files it writes and reads, its heredocs, and what follows it."""

    def __init__(self):
        self.words, self.outs, self.ins, self.docs, self.after = [], [], [], [], ""


def _dollar(s, i):
    """(index after the $ expression at i, whether it does more than read a variable)."""
    if s.startswith("$(", i):
        j = s.find(")", i)
        inside = s[i + 2:j]
        if j < 0 or re.search(r"['\"`#(\\]|<<|\$\{?_\b|\$\{|\bcase\b", inside):
            raise Unclear
        return j + 1, True
    if s.startswith("${", i):
        m = re.compile(r"\$\{[A-Za-z]\w*\}").match(s, i)
        d = None if m else DEFAULT.match(s, i)
        if not m and not d:
            raise Unclear
        return (m or d).end(), bool(d)
    if re.compile(r"\$['\[]|\$_\b").match(s, i):      # $'...' has its own escapes; $_ is the last word of the command before
        raise Unclear
    return i + 1, False


def _word(s, i):
    start, text, runs, quoted, inside = i, [], False, False, False      # inside: between double quotes
    while i < len(s):
        c = s[i]
        if c == "\\":
            text.append("" if s[i + 1:i + 2] == "\n" else s[i + 1:i + 2])
            i += 2
        elif c == "`":
            raise Unclear
        elif c == "$":
            j, r = _dollar(s, i)
            text.append(s[i:j])
            i, runs = j, runs or r
        elif c == '"':
            m = None if inside else MESSAGE.match(s, i)      # "$(cat <<'EOF' ... )": the usual way to pass a long commit message
            if m:
                if m.group(2) in m.group(3).split("\n"):      # it ended earlier, so what follows is a command
                    raise Unclear
                text.append(m.group(3))
                i = m.end()
            else:
                inside, i = not inside, i + 1
            quoted = True
        elif inside:
            text.append(c)
            i += 1
        elif c == "'":
            j = s.find("'", i + 1)
            if j < 0:
                raise Unclear
            text.append(s[i + 1:j])
            i, quoted = j + 1, True
        elif c.isspace() or c in ";&|<>()":
            break
        else:
            text.append(c)
            i += 1
    if inside:
        raise Unclear
    return Word(start, i, "".join(text), runs, quoted)


def _parts(s):
    parts, cur, docs, i = [], Part(), [], 0

    def close(sep):
        nonlocal cur
        cur.after = sep
        parts.append(cur)
        cur = Part()

    def target(i):
        while s[i:i + 1] in (" ", "\t"):
            i += 1
        w = _word(s, i)
        if w.end == w.start:
            raise Unclear
        return w

    while i < len(s):
        c = s[i]
        if c == "\n":
            close("\n")
            i += 1
            for doc in docs:        # the bodies start on the next line, in order
                m = re.compile(r"^" + doc["end"] + r"$", re.M).search(s, i)
                if not m:
                    raise Unclear
                doc["start"], doc["stop"] = i, m.start()
                i = min(m.end() + 1, len(s))
            docs = []
        elif c in " \t":
            i += 1
        elif c.isspace() or c in "()" or s.startswith(("<(", ">(", "<<-"), i):
            raise Unclear
        elif c == "\\" and s[i + 1:i + 2] == "\n":
            i += 2
        elif c == "#":
            j = s.find("\n", i)
            j = len(s) if j < 0 else j
            if re.search(r"['\"`\\]|<<|\r", s[i:j]):
                raise Unclear
            i = j
        elif s.startswith("<<", i) and not s.startswith("<<<", i):
            w = target(i + 2)
            if w.runs or not re.fullmatch(r"\w+", w.text):
                raise Unclear
            docs.append({"end": w.text, "quoted": w.quoted})
            cur.docs.append(docs[-1])
            i = w.end
        elif c in "<>" or s.startswith("&>", i):
            m = re.compile(r"&>>?|>>|>\||>&|<<<|<>|<&|[<>]").match(s, i)
            w = target(m.end())
            if cur.words and cur.words[-1].end == m.start() and cur.words[-1].text.isdigit():
                cur.words.pop()     # the 2 of 2>
            if not (m.group(0) in (">&", "<&") and re.fullmatch(r"\d|-", w.text)):     # 2>&1 is no file, but > 1 is
                (cur.outs if ">" in m.group(0) else cur.ins).append(w)
            i = w.end
        elif c in ";&|":
            sep = next((x for x in ("&&", "||", "|&") if s.startswith(x, i)), c)
            close(sep)
            i += len(sep)
        else:
            w = _word(s, i)
            if w.end == i:
                raise Unclear
            cur.words.append(w)
            i = w.end
    if docs:
        raise Unclear
    close("")
    return [p for p in parts if p.words or p.outs or p.ins or p.docs]


def _program_paths(code):
    """The strings in a Python program that could be a file path. The rest of it can't open a file or run a command.
    Starts with cp, because a program may change any file it names."""
    if SPAWN.search(code):
        raise Unclear
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            tree = ast.parse(code)
    except (SyntaxError, ValueError, MemoryError, RecursionError):
        raise Unclear from None
    out = ["cp"]
    pieces = re.search(r"split|strip|\[[^\]]*:", code)     # a path can be cut out of a longer string
    for node in ast.walk(tree):
        if isinstance(node, ast.JoinedStr):
            text = "".join(v.value if isinstance(v, ast.Constant) else "x" for v in node.values)
        elif isinstance(node, ast.Constant) and isinstance(node.value, (str, bytes)):
            text = node.value if isinstance(node.value, str) else node.value.decode("latin-1")
        else:
            continue
        words = text.split()
        if not words:
            continue
        if len(words) == 1 or "\n" not in text and not any(w[0] in "/~." or "://" in w for w in words[1:]) and ("/" in text or words[0][0] == "."):
            out.append("_".join(words))     # one path, maybe with spaces: My Project/.env
        # prose can still end in a path
        out += [w for w in (words if pieces else words[-1:]) if "/" in w or w[0] == "." or w.startswith("id_")]
    return " ".join(repr(re.sub(r"[|;&<>\n]", " ", x)) if n else x for n, x in enumerate(out))


def _live(s, settings):
    parts = _parts(s)
    for p in parts:
        first = p.words[0] if p.words else None
        if any(w.text == "}" for w in p.words[1:]) or first and first.text in CLOSE and len(p.words) > 1:
            raise Unclear
        p.args = p.words
        while p.args and p.args[0].text in LEAD and not p.args[0].quoted:
            p.args = p.args[1:]
        name = p.args[0].text if p.args else ""
        # ./cat is not cat
        p.head = name.rsplit("/", 1)[-1] if re.match(r"(/usr/(local/)?|/opt/homebrew/|/)bin/", name) or re.search(r"/(python[\d.]*|traxagent)$", name) or name.rsplit("/", 1)[-1] in SHELLS | UNSURE else name
        p.rest = p.args[1:]
        p.texts = [w.text for w in p.rest]
        p.runs = any(w.runs for w in p.words)
        if p.head in UNSURE or any(re.match(r"(?i)path=", w.text) for w in p.words):
            raise Unclear
    cuts = []       # (start, end, replacement)

    def plain(p):
        """These arguments can't make a text filter write a file or start a program."""
        flags, others = [t for t in p.texts if t.startswith("-") and t != "-"], [t for t in p.texts if not t.startswith("-")]
        if p.runs:
            return False
        if p.head == "sort":
            return all(SORT_FLAG.fullmatch(t) for t in flags)
        if p.head == "uniq":
            return all(re.fullmatch(r"-[cdui]+", t) for t in p.texts)
        if p.head == "sed":
            scripts = [b for a, b in zip(p.texts, p.texts[1:]) if a == "-e"] or others[:1]
            return bool(scripts) and all(re.fullmatch(r"-[nEr]+|-e", t) for t in flags) and all(SED_SCRIPT.fullmatch(t) for t in scripts)
        if p.head == "rg":
            return all(GREP_FLAG.fullmatch(t) or t in ("-e", "-t", "-g", "-A", "-B", "-C", "-m") for t in flags)
        if p.head == "[":
            return p.texts.count("]") == 1 and p.texts[-1] == "]" and not any("$(" in t or "`" in t for t in p.texts)
        if p.head == "test":
            return not any("$(" in t or "`" in t for t in p.texts)
        return True

    def harmless(p):
        """Can't run a file, so text written to one stays text."""
        if p.head == "git":
            return not p.runs and p.texts[:1] != [] and p.texts[0] in GIT_HARMLESS and not any(re.match(r"--(e|o|r|u)", t) for t in p.texts)
        return plain(p) and (p.head in HARMLESS or len(p.args) == 1 and bool(re.match(r"\w+=", p.args[0].text)))

    def piped_to_text(n):
        while parts[n].after in ("|", "|&"):
            n += 1
            if n >= len(parts) or parts[n].words[:1] != parts[n].args[:1] or parts[n].head not in FILTERS or parts[n].outs or not plain(parts[n]):
                return False
        return True

    def kept_as_text(n):
        """True when what this part prints ends up on screen, or in a file that nothing here runs."""
        p = parts[n]
        files = [w for w in p.outs if w.text != "/dev/null"] + ([w for w in p.rest if not w.text.startswith("-")] if p.head == "tee" else [])
        return piped_to_text(n) and (not files or all(harmless(q) for q in parts) and not any(re.search(r"hook|husky|\.git/", w.text) for w in files))

    def cut(words):
        cuts.extend((w.start, w.end, "_") for w in words if not w.runs)

    for n, p in enumerate(parts):       # output of a whole { } or loop going somewhere: can't tell whose text it is
        if p.words and p.words[0].text in CLOSE and (p.outs or not piped_to_text(n)):
            raise Unclear

    for n, p in enumerate(parts):
        head, texts = p.head, p.texts
        if head in ("cat", "tee") and len(p.docs) == 1 and (head == "tee" or not [t for t in texts if not t.startswith("-")]) and kept_as_text(n):
            doc = p.docs[0]
            if doc["quoted"] or not re.search(r"[$`\\]", s[doc["start"]:doc["stop"]]):
                cuts.append((doc["start"], doc["stop"], ""))
        elif head in ("echo", "printf") and not any(t.startswith("-v") for t in texts) and kept_as_text(n):
            cut(p.rest)
        elif head == "git" and texts[:1] == ["commit"]:
            flags = [t for t in texts if t.startswith("-")]     # with an editor or a shell around, the message could be run
            if all(re.fullmatch(r"-[aqsvn]*m?|--(message(=.*)?|amend|no-verify|quiet|all)", t, re.S) for t in flags) and "COMMIT_" not in s and not any(q.head in SHELLS for q in parts):
                cut(b for a, b in zip(p.rest, p.rest[1:]) if re.fullmatch(r"-[aqsvn]*m|--message", a.text))
                cut(w for w in p.rest if w.text.startswith("--message="))
        elif head == "gh" and texts[:1] in (["pr"], ["issue"], ["release"]) and not {"-e", "--editor", "-w", "--web"} & set(texts):
            cut(b for a, b in zip(p.rest, p.rest[1:]) if a.text in ("-t", "-b", "-n", "--title", "--body", "--notes"))
            cut(w for w in p.rest if re.match(r"--(title|body|notes)=", w.text))
        elif head in ("grep", "egrep", "fgrep", "rg"):
            before = iter(p.rest)
            for w in before:        # the pattern is the first word that is neither a flag nor a flag's value
                if w.text in ("-A", "-B", "-C", "-m"):
                    next(before, None)
                elif not GREP_FLAG.fullmatch(w.text):
                    if not w.text.startswith("-"):
                        cut([w])
                    break
        elif head == "traxagent" and texts[:2] == ["guard", "test"] or re.fullmatch(r"python[\d.]*", head) and texts[:4] == ["-m", "traxagent.cli", "guard", "test"]:
            cut(p.rest)
        elif re.fullmatch(r"python[\d.]*", head) and piped_to_text(n) and all(q is p or harmless(q) for q in parts):
            rest = [w for w in p.rest if not re.fullmatch(r"-[IuBSEsq]+", w.text)]
            try:
                if len(rest) > 1 and rest[0].text == "-c" and not rest[1].runs:
                    cuts.append((rest[1].start, rest[1].end, _program_paths(rest[1].text)))
                elif (not rest or rest[0].text == "-") and len(p.docs) == 1 and p.docs[0]["quoted"]:     # with a script named, stdin is only its input
                    start, stop = p.docs[0]["start"], p.docs[0]["stop"]
                    cuts.append((start, stop, _program_paths(s[start:stop]) + "\n"))
            except Unclear:
                pass        # the program stays in, the rest can still be text
        if (head in NAMES_ONLY or head == "find" and not any(re.match(r"-(exec|ok|delete|f)", t) for t in texts) or head == "git" and texts[:1] == ["check-ignore"]) and plain(p) and kept_as_text(n):
            cut(p.rest)
        if settings and plain(p) and piped_to_text(n):       # reading a settings file, or copying it somewhere else, doesn't change it
            if head in READERS or head == "git" and texts[:1] == ["add"]:
                cut(p.rest)
            elif head == "cp" and len(p.rest) - len([t for t in texts if re.fullmatch(r"-[pfRrai]+", t)]) == 2 and not any(t.startswith("--") or t.startswith("-t") for t in texts):
                cut([next(w for w in p.rest if not w.text.startswith("-"))])
    out, at = [], 0
    for start, stop, new in sorted(set(cuts)):
        if start < at:
            continue
        out += [s[at:start], new]
        at = stop
    return "".join(out) + s[at:]


def live(cmd, settings=False):
    """The command without its text. settings: also leave out files that are only read, for the rule about changing settings."""
    try:
        return _live(cmd, settings)
    except (Unclear, RecursionError, IndexError, StopIteration):
        return cmd
