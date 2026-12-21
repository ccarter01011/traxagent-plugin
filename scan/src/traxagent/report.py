"""Renderers: text, json, sarif. No raw secret values ever reach these; findings carry fingerprints only."""

import json
import os

from . import RULE_PACK, __version__
from .score import ORDER, ranked, score

COLORS = {"critical": "31;1", "high": "33;1", "medium": "36", "low": "2", "info": "2"}


def _rel(p, home):
    return "~" + p[len(home):] if p.startswith(home + os.sep) else os.path.relpath(p) if not os.path.relpath(p).startswith("..") else p


def as_json(findings, configs, home):
    s, g = score(findings)
    return {"version": __version__, "rule_pack": RULE_PACK, "score": s, "grade": g, "files_scanned": len([c for c in configs if c.kind != "source"]), "source_files_scanned": len([c for c in configs if c.kind == "source"]),
            "servers": sorted({n for c in configs for n in c.servers}),
            "findings": [{**f.to_dict(), "file": _rel(f.file, home)} for f in ranked(findings)]}


def _badge(s, g):
    """A README badge for grades A to C; the image link carries only the score and grade."""
    if g not in "ABC":
        return ""
    col = {"A": "brightgreen", "B": "green", "C": "yellow"}[g]
    return (f"Badge for your README:  [![TraxAgent Scan](https://img.shields.io/badge/TraxAgent%20Scan-{s}%2F100%20%C2%B7%20{g}-{col})]"
            "(https://www.traxagent.io/agent-security-scan)")


def text(findings, configs, home, color=True, quiet=False, verbose=False):
    c = (lambda code, t: f"\033[{code}m{t}\033[0m") if color else (lambda code, t: t)
    s, g = score(findings)
    counts = {k: sum(1 for f in findings if f.severity == k) for k in ORDER}
    nserv = len({n for cf in configs for n in cf.servers})
    nsrc = len([c for c in configs if c.kind == "source"])
    out = [f"TraxAgent Scan {__version__}: {len(configs) - nsrc} config file(s), {nserv} MCP server(s)" + (f", {nsrc} code file(s)" if nsrc else ""),
           c("1", f"Score {s}/100 · Grade {g}") + "  " + "  ".join(f"{k} {v}" for k, v in counts.items() if v)]
    if not findings:
        out.append("No likely risks found by these rules. That isn't proof a setup is safe.")
        out.append(_badge(s, g))
        return "\n".join(out)
    out.append("")
    out.append(c("1", "Top fixes"))
    seen = []
    for f in ranked(findings):
        if f.rule_id not in seen:
            seen.append(f.rule_id)
            out.append(f"  {len(seen):>2}. [{f.rule_id}] {f.fix}")
        if len(seen) == 10:
            break
    if not quiet:
        out.append("")
        out.append(c("1", "Findings"))
        for f in ranked(findings):
            loc = _rel(f.file, home) + (f":{f.line}" if f.line else "")
            out.append(f"  {c(COLORS.get(f.severity, '0'), f.severity.upper()):<8} {f.rule_id}  {f.message}  ({loc})" + (f"  {f.fingerprint}" if verbose and f.fingerprint else ""))
    out.append("")
    out.append("Flags likely risks only. Nothing was sent. `traxagent explain RULE_ID` shows why a rule matters.")
    if _badge(s, g):
        out.append(_badge(s, g))
    return "\n".join(out)


def sarif(findings, configs, home, rules):
    by_id = {r["id"]: r for r in rules}
    lvl = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}
    used = sorted({f.rule_id for f in findings})
    return {"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0", "runs": [{
        "tool": {"driver": {"name": "TraxAgent Scan", "version": __version__, "informationUri": "https://www.traxagent.io",
                            "rules": [{"id": i, "name": i, "shortDescription": {"text": by_id[i]["title"]}, "help": {"text": by_id[i].get("fix", "")},
                                       "properties": {"security-severity": {"critical": "9.5", "high": "8.0", "medium": "5.5", "low": "3.0", "info": "1.0"}[by_id[i]["severity"]],
                                                      "tags": ["security"] + list(by_id[i].get("tags") or [])}} for i in used]}},
        "results": [{"ruleId": f.rule_id, "level": lvl[f.severity], "message": {"text": f.message},
                     **({"partialFingerprints": {"secret/v1": f.fingerprint}} if f.fingerprint else {}),
                     "locations": [{"physicalLocation": {"artifactLocation": {"uri": _rel(f.file, home)}, **({"region": {"startLine": f.line}} if f.line else {})}}]}
                    for f in ranked(findings)]}]}


def render(fmt, findings, configs, home, rules, **kw):
    if fmt == "json":
        return json.dumps(as_json(findings, configs, home), indent=2)
    if fmt == "sarif":
        return json.dumps(sarif(findings, configs, home, rules), indent=2)
    return text(findings, configs, home, **kw)
