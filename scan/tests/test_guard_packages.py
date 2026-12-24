import io
import json
import os
import tempfile
import unittest
from unittest import mock

from traxagent import guard

ALL = {"id": "MAL-1", "affected": [{"ranges": [{"events": [{"introduced": "0"}]}]}]}
ONE = {"id": "MAL-2", "affected": [{"versions": ["5.6.1"]}]}


def fake(body, timeout):
    name, ver = body["package"]["name"], body.get("version")
    if name == "evil":
        return {"vulns": [ALL]}
    if name == "chalk" and ver in (None, "5.6.1"):
        return {"vulns": [ONE]}
    return {"vulns": [{"id": "GHSA-x", "affected": ALL["affected"]}]}


class Packages(unittest.TestCase):
    def test_parse(self):
        self.assertEqual(guard.packages("cd x && sudo npm i -D @a/b@1.2.3 c@latest ./local"), [("npm", "@a/b", "1.2.3"), ("npm", "c", None)])
        self.assertEqual(guard.packages("python3 -m pip install -r req.txt 'requests[socks]==2.0' flask>=2"), [("PyPI", "requests", "2.0"), ("PyPI", "flask", None)])
        self.assertEqual(guard.packages("npx -y some-mcp --port 3000 extra"), [("npm", "some-mcp", None)])
        self.assertEqual(guard.packages("uvx --from evil==1.0 tool arg"), [("PyPI", "evil", "1.0")])
        self.assertEqual(guard.packages("npm test; echo pip install"), [])

    def test_other_forms(self):
        for cmd in ("pnpm add -w evil", "pnpm add -r evil", "npm i -f evil", ".venv/bin/python -m pip install evil", "python3.12 -m pip install evil",
                    "uv tool install evil", "uv tool run evil --x", "yarn global add evil", "npx --package=evil cmd", "uvx --from=evil cmd",
                    "npm --prefix app install evil", "pip -q install -r r.txt evil"):
            self.assertIn("evil", [p[1] for p in guard.packages(cmd)], cmd)

    def test_opt_in_only(self):
        def run(**kw):
            ev = io.StringIO(json.dumps({"tool_name": "Bash", "tool_input": {"command": "npm i evil"}}))
            err = io.StringIO()
            with tempfile.TemporaryDirectory() as home, mock.patch.dict(os.environ, {"TRAXAGENT_GUARD": ""}), \
                    mock.patch.object(guard, "bad_package", lambda c: guard_bad(c)):
                return guard.hook(ev, err, home, **kw), err.getvalue()
        real = guard.bad_package
        guard_bad = lambda c: real(c, query=fake)   # noqa: E731
        self.assertEqual(run()[0], 0)
        code, msg = run(check_packages=True)
        self.assertEqual(code, 2)
        self.assertIn("Don't install it", msg)

    def test_install_flag(self):
        with tempfile.TemporaryDirectory() as d:
            p = guard.settings_path(d)
            guard.install(p)
            self.assertEqual(guard.flags(p), set())
            guard.install(p, check_packages=True)
            guard.install(p, team=True)     # adding one option keeps the other
            hooks = json.load(open(p))["hooks"]["PreToolUse"]
            self.assertEqual(len(hooks), 1)
            self.assertTrue(hooks[0]["hooks"][0]["command"].endswith("-m traxagent.guard --packages --team"))
            guard.install(p, remove=True)
            self.assertIsNone(guard.flags(p))

    def test_blocks(self):
        for cmd in ("npm i evil", "yarn add evil@2.0.0", "npm i chalk@5.6.1", "ls && uv pip install evil"):
            self.assertIn("malicious", guard.bad_package(cmd, query=fake) or "", cmd)

    def test_allows(self):
        for cmd in ("npm i chalk", "npm i chalk@5.6.2", "pip install express", "git status"):
            self.assertIsNone(guard.bad_package(cmd, query=fake), cmd)

    def test_fails_open(self):
        def down(body, timeout):
            raise OSError("offline")
        self.assertIsNone(guard.bad_package("npm i evil", query=down))


if __name__ == "__main__":
    unittest.main()
