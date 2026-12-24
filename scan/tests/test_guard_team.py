"""Team view: only reasons, tools and times leave; old blocks, live tests and repeats don't."""

import io
import json
import os
import tempfile
import unittest
from unittest import mock

from traxagent import guard


class Team(unittest.TestCase):
    def setUp(self):
        self.home = tempfile.mkdtemp()
        self.sent = []

    def call(self, path, body, timeout=None):
        self.sent.append(body)
        return {"ok": True}

    def report(self, **kw):
        with mock.patch("traxagent.livetest.email", lambda: "a@b.co"):
            guard.team_report(self.home, call=kw.pop("call", self.call), **kw)

    def block(self, cmd="cat ~/.ssh/id_rsa", env=None, **kw):
        ev = io.StringIO(json.dumps({"tool_name": "Bash", "tool_input": {"command": cmd}}))
        with mock.patch.dict(os.environ, {"TRAXAGENT_GUARD": "", "TRAXAGENT_LIVETEST": env or ""}), mock.patch("subprocess.Popen") as p:
            guard.hook(ev, io.StringIO(), self.home, **kw)
        return p.call_count

    def test_only_new_blocks_and_no_commands(self):
        self.block()                        # before the team view was on
        self.report(start=True)
        self.assertEqual(self.sent[-1]["blocks"], [])
        self.block("cat ~/.ssh/id_rsa_secretname")
        self.block(env="1")                 # a live test, not a real block
        self.report()
        self.assertEqual(len(self.sent[-1]["blocks"]), 1)
        self.assertEqual(set(self.sent[-1]["blocks"][0]), {"at", "tool", "agent", "reason"})
        self.assertNotIn("secretname", json.dumps(self.sent[-1]))
        self.report()
        self.assertEqual(self.sent[-1]["blocks"], [])
        self.assertEqual(len({s["computer"] for s in self.sent}), 1)

    def test_failed_send_is_kept(self):
        self.report(start=True)
        self.block()

        def down(*a, **k):
            raise RuntimeError("offline")
        with self.assertRaises(RuntimeError):
            self.report(call=down)
        self.report()
        self.assertEqual(len(self.sent[-1]["blocks"]), 1)

    def test_when_it_sends(self):
        self.assertEqual(self.block(), 0)                       # not opted in
        self.assertEqual(self.block("ls", team=True), 1)        # daily check-in
        self.assertEqual(self.block("ls", team=True), 0)        # once a day
        self.assertEqual(self.block(team=True), 1)              # a block goes at once
        self.assertEqual(self.block(team=True, env="1"), 0)


if __name__ == "__main__":
    unittest.main()
