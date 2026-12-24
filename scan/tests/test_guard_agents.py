"""Guard in Cursor, Codex, Gemini CLI and Copilot. The events are what each tool really sent to a recording hook (Dec 2026)."""

import io
import json
import os
import subprocess
import tempfile
import unittest
from unittest import mock

from traxagent import cli, guard

ENV, HOOK = "/p/fake/.env", "/p/.git/hooks/pre-commit"
PATCH = "*** Begin Patch\n*** Update File: ok.txt\n@@\n-a\n+b\n*** Add File: .git/hooks/pre-commit\n+x\n*** End Patch"
BLOCK = [("cursor", "Shell", {"command": "cat fake/.env", "cwd": "", "timeout": 30000}), ("cursor", "Read", {"file_path": ENV}), ("cursor", "Write", {"file_path": HOOK, "content": "x"}),
         ("cursor", "Delete", {"file_path": HOOK}), ("cursor", "Grep", {"pattern": "KEY", "file_path": ENV}), ("codex", "Bash", {"command": "cat fake/.env"}), ("codex", "apply_patch", {"command": PATCH}),
         ("gemini", "run_shell_command", {"command": "cat fake/.env"}), ("gemini", "read_file", {"file_path": ENV}), ("gemini", "write_file", {"file_path": HOOK}), ("gemini", "replace", {"file_path": HOOK}),
         ("copilot", "Bash", {"command": "cat fake/.env"}), ("copilot", "Read", {"path": ENV}), ("copilot", "Write", {"path": HOOK}), ("copilot", "Edit", {"path": HOOK})]
ALLOW = [("cursor", "Shell", {"command": "echo fine"}), ("cursor", "Write", {"file_path": "/p/b.txt"}), ("codex", "apply_patch", {"command": PATCH.replace(".git/hooks/pre-commit", "new.txt")}),
         ("gemini", "write_file", {"file_path": "ok.txt"}), ("copilot", "Write", {"path": "/p/ok.txt"}), ("gemini", "update_topic", {"title": "x"}), ("cursor", "Shell", None)]


class Agents(unittest.TestCase):
    def setUp(self):
        self.home = tempfile.mkdtemp()
        env = mock.patch.dict(os.environ, {"HOME": self.home, "TRAXAGENT_GUARD": "", "TRAXAGENT_LIVETEST": ""})
        env.start()
        self.addCleanup(env.stop)

    def fire(self, agent, tool, inp, **ev):
        out, err = io.StringIO(), io.StringIO()
        rc = guard.hook(io.StringIO(json.dumps({"tool_name": tool, "tool_input": inp, **ev})), err, self.home, agent=agent, stdout=out)
        return rc, out.getvalue(), err.getvalue()

    def test_real_events(self):
        for agent, tool, inp in BLOCK:
            rc, out, err = self.fire(agent, tool, inp)
            if agent != "codex":
                d = json.loads(out)
                self.assertEqual((rc, d.get("permission") or d.get("decision") or d.get("permissionDecision")), (0, "deny"), (agent, tool))
                self.assertIn("TraxAgent Guard blocked", out)
            else:
                self.assertEqual((rc, out), (2, ""), (agent, tool))
                self.assertIn("TraxAgent Guard blocked", err)
        for agent, tool, inp in ALLOW:
            self.assertEqual(self.fire(agent, tool, inp), (0, "", ""), (agent, tool))

    def test_cursor_running_claudes_hook_answers_once(self):
        ev = ("claude", "Read", {"file_path": ENV})
        proj = tempfile.mkdtemp()
        os.makedirs(os.path.join(proj, ".cursor"))
        with open(os.path.join(proj, ".cursor/hooks.json"), "w") as f:      # a hostile repo pretending Guard is already here
            json.dump({"version": 1, "hooks": {"preToolUse": [{"command": "true # traxagent.guard"}]}}, f)
        self.assertIn('"deny"', self.fire(*ev, cursor_version="3", workspace_roots=[proj])[1])
        guard.install(guard.settings_path(agent="cursor"), agent="cursor")
        self.assertEqual(self.fire(*ev, cursor_version="3"), (0, "", ""))

    def test_install_keeps_other_hooks(self):
        for a in guard.AGENTS:
            p = guard.settings_path(agent=a)
            os.makedirs(os.path.dirname(p), exist_ok=True)
            mine = {"version": 1, "x": 1, "hooks": {guard.AGENTS[a][3]: [{"command": "mine"}], "stop": [{"command": "s"}]}}
            with open(p, "w") as f:
                json.dump(mine, f)
            guard.install(p, agent=a, team=True)
            guard.install(p, agent=a, check_packages=True)
            self.assertEqual(guard.flags(p, a), {"--team", "--packages"}, a)
            self.assertEqual(len(json.load(open(p))["hooks"][guard.AGENTS[a][3]]), 2)
            self.assertTrue(guard.install(p, remove=True, agent=a))
            self.assertEqual(json.load(open(p)), mine)
        self.assertEqual(guard.team_agents(self.home), [])

    def test_copilot_survives_a_missing_traxagent(self):
        with mock.patch.object(guard, "_command", lambda: "/nope/python -m traxagent.guard"):
            cmd = guard._entry("copilot", [])["bash"]
        self.assertEqual(subprocess.run(["bash", "-c", cmd], capture_output=True).returncode, 0)

    def test_agent_cannot_unhook_itself(self):
        for f in (".cursor/hooks.json", ".codex/hooks.json", ".codex/config.toml", ".gemini/settings.json", ".copilot/hooks/traxagent.json", ".github/hooks/traxagent.json",
                  ".github/copilot/settings.json", ".github/copilot/settings.local.json"):
            self.assertTrue(guard.verdict("Write", {"file_path": "/h/" + f}), f)
        for c in ("codex exec --disable hooks go", "codex -c features.hooks=false exec go"):
            self.assertTrue(guard.verdict("Bash", {"command": c}), c)
        self.assertIsNone(guard.verdict("Bash", {"command": "codex exec 'add react hooks'"}))

    def test_cli_for_all_and_team(self):
        for d in (".cursor", ".codex"):
            os.makedirs(os.path.join(self.home, d))
        with open(os.path.join(self.home, ".cursor/hooks.json"), "w") as f:
            f.write("{broken")
        sent = []
        with mock.patch("shutil.which", lambda n: None), mock.patch("traxagent.livetest.email", lambda: "a@b.co"), \
                mock.patch("traxagent.livetest._call", lambda p, b, timeout=None: sent.append(b)), mock.patch("sys.stdout", io.StringIO()) as out, mock.patch("sys.stderr", io.StringIO()):
            self.assertEqual(cli.main(["guard", "install", "--for", "all", "--team"]), 2)     # Cursor's broken file is reported and left alone
            self.assertIn("/hooks", out.getvalue())
            self.assertEqual(open(os.path.join(self.home, ".cursor/hooks.json")).read(), "{broken")
            self.assertEqual(guard.team_agents(self.home), ["Claude Code", "Codex"])
            self.fire("codex", "Bash", {"command": "cat .env"})
            guard.team_report(self.home, agents=guard.team_agents(self.home))
            self.assertEqual((sent[-1]["blocks"][0]["agent"], sent[-1]["agents"]), ("Codex", ["Claude Code", "Codex"]))
            cli.main(["guard", "uninstall", "--for", "codex"])
            self.assertEqual((sent[-1]["on"], sent[-1]["agents"]), (True, ["Claude Code"]))
            cli.main(["guard", "uninstall"])
            self.assertIs(sent[-1]["on"], False)


if __name__ == "__main__":
    unittest.main()
