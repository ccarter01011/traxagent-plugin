"""Rug-pull pins are per config file: the same server name in two projects is two servers."""

import os
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
from traxagent import checks, discover, tools  # noqa: E402


def cfg(path, desc, scope="project"):
    c = discover.Config(path, "mcp", "{}", scope=scope)
    c.tools = {"db": [{"name": "q", "description": desc}]}
    return c


class Pins(unittest.TestCase):
    def test_same_name_in_two_projects(self):
        with mock.patch.object(tools, "PINS_PATH", os.path.join(tempfile.mkdtemp(), "pins.json")):
            tools.save_pins([cfg("/a/.mcp.json", "one")])
            self.assertEqual(list(checks.tool_changed([cfg("/b/.mcp.json", "two")])), [])
            self.assertEqual([h["tool"] for h in checks.tool_changed([cfg("/a/.mcp.json", "changed")])], ["q"])

    def test_old_name_only_pin_still_counts_for_home_configs(self):
        with mock.patch.object(tools, "load_pins", lambda: {"db": {"q": "stale"}}):
            self.assertEqual(len(list(checks.tool_changed([cfg("/h/mcp.json", "x", "global")]))), 1)
            self.assertEqual(list(checks.tool_changed([cfg("/a/.mcp.json", "x")])), [])
