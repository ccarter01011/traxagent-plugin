import io
import json
import os
import unittest
import urllib.error
from unittest import mock

from traxagent import ai


class Resp(io.BytesIO):
    def __enter__(self): return self
    def __exit__(self, *a): pass


class DeepTest(unittest.TestCase):
    DATA = {"findings": [{"rule": "TA-PERM-002", "severity": "high"}], "mcp_servers": ["shell"], "agent_code_files": 0}

    def test_needs_token(self):
        with mock.patch.dict(os.environ, {"TRAXAGENT_CC_TOKEN": ""}):
            with self.assertRaisesRegex(RuntimeError, "TRAXAGENT_CC_TOKEN"):
                ai.deep(self.DATA)

    def test_sends_payload_and_returns_review(self):
        seen = {}
        def fake(req, timeout):
            seen["url"], seen["body"], seen["auth"] = req.full_url, json.loads(req.data), req.headers["Authorization"]
            return Resp(b'{"ok": true, "review": "Path 1: shell"}')
        with mock.patch("urllib.request.urlopen", fake):
            self.assertEqual(ai.deep(self.DATA, token="ta_cc_x", url="https://example.test"), "Path 1: shell")
        self.assertEqual(seen["url"], "https://example.test/cc/deep")
        self.assertEqual(seen["body"], self.DATA)
        self.assertEqual(seen["auth"], "Bearer ta_cc_x")

    def test_not_entitled_shows_server_message(self):
        def fake(req, timeout):
            raise urllib.error.HTTPError(req.full_url, 402, "Payment Required", {}, io.BytesIO(b'{"error": "Deep Scan is a paid add-on."}'))
        with mock.patch("urllib.request.urlopen", fake):
            with self.assertRaisesRegex(RuntimeError, "paid add-on"):
                ai.deep(self.DATA, token="ta_cc_x")


if __name__ == "__main__":
    unittest.main()
