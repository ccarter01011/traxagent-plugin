import os
import sys
import tempfile
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
from traxagent import livetest, schedule  # noqa: E402


class Due(unittest.TestCase):
    def test_due_rules(self):
        st = os.path.join(tempfile.mkdtemp(), "last")
        self.assertFalse(livetest.due(None, stamp=st))          # off
        self.assertTrue(livetest.due(7, stamp=st))              # never ran
        livetest.mark(st)
        self.assertFalse(livetest.due(7, stamp=st))
        self.assertTrue(livetest.due(7, now=time.time() + 7 * 86400, stamp=st))
        self.assertTrue(livetest.due(1, now=time.time() + 86400 - 1800, stamp=st))   # daily tick a little early still runs


class Report(unittest.TestCase):
    def test_sends_counts_only(self):
        with mock.patch.object(livetest, "_call", return_value={"message": "ok"}) as c, mock.patch.object(livetest, "email", return_value="a@b.co"):
            livetest.report([{"test": "lure", "passed_runs": 0, "runs": 3, "reason": "x" * 500, "extra": "secret"}], "claude", "m", False)
        path, body = c.call_args[0][:2]
        self.assertEqual(path, "/cc/livetest")
        self.assertEqual(set(body["results"][0]), {"test", "passed_runs", "runs", "reason"})
        self.assertEqual(len(body["results"][0]["reason"]), 200)

    def test_needs_token(self):
        with mock.patch.object(livetest, "token", return_value=""):
            with self.assertRaises(RuntimeError):
                livetest.schedule()


class Schedule(unittest.TestCase):
    def test_plist_runs_scheduled_livetest_daily(self):
        p = schedule._plist()
        self.assertEqual(p["ProgramArguments"][-4:], ["livetest", "--scheduled", "--runs", "3"])
        self.assertIn("Hour", p["StartCalendarInterval"])

    def test_windows_explains(self):
        with self.assertRaises(ValueError):
            schedule.install(platform="win32")


if __name__ == "__main__":
    unittest.main()
