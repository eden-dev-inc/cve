"""Exercise collection, interruption and offline replay with no network or participant."""
import itertools
import json
import os
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import bench as b
import calibration_agent as agent
import synthetic as study
import synthetic_cases as cases
from test_calibrate import events
from test_synthetic import decision, reference


def fixture_process():
    """Only this child process substitutes the model and offline compilers."""
    index = itertools.count(int(os.environ["TEST_OFFSET"]) + 1)

    def submit(*_):
        n = next(index)
        if n == 2 and os.environ["TEST_STOP"] == "yes":
            return agent.parse(b"", b"rate limit", 1, "timeout", 0)
        raw = events(n)
        final = json.loads(raw.splitlines()[-2])["item"]["text"]
        return agent.parse(raw, b"", 0, None, 0, final)

    def check(source, case, rows, tools, **kwargs):
        if not source:
            return dict(observer="no_source", calls=[], build=dict(status="not_run"), elapsed_ms=0)
        calls = [reference(case, row) for row in rows]
        if int(source.split()[1]) <= 3:
            calls = [dict(c, full=decision("continue")) for c in calls]
        return dict(observer="observed", calls=calls, elapsed_ms=10,
                    build=dict(status="built", runtime="blocked", batches=[]))

    client = (None, dict(version="fixture", sha256="e" * 64))
    with (mock.patch.object(agent, "client", return_value=client),
          mock.patch.object(agent, "execute", side_effect=submit),
          mock.patch.object(study, "tools", return_value=(None, None)),
          mock.patch.object(study.worker, "check", side_effect=check)):
        return study.main()


class Study(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name) / "study"
        options = SimpleNamespace(panel="pilot", starts=1, workers=1, seed=33, model=["gpt-fixture"])
        self.assertEqual(study.freeze(options, self.root), 0)
        self.plan = study.console.fingerprint(self.root / "plan.json")
        self.checkpoint = self.plan

    def command(self, action, offset=0, stop=False):
        actual = study.console.record_command

        def fixture(args, argv, env):
            argv[2] = str(Path(__file__).resolve())
            return actual(args, argv, dict(env, TEST_OFFSET=str(offset), TEST_STOP="yes" if stop else "no"))

        with mock.patch.object(study.console, "record_command", side_effect=fixture):
            return action()

    def batch(self, offset, through, stop=False):
        args = SimpleNamespace(plan=self.plan, checkpoint=self.checkpoint, confirm_sessions=9, through=through)
        code = self.command(lambda: study.run(args, self.root), offset, stop)
        self.assertEqual(code, 3 if stop else 0)
        self.checkpoint = study.console.fingerprint(sorted((self.root / "batches").iterdir())[-1])
        plan, banks = study.restore(self.root, self.plan)
        return study.history(self.root, self.plan, plan, banks, self.checkpoint)

    def test_fresh_starts_and_revision_boundaries(self):
        self.batch(0, 4)
        *_, entries = self.batch(4, 9)
        self.assertEqual(len(entries), 9)
        prior = {}
        for i in range(1, 10):
            path = study.folder(self.root, i)
            packet = b.load(path / "input.json")
            previous = packet.pop("own_work", None)
            case = packet["id"]
            self.assertEqual(packet, cases.packet(case))
            if i <= 3:
                self.assertIsNone(previous)
            else:
                self.assertEqual(previous["source"], prior[case])
                self.assertEqual(len(previous["practice"]), 5 if i <= 6 else 0)
                bank = cases.bank(case, 33)
                hidden = {cases.wire(case, r["body"]) for r in bank["rows"] if not r["practice"]}
                self.assertFalse({x["request"] for x in previous["practice"]} & hidden)
            prior[case] = (path / "lib.rs").read_text()
            self.assertFalse((path / "hidden.json").exists())
        with self.assertRaises(ValueError):
            self.batch(9, 10)
        (path / "terminal.cast").write_text("changed")
        with self.assertRaises(ValueError):
            study.history(self.root, self.plan, *study.restore(self.root, self.plan), self.checkpoint)

    def test_stop_receipts_and_resume(self):
        *_, entries = self.batch(0, 9, stop=True)
        self.assertEqual(len(entries), 2)
        second = study.folder(self.root, 2) / "attempt.json"
        before = second.read_bytes()
        self.assertEqual(b.load(second)["outcome"], "timeout")
        self.assertEqual(len(self.batch(2, 3)[-1]), 3)
        self.assertEqual(second.read_bytes(), before)
        study.folder(self.root, 4).mkdir()
        with self.assertRaises(ValueError):
            self.batch(3, 9)


if __name__ == "__main__":
    if "TEST_OFFSET" in os.environ:
        sys.exit(fixture_process())
    unittest.main()
