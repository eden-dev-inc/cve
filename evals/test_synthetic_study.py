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
import synthetic_grade as grader
import synthetic_report as report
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
        runtime = dict(status="blocked", profile="http1-sdk-isolated-v1")
        build = dict(status="built", runtime="blocked", artifact_sha256="c"*64, batches=[])
        inputs = list(study.worker.vectors(case, rows, calls))
        for i in range(0, len(inputs), 50):
            group = inputs[i:i+50]
            build["batches"].append(dict(operation="patch_test", cli_version="2.42.3",
                                         qualification="unsigned", sdk_sha256=b.HTTP_013["sdk_sha256"],
                                         source_sha256=b.digest(source.encode()), artifact_sha256="c"*64,
                                         vectors_sha256=study.pin(group), cases_passed=len(group), runtime=runtime))
        return dict(observer="observed", calls=calls, elapsed_ms=10, build=build)

    client = (None, dict(version="fixture", sha256="e" * 64))
    with (mock.patch.object(agent, "client", return_value=client),
          mock.patch.object(agent, "execute", side_effect=submit),
          mock.patch.object(study, "tools", return_value=(None, None)),
          mock.patch.object(study.worker, "check", side_effect=check)):
        return grader.main() if sys.argv[1] in ("score", "evaluate") else study.main()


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

    def test_offline_grade_and_relocation(self):
        self.batch(0, 9)
        args = SimpleNamespace(root=self.root, plan=self.plan, checkpoint=self.checkpoint, close_partial=False)
        self.assertEqual(self.command(lambda: grader.score(args)), 0)
        seal = study.console.fingerprint(self.root / "seal.json")
        copy = self.root.with_name("copy")
        with mock.patch.object(study, "tools", side_effect=AssertionError("offline")):
            self.assertEqual(grader.verify(self.root, seal, copy), 0)
        data = json.loads((copy / "report.json").read_bytes())
        self.assertEqual([r["score"] for r in data["overall"]], [0, 100, 100])
        self.assertEqual(data["totals"]["usage"]["tokens"], 9 * 46)
        self.assertEqual(data["totals"]["usage"]["cached_input_tokens"], 90)
        self.assertEqual(data["totals"]["usage"]["reasoning_tokens"], 36)
        self.assertEqual(data["totals"]["eligible"], 0)
        self.assertEqual(data["totals"]["strict"], 6)
        self.assertEqual(data["revisions"][0]["fixed"], 105)
        self.assertEqual(len((copy / "requests.csv").read_text().splitlines()), 901)
        self.assertNotIn("work 1", (copy / "index.html").read_text())
        with self.assertRaises(ValueError):
            self.batch(9, 9)
        item = b.load(self.root / "observations/0001.json")
        check = item["check"]
        check["build"]["batches"][0]["vectors_sha256"] = "a" * 64
        case = item["key"][0]
        panel = [r for r in cases.bank(case, 33)["rows"] if r["selected"]]
        with self.assertRaisesRegex(ValueError, "invalid CLI evidence"):
            grader.verify_batches(case, panel, check, dict(source="work 1"))
        (self.root / "observations/0001.json").write_bytes(b"{}")
        with self.assertRaises(ValueError):
            grader.verify(self.root, seal)

    def test_partial_coverage_never_imputes_faults(self):
        self.batch(0, 9, stop=True)
        args = SimpleNamespace(root=self.root, plan=self.plan, checkpoint=self.checkpoint, close_partial=False)
        with self.assertRaises(ValueError):
            grader.score(args)
        args.close_partial = True
        self.assertEqual(self.command(lambda: grader.score(args)), 0)
        seal = study.console.fingerprint(self.root / "seal.json")
        self.assertEqual(grader.verify(self.root, seal), 0)
        data = json.loads((self.root / "report/report.json").read_bytes())
        self.assertEqual(data["totals"]["unknown"], 8)
        self.assertIsNone(data["totals"]["score"])
        self.assertEqual(data["totals"]["usage"]["sessions"], 2)
        self.assertIsNone(data["totals"]["usage"]["tokens"])
        self.assertEqual(data["totals"]["usage"]["input_tokens_missing"], 1)
        self.assertEqual(data["overall"][0]["bounds"], [0, 66.67])
        self.assertIsNone(data["overall"][0]["latency_score"])
        with self.assertRaises(ValueError):
            self.batch(2, 3)

    def test_incomplete_decisions_explain_missing_cli_checks(self):
        calls = [dict(full=decision(kind)) for kind in ["continue", "need_more", "error", "error"]]
        check = dict(observer="observed", calls=calls,
                     build=dict(status="built", runtime="isolated_compatible", batches=[dict(cases_passed=1)]))
        self.assertEqual(report.diagnosis(check),
                         "CLI checked 1/4 complete requests · SDK errors 2 · NeedMore 1")
        check["calls"] = calls[:1]
        self.assertEqual(report.diagnosis(check), "")

    def test_scores_keep_behavior_and_economics_separate(self):
        rows = []
        for model in ("gpt-a", "gpt-b"):
            for step in range(1, 4):
                for case in cases.PILOT:
                    key = [case, model, 1, step]
                    bank = cases.bank(case, 1)
                    sample = [r for r in bank["rows"] if r["selected"]]
                    calls = [reference(case, r) for r in sample]
                    # Matched tradeoff. One loses a valid job, the other misses an intervention.
                    target = "good" if model == "gpt-a" else "intervention"
                    i = next(i for i, row in enumerate(sample) if row["group"] == target)
                    calls[i]["full"] = decision("refuse" if model == "gpt-a" else "continue")
                    result = dict(observer="observed", build=dict(status="built", runtime="blocked"),
                                  calls=calls, elapsed_ms=3)
                    raw = events(len(rows)+1)
                    entry = agent.parse(raw, b"", 0, None, 500 if model == "gpt-a" else 2000,
                                        json.loads(raw.splitlines()[-2])["item"]["text"])
                    grade = study.worker.grade(case, sample, result)
                    rows.append(report.attempt(len(rows)+1, key, entry, result, grade))
        wave = [r for r in rows if r["step"] == 1]
        pair = report.paired(wave, cases.PILOT, "gpt-a", "gpt-b", 12)
        self.assertTrue(pair["tradeoff"])
        self.assertEqual(pair["cases"], 3)
        self.assertEqual(report.aggregate(wave)["eligible"], 0)
        self.assertEqual(report.aggregate(wave)["measured"], 6)
        before = report.aggregate(wave)["score"]
        for r in wave:
            r["usage"]["wall_ms"] = 9999999
            r["usage"]["billed_usd"] = 0
        self.assertEqual(report.aggregate(wave)["score"], before)
        self.assertTrue(report.metrics(wave, wave)["latency_score"] < 10)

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
