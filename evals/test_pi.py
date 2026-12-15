"""Data-only tests. No real model, signing, deployment or installed evidence."""
import copy
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
import bench as b
import pi_runtime as pi
import pi_study as study
import pi_reports as reports
import test_bench

SPEC = b.load(ROOT / "rounds/sphinx-001.json")
SDK = os.environ.get("EVAL_TEST_SDK")
CALL = {"type": "call"}
USAGE = dict(type="usage", input=100, output=60, reasoning=30, hits=20, writes=10,
             long_writes=2, billed=None, stop="stop")


class Accounting(unittest.TestCase):
    def test_retries_cache_writes_and_bill(self):
        events = [CALL, USAGE, {"type": "retry"}, CALL, USAGE]
        usage = pi.reduce_events(events, "submitted", 10, SPEC["budget"])
        self.assertEqual(usage["retries"], 1)
        self.assertEqual(usage["input_tokens"], 260)
        self.assertEqual(usage["output_tokens"], 120)
        self.assertEqual(usage["reasoning_tokens"], 60)
        self.assertEqual(pi.charges(usage, {"rates": [2, 1, 3, 4, 5]}), (0.001104, "estimated"))
        self.assertEqual(pi.charges(dict(usage, billed_usd=0), None), (0, "billed"))

    def test_interrupted_call_keeps_observed_counts(self):
        for status in ("timeout", "infra"):
            usage = pi.reduce_events([CALL, USAGE, CALL], status, 12, SPEC["budget"])
            self.assertEqual(usage["observed"]["output"], 60)
            self.assertIsNone(usage["output_tokens"])
            self.assertEqual(pi.charges(usage, {"rates": [1] * 5}), (None, "unknown"))
        for bad in ([CALL, USAGE, USAGE], [CALL, dict(USAGE, reasoning=61)], [CALL]):
            with self.assertRaises(ValueError):
                pi.reduce_events(bad, "submitted", 12, SPEC["budget"])

    def test_bad_pin_refused_before_generation(self):
        for key in ("version", "lock_sha256", "installed_sha256", "adapter_sha256", "integrity"):
            with self.subTest(key=key), self.assertRaises(ValueError):
                pi.check_runtime(dict(SPEC["pi"], **{key: "0" * 64}))

    def test_legacy_reports_stay_separate(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp) / "old"
            p = b.load(ROOT / "examples/study.json")
            b.export_report(folder, p, {"plan_sha256": b.plan_id(p), "systems": {}},
                            [{"usage": {"status": "infra"}}])
            self.assertEqual(reports.read_report(folder)["state"], "legacy")
            (folder / "trials.jsonl").write_bytes(b"")
            with self.assertRaises(ValueError):
                reports.read_report(folder)


@unittest.skipUnless(SDK, "set EVAL_TEST_SDK to exercise the installed Pi adapter")
class Studies(unittest.TestCase):
    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.root = Path(d.name)
        spec = copy.deepcopy(SPEC)
        spec["grading"] = dict(cli_sha256="b" * 64, evaluator_sha256="e" * 64)
        self.common, self.cases = study.pin_round(spec, Path(SDK))
        self.node, version = pi.node_runtime()
        self.runtime = dict(node=version, os="Linux", arch="x86_64")

    def test_session_isolation_and_budgets(self):
        trap = self.root / "trap"
        trap.mkdir()
        (trap / "settings.json").write_text('{"defaultTools":["bash"]}')
        (trap / "AGENTS.md").write_text("do not read")
        plan = study.plan_for(self.common, "offline/fixture-b", self.runtime, None)
        files = dict(self.cases["neutral"])
        with patch.dict(os.environ, {"PI_CODING_AGENT_DIR": str(trap), "NODE_OPTIONS": "--invalid"}):
            source, _, measured = pi.execute(files, plan, self.node)
        self.assertTrue(source.startswith(b"// Offline protocol fixture"))
        self.assertEqual(measured["usage"]["tool_calls"], 3)
        self.assertNotIn("do not read", json.dumps(measured))
        for cap in ("model_calls", "tool_calls"):
            task = json.loads(files["case/task.json"])
            task["budget"] = dict(SPEC["budget"], **{cap: 1})
            files["case/task.json"] = b.encode(task)
            _, _, record = pi.execute(files, plan, self.node)
            self.assertEqual(record["usage"]["status"], "budget")
            self.assertEqual(record["usage"][cap], 1)

    @staticmethod
    def synthetic(files, plan, node):
        task = json.loads(files["case/task.json"])
        events = [CALL, USAGE]
        time = "2026-01-01T00:00:00.000+00:00"
        return b"// illustrative reviewer binding only", b"synthetic", dict(
            started=time, finished=time, events=events,
            usage=pi.reduce_events(events, "submitted", 0, task["budget"]))

    def submission(self, name):
        path = self.root / name
        plan = study.plan_for(self.common, "openai/" + name, self.runtime, None)
        b.materialize({"plan.json": b.encode(plan)}, path)
        rows = []
        with patch.object(pi, "execute", self.synthetic):
            for n, slot in enumerate(study.roster(plan["round"]), 1):
                case, trial = slot
                rows.append(study.attempt(plan, self.cases[case], slot, n,
                                          path / "attempts" / case / str(trial), "test"))
        b.materialize(reports.files(plan, rows), path / "report")
        return study.reproduce(path, self.common, self.cases)

    def test_reproduction_and_tamper(self):
        plan, rows, _ = self.submission("test-a")
        self.assertEqual(len(rows), 36)
        self.assertEqual(rows[0]["harness_version"], "1.10.0")
        with self.assertRaises(ValueError):
            study.reproduce(self.root / "test-a", dict(self.common, round_sha256="1" * 64), self.cases)
        path = self.root / "test-a/attempts" / rows[0]["case"] / str(rows[0]["trial"]) / "attempt.json"
        data = b.load(path)
        data["usage"]["input_tokens"] += 1
        path.write_bytes(b.encode(data))
        with self.assertRaisesRegex(ValueError, "altered measurement"):
            study.reproduce(self.root / "test-a", self.common, self.cases)

    def test_reviewed_independent_studies(self):
        studies = [self.submission("test-a"), self.submission("test-b")]
        index = dict(round_sha256=self.common["round_sha256"], studies={})
        for plan, rows, raw in studies:
            attempts = {}
            for row in rows:
                build = dict(artifact_bytes=128, artifact_sha256="d" * 64, abi_pass=True,
                             cli_sha256="b" * 64, sdk_sha256=b.PROFILE["sdk_sha256"])
                outcomes = {k: {"decision": v, "exact_edit" if v == "edit" else "unchanged": True}
                            for k, v in b.ORACLES[row["case"]].items()}
                observation = dict(evaluator_sha256="e" * 64, artifact_sha256="d" * 64, results=outcomes)
                binding = {k: row[k] for k in ("case", "input_sha256", "source_sha256")}
                evidence = dict(binding=binding, build=build, observations=observation)
                installed = test_bench.Pilot().review(dict(row, build=build))
                score = dict(scope=2, boundaries=1, economy=2, clarity=2)
                attempts[row["attempt_sha256"]] = dict(evidence=evidence, installed=installed,
                    scores=[score, dict(score, clarity=1)], build_failure_sha256=None)
            index["studies"][b.digest(b.encode(plan))] = dict(
                trials_sha256=b.digest(raw["trials.jsonl"]), attempts=attempts)
        args = SimpleNamespace(reviewed=self.root / "review.json", out=self.root / "ranked")

        def compare(items, review):
            args.reviewed.write_bytes(b.encode(review))
            args.reviewed_sha256 = b.digest(args.reviewed.read_bytes())
            reports.compare(args, self.common, copy.deepcopy(items))

        dry = copy.deepcopy(studies)
        dry[0][0]["kind"] = "dry_run"
        with self.assertRaises(ValueError):
            compare(dry, index)
        with self.assertRaises(ValueError):
            compare([studies[0], studies[0]], index)
        missing = copy.deepcopy(index)
        first = next(iter(missing["studies"].values()))["attempts"]
        next(iter(first.values()))["installed"] = None
        with self.assertRaisesRegex(ValueError, "missing installed"):
            compare(studies, missing)
        self.assertFalse(args.out.exists())
        compare(studies, index)
        output = b.load(args.out / "comparison.json")
        self.assertEqual(len(output["systems"]), 2)
        for model in output["systems"].values():
            self.assertEqual(model["metrics"]["passes"], 36)
            self.assertEqual(model["metrics"]["case_bootstrap_95"], [1.0, 1.0])
            self.assertEqual(model["metrics"]["median_review_on_pass"], 6.5)


if __name__ == "__main__":
    unittest.main()
