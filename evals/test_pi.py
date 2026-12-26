"""Data-only tests. No real model, signing, deployment or installed evidence."""
import contextlib
import io
import copy
import json
import os
import shutil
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

SPEC = b.load(ROOT / "rounds/sphinx-002.json")
SDK = os.environ.get("EVAL_TEST_SDK")
PRICES = dict(source="sample", effective_date="2026-12-01", rates=[2, 0.2, 2.5, 4, 8])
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

    def test_cumulative_and_per_request_tokens(self):
        for key, value, count in (("input_tokens", 259, 2), ("output_tokens", 119, 2),
                                  ("context_tokens", 189, 1)):
            limits = dict(SPEC["budget"], **{key: value})
            with self.assertRaisesRegex(ValueError, "token cap"):
                pi.reduce_events([CALL, USAGE] * count, "submitted", 10, limits)
            capped = pi.reduce_events([CALL, USAGE] * count, "budget", 10, limits)
            self.assertEqual(capped["input_tokens"], 130 * count)
        with self.assertRaises(ValueError):
            pi.reduce_events([CALL], "spend_limit", 0, SPEC["budget"])

    def test_case_wins_and_failure_reasons(self):
        cases = list(b.SUITE["cases"])
        def system(a, c):
            return {"metrics": {"matched_by_case": {
                name: {"passes": n} for name, n in zip(cases, [a, c] + [1] * 10)}}}
        pair, = reports.head_to_head({"B": system(0, 1), "A": system(3, 0)})
        self.assertEqual((pair["left_wins"], pair["right_wins"], pair["ties"]), (1, 1, 10))
        self.assertAlmostEqual(pair["difference"], 2 / 36)
        self.assertLessEqual(pair["difference_95"][0], pair["difference"])
        self.assertGreaterEqual(pair["difference_95"][1], pair["difference"])
        self.assertEqual(reports.reasons(dict(stage="reported", matches={
            "refuse": [1, 2], "continue": [2, 3], "edit": [0, 2], "need_more": [1, 1]})),
            ["allowed_traffic_disrupted", "incorrect_edit", "missed_refusal"])
        self.assertEqual(reports.reasons(dict(stage="infra", passed=None)), [])

    def test_held_out_cohort_is_disjoint(self):
        cases = [f"CVE-2099-{n:04d}" for n in range(12)]
        private = dict(SPEC, id="held-example", cohort="withheld", cases=cases)
        study.check_cohort(private, cases)
        with self.assertRaisesRegex(ValueError, "disjoint"):
            study.check_cohort(dict(SPEC, cohort="withheld"), SPEC["cases"])
        with self.assertRaisesRegex(ValueError, "roster"):
            study.check_cohort(private, SPEC["cases"])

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
    def synthetic(files, plan, node, *, activity):
        task = json.loads(files["case/task.json"])
        events = [CALL, USAGE]
        for event in events:
            activity(event["type"])
        time = "2026-01-01T00:00:00.000+00:00"
        return b"// illustrative reviewer binding only", b"synthetic", dict(
            started=time, finished=time, events=events,
            usage=pi.reduce_events(events, "submitted", 0, task["budget"]))

    def submission(self, name):
        path = self.root / name
        plan = study.plan_for(self.common, "openai/" + name, self.runtime, PRICES,
                              max_usd=50, exposure="unknown")
        with patch.object(pi, "execute", self.synthetic), contextlib.redirect_stdout(io.StringIO()):
            study.save_study(plan, self.cases, path, "test")
        return study.reproduce(path, self.common, self.cases)

    def test_private_history_survives_removal_of_original(self):
        original = self.submission("archived")
        archive = self.root / "relocated"
        shutil.copytree(self.root / "archived.casts", archive)
        shutil.rmtree(self.root / "archived.casts")
        shutil.rmtree(self.root / "archived")
        self.assertEqual(study.reproduce(archive, self.common, self.cases, history=True), original)
        self.assertFalse(list((archive / "study").rglob("*.cast")))
        one, two, *_ = archive.glob("*.cast")
        one.write_bytes(two.read_bytes())
        with self.assertRaisesRegex(ValueError, "changed terminal"):
            study.reproduce(archive, self.common, self.cases, history=True)
        one.unlink()
        with self.assertRaisesRegex(ValueError, "missing or linked"):
            study.reproduce(archive, self.common, self.cases, history=True)

    def test_registration_and_spending_stop(self):
        args = (self.common, "openai/sample", self.runtime, PRICES)
        for extra in ({}, {"max_usd": 100}, {"exposure": "unknown", "max_usd": 0.01}):
            with self.assertRaises(ValueError):
                study.plan_for(*args, **extra)
        def fresh():
            return study.plan_for(*args, exposure="possible", max_usd=1.179648)
        plan = fresh()
        self.assertEqual(plan["reservation"]["study_microusd"], 42467328)
        self.assertNotEqual(plan["study_id"], fresh()["study_id"])
        path = self.root / "stopped"
        b.materialize({"plan.json": b.encode(plan)}, path)
        with patch.object(pi, "execute", side_effect=self.synthetic) as model, \
                contextlib.redirect_stdout(io.StringIO()):
            rows = study.collect(plan, self.cases, path, "test")
        self.assertEqual(model.call_count, 1)
        self.assertEqual(len(list((self.root / "stopped.casts").glob("*.cast"))), 1)
        self.assertEqual(len(list((self.root / "stopped.casts/study").rglob("attempt.json"))), 36)
        self.assertEqual([r["stage"] for r in rows[1:]], ["spend_limit"] * 35)
        b.materialize(reports.files(plan, rows), path / "report")
        _, _, bundle = study.reproduce(path, self.common, self.cases)
        metrics = json.loads(bundle["summary.json"])["metrics"]
        self.assertEqual(metrics["pending"], 36)
        self.assertEqual(metrics["distribution"]["wall_ms"]["n"], 1)
        self.assertEqual(metrics["coverage"]["cost_basis"]["unstarted"], 35)
        with self.assertRaisesRegex(ValueError, "cannot rank"):
            reports.attach(rows[1], dict(installed=None, evidence=None, scores=[],
                                         build_failure_sha256=None), {})
        plan["max_usd"] = 100
        (path / "plan.json").write_bytes(b.encode(plan))
        with self.assertRaises(ValueError):
            study.reproduce(path, self.common, self.cases)

    def test_registered_plan_is_single_use(self):
        registration = self.root / "registered.json"
        shared = ["--sdk", SDK, "--round", str(ROOT / "rounds/sphinx-002.json")]
        with patch.object(pi, "execute") as run, contextlib.redirect_stdout(io.StringIO()):
            study.main(["pi-plan", *shared, "--model", "offline/fixture-a", "--out", str(registration)])
            with patch.dict(sys.modules, {"asciinema": None}), self.assertRaisesRegex(ValueError, "dependency"):
                study.main(["pi", *shared, "--registration", str(registration), "--out", str(self.root / "first")])
            self.assertFalse((self.root / "registered.json.started").exists())
            run.assert_not_called()
            run.return_value = (b"", b"", {"usage": {"status": "abstained", "tool_calls": 2}})
            with patch.object(study, "collect", side_effect=RuntimeError("interrupted")):
                for name, error in (("first", RuntimeError), ("again", ValueError)):
                    with self.assertRaises(error):
                        study.main(["pi", *shared, "--registration", str(registration),
                                    "--out", str(self.root / name)])
            self.assertEqual(registration.read_bytes(), (self.root / "first/plan.json").read_bytes())

    def test_reproduction_and_tamper(self):
        plan, rows, _ = self.submission("test-a")
        self.assertEqual(len(rows), 36)
        self.assertEqual(rows[0]["harness_version"], "1.10.0")
        with self.assertRaises(ValueError):
            study.reproduce(self.root / "test-a", dict(self.common, round_sha256="1" * 64), self.cases)
        path = self.root / "test-a/attempts" / rows[0]["case"] / str(rows[0]["trial"]) / "attempt.json"
        data = b.load(path)
        cast = study.recording.location(self.root / "test-a", rows[0]["case"], rows[0]["trial"])
        raw = cast.read_bytes()
        self.assertEqual(b.digest(raw), data["cast_sha256"])
        self.assertNotIn(b"openai", raw)
        self.assertNotIn(b"illustrative", raw)
        self.assertIn(b"Model response", raw)
        self.assertFalse(list((self.root / "test-a").rglob("*.cast")))
        cast.write_bytes(raw.replace(b"Model call", b"Model edit"))
        with self.assertRaisesRegex(ValueError, "changed terminal"):
            study.reproduce(self.root / "test-a", self.common, self.cases)
        cast.unlink()
        with self.assertRaisesRegex(ValueError, "missing or linked"):
            study.reproduce(self.root / "test-a", self.common, self.cases)
        cast.write_bytes(raw)
        data["usage"]["input_tokens"] += 1
        path.write_bytes(b.encode(data))
        with self.assertRaisesRegex(ValueError, "altered measurement"):
            study.reproduce(self.root / "test-a", self.common, self.cases)

    def test_reviewed_independent_studies(self):
        self.check_reviewed_pair()

    @unittest.skipUnless(os.environ.get("EVAL_013_SDK"), "requires the Sphinx 0.13 SDK")
    def test_reviewed_013_studies_on_one_frozen_image(self):
        self.use_image_round()
        self.check_reviewed_pair()

    def use_image_round(self):
        spec = b.load(ROOT / "rounds/sphinx-013.json")
        spec.update(id="test-013", grading=dict(cli_sha256="b" * 64, evaluator_sha256="e" * 64,
                                                 image_archive_sha256="5" * 64))
        self.common, self.cases = study.pin_round(spec, Path(os.environ["EVAL_013_SDK"]))

    @unittest.skipUnless(os.environ.get("EVAL_013_SDK"), "requires the Sphinx 0.13 SDK")
    def test_013_report_recomputes_totals_after_checksum_refresh(self):
        self.use_image_round()
        _, _, files = self.submission("sample")
        folder = self.root / "sample/report"
        self.assertEqual(reports.read_report(folder)["state"], "submitted")
        summary = b.load(folder / "summary.json")
        summary["metrics"]["passes"] = 36
        for name, incorrect in (("summary.json", b.encode(summary)), ("report.html", b"obsolete")):
            with self.subTest(name=name):
                (folder / name).write_bytes(incorrect)
                (folder / "SHA256SUMS").write_text("".join(
                    f"{b.digest(b.read(folder / f))}  {f}\n"
                    for f in ("summary.json", "trials.jsonl", "report.html")))
                with self.assertRaisesRegex(ValueError, "differs from the 36 trial records"):
                    reports.read_report(folder)
                (folder / name).write_bytes(files[name])

    def check_reviewed_pair(self):
        studies = [self.submission("test-a"), self.submission("test-b")]
        index = dict(round_sha256=self.common["round_sha256"], studies={})
        for plan, rows, raw in studies:
            attempts = {}
            for row in rows:
                build = dict(artifact_bytes=128, artifact_sha256="d" * 64, abi_pass=True,
                             cli_sha256="b" * 64, sdk_sha256=self.common["sdk_sha256"])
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
                trials_sha256=b.digest(raw["trials.jsonl"]), attempts=attempts,
                registered_at="2025-12-31T23:59:59+00:00")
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
        late = copy.deepcopy(index)
        next(iter(late["studies"].values()))["registered_at"] = "2026-01-01T00:00:00+00:00"
        with self.assertRaisesRegex(ValueError, "registration before"):
            compare(studies, late)
        self.assertFalse(args.out.exists())
        compare(studies, index)
        output = b.load(args.out / "comparison.json")
        self.assertEqual(len(output["systems"]), 2)
        self.assertEqual(output["head_to_head"][0]["ties"], 12)
        self.assertEqual(output["head_to_head"][0]["difference_95"], [0, 0])
        html = (args.out / "comparison.html").read_text()
        self.assertIn("Head to head", html)
        self.assertNotIn("<script", html)
        self.assertNotIn("illustrative reviewer binding", html)
        directory = self.root / "test-a/report"
        self.assertEqual(reports.read_report(directory)["rows"], 36)
        (directory / "report.html").write_text("changed")
        with self.assertRaisesRegex(ValueError, "checksums"):
            reports.read_report(directory)
        for model in output["systems"].values():
            ranked = reports.read_report(args.out / model["plan_sha256"])
            self.assertEqual((ranked["state"], ranked["rows"]), ("ranked", 36))
            if self.common["round"]["schema"] == 3:
                metrics = model["metrics"]
                scheduled = {"continue": 132, "refuse": 81, "need_more": 72, "edit": 12}
                self.assertEqual(metrics["scheduled_groups"], scheduled)
                self.assertEqual(metrics["observation_groups"], {k: [n, n] for k, n in scheduled.items()})
                report = (args.out / model["plan_sha256"] / "report.html").read_text()
                self.assertIn("Wait for more input</td><td>72</td><td>72</td><td>72</td><td>0", report)
            self.assertEqual(model["metrics"]["passes"], 36)
            self.assertEqual(model["metrics"]["case_bootstrap_95"], [1.0, 1.0])
            self.assertEqual(model["metrics"]["median_review_on_pass"], 6.5)


if __name__ == "__main__":
    unittest.main()
