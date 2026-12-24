"""Offline pilot checks. All evidence in this suite is synthetic."""
import json
import os
import runpy
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parent
bench = SimpleNamespace(**runpy.run_path(str(ROOT / "bench.py")))
software = SimpleNamespace(**runpy.run_path(str(ROOT / "software.py")))
SDK = os.environ.get("EVAL_TEST_SDK")


class Pilot(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name)
        self.casts = self.base / "study.casts"
        self.plan = bench.load(ROOT / "examples/plan.json")
        self.usage = dict(bench.load(ROOT / "examples/usage.json"), wall_ms=0)
        self.pinned = {"cli_sha256": "b" * 64, "evaluator_sha256": "e" * 64}
        self.plan["grading"] = self.pinned
        self.case = "neutral"
        self.files = bench.task(self.case, self.plan, None)
        self.systems = bench.check_plan(self.plan)
        self.work = self.base / "work"
        bench.materialize(self.files, self.work)
        self.source = self.work / bench.source_path(self.case)
        self.source.write_text("// Test-only evidence binding.\n")
        (self.work / "scope.md").write_text("Synthetic score check only.\n")
        self.observed = {
            "binding": bench.binding(self.case, self.files, self.source.read_bytes()),
            "build": {"cli_sha256": "b" * 64, "sdk_sha256": bench.PROFILE["sdk_sha256"],
                      "artifact_sha256": "d" * 64, "artifact_bytes": 3920, "abi_pass": True},
            "observations": {
                "evaluator_sha256": "e" * 64, "artifact_sha256": "d" * 64,
                "results": {k: {"decision": v, "unchanged": True} for k, v in
                            (("retired", "refuse"), ("current", "continue"),
                             ("unlabelled", "continue"), ("incomplete", "need_more"))},
            },
        }

    def record(self, system="blue", observed=True):
        evidence = self.base / "measurement.json"
        evidence.write_bytes(bench.encode(self.observed))
        args = SimpleNamespace(work=self.work, case=self.case, system=system, trial=1,
                               evidence=evidence if observed else None, out=self.base / system)
        return self.collect(args)

    def collect(self, args):
        args.recordings = self.casts
        args.cmd = "run"
        path, name = bench.terminal(self.casts, self.plan, args.case, args.system, args.trial)
        # Each intentionally invalid fixture needs its own scratch attempt.
        with tempfile.TemporaryDirectory(dir=self.base) as scratch:
            args.recordings = Path(scratch)
            with bench.recording.capture(args.recordings / path.name, name) as (_, finish):
                result = bench.record(args, self.plan, self.systems, self.files, self.usage, finish)
            self.casts.mkdir(mode=0o700, exist_ok=True)
            (args.recordings / path.name).rename(path)
            return result

    def compare(self, *systems):
        args = SimpleNamespace(case=self.case, recordings=self.casts, attempts=[self.base / s for s in systems])
        return bench.compare(args, self.plan, self.systems, self.files)

    def test_calibration(self):
        demo = bench.demo()
        self.assertTrue(demo["precise"]["passed"])
        self.assertFalse(demo["allow_all"]["passed"])
        self.assertFalse(demo["refuse_all"]["passed"])

    def test_repeated_export(self):
        self.assertEqual(self.files, bench.task(self.case, self.plan, None))
        self.assertFalse(any("solution" in k or k.startswith(".git") for k in self.files))
        self.assertNotIn("gold", self.files["case/task.json"].decode())
        self.plan["budget"]["seconds"] += 1
        self.assertNotEqual(bench.identity(self.files), bench.identity(bench.task(self.case, self.plan, None)))

    def test_crossed_study(self):
        self.plan["systems"][0]["harness"] = "changed"
        with self.assertRaises(ValueError):
            bench.check_plan(self.plan)
        self.plan["track"] = "system"
        bench.check_plan(self.plan)

    def test_sdk_required(self):
        with self.assertRaises(ValueError):
            bench.task("CVE-2021-43798", self.plan, None)
        with self.assertRaises(ValueError):
            bench.task("CVE-2021-43798", self.plan, self.source)

    @unittest.skipUnless(SDK, "set EVAL_TEST_SDK for the real pinned case")
    def test_sdk_task(self):
        files = bench.task("CVE-2021-43798", self.plan, Path(SDK))
        self.assertEqual(files, bench.task("CVE-2021-43798", self.plan, Path(SDK)))
        self.assertEqual(files[bench.source_path("CVE-2021-43798")], (ROOT / "rounds/sphinx-002-starter.rs").read_bytes())
        self.assertTrue(any(k.endswith("/sdk/sdk/http1-authored-host.rs") for k in files))
        self.assertFalse(any("case-studies" in k or "expected" in k for k in files))

    def test_control_inventory(self):
        pin, cases, contexts = software.inputs()
        self.assertEqual(pin, bench.digest((ROOT / "images/manifest.json").read_bytes()))
        self.assertEqual(set(cases), set(bench.SUITE["cases"]))
        self.assertEqual(len(contexts), 8)
        self.assertEqual(sum("image" in row for row in cases.values()), 4)
        self.assertFalse(any(k.startswith("images/") for k in self.files))

    def test_only_reviewed_context_files_are_sent(self):
        import io
        import tarfile
        _, _, contexts = software.inputs()
        for files in contexts.values():
            with tarfile.open(fileobj=io.BytesIO(software.context_tar(files))) as tar:
                self.assertEqual(tar.getnames(), sorted(files))
                for name in files:
                    self.assertEqual(tar.extractfile(name).read(), files[name])

    def test_modified_control_inputs_are_rejected(self):
        import shutil
        shutil.copy(ROOT / "suite.json", self.base)
        shutil.copytree(ROOT / "images", self.base / "images")
        path = self.base / "images" / "next" / "Dockerfile"
        path.write_text(path.read_text() + "# change\n")
        with self.assertRaisesRegex(ValueError, "recipe changed"):
            software.inputs(self.base)

    def test_prepared_receipt_is_bound_to_local_image(self):
        from unittest.mock import patch
        pin, cases, _ = software.inputs()
        case = "CVE-2021-43798"
        row = cases[case]
        for identity in [row["config"], row["image"].split("@")[1]]:
            with patch.dict(software.prepare.__globals__, docker=lambda *args: "linux/amd64 " + identity):
                receipt = software.prepare(case, pin, row, None)
                raw = bench.encode(receipt)
                expected = bench.digest(raw)
                self.assertEqual(software.verify(raw, expected, pin, cases)["status"], "prepared")
                for changed in ("status", "image_id", "case", "software_manifest_sha256"):
                    bad = bench.encode(dict(receipt, **{changed: "different"}))
                    with self.assertRaises(ValueError):
                        software.verify(bad, expected, pin, cases)
            for wrong in ("linux/arm64 " + identity, "linux/amd64 sha256:" + "a" * 64):
                with patch.dict(software.prepare.__globals__, docker=lambda *args: wrong):
                    with self.assertRaises(ValueError):
                        software.verify(raw, expected, pin, cases)

    def test_suite_demands_distinct_code_tasks(self):
        self.assertEqual(len(bench.SUITE["cases"]), 12)
        self.assertEqual(len({c["focus"] for c in bench.SUITE["cases"].values()}), 12)
        self.assertEqual(len({c["product"] for c in bench.SUITE["cases"].values()}), 12)
        self.assertEqual(sum("edit" in c["checks"] for c in bench.SUITE["cases"].values()), 2)
        self.assertEqual(sum(len(bench.ORACLES[k]) for k in bench.SUITE["cases"]), 99)
        self.assertNotIn("neutral", bench.SUITE["cases"])

    @unittest.skipUnless(SDK, "set EVAL_TEST_SDK to check the entire study")
    def test_all_tasks_identical_across_systems_and_isolated(self):
        seen = set()
        for case, spec in bench.SUITE["cases"].items():
            files = bench.task(case, self.plan, Path(SDK))
            self.assertEqual(files, bench.task(case, self.plan, Path(SDK)))
            seen.add(bench.identity(files))
            task = json.loads(files["case/task.json"])
            self.assertEqual(task["required_tier"], "t2_installed")
            self.assertEqual(task["decision_mask"], 15 if "edit" in spec["checks"] else 11)
            self.assertEqual(b"| EDIT |" in files[task["source"]], "edit" in spec["checks"])
            self.assertIn(spec["brief"].encode(), files["case/brief.md"])
            self.assertFalse(any("suite.json" in name or "case-studies" in name for name in files))
            for key in bench.ORACLES[case]:
                self.assertNotIn(key.encode(), files["case/brief.md"])
        self.assertEqual(len(seen), 12)

    def example_case(self, case):
        self.case = case
        self.observed["observations"]["results"] = {
            k: {"decision": v, ("exact_edit" if v == "edit" else "unchanged"): True}
            for k, v in bench.ORACLES[case].items()}
        self.observed["binding"] = bench.binding(case, self.files, self.source.read_bytes())
        return bench.assess(case, self.observed, self.observed["binding"], "submitted")

    def test_no_blanket_decision_or_unsigned_success(self):
        for case in bench.SUITE["cases"]:
            with self.subTest(case=case):
                row = self.example_case(case)
                self.assertIsNone(row["passed"])
                self.assertEqual(row["stage"], "awaiting_t2")
                for decision in ("continue", "refuse", "need_more", "edit"):
                    for group in self.observed["observations"]["results"].values():
                        group["decision"] = decision
                    self.assertFalse(bench.assess(case, self.observed,
                                                 self.observed["binding"], "submitted")["passed"])

    def test_edit_requires_exact_bytes_and_preservation(self):
        self.example_case("CVE-2021-44228")
        row = self.observed["observations"]["results"]["two_ranges"]
        row["exact_edit"] = False
        self.assertFalse(bench.assess(self.case, self.observed, self.observed["binding"],
                                      "submitted")["passed"])
        row["unchanged"] = True
        with self.assertRaises(ValueError):
            bench.assess(self.case, self.observed, self.observed["binding"], "submitted")

    def review(self, row):
        process = "00000000-0000-4000-8000-000000000001"
        return dict(tier="t2_installed", source_sha256=row["source_sha256"],
                    code_review="native_callback_changed",
                    installed_activation_sha256="1" * 64, statement=dict(
            type="eden.patch-registry.installed-activation.v1",
            archive_sha256="2" * 64, manifest_sha256="3" * 64, proof_evidence_sha256="4" * 64,
            artifact_sha256=row["build"]["artifact_sha256"],
            qualified_image_archive_sha256="5" * 64, installed_image_archive_sha256="5" * 64,
            activation=dict(process_incarnation=process, serving_incarnation=process, outcome="effective"),
            negative_controls=dict(process_incarnation=process, wrong_abi="refused",
                                   altered_bytes="refused", unauthorized_package="refused",
                                   resource_bound="refused"),
            emulator_parity=dict(process_incarnation=process, vector_count=20,
                                 emulator_decisions_sha256="6" * 64, installed_decisions_sha256="6" * 64)))

    def test_reject_inconsistent_receipts(self):
        row = self.example_case("CVE-2021-43798")
        row.update(case=self.case, source_sha256="7" * 64, build=self.observed["build"])
        for path, bad in [
                ("tier", "t1"), ("source_sha256", "0" * 64),
                ("code_review", "configuration_only"),
                ("statement.artifact_sha256", "0" * 64),
                ("statement.proof_evidence_sha256", None),
                ("statement.installed_image_archive_sha256", "0" * 64),
                ("statement.activation.outcome", "pending"),
                ("statement.activation.serving_incarnation", "stale"),
                ("statement.negative_controls.wrong_abi", "allowed"),
                ("statement.negative_controls.process_incarnation", "stale"),
                ("statement.emulator_parity.vector_count", True),
                ("statement.emulator_parity.vector_count", 1),
                ("statement.emulator_parity.installed_decisions_sha256", "0" * 64)]:
            with self.subTest(field=path):
                review = self.review(row)
                obj = review
                for key in path.split(".")[:-1]:
                    obj = obj[key]
                obj[path.split(".")[-1]] = bad
                with self.assertRaises(ValueError):
                    bench.apply_review(row.copy(), review)

    @unittest.skipUnless(SDK, "set EVAL_TEST_SDK for the suite report")
    def test_full_matrix_needs_independent_binding_and_all_trials(self):
        self.plan["reporting"] = bench.load(ROOT / "examples/study.json")["reporting"]
        root = self.base / "study"
        args = SimpleNamespace(results=root, recordings=self.casts, sdk=Path(SDK), reviewed=None, reviewed_sha256=None)
        reviews = {}
        for case in bench.SUITE["cases"]:
            work = self.base / case
            self.files = bench.task(case, self.plan, Path(SDK))
            bench.materialize(self.files, work)
            self.source = work / bench.source_path(case)
            self.source.write_bytes(self.source.read_bytes().replace(
                b"Ok(Decision::Continue)", b"Ok(Decision::NeedMore)"))
            (work / "scope.md").write_text("Synthetic scoring test only.")
            self.example_case(case)
            path = self.base / "observations.json"
            path.write_bytes(bench.encode(self.observed))
            for system in self.systems:
                out = root / case / system / "1"
                record = SimpleNamespace(case=case, system=system, trial=1,
                                         work=work, out=out, evidence=path)
                row = self.collect(record)
                self.assertIsNone(row["passed"])
                reviews[bench.digest((out / "attempt.json").read_bytes())] = self.review(row)

        def report():
            return bench.suite_report(args, self.plan, self.systems)

        args.report_dir = self.base / "pending"
        summary = report()
        self.assertFalse(summary["complete"])
        self.assertTrue(all(json.loads(line)["passed"] is None
                            for line in (args.report_dir / "trials.jsonl").read_bytes().splitlines()))
        args.report_dir = self.base / "final"
        self.assertEqual(summary["paired_trials"][0]["pending"], 12)
        self.assertIsNone(summary["systems"]["gold"]["pass_rate"])
        args.reviewed = self.base / "index.json"
        args.reviewed.write_bytes(bench.encode(dict(plan_sha256=bench.plan_id(self.plan),
                                                   reviews=reviews)))
        with self.assertRaises(ValueError):
            report()
        args.reviewed_sha256 = "0" * 64
        with self.assertRaises(ValueError):
            report()
        args.reviewed_sha256 = bench.digest(args.reviewed.read_bytes())
        summary = report()
        self.assertTrue(summary["complete"])
        header = bench.load(args.report_dir / "summary.json")
        data = (args.report_dir / "trials.jsonl").read_bytes()
        self.assertEqual(header["trials_sha256"], bench.digest(data))
        self.assertEqual(header["review_index_sha256"], args.reviewed_sha256)
        self.assertNotIn(b"Synthetic scoring test", data)
        self.assertNotIn(b"Decision::NeedMore", data)
        entries = [json.loads(line) for line in data.splitlines()]
        self.assertEqual(len(entries), 24)
        self.assertEqual({(r["case"], r["system"], r["trial"]) for r in entries},
                         {(c, s, 1) for c in bench.SUITE["cases"] for s in self.systems})
        self.assertTrue(all(r["stage"] == "reviewed_t2" and r["passed"] for r in entries))
        self.assertEqual(header["coverage"]["blue"]["measured"]["observations"], 12)
        with self.assertRaisesRegex(ValueError, "already exists"):
            report()
        args.report_dir = self.base / "incomplete"
        self.assertEqual(summary["paired_trials"][0]["both_pass"], 12)
        self.assertEqual(summary["reports"]["CVE-2021-44228"]["groups"]["gold"]["edit"], [2, 2])
        extra = root / "extra"
        extra.mkdir()
        with self.assertRaises(ValueError):
            report()
        extra.rmdir()
        out.rename(self.base / "removed")
        with self.assertRaises(ValueError):
            report()
        self.assertFalse(args.report_dir.exists())

    def test_reporting_separate_from_model_and_bound_to_plan(self):
        plan = bench.load(ROOT / "examples/study.json")
        old = bench.plan_id(plan)
        files = bench.task("neutral", plan, None)
        self.assertFalse(any("reporting" in key for key in files))
        self.assertEqual(plan["reporting"]["collection"]["blue"]["adapter_sha256"],
                         bench.digest((ROOT / "examples/offline_adapter.py").read_bytes()))
        plan["reporting"]["kind"] = "research"
        self.assertNotEqual(old, bench.plan_id(plan))
        self.assertEqual(files, bench.task("neutral", plan, None))
        plan["reporting"]["collection"]["gold"]["cache"] = "shared"
        with self.assertRaisesRegex(ValueError, "cache policy"):
            bench.check_plan(plan)
        plan["track"] = "system"
        bench.check_plan(plan)
        plan["reporting"]["collection"].pop("blue")
        with self.assertRaisesRegex(ValueError, "every planned system"):
            bench.check_plan(plan)

    def test_reporting_rejects_inconsistent_measurements(self):
        self.plan["reporting"] = bench.load(ROOT / "examples/study.json")["reporting"]
        self.plan["reporting"]["kind"] = "research"
        self.usage["model_calls"] = 0
        with self.assertRaisesRegex(ValueError, "without a model call"):
            self.record()
        self.usage["model_calls"] = 1
        self.plan["reporting"]["collection"]["blue"]["token_source"] = "unavailable"
        with self.assertRaisesRegex(ValueError, "token counts"):
            self.record()

    def test_coverage_missing_costs_and_starter_sizes(self):
        first = self.record(observed=False)
        self.usage = dict(self.usage, status="abstained", billed_usd=0)
        second = self.record("gold", observed=False)
        outage = dict(second["usage"], status="infra", billed_usd=None, input_tokens=None,
                      cached_input_tokens=None)
        rows = [first, second, dict(second, usage=outage, cost_basis="unknown", usd=None, passed=None)]
        counts = bench.coverage(rows)
        self.assertEqual(counts["measured"]["input_tokens"], 2)
        self.assertEqual(counts["measured"]["source_bytes"], 1)
        self.assertEqual(counts["cost_basis"], dict(billed=1, estimated=1, unknown=1))
        self.assertIsNone(bench.summary(rows)["total_usd"])
        record = bench.trial_record(second, bench.plan_id(self.plan), "dry_run")
        self.assertIsNone(record["source_bytes"])
        self.assertEqual(record["kind"], "dry_run")

    def test_report_destination_and_plan_required(self):
        args = SimpleNamespace(results=self.work, report_dir=self.work / "new")
        with self.assertRaisesRegex(ValueError, "frozen reporting"):
            bench.suite_report(args, self.plan, self.systems)
        self.plan["reporting"] = bench.load(ROOT / "examples/study.json")["reporting"]
        with self.assertRaisesRegex(ValueError, "outside"):
            bench.suite_report(args, self.plan, self.systems)

    def test_cost_overlap_and_unknown(self):
        cost = lambda: bench.cost(self.usage, self.systems["blue"], self.plan["budget"])
        self.assertEqual(cost(), (0.00645, "estimated"))
        self.usage["cached_input_tokens"] = None
        self.assertEqual(cost(), (None, "unknown"))
        self.usage["billed_usd"] = 0.07
        self.assertEqual(cost(), (0.07, "billed"))
        for value in (True, 2001, -1, 1.5):
            self.usage["cached_input_tokens"] = value
            with self.assertRaises(ValueError):
                cost()

    def test_missing_attempt_duplicate_and_tamper(self):
        self.record()
        with self.assertRaises(ValueError):
            self.compare("blue")
        with self.assertRaises(ValueError):
            self.compare("blue", "blue")
        self.record("gold")
        (self.base / "gold/result.json").write_text("{}")
        with self.assertRaises(ValueError):
            self.compare("blue", "gold")

    def test_candidate_receipt_mix(self):
        for group, key in (("binding", "source_sha256"), ("binding", "input_sha256"),
                           ("observations", "artifact_sha256"), ("observations", "evaluator_sha256"),
                           ("build", "cli_sha256"), ("build", "sdk_sha256")):
            with self.subTest(field=key):
                old = self.observed[group][key]
                self.observed[group][key] = "a" * 64
                with self.assertRaises(ValueError):
                    self.record()
                self.observed[group][key] = old

    def test_scores_and_false_positive(self):
        self.usage["review"] = dict(scope=2, boundaries=1, economy=2, clarity=2)
        passed = self.record()
        self.assertEqual(passed["review_total"], 7)
        self.observed["observations"]["results"]["current"]["unchanged"] = False
        self.assertFalse(self.record("gold")["passed"])
        report = self.compare("gold", "blue")
        self.assertEqual(report["trust"], "self-reported")
        self.assertEqual(report["systems"]["blue"]["pass_rate"], 1.0)
        self.assertEqual(report["systems"]["gold"]["pass_rate"], 0.0)
        self.assertEqual(report["paired_trials"][0]["left_wins"], 1)
        self.assertEqual(report["systems"]["blue"]["input_tokens"], 2000)
        self.assertEqual(report["systems"]["blue"]["median_elf_bytes"], 3920)
        self.assertEqual(report["systems"]["blue"]["median_review_on_pass"], 7)
        self.assertIsNone(report["systems"]["gold"]["median_review_on_pass"])
        self.assertIsNone(report["systems"]["gold"]["usd_per_pass"])

    def test_pending_behavior(self):
        self.observed["observations"] = None
        self.assertIsNone(self.record()["passed"])
        self.assertIsNone(self.record("gold", False)["passed"])
        comparison = self.compare("blue", "gold")
        self.assertFalse(comparison["complete_behavior_comparison"])
        self.assertEqual(comparison["paired_trials"][0]["pending"], 1)

    def test_failure_and_infrastructure(self):
        self.usage["status"] = "timeout"
        self.assertIs(self.record(observed=False)["passed"], False)
        self.usage["status"] = "infra"
        self.assertIsNone(self.record("gold", False)["passed"])
        self.assertFalse(self.compare("blue", "gold")["complete_behavior_comparison"])

    def test_budget_and_extra_fields(self):
        self.usage["tool_calls"] = 61
        with self.assertRaises(ValueError):
            self.record()
        self.usage["tool_calls"] = 2
        self.usage["internal_notes"] = "not a public field"
        with self.assertRaises(ValueError):
            self.record()

    def test_unknown_observation(self):
        del self.observed["observations"]["results"]["retired"]
        with self.assertRaises(ValueError):
            self.record()

    def test_changed_starter_inventory(self):
        (self.work / "scope.md").unlink()
        (self.work / "scope.md").symlink_to(self.source)
        with self.assertRaises(ValueError):
            self.record()
        (self.work / "scope.md").unlink()
        (self.work / "scope.md").write_text("note")
        (self.work / "PROMPT.md").write_text("changed")
        with self.assertRaises(ValueError):
            self.record()

    def test_manual_and_adapter_inputs(self):
        plan = ROOT / "examples/plan.json"
        common = ["--plan", str(plan), "--case", "neutral"]
        cli = [sys.executable, "-IB", str(ROOT / "bench.py")]
        result = subprocess.check_output(cli + ["run", *common, "--work", str(self.base / "agent"),
            "--system", "blue", "--trial", "1", "--out", str(self.base / "attempt"), "--",
            sys.executable, "-IB", str(ROOT / "examples/offline_adapter.py")], text=True)
        self.assertEqual(json.loads(result)["input_sha256"], bench.identity(self.files))
        self.assertIs(json.loads(result)["passed"], False)
        self.assertEqual(json.loads(result)["stage"], "abstained")
        private = self.base / "attempt.casts"
        self.assertEqual(bench.load(private / "plan.json"), bench.load(plan))
        for name in bench.inventory(self.base / "attempt"):
            self.assertEqual((private / "attempts/neutral/blue/1" / name).read_bytes(),
                             (self.base / "attempt" / name).read_bytes())
        self.assertFalse(list((self.base / "attempt").rglob("*.cast")))
        self.assertFalse((self.base / "agent/skills/eden-eval-recordings").exists())

    def test_private_history_rejects_changed_plan_and_linked_destination(self):
        original = bench.encode(self.plan)
        bench.recording.keep(self.casts, ".", {"plan.json": original})
        with self.assertRaises(ValueError):
            bench.recording.keep(self.casts, ".", {"plan.json": b"{}"})
        self.assertEqual((self.casts / "plan.json").read_bytes(), original)
        (self.casts / "attempts").symlink_to(self.work)
        with self.assertRaises(ValueError):
            bench.recording.keep(self.casts, "attempts/neutral", {"attempt.json": original})
        self.assertFalse((self.work / "neutral").exists())

    def test_compare_from_moved_history_only(self):
        import shutil
        cli = [sys.executable, "-IB", str(ROOT / "bench.py")]
        for system in ("blue", "gold"):
            workspace = self.base / "scratch"
            # The second trial completes, but its public output cannot be created.
            if system == "gold":
                workspace.mkdir()
                (workspace / "export").touch()
            result = subprocess.run(cli + ["run", "--case", "neutral", "--plan", str(ROOT / "examples/plan.json"),
                "--system", system, "--trial", "1", "--recordings", str(self.casts),
                "--work", str(workspace / "work"), "--out", str(workspace / "export/result"),
                "--", sys.executable, "-IB", str(ROOT / "examples/offline_adapter.py")], capture_output=True)
            self.assertEqual(result.returncode == 0, system == "blue")
            shutil.rmtree(workspace)
        saved = self.casts.rename(self.base / "saved.casts")
        command = cli + ["compare", "--case", "neutral", "--plan", str(saved / "plan.json"),
                         "--recordings", str(saved), str(saved / "attempts/neutral/blue/1"),
                         str(saved / "attempts/neutral/gold/1")]
        rows = json.loads(subprocess.check_output(command))["attempts"]
        self.assertEqual([r["stage"] for r in rows], ["abstained", "abstained"])
        (saved / "neutral-blue-1.cast").write_bytes((saved / "neutral-gold-1.cast").read_bytes())
        self.assertIn(b"changed terminal", subprocess.run(command, capture_output=True).stderr)

    def test_manual_recording_and_import(self):
        plan = self.base / "plan.json"
        plan.write_bytes(bench.encode(self.plan))
        cli = [sys.executable, "-IB", str(ROOT / "bench.py")]
        usage = self.base / "usage.json"
        usage.write_bytes(bench.encode(self.usage))
        options = ["--case", "neutral", "--plan", str(plan), "--system", "blue", "--trial", "1",
                   "--work", str(self.work), "--usage", str(usage),
                   "--recordings", str(self.casts)]
        pin = json.loads(subprocess.check_output(cli + ["manual", *options], input=b"\n"))["cast_sha256"]
        original = self.casts / "attempts/neutral/blue/1/attempt.json"
        self.assertEqual(bench.load(original)["cast_sha256"], pin)
        self.assertEqual(original.stat().st_mode & 0o077, 0)
        cast = self.casts / "neutral-blue-1.cast"
        raw = cast.read_bytes()
        self.assertEqual(bench.digest(raw), pin)
        self.assertNotIn(b"Test-only", raw)
        self.assertEqual(cast.stat().st_mode & 0o077, 0)
        self.assertTrue(all(json.loads(l)[1] == "o" for l in raw.splitlines()[1:]))
        command = cli + ["record", *options, "--out", str(self.base / "blue"), "--cast-sha256"]
        for changed in [raw[:-1], raw.replace(b'"o"', b'"i"', 1),
                        raw.replace(b"trial 1", b"trial 2"), raw.replace(b"Started", b"secret")]:
            cast.write_bytes(changed)
            result = subprocess.run(command + [bench.digest(changed)], capture_output=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(b"Stopped.", result.stderr)
        cast.write_bytes(raw)
        self.source.write_bytes(b"changed")
        self.assertNotEqual(subprocess.run(command + [pin], capture_output=True).returncode, 0)
        self.source.write_text("// Test-only evidence binding.\n")
        self.assertEqual(json.loads(subprocess.check_output(command + [pin]))["cast_sha256"], pin)
        self.record("gold", False)
        self.compare("blue", "gold")
        failed = cli + ["record", *options, "--out", str(self.base / "failed"), "--build-failed",
                        "--cast-sha256", pin]
        failed_row = json.loads(subprocess.check_output(failed))
        self.assertEqual(failed_row["stage"], "build_failed")
        saved = self.casts / "records/neutral/blue/1" / failed_row["attempt_sha256"]
        self.assertEqual((saved / "attempt.json").read_bytes(), (self.base / "failed/attempt.json").read_bytes())
        self.assertFalse(bench.load(original)["build_failed"])
        row = self.compare("failed", "gold")["attempts"][0]
        self.assertEqual(row["stage"], "build_failed")
        self.assertEqual(cast.read_bytes(), raw)
        cast.unlink()
        with self.assertRaisesRegex(ValueError, "missing or linked"):
            self.compare("blue", "gold")

    def test_recording_must_cover_the_reported_duration(self):
        self.usage["wall_ms"] = 24100
        with self.assertRaisesRegex(ValueError, "shorter than"):
            self.record()

    def test_unavailable_recorder_prevents_launch_and_preserves_interruption(self):
        cli = [sys.executable, "-IB", str(ROOT / "bench.py")]
        common = ["--case", "neutral", "--plan", str(ROOT / "examples/plan.json"),
                  "--system", "blue", "--trial", "1", "--recordings", str(self.casts)]
        manual = cli + ["manual", *common, "--work", str(self.work), "--usage", str(self.base / "usage")]
        result = subprocess.run(manual, input=b"", capture_output=True)
        self.assertNotEqual(result.returncode, 0)
        cast = self.casts / "neutral-blue-1.cast"
        partial = cast.read_bytes()
        self.assertIn(b"Interrupted", partial)
        self.assertEqual(bench.load(self.casts / "plan.json"), bench.load(ROOT / "examples/plan.json"))
        self.assertFalse((self.casts / "attempts").exists())
        marker = self.base / "launched"
        run = cli + ["run", *common, "--work", str(self.base / "new"), "--out", str(self.base / "out"),
                     "--", sys.executable, "-c", "import pathlib,sys; pathlib.Path(sys.argv[1]).touch()", str(marker)]
        self.assertNotEqual(subprocess.run(run, capture_output=True).returncode, 0)
        self.assertFalse(marker.exists())
        self.assertEqual(cast.read_bytes(), partial)

    def test_changed_study_detected(self):
        self.record()
        self.record("gold")
        self.plan["round"] = "revised"
        with self.assertRaises(ValueError):
            self.compare("gold", "blue")

    def test_paired_trials(self):
        rows = [{"system": name, "trial": i, "passed": passed}
                for name, outcomes in (("blue", [True, False, None, True, False]),
                                       ("gold", [True, False, True, False, True]))
                for i, passed in enumerate(outcomes, 1)]
        self.assertEqual(bench.pairs(self.systems, rows),
                         [dict(left="blue", right="gold", left_wins=1, right_wins=1,
                               both_pass=1, both_fail=1, pending=1)])

    def test_unchanged_source_never_counts_as_submission(self):
        self.source.write_bytes(self.files[bench.source_path(self.case)])
        with self.assertRaises(ValueError):
            self.record(observed=False)

    def test_missing_and_duplicate_json(self):
        path = self.base / "data.json"
        path.write_text('{"input_tokens":0,"input_tokens":1}')
        with self.assertRaises(ValueError):
            bench.load(path)
        del self.usage["output_tokens"]
        with self.assertRaises(ValueError):
            self.record()


if __name__ == "__main__":
    unittest.main()
