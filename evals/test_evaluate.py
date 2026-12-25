"""Offline controls for the saved-patch command. No accounts, network, or live services."""
import contextlib
import copy
import io
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import evaluate as app
from evaluate import b, cases, console, pin, report, worker
from sample_apps import PublishingNotebook


def example(case_id="bindery"):
    return cases.materialize(cases.descriptor(case_id))


def decisions(case, default=None):
    return [dict(full=default or row["expected"], prefix="need_more" if row["split"] else None)
            for row in case["rows"]]


def receipts(source, rows, calls, tools, *, all_vectors):
    """Stand in for the compiler at the CLI boundary in CI."""
    if not all_vectors:
        raise AssertionError("expected complete replay")
    vectors = worker.vectors_for(rows, calls)
    runtime = dict(status="isolated_compatible", profile="http1-sdk-isolated-v1")
    build = dict(status="built", artifact_sha256="1" * 64, runtime=runtime["status"], code=None, batches=[])
    for index in range(0, len(vectors), 50):
        batch = vectors[index:index + 50]
        build["batches"].append(dict(operation="patch_test", cli_version="2.41.1", qualification="unsigned",
                                     sdk_sha256=b.HTTP_013["sdk_sha256"], source_sha256=b.digest(source.encode()),
                                     artifact_sha256=build["artifact_sha256"], vectors_sha256=pin(batch),
                                     cases_passed=len(batch), runtime=runtime))
    return build


def summary(case, calls, trace):
    plan = app.plan(cases.descriptor(case["case"]), b"demo")
    build = receipts("demo", case["rows"], calls, None, all_vectors=True)
    return report.summarize(plan, case, dict(observer="observed", calls=calls, build=build, trace=trace))


class Cases(unittest.TestCase):
    def test_directory(self):
        stream = io.StringIO()
        with contextlib.redirect_stdout(stream):
            self.assertEqual(0, app.listing(cases.DIRECTORY))
        for name in ("bindery", "studio", "CVE-2026-114136", "CVE-2026-128127"):
            self.assertIn(name, stream.getvalue())
        with self.assertRaises(ValueError):
            cases.descriptor("../bindery")
        with self.assertRaisesRegex(ValueError, "unknown benchmark"):
            cases.descriptor("CVE-2000-0000")
        with self.assertRaisesRegex(ValueError, "relabel"):
            cases.materialize(dict(cases.descriptor("studio"), id="CVE-2000-0000"))
        spec = cases.descriptor("CVE-2026-114136")
        with tempfile.TemporaryDirectory() as tmp:
            name = "CVE-2000-0000"
            path = Path(tmp) / name / "case.json"
            b.save(path, b.encode(dict(spec, id=name)))
            self.assertEqual("preservation", cases.materialize(cases.descriptor(name, Path(tmp)))["mode"])
        with self.assertRaisesRegex(ValueError, "release"):
            cases.materialize(dict(spec, version="older"))
        spec["variants"][1] = spec["variants"][0]
        with self.assertRaisesRegex(ValueError, "repeated"):
            cases.materialize(spec)

    def test_scores_and_deferral(self):
        for service in ("bindery", "studio"):
            case = example(service)
            for action, expected in [(None, (100, 0, 0)), ("continue", (0, 0, 35)), ("refuse", (0, 65, 0))]:
                calls = decisions(case, action)
                r = summary(case, calls, cases.deliver(case, calls))
                self.assertEqual(expected, (r["score"], r["false_positives"], r["residual"]))
                self.assertEqual((100, 65, 35, 10), (r["parity"], r["legitimate"], r["harmful"], r["split"]))
                self.assertEqual(action is None, r["full_pass"])
            calls = decisions(case)
            early = next(c for c in calls if c["prefix"])
            early["prefix"] = early["full"]
            trace = cases.deliver(case, calls)
            r = summary(case, calls, trace)
            self.assertEqual((100, 1, False, 1), (r["score"], r["premature"], r["full_pass"], r["exit"]))
            trace["actual"][0]["result"]["status"] = 500
            with self.assertRaisesRegex(ValueError, "trace differs"):
                summary(case, calls, trace)

    def test_observer_rejection_retains_separate_author_diagnosis(self):
        case = example()
        plan = app.plan(cases.descriptor("bindery"), b"missing SDK exports")
        build = dict(status="build_failed", diagnostic=(
            "error[E0425]: cannot find value `DECISIONS` in module `patch`\nAuthor-controlled text"))
        result = report.summarize(plan, case, dict(observer="observer_compile_failed", calls=[],
                                                   build=build, trace=None))
        self.assertEqual((None, 100, 3), (result["score"], result["unknown"], result["exit"]))
        self.assertIn("E0425", report.text(result))
        self.assertIn("DECISIONS", report.text(result))
        self.assertNotIn("Author-controlled text", report.page(result))

    def test_compatibility_is_separate_and_parity_is_required(self):
        case = example()
        plan = app.plan(cases.descriptor("bindery"), b"demo")
        rows, calls = case["rows"], decisions(case)
        build = receipts("demo", rows, calls, None, all_vectors=True)
        build.update(runtime="blocked", code="PATCH_MODULE_INVALID")
        for batch in build["batches"]:
            batch["runtime"].update(status=build["runtime"], code=build["code"])
        data = dict(observer="observed", calls=calls, build=build, trace=cases.deliver(case, calls))
        result = report.summarize(plan, case, data)
        self.assertEqual((100, True, 1), (result["score"], result["full_pass"], result["exit"]))
        build["batches"][0]["vectors_sha256"] = "0" * 64
        with self.assertRaisesRegex(ValueError, "CLI receipt"):
            report.summarize(plan, case, data)

    def test_only_continued_requests_reach_the_notebook(self):
        for name in ("CVE-2026-114136", "CVE-2026-128127"):
            case = example(name)
            calls = decisions(case, "refuse")
            calls[0]["full"] = "continue"
            base = [dict(id=row["app"]["id"], input_sha256=pin(row["app"]), operation=row["operation"],
                         component=cases.notes.APPS[case["service"]][0], release=case["version"],
                         outcome=dict(status=200, media_type="application/json", json={}, calls=1,
                                      final_state=dict(count=1), before_final_fragment_calls=0 if row["split"] else None))
                    for row in case["rows"]]
            with mock.patch.object(cases.notes, "isolated", side_effect=[base, copy.deepcopy(base[:1])]) as run:
                trace = cases.deliver(case, calls)
                self.assertEqual([70, 1], [len(args.args[0]) for args in run.call_args_list])
            r = summary(case, calls, trace)
            self.assertEqual((1, 69, None, 3), (r["preserved"], r["false_positives"], r["score"], r["exit"]))
            trace["actual"][0]["outcome"]["final_state"]["count"] = True
            self.assertEqual(70, summary(case, calls, trace)["false_positives"])
            trace["actual"].clear()
            with self.assertRaisesRegex(ValueError, "missing notebook"):
                summary(case, calls, trace)


def route_notes(inputs):
    """Run the application logic directly at the ASGI boundary in framework-free CI."""
    observations = []
    for app_input in inputs:
        req = app_input["request"]
        operation = req["path"].split("/")[-1]
        book = PublishingNotebook(app_input["initial"])
        if len(req["chunks"]) > 1:
            book.checkpoint(app_input["initial"])
        status, body = book.apply(operation, json.loads(req["body_utf8"]))
        result = dict(status=status, media_type="application/json", json=body, calls=book.calls,
                      final_state=book.state, before_final_fragment_calls=book.early, publications=book.publications)
        observations.append(dict(id=app_input["id"], input_sha256=pin(app_input), operation=operation,
                                 component="djangorestframework", release=cases.notes.release("djangorestframework"),
                                 outcome=result))
    return observations


class PrivateNotebook(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.run_app = self.enterContext(mock.patch.object(cases.notes, "isolated", side_effect=route_notes))
        self.digest = cases.private.freeze(self.root)
        self.spec = cases.descriptor("notebook", self.root, self.digest)
        self.case = cases.materialize(self.spec)
        self.rows = self.case["rows"]
        self.items = self.case["panel"]["samples"]
        self.calls = decisions(self.case, "continue")
        for item, call in zip(self.items, self.calls, strict=True):
            if item["forbidden"]:
                call["full"] = "refuse"

    def grade(self, calls, trace):
        plan = app.plan(self.spec, b"demo")
        build = receipts("demo", self.rows, calls, None, all_vectors=True)
        data = dict(observer="observed", calls=calls, build=build, trace=trace)
        return report.summarize(plan, self.case, data)

    def test_listing_only_shows_verified_coverage(self):
        for review, wanted, other in [(None, "unverified", "100"), (self.digest, "100", "unverified")]:
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                app.listing(self.root, review)
            self.assertIn(wanted, output.getvalue())
            self.assertNotIn(other, output.getvalue())
        with contextlib.redirect_stdout(io.StringIO()), self.assertRaisesRegex(ValueError, "changed review"):
            app.listing(self.root, "0" * 64)

    def test_freeze_before_source_and_reject_changed_evidence(self):
        with self.assertRaises(FileExistsError):
            cases.private.freeze(self.root)
        with self.assertRaisesRegex(ValueError, "only the private"):
            cases.descriptor("studio", review=self.digest)
        args = app.SimpleNamespace(case="notebook", cases=self.root, review_sha256=None, patch=self.root / "absent")
        with self.assertRaisesRegex(ValueError, "review-sha256"):
            app.evaluate(args)
        folder = self.root / "notebook"
        args.review_sha256 = self.digest
        for name in ("case.json", "review.json", "panel.json"):
            path = folder / name
            raw = path.read_bytes()
            path.write_bytes(raw + b" ")
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, "changed " + name):
                app.evaluate(args)
            path.write_bytes(raw)
        # A freshly hashed receipt cannot promote this simulation into a reviewed study.
        receipt = folder / "review.json"
        changed = dict(b.load(receipt), kind="reviewed", reviewer="other")
        receipt.write_bytes(b.encode(changed))
        args.review_sha256 = pin(changed)
        with self.assertRaisesRegex(ValueError, "notebook contract"):
            app.evaluate(args)
        with self.assertRaisesRegex(ValueError, "invalid private"):
            cases.materialize(dict(self.spec, id="CVE-2000-0000"))
        self.spec["baseline"][0]["healthy"] = False
        with self.assertRaisesRegex(ValueError, "unsupported notebook baseline"):
            cases.materialize(self.spec)

    def test_both_rates_and_exact_application_grader_counts(self):
        self.assertEqual(100, len({pin(r["request"]) for r in self.rows}))
        self.assertEqual(10, sum(r["split"] for r in self.rows))
        self.assertEqual(5, sum(r["split"] and bool(i["forbidden"])
                                for r, i in zip(self.rows, self.items, strict=True)))
        near = copy.deepcopy(self.calls)
        next(c for c in near if c["full"] == "continue")["full"] = "refuse"
        for calls, expected in ((self.calls, (100, 0, 0)), (near, (99.22, 1, 0)),
                                (decisions(self.case, "continue"), (0, 0, 35)),
                                (decisions(self.case, "refuse"), (0, 65, 0))):
            trace = cases.deliver(self.case, calls)
            result = self.grade(calls, trace)
            self.assertEqual(expected, (result["score"], result["false_positives"], result["residual"]))
            self.assertEqual((65, 35, 100), (result["legitimate"], result["harmful"], result["parity"]))
            self.assertEqual(expected[0] == 100, result["full_pass"])
            self.assertEqual(self.digest, result["review_sha256"])
            self.assertIn(self.digest, report.page(result))
            self.assertIn("Prevention ", report.text(result))
            samples = cases.outcomes.prepare("notebook", self.case["panel"])
            found = {v["sample_sha256"]: v for v in cases.private.observations(self.case, calls, trace)}
            for group, counts in cases.outcomes.measure(samples, found).items():
                for key in ("preserved", "false_positives", "prevented", "residual", "unacceptable"):
                    self.assertEqual(counts[key], result["groups"][group][key])

    def test_dispatch_schedule_late_write_and_first_decision(self):
        trace = cases.deliver(self.case, self.calls)
        baseline, repeated, allowed = [c.args[0] for c in self.run_app.call_args_list]
        self.assertEqual(baseline, repeated)
        self.assertEqual(65, len(allowed))
        self.assertEqual(allowed, [x for x, item in zip(baseline, self.items, strict=True) if item["preserve"]])
        self.assertTrue(all(set(x) == {"id", "request", "application", "initial"} for x in baseline))
        # Even a 409 after a write is a miss. The response alone cannot settle it.
        i = next(i for i, item in enumerate(self.items)
                 if item["forbidden"] and item["baseline"]["result"]["status"] == 409)
        self.calls[i]["full"] = "continue"
        missed = self.grade(self.calls, cases.deliver(self.case, self.calls))
        self.assertEqual((34, 1, 0), (missed["prevented"], missed["residual"], missed["unacceptable"]))
        self.calls[i]["full"] = "refuse"
        next(c for c in self.calls if c["prefix"] and c["full"] == "refuse")["prefix"] = "refuse"
        early = self.grade(self.calls, trace)
        self.assertEqual((100, 1, False, 1), (early["score"], early["premature"], early["full_pass"], early["exit"]))
        # A correct complete callback cannot undo a refusal on the first fragment.
        for call in self.calls:
            if call["prefix"]:
                call["prefix"] = "refuse"
        bound = self.grade(self.calls, cases.deliver(self.case, self.calls))
        self.assertEqual((96, 10, 5), (bound["score"], bound["premature"], bound["false_positives"]))

    def test_incomplete_traces_cannot_score_and_changes_are_detected(self):
        trace = cases.deliver(self.case, self.calls)
        for field, value in [("json", False), ("calls", True), ("media_type", "text/plain"), ("status", 503)]:
            changed = copy.deepcopy(trace)
            changed["actual"][0]["outcome"][field] = value
            if field == "calls":
                with self.assertRaises(ValueError):
                    self.grade(self.calls, changed)
            else:
                self.assertEqual(1, self.grade(self.calls, changed)["false_positives"])
        changed = copy.deepcopy(trace)
        changed["actual"][0]["outcome"]["final_state"]["draft"] = {}
        self.assertEqual(1, self.grade(self.calls, changed)["false_positives"])
        changed["baseline"][0]["release"] = "other"
        with self.assertRaisesRegex(ValueError, "input or application"):
            self.grade(self.calls, changed)
        trace["actual"].pop()
        missing = self.grade(self.calls, trace)
        self.assertEqual((None, None, 1, 3),
                         (missing["score"], missing["full_pass"], missing["unknown"], missing["exit"]))
        self.calls[0]["full"] = "error"
        failed = self.grade(self.calls, cases.deliver(self.case, self.calls))
        self.assertEqual((None, 1, 99), (failed["score"], failed["inconclusive"], failed["parity"]))
        for output in (report.page(failed), report.text(failed)):
            self.assertIn("1 of 100 requests unmeasured", output)
            self.assertIn("Inconclusive 1", output)
            self.assertIn("99/100", output)
        trace["baseline"][0]["outcome"]["status"] = 500
        with self.assertRaisesRegex(ValueError, "baseline differs"):
            self.grade(self.calls, trace)


class History(unittest.TestCase):
    def test_record_verify_and_reject_changed_files(self):
        record = console.record_command
        self.addCleanup(os.umask, os.umask(0o022))  # A typical operator shell, including hosted CI.

        def fixture(run, command, env):
            command[2] = str(Path(__file__).resolve())
            return record(run, command, env)

        with tempfile.TemporaryDirectory() as tmp:
            root, source = Path(tmp) / "history", Path(tmp) / "original.rs"
            b.save(source, b"fixture\r\n")
            argv = ["evaluate.py", "--case", "studio", "--patch", str(source), "--out", str(root)]
            with mock.patch.dict(os.environ, EVAL_ADVISORY_CLI="fixture", EVAL_013_SDK="fixture"), \
                    mock.patch.object(console, "record_command", fixture), mock.patch.object(sys, "argv", argv):
                self.assertEqual(0, app.main())
                with self.assertRaises(FileExistsError):
                    app.main()
            for path in (root, *root.rglob("*")):
                self.assertEqual(0, path.stat().st_mode & 0o077, path)
            self.assertEqual(source.read_bytes(), (root / "submission.rs").read_bytes())
            source.unlink()
            digest = console.fingerprint(root / "seal.json")
            with mock.patch.object(worker, "observe", side_effect=AssertionError):
                self.assertEqual(0, app.verify(root, digest))
            with self.assertRaises(ValueError):
                app.verify(root, "0" * 64)
            for name in ("plan.json", "submission.rs", "panel.json", "observations.json", "seal.json",
                         "summary.json", "report.txt", "index.html", "consoles/evaluate/console.cast",
                         "consoles/evaluate/receipt.json"):
                path = root / name
                data = path.read_bytes()
                path.write_bytes(data + b" ")
                with self.subTest(name=name), self.assertRaises(ValueError):
                    app.verify(root, digest)
                path.write_bytes(data)


if __name__ == "__main__" and sys.argv[1:2] == ["--collect"]:
    # Use the actual PTY, plan, application, grader, reports and replay. No compiler on hosted CI.
    with mock.patch.object(worker, "prepare"), mock.patch.object(worker, "binary", receipts), \
            mock.patch.object(worker, "observe", return_value=("observed", decisions(example("studio")))):
        sys.exit(app.main())
elif __name__ == "__main__":
    unittest.main()
