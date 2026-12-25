"""Offline controls for the saved-patch command. No accounts, network, or live services."""
import contextlib
import copy
import io
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import evaluate as app
from evaluate import b, cases, console, pin, report, worker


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
