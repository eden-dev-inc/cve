"""Exercise the real Pi SDK against inert streaming replies without a provider account."""
import contextlib
import io
import json
import os
import shlex
import sys
import tempfile
import threading
import time
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
import bench as b
import fireworks as fw
import pi_reports as reports
import pi_study as study
import preflight
import test_bench
from test_opencode_audit import OpenCodeAudit


def model(name):
    return dict(alias="lane-" + name, request_model="accounts/test/routers/" + name,
                response_model="accounts/test/models/" + name,
                revision_sha256=fw.digest("inert-" + name), valid_until="2099-01-01T00:00:00Z",
                context_tokens=131072, output_tokens=65536, max_usd=3.244032, exposure="unknown",
                pricing=dict(source="fixture", effective_date="2026-01-02", rates=[.25, .05, .25, .25, 1.5]))


def mock_review(row, pins):
    """Exercise report arithmetic only. No submitted source or image runs."""
    attempt = row["attempt_sha256"]
    artifact = fw.digest("inert-artifact-" + attempt)
    build = dict(artifact_bytes=128, artifact_sha256=artifact, abi_pass=True,
                 cli_sha256=pins["cli_sha256"], sdk_sha256=b.HTTP_013["sdk_sha256"])
    results = {k: {"decision": v, "exact_edit" if v == "edit" else "unchanged": True}
               for k, v in b.ORACLES[row["case"]].items()}
    observed = dict(evaluator_sha256=pins["evaluator_sha256"], artifact_sha256=artifact, results=results)
    binding = {k: row[k] for k in ("case", "input_sha256", "source_sha256")}
    review = dict(evidence=dict(binding=binding, build=build, observations=observed),
                  scores=[dict(scope=2, boundaries=0, economy=2, clarity=1)],
                  blind_review_sha256=fw.digest("inert-review-" + attempt),
                  installed=None, build_failure_sha256=None)
    if row["trial"] == 1:
        installed = test_bench.Pilot().review(dict(row, build=build))
        installed["statement"].update(qualified_image_archive_sha256=pins["image_archive_sha256"],
                                      installed_image_archive_sha256=pins["image_archive_sha256"])
        review["installed"] = installed
    elif row["trial"] == 2:
        review["install_failure"] = dict(cause="candidate", reason="activation_refused",
            attempt_sha256=attempt, receipt_sha256=fw.digest("inert-refusal-" + attempt),
            artifact_sha256=artifact, image_archive_sha256=pins["image_archive_sha256"],
            evaluator_sha256=pins["evaluator_sha256"])
    else:
        next(iter(results.values()))["decision"] = "error"
    return review


class Fireworks(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.config = self.root / "private.json"
        self.models = [model("one"), model("two"), model("three")]
        self.pin = self.configure(self.models)
        self.spec = b.load(preflight.TEMPLATE)
        self.env = patch.dict(os.environ, {"FIREWORKS_API_KEY": "inert-local-only"})
        self.env.start()
        self.addCleanup(self.env.stop)

    def configure(self, models):
        raw = b.encode(dict(schema=1, models=models))
        self.config.write_bytes(raw)
        return b.digest(raw)

    def sdk(self):
        node, runtime = fw.environment()
        wrapper = self.root / "offline-node"
        script = shlex.join([node, "--import", str(ROOT / "test_fireworks.mjs")])
        wrapper.write_text('#!/bin/sh\nexec ' + script + ' "$@"\n')
        wrapper.chmod(0o700)
        return str(wrapper), runtime

    def test_exact_mapping_limits_and_private_digest(self):
        self.assertEqual(fw.config(self.config, self.pin), self.models)
        costs = fw.estimates(self.models)
        self.assertEqual(costs["study_microusd"], 3 * 3244032)
        self.assertEqual(costs["attempts"], 108)
        for edit in (dict(request_model="accounts/test/models/latest"), dict(alias="latest"),
                     dict(valid_until=None), dict(response_model=None), dict(max_usd=None),
                     dict(request_model="https://example.invalid"),
                     dict(request_model="accounts/test/models/name?param"),
                     dict(response_model="accounts/test/models/foo/bar"),
                     dict(valid_until="2000-01-01T00:00:00Z"), dict(revision_sha256=None),
                     dict(output_tokens=4096), dict(context_tokens=65535), dict(key="extra")):
            pin = self.configure([dict(self.models[0], **edit)])
            with self.subTest(edit=edit), self.assertRaises((TypeError, ValueError)):
                fw.config(self.config, pin)
        for key in ("alias", "request_model", "revision_sha256"):
            pin = self.configure([self.models[0], dict(self.models[1], **{key: self.models[0][key]})])
            with self.assertRaises(ValueError):
                fw.config(self.config, pin)
        with self.assertRaisesRegex(ValueError, "approved SHA"):
            fw.config(self.config, self.pin)

    def test_full_study_cap_and_mapping_required_before_probes_or_planning(self):
        item = self.models[0]
        spec = self.frozen()
        runtime = dict(node="24.22.1", os="Linux", arch="x86_64")
        self.assertEqual(fw.window_seconds(spec), 32400)
        for cap in (.090112, 3.244031):
            short = dict(item, max_usd=cap)
            pin = self.configure([short])
            self.assertFalse(fw.estimates([short])["studies"][0]["cap_covers_study"])
            with self.assertRaisesRegex(ValueError, "36 Fireworks"):
                fw.make_plan(dict(round=spec), runtime, short)
            with patch.object(fw, "probe_all") as dispatch, self.assertRaisesRegex(ValueError, "36 Fireworks"):
                fw.main(["probe", "--config", str(self.config), "--config-sha256", pin,
                         "--max-usd", "1", "--out", str(self.root / "unstarted")])
            dispatch.assert_not_called()
            self.assertFalse((self.root / "unstarted").exists())
        now = datetime.now(timezone.utc)
        for seconds, probe, accepted in [(32398, False, False), (32460, False, True),
                                         (32460, True, False), (32600, True, True)]:
            edit = dict(item, valid_until=(now + timedelta(seconds=seconds)).strftime("%Y-%m-%dT%H:%M:%SZ"))
            pin = self.configure([edit])
            if accepted:
                self.assertEqual(fw.config(self.config, pin, probe=probe), [edit])
            else:
                with self.assertRaisesRegex(ValueError, "extend the reviewed mapping"):
                    fw.config(self.config, pin, probe=probe)

    def test_profile_must_be_frozen_and_identical(self):
        with self.assertRaises(ValueError):
            study.validate_round(dict(self.spec, fireworks=study.FIREWORKS, thinking="low"))
        with self.assertRaisesRegex(ValueError, "offline only"):
            study.plan_for({"round": self.spec}, "fireworks/model", {}, None)
        spec = self.frozen()
        study.validate_round(spec)
        for change in (dict(thinking="off"), dict(fireworks=dict(study.FIREWORKS, top_k=1)),
                       dict(budget=dict(spec["budget"], output_tokens=65536))):
            with self.assertRaises(ValueError):
                study.validate_round(dict(spec, **change))
        with self.assertRaisesRegex(ValueError, "Fireworks"):
            study.plan_for({"round": spec}, "openai/one", {}, None)

    def test_estimate_does_not_clear_unconfirmed_model(self):
        draft = dict(self.models[0], revision_sha256=None, response_model=None, valid_until=None,
                     max_usd=None, output_tokens=None, context_tokens=None)
        pin = self.configure([draft])
        view = fw.estimates(fw.config(self.config, estimate=True))
        self.assertEqual(view["attempts"], 36)
        self.assertIsNone(view["studies"][0]["cap_covers_study"])
        self.assertIn("revision_sha256", view["studies"][0]["missing"])
        self.assertEqual(view["probe_microusd"], 14336)
        with self.assertRaisesRegex(ValueError, "revision_sha256"):
            fw.config(self.config, pin)

    def frozen(self):
        return dict(self.spec, id="inert-fixture", thinking="low", fireworks=study.FIREWORKS,
                    grading={k: fw.digest(k) for k in self.spec["grading"]})

    def test_candidate_refusal_requires_built_artifact_and_independent_bound_verdict(self):
        pins = self.frozen()["grading"]
        row = dict(trial=2, case=self.spec["cases"][0], source_sha256="1" * 64, input_sha256="2" * 64,
                   attempt_sha256="3" * 64, usage={"status": "submitted"})
        ok = mock_review(row, pins)
        failure = ok["install_failure"]
        for key, value in (("cause", "infrastructure"), ("reason", "timeout"), ("reason", "missing"),
                           ("receipt_sha256", "0" * 64), ("attempt_sha256", "9" * 64),
                           ("artifact_sha256", "8" * 64), ("image_archive_sha256", "7" * 64),
                           ("evaluator_sha256", "6" * 64)):
            with self.subTest(key=key), self.assertRaises(ValueError):
                reports.attach(row.copy(), dict(ok, install_failure={**failure, key: value}), pins,
                               require_blind=True)
        for edit in (dict(install_failure=None), dict(installed=mock_review(dict(row, trial=1), pins)["installed"]),
                     dict(evidence=None), dict(evidence=None, build_failure_sha256="8" * 64),
                     dict(evidence=mock_review(dict(row, trial=3), pins)["evidence"]),
                     dict(scores=[]), dict(blind_review_sha256=None), dict(blind_review_sha256="0" * 64)):
            with self.assertRaises(ValueError):
                reports.attach(row.copy(), dict(ok, **edit), pins, require_blind=True)
        before_behavior = dict(ok, evidence=dict(ok["evidence"], observations=None))
        with self.assertRaisesRegex(ValueError, "emulator"):
            reports.attach(row.copy(), dict(before_behavior, install_failure=dict(failure, reason="parity_mismatch")),
                           pins, require_blind=True)
        for evidence, reason in ((before_behavior, "admission_refused"), (ok, "activation_refused"),
                                 (ok, "parity_mismatch")):
            checked = row.copy()
            reports.attach(checked, dict(evidence, install_failure=dict(failure, reason=reason)),
                           pins, require_blind=True)
            self.assertIs(checked["passed"], False)
            self.assertEqual(checked["stage"], "install_failed")
            self.assertEqual(reports.reasons(checked), [reason])
            self.assertNotIn("installed_activation_sha256", checked)

    def check_comparison(self, common, studies):
        args = SimpleNamespace(reviewed=self.root / "review.json", out=self.root / "ranked")
        index = dict(round_sha256=common["round_sha256"], studies={})
        for plan, rows, bundle in studies:
            attempts = {r["attempt_sha256"]: mock_review(r, common["round"]["grading"]) for r in rows}
            index["studies"][b.digest(b.encode(plan))] = dict(
                trials_sha256=b.digest(bundle["trials.jsonl"]), attempts=attempts,
                registered_at="2025-12-31T23:59:59+00:00")

        def compare():
            raw = b.encode(index)
            args.reviewed.write_bytes(raw)
            args.reviewed_sha256 = b.digest(raw)
            with contextlib.redirect_stdout(io.StringIO()):
                reports.compare(args, common, studies)

        refusal = next(a for a in attempts.values() if a.get("install_failure"))
        with patch.dict(refusal, install_failure=None), self.assertRaisesRegex(ValueError, "missing installed"):
            compare()
        with patch.dict(refusal, scores=[]), self.assertRaisesRegex(ValueError, "blinded ratings"):
            compare()
        self.assertTrue(all(row["passed"] is None for _, rows, _ in studies for row in rows))
        self.assertFalse(args.out.exists())
        compare()
        result = b.load(args.out / "comparison.json")
        self.assertEqual(result["visibility"], "internal")
        self.assertEqual(len(result["head_to_head"]), 3)
        for item in result["systems"].values():
            metrics = item["metrics"]
            self.assertEqual(metrics["outcomes"], dict(reviewed_t2=12, install_failed=12, reported=12))
            self.assertEqual(metrics["quality"], dict(submitted=36, rated=36))
            self.assertEqual(metrics["failure_reasons"]["activation_refused"], 12)
            self.assertEqual(metrics["pass_rate"], 1 / 3)
            self.assertEqual(metrics["pending"], 0)
            self.assertEqual(sum(metrics["scheduled_groups"].values()), 297)
            folder = args.out / item["plan_sha256"]
            self.assertEqual(reports.read_report(folder)["state"], "ranked")
            self.assertIn("activation_refused", (folder / "report.html").read_text())
        self.assertIn("Blinded engineering reviews", (args.out / "comparison.html").read_text())
        # A complete re-export with matching checksums still needs a valid verdict.
        header = b.load(folder / "summary.json")
        rows = [json.loads(line) for line in (folder / "trials.jsonl").read_bytes().splitlines()]
        refused = next(r for r in rows if r["stage"] == "install_failed")
        for label, edit in (
                ("pending", dict(stage="awaiting_t2")),
                ("outage", dict(usage=dict(refused["usage"], status="infra"))),
                ("unrated", dict(blind_review_sha256=None)),
                ("wrong-image", dict(install_failure=dict(refused["install_failure"], image_archive_sha256="a"*64)))):
            with self.subTest(label=label), patch.dict(refused, edit):
                folder = self.root / label
                b.materialize(reports.files(header["plan"], rows, header["reviewed_sha256"]), folder)
                with self.assertRaises(ValueError):
                    reports.read_report(folder)

    def test_missing_meter_identity_change_and_dropped_call_stop_once(self):
        node, runtime = self.sdk()
        for name in ("changed", "missing", "dropped"):
            directory = self.root / name
            directory.mkdir(mode=0o700)
            r = fw.probe(model(name), node, runtime, directory, threading.Event())
            self.assertFalse(r["ok"])
            self.assertIsNone(r["usd"])
            self.assertEqual(r["usage"]["status"], "infra")
            self.assertEqual(r["usage"]["model_calls"], 1)
            self.assertEqual(r["usage"]["completed_calls"], 0)
            self.assertEqual(len((directory / "calls.jsonl").read_text().splitlines()), 1)

    @unittest.skipUnless(os.environ.get("EVAL_013_SDK"), "needs the pinned Sphinx 0.13 SDK")
    def test_rehearsal_stop_keeps_partial_cast_and_stops_dispatch(self):
        common, cases = study.pin_round(self.spec, Path(os.environ["EVAL_013_SDK"]))
        node, runtime = self.sdk()
        plan = study.plan_for(common, "offline/fixture-b", runtime, None)
        out = self.root / "cancelled"

        def cancel(*args, cancelled, activity):
            activity("call")
            cancelled.set()

        with patch.object(fw.pi, "execute", side_effect=cancel) as run, self.assertRaisesRegex(ValueError, "interrupted"):
            fw.collect_all(out, common, [plan], cases, node)
        self.assertEqual(run.call_count, 1)
        casts = list(out.glob("study-0.casts/*.cast"))
        self.assertEqual(len(casts), 1)
        self.assertIn(b"Interrupted", casts[0].read_bytes())
        history = out / "study-0.casts/study"
        self.assertEqual(b.load(history / "plan.json"), plan)
        self.assertFalse(list(history.rglob("attempt.json")))
        self.assertFalse((history / "report").exists())
        self.assertFalse((out / "study-0/report").exists())

    def test_stop_with_request_in_flight(self):
        node, runtime = self.sdk()
        stop = threading.Event()
        journal = self.root / "calls.jsonl"

        def interrupt_on_send():
            deadline = time.monotonic() + 12
            while time.monotonic() < deadline and not (journal.exists() and journal.stat().st_size):
                time.sleep(.025)
            stop.set()

        watcher = threading.Thread(target=interrupt_on_send)
        watcher.start()
        try:
            r = fw.probe(model("interrupted"), node, runtime, self.root, stop)
        finally:
            watcher.join()
        self.assertEqual((r["usage"]["model_calls"], r["usage"]["completed_calls"]), (1, 0))
        self.assertIsNone(r["usd"])
        self.assertEqual(r["usage"]["status"], "infra")
        self.assertEqual(json.loads(journal.read_text())["event"], {"type": "call"})
        self.assertIn(b"Interrupted", (self.root / "probe.cast").read_bytes())
        self.assertIsNone(r["cast_sha256"])

    @unittest.skipUnless(os.environ.get("EVAL_013_SDK"), "needs the pinned Sphinx 0.13 SDK")
    def test_parallel_probe_register_run_reproduce_and_refuse_restart(self):
        sdk = Path(os.environ["EVAL_013_SDK"])
        spec = self.frozen()
        frozen = self.root / "inert.json"
        frozen.write_bytes(b.encode(spec))
        common, cases = study.pin_round(spec, sdk)
        args = ["--config", str(self.config)]
        pin = ["--config-sha256", self.pin]
        inputs = ["--round", str(frozen), "--sdk", str(sdk)]
        probes, plans, out = (self.root / p for p in ("probes", "plans", "results"))
        with patch.object(fw, "environment", return_value=self.sdk()), contextlib.redirect_stdout(io.StringIO()):
            with self.assertRaisesRegex(ValueError, "probe budget"):
                fw.main(["probe", *args, *pin, "--max-usd", "0.0001", "--out", str(probes)])
            fw.main(["probe", *args, *pin, "--max-usd", "1", "--out", str(probes)])
            self.assertEqual(len(b.load(probes / "probe.json")["results"]), 3)
            stage = ["plan", *args, *pin, *inputs, "--probes", str(probes / "probe.json"), "--out", str(plans)]
            journal = probes / "lane-two" / "calls.jsonl"
            original = journal.read_bytes()
            journal.write_bytes(original[:-1])
            with self.assertRaisesRegex(ValueError, "changed probe journal"):
                fw.main(stage)
            self.assertFalse(plans.exists())
            journal.write_bytes(original)
            fw.main(stage)
            launch = ["run", *args, *inputs, "--plans", str(plans), "--registered-sha256"]
            approved = b.digest((plans / "index.json").read_bytes())
            with patch.dict(sys.modules, {"asciinema": None}), self.assertRaisesRegex(ValueError, "dependency"):
                fw.main([*launch, approved, "--out", str(out)])
            self.assertFalse((plans / "index.json.started").exists())
            with self.assertRaisesRegex(ValueError, "independent registration"):
                fw.main([*launch, "0" * 64, "--out", str(out)])
            index = plans / "index.json"
            original = index.read_bytes()
            items = [dict(m, max_usd=10) for m in self.models]
            edited = dict(b.load(index), config_sha256=self.configure(items))
            index.write_bytes(b.encode(edited))
            with self.assertRaisesRegex(ValueError, "reviewed configuration"):
                fw.main([*launch, b.digest(index.read_bytes()), "--out", str(out)])
            index.write_bytes(original)
            self.configure(self.models)
            with patch.object(fw, "check_window", side_effect=[None, ValueError("insufficient window")]), \
                    self.assertRaisesRegex(ValueError, "insufficient window"):
                fw.main([*launch, approved, "--out", str(out)])
            self.assertFalse((plans / "index.json.started").exists())
            self.assertFalse(out.exists())
            fw.main([*launch, approved, "--out", str(out)])
            with self.assertRaisesRegex(ValueError, "already started"):
                fw.main([*launch, approved, "--out", str(self.root / "another")])

        keys, starts, studies = set(), [], []
        for i, s in enumerate(fw.status(out)):
            self.assertTrue(s["report"])
            self.assertEqual(len(s["slots"]), 36)
            self.assertTrue(all(a["dispatches"] == a["responses"] == 6
                                and a["status"] == "submitted" for a in s["slots"]))
            folder = out / f"study-{i}"
            plan, rows, bundle = study.reproduce(folder, common, cases)
            self.assertEqual(study.reproduce(out / f"study-{i}.casts", common, cases, history=True),
                             (plan, rows, bundle))
            studies.append((plan, rows, bundle))
            first = rows[0]
            starts.append(first)
            self.assertTrue(all(row["first_request_sha256"] for row in rows))
            self.assertEqual(first["usage"]["status"], "submitted")
            self.assertEqual(first["usage"]["input_tokens"], 600)
            self.assertEqual(first["usage"]["cached_input_tokens"], 60)
            self.assertEqual(first["usage"]["output_tokens"], 300)
            self.assertEqual(first["usage"]["reasoning_tokens"], 120)
            self.assertEqual(first["usd"], .000588)
            self.assertEqual(json.loads(bundle["summary.json"])["metrics"]["pending"], 36)
            entry = b.load(folder / "attempts" / first["case"] / str(first["trial"]) / "attempt.json")
            keys.add(entry["transport"][0]["cache_sha256"])
            entry["transport"][1]["response_sha256"] = "7" * 64
            with self.assertRaisesRegex(ValueError, "response"):
                study.measures(plan, entry)
        self.assertEqual(len(keys), 3)
        self.assertEqual(len(list(out.glob("study-*.casts/*.cast"))), 108)
        self.assertFalse(list(out.glob("study-*/report/*.cast")))
        self.assertEqual(len({b.digest(p.read_bytes()) for p in out.glob("study-*.casts/*.cast")}), 108)
        self.check_comparison(common, studies)
        reports.check_first_requests(starts)
        with self.assertRaisesRegex(ValueError, "different first"):
            reports.check_first_requests([dict(starts[0], first_request_sha256="7" * 64), *starts[1:]])
        for path in out.rglob("*"):
            if path.is_file():
                self.assertNotIn(b"inert-local-only", path.read_bytes())
                self.assertNotIn(b"accounts/test/", path.read_bytes())
                self.assertEqual(path.stat().st_mode & 0o077, 0)
        folder = out / "study-0" / "attempts"
        first_case, trial = study.roster(spec)[0]
        (folder / first_case / str(trial) / "attempt.json").write_bytes(b"{")
        interrupted = fw.status(out)[0]["slots"][0]
        self.assertEqual(interrupted["status"], "pending")
        self.assertIsNone(interrupted["usd"])
        self.assertEqual(interrupted["dispatches"], 6)


if __name__ == "__main__":
    unittest.main()
