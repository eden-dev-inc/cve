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
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
import bench as b
import fireworks as fw
import pi_reports as reports
import pi_study as study
import preflight


def model(name):
    return dict(alias="lane-" + name, request_model="accounts/test/routers/" + name,
                response_model="accounts/test/models/" + name,
                revision_sha256=fw.digest("inert-" + name), valid_until="2099-01-01T00:00:00Z",
                context_tokens=131072, output_tokens=65536, max_usd=0.090112, exposure="unknown",
                pricing=dict(source="fixture", effective_date="2026-01-02", rates=[.25, .05, .25, .25, 1.5]))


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
        self.assertIn("revision_sha256", view["studies"][0]["missing"])
        self.assertEqual(view["probe_microusd"], 14336)
        with self.assertRaisesRegex(ValueError, "revision_sha256"):
            fw.config(self.config, pin)

    def frozen(self):
        return dict(self.spec, id="inert-fixture", thinking="low", fireworks=study.FIREWORKS,
                    grading={k: fw.digest(k) for k in self.spec["grading"]})

    def test_missing_meter_identity_change_and_dropped_call_stop_once(self):
        node, runtime = self.sdk()
        for name in ("changed", "missing", "dropped"):
            directory = self.root / name
            directory.mkdir()
            r = fw.probe(model(name), node, runtime, directory, threading.Event())
            self.assertFalse(r["ok"])
            self.assertIsNone(r["usd"])
            self.assertEqual(r["usage"]["status"], "infra")
            self.assertEqual(r["usage"]["model_calls"], 1)
            self.assertEqual(r["usage"]["completed_calls"], 0)
            self.assertEqual(len((directory / "calls.jsonl").read_text().splitlines()), 1)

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
            self.assertFalse((plans / "index.json.started").exists())
            fw.main([*launch, approved, "--out", str(out)])
            with self.assertRaisesRegex(ValueError, "already started"):
                fw.main([*launch, approved, "--out", str(self.root / "another")])

        keys, starts = set(), []
        for i, s in enumerate(fw.status(out)):
            self.assertTrue(s["report"])
            self.assertEqual(len(s["slots"]), 36)
            self.assertEqual(s["slots"][0]["dispatches"], 4)
            self.assertTrue(all(a["status"] == "spend_limit" for a in s["slots"][1:]))
            folder = out / f"study-{i}"
            plan, rows, bundle = study.reproduce(folder, common, cases)
            first = rows[0]
            starts.append(first)
            self.assertTrue(all(row["first_request_sha256"] is None for row in rows[1:]))
            self.assertEqual(first["usage"]["status"], "submitted")
            self.assertEqual(first["usage"]["input_tokens"], 400)
            self.assertEqual(first["usage"]["cached_input_tokens"], 40)
            self.assertEqual(first["usage"]["output_tokens"], 200)
            self.assertEqual(first["usage"]["reasoning_tokens"], 80)
            self.assertEqual(first["usd"], .000392)
            self.assertEqual(json.loads(bundle["summary.json"])["metrics"]["pending"], 36)
            entry = b.load(folder / "attempts" / first["case"] / str(first["trial"]) / "attempt.json")
            keys.add(entry["transport"][0]["cache_sha256"])
            entry["transport"][1]["response_sha256"] = "7" * 64
            with self.assertRaisesRegex(ValueError, "response"):
                study.measures(plan, entry)
        self.assertEqual(len(keys), 3)
        reports.check_first_requests(starts)
        starts[0]["first_request_sha256"] = "7" * 64
        with self.assertRaisesRegex(ValueError, "different first"):
            reports.check_first_requests(starts)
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
        self.assertEqual(interrupted["dispatches"], 4)


if __name__ == "__main__":
    unittest.main()
