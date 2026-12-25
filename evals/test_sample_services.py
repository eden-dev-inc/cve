"""Harmless public controls only. Private service histories stay outside the checkout."""
import copy
import csv
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import sample_services as services
from sample_apps import Notebook

b = services.b
CASE = "CVE-2000-0000"
PACKAGE = "djangorestframework"


class SampleServices(unittest.TestCase):
    def setUp(self):
        self.inventory = {CASE: dict(issuer_state="PUBLISHED", scope="control")}
        version = services.release(PACKAGE)
        self.app = dict(cve=CASE, application="notes-json", component=PACKAGE, release=version,
                        configuration="notebook-v1", operations=["replace"], contract_sha256="1" * 64)
        self.plan = dict(applications=[self.app], non_http=[], unsupported=[])
        state = {"N1": dict(title="example", body="kept", labels=[], archived=False, folder="Inbox")}
        data = json.dumps(dict(value="test", editions="2"))
        req = dict(method="POST", path="/notes/replace", chunks=[1, len(data) - 1], body_utf8=data,
                   headers={"Host": "example.test", "Accept": "application/json",
                            "Content-Type": "application/json", "Content-Length": str(len(data))})
        self.outcome = dict(status=409, media_type="application/json", json={"error": "edition changed"},
                            final_state=copy.deepcopy(state), calls=1, before_final_fragment_calls=0)
        self.sample = dict(cve=CASE, framework=PACKAGE, operation="replace", id="fixture",
                           request=req, request_sha256=b.digest(b.encode(req)[:-1]), initial=state,
                           versions=[version], acceptable_outcomes=[self.outcome])

    def prepare(self):
        return services.prepare(self.plan, self.inventory, [self.sample])

    def actual(self):
        return dict(component=PACKAGE, release=self.app["release"], operation="replace", id="fixture",
                    input_sha256=services.fingerprint(self.prepare()[-1][0]),
                    outcome=copy.deepcopy(self.outcome))

    def report(self, actual):
        return services.reconcile(self.inventory, [self.sample], self.prepare(), [actual], "a" * 64)

    def test_rerun_resets_state_and_conflict_writes_nothing(self):
        first = Notebook(self.sample["initial"])
        first.apply("replace", {"editions": "1", "value": "updated"})
        self.assertEqual(first.state["N1"]["body"], "updated")
        fresh = Notebook(self.sample["initial"])
        fresh.checkpoint(self.sample["initial"])
        status, body = fresh.apply("replace", json.loads(self.sample["request"]["body_utf8"]))
        self.assertEqual((status, body, fresh.state, fresh.calls), (409, self.outcome["json"],
                         self.outcome["final_state"], 1))
        with self.assertRaises(ValueError):
            fresh.checkpoint(self.sample["initial"])

    def test_application_release_and_observation_bindings(self):
        for key, value in (("release", "unrelated"), ("component", "aiohttp"),
                           ("application", "notes-form"), ("configuration", "other"),
                           ("cve", "CVE-2000-0001")):
            with self.subTest(key=key), self.assertRaises(ValueError):
                services.prepare(dict(self.plan, applications=[dict(self.app, **{key: value})]),
                                 self.inventory, [self.sample])
        for key in ("id", "operation", "release", "input_sha256", "component"):
            with self.subTest(key=key), self.assertRaises(ValueError):
                self.report(dict(self.actual(), **{key: "wrong"}))

    def test_private_answers_and_duplicates(self):
        inputs = self.prepare()[-1]
        self.assertEqual(set(inputs[0]), {"id", "application", "request", "initial"})
        for sample in (self.sample, dict(self.sample, id="second")):
            with self.assertRaises(ValueError):
                services.prepare(self.plan, self.inventory, [self.sample, sample])
        with self.assertRaises(ValueError):
            services.prepare(self.plan, self.inventory, [dict(self.sample, request_sha256="0" * 64)])
        self.sample["request"]["chunks"] = [1]
        with self.assertRaisesRegex(ValueError, "fragment"):
            self.prepare()

    def test_unmeasured_entries_do_not_get_credit(self):
        for n in range(1, 6):
            self.inventory[f"CVE-2000-000{n}"] = dict(issuer_state="PUBLISHED", scope="control")
        self.inventory["CVE-2000-0005"]["issuer_state"] = "REJECTED"
        self.plan.update(non_http=["CVE-2000-0001"], unsupported=["CVE-2000-0002"])
        self.app["operations"].append("move")
        files = self.report(self.actual())
        report = json.loads(files["report.json"])
        self.assertEqual(report["inventory"], dict(unknown=2, excluded=1, unsupported=1,
                                                   non_http=1, simulated=1))
        self.assertIsNone(report["score"])
        self.assertIsNone(report["remediation"])
        self.assertEqual((report["mappings"], report["exercised"]), (2, 1))
        endpoints = list(csv.DictReader(io.StringIO(files["operations.csv"].decode())))
        self.assertEqual(endpoints[0]["observed"], "0")

    def test_exact_outcomes_and_types(self):
        self.assertEqual(json.loads(self.report(self.actual())["report.json"])["matching"], 1)
        for key, value in (("final_state", {}), ("status", 200), ("before_final_fragment_calls", 1),
                           ("calls", True), ("calls", 2), ("json", {"error": "other"})):
            actual = self.actual()
            actual["outcome"][key] = value
            with self.subTest(key=key):
                self.assertEqual(json.loads(self.report(actual)["report.json"])["matching"], 0)

    def test_reference_source(self):
        ref = dict(self.sample, fixture=self.app["configuration"], version=self.app["release"],
                   reference=dict(status=409, headers={"content-type": "application/json"},
                                  body_json=self.outcome["json"], after=self.sample["initial"],
                                  dispatch_count=1, premature_dispatch=False))
        data = b.encode(ref)
        pin = self.app["contract_sha256"] = b.digest(data)
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / (pin + ".jsonl")
            source.write_bytes(data)
            services.check_references(Path(tmp), self.prepare()[1], [self.sample])
            changed = dict(self.sample, acceptable_outcomes=[dict(self.outcome, final_state={})])
            with self.assertRaisesRegex(ValueError, "unsupported outcome"):
                services.check_references(Path(tmp), self.prepare()[1], [changed])
            with self.assertRaisesRegex(ValueError, "different control"):
                services.check_references(Path(tmp), self.prepare()[1], [dict(self.sample, initial={})])
            source.write_bytes(data + b" ")
            with self.assertRaisesRegex(ValueError, "changed reference"):
                services.check_references(Path(tmp), self.prepare()[1], [self.sample])


if __name__ == "__main__":
    unittest.main()
