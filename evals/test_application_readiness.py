"""Exercise the readiness gate with fictional observations only."""
import json
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import application_readiness as gate


class BatchTest(unittest.TestCase):
    def save(self, path, obj):
        data = json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()
        (self.root / path).write_bytes(data)
        return gate.digest(data)

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        rows = [dict(position=i, id=f"CVE-2000-{i:04}", application=f"example-{i}")
                for i in range(1, 101)]
        panel = dict(profile="application-selection-v1", evidence_digests_checked=True, primary=rows)
        self.plan = dict(profile=gate.PROFILE, start=91, panel_sha256=self.save("panel.json", panel),
                         cases={})
        self.receipts = {}
        for row in rows[90:]:
            cve, pos = row["id"], row["position"]
            spec = dict(id=cve, application=row["application"],
                        workflows={"read": {"expected": {"count": 2}}})
            expected = gate.digest(b'{"count":2}')
            case = dict(id=cve, application=row["application"], runtime_sha256="d"*64,
                        sphinx_archive_sha256="e"*64, workflows={"read": expected},
                        specification_sha256=self.save(f"{pos:03}.spec.json", spec))
            pin = self.save(f"{pos:03}.json", case)
            self.plan["cases"][cve] = pin
            self.receipts[cve] = dict(
                case_sha256=pin, operator="one", reviewer="two", observations_sha256="c"*64,
                runtime_sha256=case["runtime_sha256"], sphinx_archive_sha256=case["sphinx_archive_sha256"],
                workflow_results={"read": dict(initial="a"*64, baseline=expected, protected=expected,
                                               reset="a"*64)},
                regression=dict(record_sha256="f"*64, confirmed=True, protected=True),
                **{k: "a"*64 for k in gate.BUILD}, **{k: True for k in gate.ATTESTATIONS})
        self.first = self.receipts[rows[90]["id"]]
        self.pin = self.save("plan.json", self.plan)

    def run_review(self):
        receipt = dict(plan_sha256=self.pin, receipts=self.receipts)
        return gate.audit(self.root, self.pin, self.save("review.json", receipt))

    def test_pending_and_partial_proof(self):
        self.assertEqual(gate.audit(self.root, self.pin)["eligible"], 0)
        self.assertEqual(self.run_review()["eligible"], 10)
        self.first["regression"] = None
        self.receipts.pop("CVE-2000-0100")
        report = self.run_review()
        self.assertEqual(report["eligible"], 8)
        self.assertEqual(report["cases"][0]["blockers"], ["missing independent regression"])

    def test_proof_cannot_override_unsafe_environment_or_wrong_identity(self):
        for key in gate.ATTESTATIONS | {"runtime_sha256", "sphinx_archive_sha256"}:
            with self.subTest(key=key):
                before = self.first[key]
                self.first[key] = False if type(before) is bool else "2"*64
                self.assertIn(key, self.run_review()["cases"][0]["blockers"])
                self.first[key] = before

    def test_detect_state_and_outcome_drift(self):
        observed = self.first["workflow_results"]["read"]
        for key in observed:
            with self.subTest(key=key):
                before = observed[key]
                observed[key] = "0"*64
                self.assertEqual(self.run_review()["eligible"], 9)
                observed[key] = before
        self.first["regression"]["protected"] = False
        self.assertEqual(self.run_review()["eligible"], 9)

    def test_fail_closed_on_malformed_review(self):
        for key, value in (("reviewer", "one"), ("case_sha256", "a"*64), ("installed", 1),
                           ("workflow_results", {}), ("dependencies_sha256", "")):
            with self.subTest(key=key):
                before = self.first[key]
                self.first[key] = value
                with self.assertRaises(ValueError):
                    self.run_review()
                self.first[key] = before

    def test_wrong_position_or_file(self):
        self.plan["start"] = 90
        with self.assertRaisesRegex(ValueError, "batch start"):
            gate.audit(self.root, self.save("plan.json", self.plan))
        self.plan["start"] = 91
        self.save("plan.json", self.plan)
        self.save("091.spec.json", {})
        with self.assertRaisesRegex(ValueError, "digest"):
            self.run_review()

    def test_stale_review_and_unpinned_changes(self):
        pin = self.save("review.json", dict(plan_sha256="0"*64, receipts={}))
        with self.assertRaisesRegex(ValueError, "stale"):
            gate.audit(self.root, self.pin, pin)
        with self.assertRaisesRegex(ValueError, "digest"):
            gate.audit(self.root, self.pin, "1"*64)


if __name__ == "__main__":
    unittest.main()
