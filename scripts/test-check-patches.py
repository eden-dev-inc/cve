#!/usr/bin/env python3
"""Regressions for the public catalogue check. No SDK, compiler or service required."""

import csv
import json
from pathlib import Path
import re
import runpy
import subprocess
import sys
from hashlib import sha256
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

COMMAND = Path(__file__).resolve().with_name("check-patches.py")
CHECK = runpy.run_path(str(COMMAND))
SDK = CHECK["SDK"]
ROOT = CHECK["ROOT"]


def report(*args, expected=0):
    result = subprocess.run([sys.executable, "-B", COMMAND, "--json", *args],
                            cwd=ROOT, capture_output=True, text=True)
    if result.returncode != expected:
        raise AssertionError((result.returncode, result.stderr, result.stdout[:500]))
    return json.loads(result.stdout)


class ReadinessTests(unittest.TestCase):
    def test_sdk_decision_proof_is_bound_to_the_revision(self):
        name = "CVE-2026-142748"
        lean = CHECK["LEAN"]
        self.assertNotIn(name, lean["AUTHORED_SOURCES"])
        check = lean["sdk_decision_body"]
        relative = Path("cve") / name / "http-request-filter/epatch"
        with TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            project = root / relative
            project.mkdir(parents=True)
            for filename in ("guard.rs", "candidate.json", "GuardDecision.lean"):
                (project / filename).write_bytes((ROOT / relative / filename).read_bytes())
            manifest = project / "candidate.json"
            original = json.loads(manifest.read_bytes())
            with patch.dict(check.__globals__, ROOT=root):
                self.assertIn("theorem refusalExact", check(name))
                lean["check_sdk_decisions"]()
                other = root / "cve/UNREVIEWED/http-request-filter/epatch/GuardDecision.lean"
                other.parent.mkdir(parents=True)
                other.write_bytes((project / other.name).read_bytes())
                with self.assertRaisesRegex(ValueError, "unregistered SDK"):
                    lean["check_sdk_decisions"]()
                other.unlink()
                manifest.write_text(json.dumps(original | {"candidate_version": "1.0.1"}))
                with self.assertRaisesRegex(ValueError, "stale SDK"):
                    check(name)
                # Reindexing changed Rust does not update the proof's source identity.
                guard = project / "guard.rs"
                changed = guard.read_bytes() + b"\n"
                guard.write_bytes(changed)
                manifest.write_text(json.dumps(original | {"source_sha256": sha256(changed).hexdigest()}))
                with self.assertRaisesRegex(ValueError, "stale SDK"):
                    check(name)
                guard.write_bytes((ROOT / relative / "guard.rs").read_bytes())
                manifest.write_text(json.dumps(original))
                model = project / "GuardDecision.lean"
                model.write_bytes(model.read_bytes() + b"\n")
                with self.assertRaisesRegex(ValueError, "differs from reviewed model"):
                    check(name)
                model.unlink()
                with self.assertRaisesRegex(ValueError, "expected regular"):
                    check(name)
                model.symlink_to(ROOT / relative / model.name)
                with self.assertRaisesRegex(ValueError, "expected regular"):
                    check(name)

    def test_report_covers_the_sdk_without_moving_ledger_rows(self):
        ledger = ROOT / "docs/epatch-migration.csv"
        original = ledger.read_bytes()
        with ledger.open() as handle:
            history = {r["advisory"]: r for r in csv.DictReader(handle)}
        with SDK["INDEX"].open() as handle:
            sdk = {r["advisory"]: r for r in csv.DictReader(handle)}
        result = report("--base", "HEAD")
        self.assertEqual(result["schema"], "eden.catalogue.readiness.v1")
        self.assertTrue(result["ok"])
        rows = result["advisories"]
        self.assertEqual(rows.keys(), sdk.keys())
        self.assertTrue(any(k.startswith("GHSA-") for k in rows))
        self.assertEqual(sum(result["counts"].values()), len(rows))
        self.assertEqual(sum(result["preview_counts"].values()), len(rows))
        self.assertEqual(rows["CVE-2026-102265"]["local"]["preview"], "listener")
        self.assertRegex(rows["CVE-2026-102265"]["local"]["preview_artifact_sha256"], r"^[a-f0-9]{64}$")
        withdrawn = rows["CVE-2026-116606"]
        self.assertEqual(withdrawn["local"]["status"], "withdrawn")
        self.assertIsNone(withdrawn["local"]["path"])
        self.assertEqual(withdrawn["local"]["preview"], "compile_only")
        self.assertIn("Do not deploy", withdrawn["next_action"])
        self.assertIn(withdrawn["local"]["next_step"], withdrawn["next_action"])
        for name, row in rows.items():
            with self.subTest(name=name):
                self.assertEqual(row["source_sha256"], sdk[name]["source_sha256"])
                self.assertTrue(row["next_action"])
                self.assertEqual(row["target"], "x86_64-unknown-linux-gnu")
                if sdk[name]["profile"] == SDK["HTTP3"]:
                    self.assertIn("HTTP/3 producer", row["next_action"])
                if name in SDK["GUARD_HOLDS"]:
                    self.assertIn("Do not deploy", row["next_action"])
                    self.assertIn(row["guard_hold"], row["next_action"])
                else:
                    self.assertIsNone(row["guard_hold"])
                if sdk[name]["candidate_version"] == "1.0.2":
                    self.assertEqual(row["guard_source"], "epatch/guard.rs")
                if name not in history:
                    self.assertEqual(row["intake"], "needs_intake")
                    self.assertIsNone(row["note"])
                elif history[name]["qualification_status"] == "blocked":
                    self.assertEqual(row["intake"], "held")
                    self.assertEqual(row["note"], history[name]["qualification_note"])
                elif history[name]["qualification_status"] == "pending":
                    self.assertEqual(row["intake"], "awaiting_qualification")
        self.assertEqual(ledger.read_bytes(), original)

    def test_native_inputs_are_not_structural_requirements(self):
        check = CHECK["BUNDLES"]["check_deployment"]
        self.assertEqual(list(check({"status": "native_inputs_only"})), [])
        self.assertTrue(list(check({"status": "native_inputs_only", "tier2": {}})))
        self.assertTrue(list(check({})))
        for kind in ("module", "unknown", "deny", "header_absent", "json_members_absent", "media_type"):
            example = {"tier1": {"profile": "http-structure-v1",
                                 "policy": {"rules": [{"require": {"kind": kind}}]}}}
            self.assertEqual(bool(list(check(example))), kind in ("module", "unknown"))
            self.assertTrue(list(check(dict(example, status="native_inputs_only"))))

    def test_single_later_advisory_is_visible_without_a_base(self):
        name = "CVE-2026-102265"
        result = report("--advisory", name)
        self.assertIsNone(result["base"])
        self.assertEqual(list(result["advisories"]), [name])
        row = result["advisories"][name]
        self.assertIsNone(row["new_since_base"])
        self.assertEqual(row["source"], "checked")
        self.assertEqual(row["sdk"], "1.0.0")
        self.assertEqual(row["profile"], SDK["PROOF"])

    def test_invalid_identity_has_no_success_rows(self):
        result = report("--advisory", "../bad", expected=1)
        self.assertFalse(result["ok"])
        self.assertNotIn("advisories", result)
        self.assertIn("unknown advisory", result["error"])

    def test_unavailable_base_is_an_error(self):
        result = report("--base=--help", expected=1)
        self.assertEqual(result["stage"], "base")
        self.assertFalse(result["ok"])

    def test_new_entry_is_classified_before_commit(self):
        older, newer = "CVE-2014-8361", "CVE-2026-102265"
        snapshot = f"cve/{older}/README.md\ncve/{newer}/http-request-filter/README.md"
        with patch.dict(CHECK["additions"].__globals__,
                        git=lambda *args: snapshot if "ls-tree" in args else "commit"):
            _, new = CHECK["additions"]("main", [older, newer])
        self.assertEqual(new, {newer})
        check = CHECK["BUNDLES"]["check_bundles"]
        _, existing_errors = check(set(), selected=[older])
        self.assertFalse(existing_errors)
        _, errors = check({older}, selected=[older])
        self.assertTrue(any("missing T3" in message for message in errors))

    def test_duplicate_keys_and_stale_or_missing_sdk_rows_fail_closed(self):
        with self.assertRaisesRegex(ValueError, "duplicate"):
            json.loads('{"id":1,"id":2}', object_pairs_hook=SDK["unique_fields"])
        records = SDK["catalogue"]()
        checked = SDK["index_bytes"](records)
        for bad in (checked + checked.splitlines(keepends=True)[1],
                    checked.split(b"\n", 1)[0] + b"\n", checked.replace(b"1.0.1", b"2.0.1", 1)):
            with patch.dict(SDK["verify_index"].__globals__, read_file=lambda _: bad):
                with self.assertRaisesRegex(ValueError, "stale SDK"):
                    SDK["verify_index"](records)

    def test_contributor_template_uses_an_unpinned_authored_manifest(self):
        template = ROOT / "docs/case-studies/TEMPLATE.md"
        text = template.read_text()
        link = re.search(r"\[native-http-proof-v1 manifest\]\(([^)]+)\)", text)
        self.assertIsNotNone(link)
        adapter = (template.parent / link[1]).resolve().parent
        row, _ = SDK["candidate"](adapter, None, "unlisted")
        self.assertEqual(row["profile"], SDK["PROOF"])
        starter = text.split("```markdown\n", 1)[1].split("\n```", 1)[0]
        self.assertEqual(starter.split("\n\n")[2], "[Patch inputs and recorded results](http-request-filter/README.md)")

    def test_version_follows_new_sources_without_rebinding_historical_rows(self):
        version = SDK["candidate_version"]
        self.assertEqual(version("1.0.0", historical=True), "1.0.1")
        self.assertEqual(version("2.8.19", historical=False), "2.8.20")
        with self.assertRaises(ValueError):
            version("2.8.19", historical=True)
        for bad in (True, "1.00.0", "1.0", "1.0.0-preview.1"):
            with self.assertRaises(ValueError):
                version(bad, historical=False)


if __name__ == "__main__":
    unittest.main()
