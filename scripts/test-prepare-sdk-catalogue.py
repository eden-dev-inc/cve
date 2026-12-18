#!/usr/bin/env python3
"""Offline regressions for unsigned catalogue preparation."""

import csv
import json
import re
import runpy
import shutil
import subprocess
import sys
import tempfile
import tomllib
import unittest
from pathlib import Path
from unittest.mock import patch

from catalogue_evidence import _evaluation

SCRIPT = Path(__file__).with_name("prepare-sdk-catalogue.py")
PREPARE = runpy.run_path(str(SCRIPT))
ROOT = PREPARE["ROOT"]


class CatalogueTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.records = PREPARE["catalogue"]()

    def test_all_layouts_match_their_source_and_profile(self):
        self.assertEqual(PREPARE["layouts"](ROOT, self.records, PREPARE["candidate_bytes"],
                                            PREPARE["HTTP3"]), 0)
        for name, (row, source) in self.records.items():
            with self.subTest(advisory=name):
                adapter = ROOT / "cve" / name / "http-request-filter"
                plan = json.loads((adapter / "epatch/candidate.json").read_bytes())
                self.assertIs(plan["signed"], False)
                self.assertEqual(plan["sdk_archive_sha256"], PREPARE["SDK_ARCHIVE"])
                self.assertEqual(plan["sdk_manifest_sha256"], PREPARE["SDK_MANIFEST"])
                fields = (adapter / "epatch/epatch.toml.in").read_text()
                manifest = tomllib.loads(fields)
                self.assertIs(type(manifest["schema_version"]), int)
                self.assertEqual(manifest["schema_version"], 1)
                self.assertEqual(manifest["advisory"], name)
                self.assertEqual(manifest["version"], row["candidate_version"])
                self.assertEqual(manifest["name"], row["module"])
                self.assertFalse(set(manifest) & {"artifact_bytes", "artifact_sha256", "readme_sha256",
                                                "publisher", "namespace", "researchers", "evidence_tier"})
                self.assertEqual(manifest["signatures"], [])
                self.assertIn(manifest["summary"], (adapter.parent / "README.md").read_text())
                remediation = manifest["remediation"]
                self.assertEqual(remediation["profile"], row["profile"])
                self.assertEqual(remediation["policy"], {"required_capabilities": row["required_capabilities"]})
                compat = manifest["compatibility"]
                native = compat["native_manifest"]
                self.assertEqual(native["source_sha256"], PREPARE["digest"](source))
                self.assertEqual(native["abi_symbol"], compat["entrypoint"])
                self.assertEqual(native["abi_version"], row["abi_version"])
                self.assertEqual(compat["capabilities"], row["required_capabilities"])
                self.assertEqual("edit" in manifest["permissions"], bool(row["required_capabilities"] & 4))
                if row["profile"] == PREPARE["HTTP3"]:
                    self.assertNotIn("native_transport", remediation)
                    self.assertEqual(native["version"], 1)
                else:
                    self.assertEqual(remediation["native_transport"], "http1")
                    self.assertEqual(native["version"], 3)
                package = adapter / "epatch/README.md"
                section = (adapter / "README.md").read_text().split("<!-- sdk-catalogue -->")[1]
                for base, text in [(adapter, section.split("<!-- /sdk-catalogue -->")[0]),
                                   (package.parent, package.read_text())]:
                    for link in re.findall(r"\]\(([^)]+)\)", text):
                        if not link.startswith("https://"):
                            self.assertTrue((base / link).is_file(), link)
                # Dotted authoring keys allow appended release inputs without overriding pins.
                tomllib.loads(fields + 'namespace = "researcher/example"\nremediation.policy.sha256 = "example"\n')
                with self.assertRaises(tomllib.TOMLDecodeError):
                    tomllib.loads(fields + "compatibility.capabilities = 15\n")

    def test_materialization_matches_the_checked_in_plan(self):
        files = {"examples/authored-http1/Cargo.toml": b'[package]\nname = "eden-authored-http1-example"\n',
                 "rust-toolchain.toml": b'[toolchain]\n'}
        with tempfile.TemporaryDirectory() as temp:
            for name in ("CVE-2026-102265", "CVE-2026-0342", "CVE-2025-29927", "CVE-2026-137827"):
                row, source = self.records[name]
                project = PREPARE["materialize"](Path(temp), row, source, files)
                package = ROOT / "cve" / name / "http-request-filter/epatch"
                for filename in ("candidate.json", "epatch.toml.in"):
                    self.assertEqual((project / filename).read_bytes(), (package / filename).read_bytes())
                self.assertFalse((project / "epatch.toml").exists())
                self.assertEqual((project / "src/lib.rs").read_bytes(), source)
                self.assertIn(name, (project / "README.md").read_text())
                self.assertEqual("Do not deploy" in (project / "README.md").read_text(),
                                 name in PREPARE["GUARD_HOLDS"])
                if (package / "guard.md").exists():
                    notes = (project / "README.md").read_text()
                    self.assertIn("#" + (package / "guard.md").read_text().splitlines()[0], notes)
                    self.assertNotIn("](guard.rs)", notes)
                    self.assertNotIn("](../src/lib.rs)", notes)

    @unittest.skipUnless(shutil.which("cargo"), "offline workspace resolution needs Cargo")
    def test_cargo_resolves_the_sdk_as_a_dependency_outside_the_workspace(self):
        # The SDK and its example are both workspace roots in the pinned archive.
        files = {
            "examples/authored-http1/Cargo.toml": b"""[package]
name = "eden-authored-http1-example"
version = "0.1.0"
edition = "2024"
license = "Apache-2.0"
publish = false

[workspace]

[dependencies]
eden_gateway_remediation = { package = "eden-epatch-sdk", path = "../.." }
""",
            "Cargo.toml": b'[package]\nname = "eden-epatch-sdk"\nversion = "1.0.0"\n[workspace]\n',
            "src/lib.rs": b"",
            "rust-toolchain.toml": b"[toolchain]\n",
        }
        with tempfile.TemporaryDirectory() as temp:
            for name in ("CVE-2026-102265", "CVE-2026-0342"):
                with self.subTest(advisory=name):
                    row, source = self.records[name]
                    project = PREPARE["materialize"](Path(temp).resolve(), row, source, files)
                    result = subprocess.run(
                        ["cargo", "metadata", "--offline", "--format-version", "1",
                         "--manifest-path", project / "Cargo.toml"],
                        cwd=temp, capture_output=True, text=True,
                    )
                    self.assertEqual(result.returncode, 0, result.stderr)
                    metadata = json.loads(result.stdout)
                    packages = {pkg["name"]: pkg for pkg in metadata["packages"]}
                    patch = packages[row["module"]]
                    sdk = packages["eden-epatch-sdk"]
                    self.assertEqual(metadata["workspace_members"], [patch["id"]])
                    self.assertEqual(patch["dependencies"][0]["rename"], "eden_gateway_remediation")
                    self.assertEqual(patch["version"], row["candidate_version"])
                    self.assertEqual(patch["license"], "MIT")
                    self.assertEqual(sdk["manifest_path"], str(project / "sdk/Cargo.toml"))
                    self.assertEqual((project / "sdk/Cargo.toml").read_bytes(), files["Cargo.toml"])

    def test_revised_guard_bytes_and_rights_are_pinned(self):
        revisions = json.loads((ROOT / "proof/sdk-revisions.json").read_text())
        pins = json.loads((ROOT / "proof/abi-candidates.json").read_text())
        for name, revision in revisions.items():
            with self.subTest(name=name):
                path = ROOT / "cve" / name / "http-request-filter"
                row, source = self.records[name]
                self.assertEqual(source, (path / "epatch/guard.rs").read_bytes())
                self.assertNotEqual(row["source_sha256"], revision["supersedes_sha256"])
                self.assertEqual(row["candidate_version"], revision["version"])
                self.assertEqual(row["required_capabilities"], revision["required_capabilities"])
                self.assertEqual(row["required_capabilities"], 15 if pins.get(name, {}).get("edit") else 11)
                for override in ({"supersedes_sha256": "0" * 64}, {"version": "1.0.1"},
                                 {"path": "../lib.rs"}, {"required_capabilities": True},
                                 {"required_capabilities": 11 if row["required_capabilities"] == 15 else 15}):
                    with self.assertRaises(ValueError):
                        PREPARE["candidate"](path, pins.get(name), row["migration"], revision | override)
                with self.assertRaisesRegex(ValueError, "unregistered SDK guard"):
                    PREPARE["candidate"](path, pins.get(name), row["migration"])

    def test_missing_or_aliased_guard_cannot_replace_reviewed_code(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp).resolve()
            (path / "epatch").mkdir()
            guard = path / "epatch/guard.rs"
            old = b"old"
            update = dict(supersedes_sha256=PREPARE["digest"](old), version="1.0.2",
                          required_capabilities=11)
            args = path, old, 11, "1.0.1", PREPARE["PROOF"], update
            with self.assertRaisesRegex(ValueError, "regular file"):
                PREPARE["revised_guard"](*args)
            (path / "other").write_bytes(b"new")
            guard.symlink_to(path / "other")
            with self.assertRaisesRegex(ValueError, "regular file"):
                PREPARE["revised_guard"](*args)
            guard.unlink()
            guard.write_bytes(old)
            with self.assertRaisesRegex(ValueError, "unchanged"):
                PREPARE["revised_guard"](*args)

    def test_materialization_rejects_unbound_source(self):
        row, source = self.records["CVE-2025-29927"]
        with tempfile.TemporaryDirectory() as temp:
            with self.assertRaisesRegex(ValueError, "source digest"):
                PREPARE["materialize"](Path(temp), row, source + b" ", {})
            self.assertFalse(list(Path(temp).iterdir()))

    def test_repair_is_idempotent_and_preserves_handwritten_notes(self):
        name = "CVE-2025-24813"
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            adapter = root / "cve" / name / "http-request-filter"
            adapter.mkdir(parents=True)
            real = ROOT / "cve" / name / "http-request-filter"
            for dest, src in [(adapter.parent, real.parent), (adapter, real)]:
                (dest / "README.md").write_bytes((src / "README.md").read_bytes())
            (adapter / "patch.toml").write_bytes((real / "patch.toml").read_bytes())
            page = adapter / "README.md"
            page.write_text("# Title\n\nRetain this note.\n")
            args = root, {name: self.records[name]}, PREPARE["candidate_bytes"], PREPARE["HTTP3"]
            sync = PREPARE["layouts"]
            with self.assertRaisesRegex(ValueError, name):
                sync(*args)
            self.assertEqual(sync(*args, write=True), 4)
            self.assertIn("Retain this note.", page.read_text())
            self.assertIn("**Blocked.**", page.read_text())
            self.assertIn("no local Lean", page.read_text())
            self.assertIn("No usable", page.read_text())
            self.assertEqual(sync(*args, write=True), 0)
            template = adapter / "epatch/epatch.toml.in"
            template.write_text(template.read_text().replace("capabilities = 11", "capabilities = 15"))
            with self.assertRaisesRegex(ValueError, "epatch.toml.in"):
                sync(*args)
            template.unlink()
            template.symlink_to(page)
            with self.assertRaisesRegex(ValueError, "unsafe layout"):
                sync(*args, write=True)
            self.assertIn("Retain this note.", page.read_text())

    def test_historical_timings_stay_with_the_correct_evidence(self):
        for name, text in [("CVE-2025-24813", "gateway telemetry"),
                           ("CVE-2026-102265", "module evaluations")]:
            page = ROOT / "cve" / name / "http-request-filter/README.md"
            self.assertIn(text, page.read_text())
        sample = {"schema": "eden.t3.module-decision-receipt.v1", "advisory": "example",
                  "module": "m", "records": [{"evaluate_us": 23}]}
        row = {"advisory": "example", "module": "m"}
        self.assertTrue(_evaluation(json.dumps(sample), row))
        self.assertEqual(_evaluation(json.dumps(sample), dict(row, module="other")), [])
        sample["records"][0]["evaluate_us"] = True
        self.assertEqual(_evaluation(json.dumps(sample), row), [])

    def test_reviewed_and_later_entries_are_distinct(self):
        PREPARE["verify_index"](self.records)
        with (ROOT / "docs/epatch-migration.csv").open() as stream:
            statuses = {r["advisory"]: r["qualification_status"] for r in csv.DictReader(stream)}
        paths = {p.parent.name for p in (ROOT / "cve").glob("*/http-request-filter")}
        self.assertEqual(set(self.records), paths)
        self.assertTrue(any(code.startswith("GHSA-") for code in paths))
        for code, (row, source) in self.records.items():
            with self.subTest(advisory=code):
                self.assertEqual(row["migration"], statuses.get(code, "unlisted"))
                self.assertEqual(row["source_sha256"], PREPARE["digest"](source))
                self.assertEqual(row["schema_version"], 1)
                if row["profile"] == PREPARE["HTTP3"]:
                    self.assertIn(b'fn eden_http3_remediation_v1(', source)
                    self.assertNotIn(b"eden_http_proof_remediation_v1", source)
                else:
                    self.assertIn(b"pub fn evaluate(", source)
                    self.assertNotIn(b"#[panic_handler]", source)
                    self.assertNotIn(b"unsafe {", source)
                    self.assertNotIn(b"no_mangle", source)

    def test_edit_permission_is_retained_only_for_reviewed_edits(self):
        pins = json.loads((ROOT / "proof/abi-candidates.json").read_text())
        for code, pin in pins.items():
            self.assertEqual(bool(self.records[code][0]["required_capabilities"] & 4), pin["edit"])

    def test_stale_input_reports_advisory(self):
        records = self.records.copy()
        code = next(iter(records))
        row, source = records[code]
        records[code] = (dict(row, source_sha256="0" * 64), source)
        with self.assertRaisesRegex(ValueError, code):
            PREPARE["verify_index"](records)

    def test_wrong_source_and_changed_host_are_rejected(self):
        pins = json.loads((ROOT / "proof/abi-candidates.json").read_text())
        code = next(iter(pins))
        adapter = ROOT / "cve" / code / "http-request-filter"
        with self.assertRaisesRegex(ValueError, "differs from reviewed input"):
            PREPARE["candidate"](adapter, dict(pins[code], source_sha256="0" * 64), "pending")
        port = next((adapter / "epatch/proof").glob("*_guard_v1.rs")).read_bytes()
        with self.assertRaisesRegex(ValueError, "state_bytes"):
            PREPARE["authored"](port.replace(b"state_bytes: 0,", b"state_bytes: 1,"), pins[code]["edit"])

    def test_wrong_sdk_produces_no_output(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)
            bogus = path / "other.tar.gz"
            bogus.write_bytes(bytes(40087))
            result = subprocess.run([sys.executable, "-B", SCRIPT, "--sdk", bogus,
                                     "--output", path / "builds"], capture_output=True, text=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("wrong SDK archive digest", result.stderr)
            self.assertFalse((path / "builds").exists())

    def test_elf_inspection_rejects_external_import_or_wrong_export(self):
        inspect = PREPARE["inspect_elf"]
        with tempfile.TemporaryDirectory() as directory:
            artifact = Path(directory) / "test.bin"
            artifact.write_bytes(b"\x7fELF\x02\x01\x01" + bytes(9) + b"\x03\x00\x3e\x00")
            for defined, imported in [("0 T wrong", ""), ("0 T wanted", "U bcmp")]:
                with patch.dict(inspect.__globals__, run=lambda args, cwd: (
                        defined if "--defined-only" in args else imported)):
                    with self.assertRaises(ValueError):
                        inspect(artifact, "wanted")


if __name__ == "__main__":
    unittest.main()
