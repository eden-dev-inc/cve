#!/usr/bin/env python3
"""Offline regressions for unsigned catalogue preparation."""

import csv
import json
import runpy
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

SCRIPT = Path(__file__).with_name("prepare-sdk-catalogue.py")
PREPARE = runpy.run_path(str(SCRIPT))
ROOT = PREPARE["ROOT"]


class CatalogueTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.records = PREPARE["catalogue"]()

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
