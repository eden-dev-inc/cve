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

from catalogue_public import check_links


SCRIPT = Path(__file__).with_name("prepare-sdk-catalogue.py")
PREPARE = runpy.run_path(str(SCRIPT))
ROOT = PREPARE["ROOT"]


class CatalogueTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.records = PREPARE["catalogue"]()

    def test_all_layouts_match_their_source_and_profile(self):
        anchors = {}
        self.assertEqual(PREPARE["layouts"](ROOT, self.records, PREPARE["candidate_bytes"],
                                            PREPARE["HTTP3"]), 0)
        for name, (row, source) in self.records.items():
            with self.subTest(advisory=name):
                adapter = ROOT / "cve" / name / "http-request-filter"
                plan = json.loads((adapter / "epatch/candidate.json").read_bytes())
                self.assertIs(plan["signed"], False)
                self.assertEqual(plan["source"], row["source"])
                self.assertEqual((ROOT / row["source"]).read_bytes(), source)
                self.assertEqual(plan["candidate_version"], tomllib.loads((adapter / "module.toml").read_text())["version"])
                self.assertNotIn("original_sha256", plan)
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
                self.assertEqual(manifest["license"], "MIT")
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
                    self.assertIn(row["profile"], text)
                    if plan["eligibility"] == "local":
                        self.assertIn(f"projects/{row['module']}/README.md", text)
                        self.assertIn("proof bundle", text)
                        self.assertLess(text.index("CLI project"), text.index("http1-sdk-isolated-v1"))
                        self.assertLess(text.index("http1-sdk-isolated-v1"), text.index(row["profile"]))
                    else:
                        self.assertNotIn("http1-sdk-isolated-v1", text)
                        self.assertNotIn("CLI project", text)
                    check_links(base / "README.md", text, ROOT, anchors)
                    for link in re.findall(r"\]\(([^)]+)\)", text):
                        if not link.startswith("https://"):
                            filename = link.partition("#")[0] or "README.md"
                            self.assertTrue((base / filename).is_file(), link)
                # Dotted authoring keys allow appended release inputs without overriding pins.
                tomllib.loads(fields + 'namespace = "researcher/example"\nremediation.policy.sha256 = "example"\n')
                with self.assertRaises(tomllib.TOMLDecodeError):
                    tomllib.loads(fields + "compatibility.capabilities = 15\n")

    def test_materialization_matches_the_checked_in_plan(self):
        files = {"examples/authored-http1/Cargo.toml": b'[package]\nname = "eden-authored-http1-example"\n',
                 "rust-toolchain.toml": b'[toolchain]\n', "LICENSE": b"SDK notice\n", "NOTICE": b"Vendor notice\n"}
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
                notice = (ROOT / "PATCH-LICENSE").read_bytes()
                self.assertEqual((project / "LICENSE").read_bytes(), notice)
                self.assertEqual((project / "README.md").read_bytes().count(notice), 1)
                for filename in ("LICENSE", "NOTICE"):
                    self.assertEqual((project / "sdk" / filename).read_bytes(), files[filename])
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

    def test_one_canonical_callback_per_module(self):
        indexed = {row["source"] for row, _ in self.records.values()}
        projects = {p.relative_to(ROOT).as_posix() for p in (ROOT / "projects").glob("*/src/lib.rs")}
        standalone = {p.relative_to(ROOT).as_posix() for p in (ROOT / "cve").rglob("*.rs")}
        self.assertEqual((len(indexed), len(projects), len(standalone)), (1785, 1775, 10))
        self.assertEqual(projects | standalone, indexed)

    def test_missing_or_aliased_callback_is_not_a_source(self):
        name = "CVE-2025-29927"
        row, _ = self.records[name]
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            adapter = root / "cve" / name / "http-request-filter"
            adapter.mkdir(parents=True)
            shutil.copy(ROOT / adapter.relative_to(root) / "module.toml", adapter)
            source = root / row["source"]
            source.parent.mkdir()
            with self.assertRaisesRegex(ValueError, "regular file"):
                PREPARE["candidate"](adapter, row["migration"], root)
            source.symlink_to(ROOT / row["source"])
            with self.assertRaisesRegex(ValueError, "regular file"):
                PREPARE["candidate"](adapter, row["migration"], root)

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
            shutil.copy(real / "module.toml", adapter)
            current = self.records[name][0]["source"]
            (root / current).parent.mkdir(parents=True)
            shutil.copy(ROOT / current, root / current)
            page = adapter / "README.md"
            page.write_text("# Title\n\nRetain this note.\n")
            args = root, {name: self.records[name]}, PREPARE["candidate_bytes"], PREPARE["HTTP3"]
            sync = PREPARE["layouts"]
            with self.assertRaisesRegex(ValueError, name):
                sync(*args)
            self.assertEqual(sync(*args, write=True), 5)
            self.assertIn("Retain this note.", page.read_text())
            self.assertIn("**Blocked.**", page.read_text())
            self.assertIn(current, page.read_text())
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

    def test_no_implicit_capability_or_protocol_changes(self):
        for name in ("CVE-2025-29927", "CVE-2026-137827"):
            row, source = self.records[name]
            with tempfile.TemporaryDirectory() as temp:
                root = Path(temp).resolve()
                adapter = root / "cve" / name / "http-request-filter"
                adapter.mkdir(parents=True)
                real = ROOT / adapter.relative_to(root) / "module.toml"
                metadata = adapter / "module.toml"
                path = root / row["source"]
                path.parent.mkdir()
                path.write_bytes(source)
                for edited in [
                    real.read_text().replace(f'required_capabilities = {row["required_capabilities"]}',
                                             'required_capabilities = 3'),
                    real.read_text().replace('version = "0.1.0"', 'version = "0.1"'),
                    real.read_text().replace('profile = "', 'profile = "unknown-'),
                    real.read_text().replace(name, "CVE-0000-0000"),
                ]:
                    metadata.write_text(edited)
                    with self.assertRaises(ValueError):
                        PREPARE["candidate"](adapter, row["migration"], root)

    def test_reviewed_and_later_entries_are_distinct(self):
        PREPARE["verify_index"](self.records)
        with (ROOT / "docs/epatch-migration.csv").open() as stream:
            statuses = {r["advisory"]: r["qualification_status"] for r in csv.DictReader(stream)}
        with (ROOT / "docs/epatch-supplement.csv").open() as stream:
            for row in csv.DictReader(stream):
                self.assertNotIn(row["advisory"], statuses)
                statuses[row["advisory"]] = row["qualification_status"]
        paths = {p.parent.name for p in (ROOT / "cve").glob("*/http-request-filter")}
        self.assertEqual(set(self.records), paths)
        self.assertTrue(any(code.startswith("GHSA-") for code in paths))
        for code, (row, source) in self.records.items():
            with self.subTest(advisory=code):
                self.assertEqual(row["migration"], statuses.get(code))
                self.assertEqual(row["source_sha256"], PREPARE["digest"](source))
                self.assertEqual(row["schema_version"], 1)
                self.assertNotIn(b"eden_gateway_remediation::native_http", source)
                if row["profile"] == PREPARE["HTTP3"]:
                    self.assertIn(b"eden_gateway_remediation::http3::", source)
                    self.assertIn(b'fn eden_http3_remediation_v1(', source)
                    self.assertNotIn(b"eden_http_proof_remediation_v1", source)
                else:
                    self.assertIn(b"eden_gateway_remediation::http1::Request", source)
                    self.assertIn(b"pub fn evaluate(", source)
                    self.assertNotIn(b"#[panic_handler]", source)
                    self.assertNotIn(b"unsafe {", source)
                    self.assertNotIn(b"no_mangle", source)

    def test_edit_permission_is_retained_only_for_reviewed_edits(self):
        edits = {code for code, (row, _) in self.records.items() if row["required_capabilities"] & 4}
        self.assertEqual(edits, {"CVE-2021-44228", "CVE-2025-29927"})
        row = self.records["CVE-2021-44228"][0]
        self.assertEqual(PREPARE["eligibility"](row)[0], "local")
        self.assertEqual(PREPARE["eligibility"](self.records["CVE-2025-29927"][0])[0], "edits")
        for change in ({"module": "different"}, {"source_sha256": "0" * 64},
                       {"abi_version": True}, {"entrypoint": ""}, {"required_capabilities": 11}):
            with self.subTest(change=change), self.assertRaisesRegex(ValueError, "review the updated edit"):
                PREPARE["eligibility"](row | change)

    def test_stale_input_reports_advisory(self):
        records = self.records.copy()
        code = next(iter(records))
        row, source = records[code]
        records[code] = (dict(row, source_sha256="0" * 64), source)
        with self.assertRaisesRegex(ValueError, code):
            PREPARE["verify_index"](records)

    def test_wrong_protocol_and_changed_state_are_rejected(self):
        name = "CVE-2025-29927"
        row, source = self.records[name]
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            adapter = root / "cve" / name / "http-request-filter"
            adapter.mkdir(parents=True)
            shutil.copy(ROOT / adapter.relative_to(root) / "module.toml", adapter)
            current = root / row["source"]
            current.parent.mkdir()
            for altered in (source.replace(b"::http1::", b"::native_http_v3::"),
                            source.replace(b"STATE_BYTES: u32 = 0", b"STATE_BYTES: u32 = 1"),
                            source.replace(b"::http1::", b"::http3::")):
                current.write_bytes(altered)
                with self.assertRaises(ValueError):
                    PREPARE["candidate"](adapter, row["migration"], root)

    def test_wrong_sdk_produces_no_output(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)
            bogus = path / "other.tar.gz"
            bogus.write_bytes(bytes(PREPARE["SDK_ARCHIVE_BYTES"]))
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
