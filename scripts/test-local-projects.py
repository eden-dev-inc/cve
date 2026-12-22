#!/usr/bin/env python3
"""Exercise local metadata without executing catalogue submissions."""

import csv
import json
from pathlib import Path
import runpy
import shutil
import tempfile
import tomllib
import unittest

import local_projects as local

SDK = runpy.run_path(str(Path(__file__).with_name("prepare-sdk-catalogue.py")))
PYJWT = "CVE-2026-102265"


class LocalProjects(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.records = SDK["catalogue"]()
        cls.row, cls.source = cls.records[PYJWT]
        cls.project = local.PROJECTS / cls.row["module"]
        cls.control = local.controls(local.CONTROLS)[PYJWT]

    def test_projects_are_independent_of_release_status(self):
        reports = local.verify(self.records)
        self.assertEqual(self.records.keys(), reports.keys())
        self.assertEqual(reports[PYJWT]["path"], "projects/pyjwt-deeply-nested-token-header-guard")
        self.assertEqual(reports[PYJWT]["cases"], 20)
        self.assertEqual(reports[PYJWT]["refusal_cases"], 5)
        self.assertEqual(reports[PYJWT]["preview"], "listener")
        self.assertEqual(reports["CVE-2026-116606"]["status"], "withdrawn")
        self.assertIsNone(reports["CVE-2026-116606"]["path"])
        self.assertNotEqual(SDK["SDK_ARCHIVE"], local.ARCHIVE)
        for name, (row, _) in self.records.items():
            result = reports[name]
            if name in local.GUARD_HOLDS:
                self.assertIsNone(result["path"])
                self.assertIn(local.GUARD_HOLDS[name], result["next_step"])
            elif row["required_capabilities"] & 4:
                self.assertEqual(result["status"], "edits")
                self.assertIsNone(result["path"])
            elif result["path"]:
                self.assertGreater(result["cases"], 0)
                self.assertEqual(row["profile"], SDK["PROOF"])
                if row["migration"] == "blocked":
                    self.assertIn("Release held", (local.ROOT / result["path"] / "README.md").read_text())
        self.assertEqual(reports["CVE-2026-0342"]["status"], "http3")
        self.assertEqual(reports["CVE-2026-0342"]["preview"], "compile_only")
        self.assertEqual(reports["CVE-2026-39987"]["status"], "guard_hold")

    def test_preview_is_bound_to_the_exact_inputs(self):
        observation = local.preview_results(local.PREVIEW, local.LOCAL_CHECKS)[PYJWT]
        report = dict(path=self.project, cases=20, refusal_cases=5)
        vectors = self.control["vectors_sha256"]
        for field in ("module", "source_profile", "source_sha256", "vectors_sha256"):
            with self.subTest(field=field):
                changed = observation | {field: "a" * 64}
                self.assertEqual(local.preview_match(self.row, report, vectors, changed), "unmeasured")
        self.assertEqual(local.preview_match(self.row, report, vectors, None), "unmeasured")
        self.assertEqual(local.preview_match(self.row, dict(path=None), vectors, observation), "unmeasured")
        with self.assertRaisesRegex(ValueError, "counts differ"):
            local.preview_match(self.row, report | {"refusal_cases": 4}, vectors, observation)

    def test_preview_refuses_inconsistent_or_unmatched_records(self):
        observations = local.preview_results(local.PREVIEW, local.LOCAL_CHECKS)
        row, other = observations[PYJWT], observations["CVE-2026-0342"]
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory).resolve() / "preview.csv"
            for bad, reason in (
                ([row, row], "complete preview record"),
                ([row | {"artifact_sha256": "a" * 64}], "listener inputs"),
                ([row | {"shadow_would_refuse": "0"}], "inconsistent"),
                ([row | {"worker_errors": "1"}], "inconsistent"),
                ([row | {"refused_origin_hits": "1"}], "inconsistent"),
                ([row | {"observation": "installed"}], "invalid listener"),
                ([other | {"baseline_forwarded": "0"}], "compile-only"),
                ([other], "Missing listener"),
            ):
                with self.subTest(reason=reason), path.open("w", newline="") as handle:
                    writer = csv.DictWriter(handle, local.PREVIEW_FIELDS)
                    writer.writeheader()
                    writer.writerows(bad)
                    handle.flush()
                    with self.assertRaisesRegex(ValueError, reason):
                        local.preview_results(path, local.LOCAL_CHECKS)

    def test_no_stale_projects_or_implicit_profile_downgrade(self):
        for change in ({"profile": "future"}, {"abi_version": 3},
                       {"required_capabilities": 27}, {"entrypoint": "other"}):
            with self.assertRaisesRegex(ValueError, "unsupported"):
                local.eligibility(self.row | change)
        with self.assertRaisesRegex(ValueError, "invalid project name"):
            local.project_name(self.row | {"module": "../sdk"})

    def test_sdk_is_a_path_dependency_outside_each_workspace(self):
        for name, (row, _) in self.records.items():
            if local.eligibility(row)[0] != "local":
                continue
            with self.subTest(advisory=name):
                path = local.PROJECTS / row["module"] / "Cargo.toml"
                manifest = tomllib.loads(path.read_text(encoding="utf-8"))
                self.assertEqual(manifest["package"]["name"], row["module"])
                self.assertEqual(manifest["package"]["version"], row["candidate_version"])
                self.assertEqual(manifest["workspace"]["exclude"], ["sdk"])
                self.assertEqual(manifest["dependencies"]["eden_gateway_remediation"]["path"], "sdk")

    def test_no_sdk_drift_or_redirect(self):
        with tempfile.TemporaryDirectory() as directory:
            sdk = Path(directory).resolve() / "sdk"
            shutil.copytree(local.PROJECTS / "sdk", sdk)
            local.verify_sdk(sdk)
            extra = sdk / "unexpected"
            extra.touch()
            with self.assertRaisesRegex(ValueError, "exact contents"):
                local.verify_sdk(sdk)
            extra.unlink()
            member = sdk / "sdk/lib.rs"
            member.write_bytes(member.read_bytes() + b" ")
            with self.assertRaisesRegex(ValueError, "pinned SDK member"):
                local.verify_sdk(sdk)
            member.unlink()
            member.symlink_to(local.PROJECTS / "sdk/sdk/lib.rs")
            with self.assertRaisesRegex(ValueError, "link"):
                local.verify_sdk(sdk)

    def test_sources_vectors_and_links_must_match(self):
        with tempfile.TemporaryDirectory() as directory:
            project = Path(directory).resolve() / self.project.name
            shutil.copytree(self.project, project, symlinks=True)

            def verify(ctrl):
                local.verify_project(project, self.row, self.source, ctrl)

            verify(self.control)
            with self.assertRaisesRegex(ValueError, "changed SDK source"):
                verify(self.control | {"source_sha256": "f" * 64})
            for name in ("src/lib.rs", "README.md", "patch.toml", "Cargo.toml",
                         "LICENSE", "rust-toolchain.toml", "epatch.example.toml", "vectors.json"):
                path = project / name
                original = path.read_bytes()
                path.write_bytes(original + b"\n")
                with self.assertRaisesRegex(ValueError, "stale|vectors_sha256"):
                    verify(self.control)
                path.write_bytes(original)
            link = project / "sdk"
            link.unlink()
            link.symlink_to(local.PROJECTS / "sdk")
            with self.assertRaisesRegex(ValueError, "restore sdk"):
                verify(self.control)

    def test_duplicate_case_bindings_or_unrelated_reference(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory).resolve() / "index"
            for rows in ([self.control, self.control],
                         [self.control | {"reference": "cve/CVE-2025-24813/README.md"}],
                         [self.control | {"reference": "../../README.md"}]):
                with path.open("w", newline="") as handle:
                    writer = csv.DictWriter(handle, local.HEADERS)
                    writer.writeheader()
                    writer.writerows(rows)
                with self.assertRaises(ValueError):
                    local.controls(path)

    def test_case_format_and_framing(self):
        valid = dict(request="GET /books HTTP/1.1\r\nHost: library.invalid\r\n\r\n", expected="continue")
        self.assertEqual(local.cases(json.dumps([valid]).encode(), PYJWT), (1, 0))
        for rows in ([], [valid] * 65, [valid, valid], [valid | {"expected": "allow"}],
                     [valid | {"extra": True}], [valid | {"expected": "refuse"}],
                     [valid | {"request": valid["request"] + "leftover"}],
                     [valid | {"request": valid["request"].replace("\r", "")}],
                     [valid | {"request": "POST /route HTTP/1.1\r\nHost: lab\r\nX-Test: b\r\nContent-Length: 4\r\n\r\nbody"}]):
            with self.assertRaises(ValueError):
                local.cases(json.dumps(rows).encode(), PYJWT)
        with self.assertRaisesRegex(ValueError, "Duplicate"):
            local.cases(b'[{"request":"a","request":"b"}]', PYJWT)

    def test_render_directory_cannot_replace_a_project(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            local.verify_project(self.project, self.row, self.source, self.control, root)
            target = root / self.project.name / "src/lib.rs"
            self.assertEqual(target.read_bytes(), self.source)
            target.write_bytes(b"keep this change")
            with self.assertRaises(FileExistsError):
                local.verify_project(self.project, self.row, self.source, self.control, root)
            self.assertEqual(target.read_bytes(), b"keep this change")


if __name__ == "__main__":
    unittest.main()
