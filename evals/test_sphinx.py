"""Offline Sphinx input and review checks. All binary and installed records here are synthetic."""
import contextlib
import io
import json
import os
import sys
import tempfile
import tomllib
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import bench as b
import controls
import pi_reports as reports
import pi_study as study
import preflight as pf
import software
import test_bench

SDK = os.environ.get("EVAL_013_SDK")
SPEC = b.load(pf.TEMPLATE)
REVISION = "a" * 40
STARTUP = {"dev.eden.eval-only": "true", "dev.eden.eval-profile": "dev",
           "dev.eden.eval-edition": "full", "dev.eden.eval-engine-sha256": "sha256:" + "1" * 64,
           "dev.eden.build-arg.CARGO_FEATURES": "sphinx-full,experimental"}


def image(oci=False, arch="amd64", edition="sphinx-full", revision=REVISION, *, dual=False, change=None,
          profile=None):
    """Small TAR with inert bytes in place of a real filesystem."""
    if profile is None:
        profile = {"dev.eden.product-family": "sphinx", "dev.eden.runtime-profile": edition}
    labels = {"org.opencontainers.image.revision": revision, "org.opencontainers.image.version": "1.2.3",
              **profile}
    config = b.encode(dict(os="linux", architecture=arch, config=dict(Labels=labels)))
    files = {}

    def blob(data):
        key = b.digest(data)
        files["blobs/sha256/" + key] = data
        return dict(digest="sha256:" + key, size=len(data))

    descriptor = blob(config)
    layer = blob(b"inert")
    if oci or dual:
        manifest = blob(b.encode(dict(schemaVersion=2, config=descriptor, layers=[layer])))
        files["index.json"] = b.encode(dict(schemaVersion=2, manifests=[manifest]))
    if not oci or dual:
        files["manifest.json"] = b.encode([dict(Config="blobs/sha256/" + b.digest(config),
                                                 Layers=["blobs/sha256/" + b.digest(b"inert")])])
    if change:
        change(files)
    return software.context_tar(files)


class Profiles(unittest.TestCase):
    def test_preflight_command_without_operator_inputs(self):
        out = io.StringIO()
        with self.assertRaises(SystemExit) as stopped, contextlib.redirect_stdout(out):
            study.main(["preflight"])
        self.assertEqual(stopped.exception.code, 1)
        report = json.loads(out.getvalue())
        self.assertFalse(report["inputs_ready"])
        self.assertEqual({r["name"] for r in report["checks"] if r["status"] == "missing"} -
                         {"pi"}, {*SPEC["cases"], "sdk", "calibration", "cli", "evaluator", "image_archive"})

    def test_public_round_reuses_the_reference_design(self):
        original = b.load(b.ROOT / "rounds/sphinx-002.json")
        for field in ("cohort", "cases", "pi", "budget", "repetitions", "thinking", "order_seed"):
            self.assertEqual(SPEC[field], original[field])
        self.assertEqual(len(study.roster(SPEC)), 36)
        self.assertEqual(study.roster(original), study.roster(SPEC))
        for spec in (dict(SPEC, schema=True), dict(SPEC, id="unreviewed"),
                     dict(SPEC, target=dict(SPEC["target"], platform="linux/arm64")),
                     dict(SPEC, grading=dict(SPEC["grading"], image_archive_sha256="f" * 64)),
                     dict(SPEC, repetitions=4)):
            with self.subTest(spec=spec["id"]), self.assertRaises(ValueError):
                study.validate_round(spec)
        with self.assertRaisesRegex(ValueError, "offline only"):
            study.plan_for(dict(round=SPEC), "openai/example", {}, None)

    def test_container_formats_and_wrong_target(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "image.tar"
            for oci in (True, False):
                path.write_bytes(image(oci))
                details = pf.image_info(path)
                self.assertEqual(details["engine_revision"], REVISION)
                self.assertEqual(details["image_archive_sha256"], b.digest(path.read_bytes()))
                self.assertNotEqual(details["image_config_sha256"], details["image_archive_sha256"])
            for wrong in (image(arch="arm64"), image(edition="other"), image(revision="HEAD")):
                path.write_bytes(wrong)
                with self.assertRaises(ValueError):
                    pf.image_info(path)

    def test_inspect_startup_only_and_reject_mixed_or_missing_labels(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "image.tar"
            path.write_bytes(image(profile=STARTUP, dual=True))
            details = pf.image_info(path)
            self.assertTrue(details["startup_only"])
            self.assertEqual(details["image_archive_sha256"], b.digest(path.read_bytes()))
            for labels in ({}, {**STARTUP, "dev.eden.product-family": "sphinx"},
                           {**STARTUP, "dev.eden.runtime-profile": "sphinx-full"},
                           {**STARTUP, "dev.eden.build-arg.CARGO_FEATURES": "sphinx-http"},
                           {**STARTUP, "dev.eden.eval-engine-sha256": "unknown"},
                           {**pf.IMAGE_LABELS, "dev.eden.eval-edition": "http"}):
                path.write_bytes(image(profile=labels))
                with self.subTest(labels=labels), self.assertRaises(ValueError):
                    pf.image_info(path)

    def test_dual_archive_identifies_one_manifest_and_config(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "image.tar"
            files = {}
            path.write_bytes(image(dual=True, change=files.update))
            details = pf.image_info(path)
            descriptor, = json.loads(files["index.json"])["manifests"]
            config = json.loads(files["manifest.json"])[0]["Config"]
            self.assertEqual(descriptor["digest"], "sha256:" + details["image_manifest_sha256"])
            self.assertEqual(config, "blobs/sha256/" + details["image_config_sha256"])
            self.assertEqual(len({v for k, v in details.items() if k.endswith("_sha256")}), 3)

    def test_dual_archive_rejects_disagreement_and_same_size_corruption(self):
        def replace_entry(files, key):
            entry, = json.loads(files["manifest.json"])
            other = "blobs/sha256/" + b.digest(b"{}")
            files[other] = b"{}"
            entry[key] = other if key == "Config" else [other]
            files["manifest.json"] = b.encode([entry])

        def duplicate(files):
            index = json.loads(files["index.json"])
            index["manifests"] *= 2
            files["index.json"] = b.encode(index)

        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "image.tar"
            for change in (lambda f: replace_entry(f, "Config"), lambda f: replace_entry(f, "Layers"),
                           lambda f: f.update({"blobs/sha256/" + b.digest(b"inert"): b"other"}), duplicate):
                path.write_bytes(image(dual=True, change=change))
                with self.subTest(change=change), self.assertRaises(ValueError):
                    pf.image_info(path)

    def test_no_credit_for_consistent_but_unplanned_image_or_wrong_sdk(self):
        case = SPEC["cases"][0]
        row = dict(case=case, source_sha256="1" * 64, input_sha256="2" * 64,
                   usage={"status": "submitted"})
        build = dict(artifact_bytes=120, artifact_sha256="d" * 64, abi_pass=True,
                     cli_sha256="b" * 64, sdk_sha256=b.HTTP_013["sdk_sha256"])
        results = {k: {"decision": v, "exact_edit" if v == "edit" else "unchanged": True}
                   for k, v in b.ORACLES[case].items()}
        evidence = dict(build=build, binding={k: row[k] for k in ("case", "input_sha256", "source_sha256")},
                        observations=dict(evaluator_sha256="e" * 64, artifact_sha256="d" * 64, results=results))
        installed = test_bench.Pilot().review(dict(row, build=build))
        review = dict(evidence=evidence, installed=installed, scores=[], build_failure_sha256=None)
        pins = dict(cli_sha256="b" * 64, image_archive_sha256="5" * 64, evaluator_sha256="e" * 64)
        with self.assertRaisesRegex(ValueError, "archive differs"):
            reports.attach(row.copy(), review, dict(pins, image_archive_sha256="7" * 64))
        with self.assertRaisesRegex(ValueError, "missing installed"):
            reports.attach(row.copy(), dict(review, installed=None), pins)
        reports.attach(row, review, pins)
        self.assertTrue(row["passed"])
        build["sdk_sha256"] = b.PROFILE["sdk_sha256"]
        with self.assertRaisesRegex(ValueError, "SDK mismatch"):
            reports.attach(row.copy(), review, pins)


@unittest.skipUnless(SDK, "provide EVAL_013_SDK for the 0.13 SDK and Pi checks")
class Offline(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.args = SimpleNamespace(command="preflight", freeze=None, sdk=Path(SDK), eden=self.root / "eden",
                                    calibration=self.root / "starter.json", prepare_manifest=None,
                                    image=self.root / "image.tar", controls=self.root / "controls",
                                    evaluator=self.root / "manifest.json", evaluator_sha256=None)

    def test_starter_and_separate_profiles(self):
        common, cases = study.pin_round(SPEC, Path(SDK))
        self.assertEqual(common["sdk_sha256"], b.HTTP_013["sdk_sha256"])
        for case in SPEC["cases"]:
            project = "cve/" + case + "/http-request-filter/"
            files = cases[case]
            marker = tomllib.loads(files[project + "patch.toml"].decode())
            self.assertEqual(marker, {"schema": 1, "profile": "local-http1-author",
                                      "sdk_sha256": b.HTTP_013["sdk_sha256"]})
            cargo = tomllib.loads(files[project + "Cargo.toml"].decode())
            self.assertEqual(cargo["package"]["version"], "0.1.0")
            self.assertEqual(cargo["workspace"]["exclude"], ["sdk"])
            self.assertIn(b"::http1::Request", files[project + "src/lib.rs"])
            self.assertNotIn(b"native_http", files[project + "src/lib.rs"])
            self.assertEqual(b.digest(files[project + "sdk/release.json"]), pf.TARGET["sdk_manifest_sha256"])
            task = json.loads(files["case/task.json"])
            self.assertEqual(task["decision_mask"], 15 if "edit" in b.SUITE["cases"][case]["checks"] else 11)
            self.assertEqual(task["tools"], ["read task files", "write source and scope note"])
            self.assertEqual(task["required_tier"], "t2_installed")
            self.assertTrue(all(v["expected"] == "continue" for v in json.loads(files[project + "vectors.json"])))
            self.assertNotIn("observations", task)
        with self.assertRaisesRegex(ValueError, "unexpected SDK"):
            b.sdk_files(Path(SDK))
        if os.environ.get("EVAL_TEST_SDK"):
            with self.assertRaisesRegex(ValueError, "unexpected SDK"):
                study.pin_round(SPEC, Path(os.environ["EVAL_TEST_SDK"]))

    def prepare_records(self, *, dual=False):
        a = self.args
        a.image.write_bytes(image(dual=dual))
        a.eden.write_bytes(b"\x7fELF\x02\x01\x01" + bytes(9) + b"\x03\0\x3e\0")
        pin, cases, _ = software.inputs()
        members = b.sdk_files(a.sdk, b.HTTP_013)
        a.calibration.write_bytes(b.encode(dict(
            operation="patch_test", cli_version="2.38.2", scope="local_author", tier=None,
            toolchain="nightly-2026-09-17-x86_64-unknown-linux-gnu",
            cases_passed=2, qualification="unsigned", target="linux-amd64",
            runtime=dict(status="isolated_compatible", profile="http1-sdk-isolated-v1", capabilities=11),
            source_sha256=b.digest(members["examples/authored-http1/src/lib.rs"]),
            rustc_sha256=json.loads(members["release.json"])["rustc_sha256"], artifact_sha256="2" * 64,
            vectors_sha256="afdba2f5b4c0748fd230e83da2b62fd7e6608fdda59dfc84e94ec5d37546b50a",
            decisions_sha256="b413f47d13ee2fe6c845b2ee141af81de858df4ec549a58b7970bb96645bc8d2",
            sdk_version="1.0.0", sdk_sha256=pf.TARGET["sdk_sha256"],
            sdk_manifest_sha256=pf.TARGET["sdk_manifest_sha256"])))
        observed = {"Apache Log4j": "org.apache.logging.log4j.core@2.26.1",
                    "Apache NiFi": "nifi-runtime-2.13.0.jar", "Grafana": "Version 13.3.3",
                    "hMailServer": "6.3.8-1~debian13", "Tinyproxy": "tinyproxy 1.11.2", "ExifTool": "13.25"}
        for case, spec in cases.items():
            row = dict(schema=1, case=case, product=spec["product"], version=spec["version"],
                       software_manifest_sha256=pin, platform=software.PLATFORM, status="prepared",
                       image_id=spec.get("config", "sha256:" + b.digest(case.encode())))
            raw = b.encode(row)
            b.save(a.controls / (case + ".json"), raw)
            output = observed.get(row["product"], row["version"]).encode()
            with patch.object(software, "inspect_image"), patch.object(
                    controls.subprocess, "run", return_value=SimpleNamespace(stdout=output)):
                result = controls.measure(raw, b.digest(raw), pin, cases)
            checked = b.encode(result)
            b.save(a.controls / (case + ".version.json"), checked)
        a.prepare_manifest = self.root / "draft.json"
        a.evaluator = None
        result = pf.run(a, SPEC)
        self.assertTrue(result["draft_written"])
        self.assertFalse(result["inputs_ready"])
        manifest = b.load(a.prepare_manifest)
        self.assertEqual(len(manifest["controls"]), 12)
        self.assertIsNone(manifest["installed_baseline_sha256"])
        manifest.update(evaluator_binary_sha256="c" * 64, installed_baseline_sha256="d" * 64,
                        fixtures_sha256="e" * 64)
        a.prepare_manifest = None
        a.evaluator = self.root / "manifest.json"
        a.evaluator.write_bytes(b.encode(manifest))
        a.evaluator_sha256 = b.digest(a.evaluator.read_bytes())

    def test_startup_archive_never_drafts_or_qualifies_even_if_its_hash_is_pinned(self):
        self.prepare_records(dual=True)
        a = self.args
        a.image.write_bytes(image(profile=STARTUP, dual=True))
        details = pf.image_info(a.image)
        details.pop("startup_only")
        a.evaluator.write_bytes(b.encode({**b.load(a.evaluator), **details}))
        a.evaluator_sha256 = b.digest(a.evaluator.read_bytes())
        for drafting in (False, True):
            if drafting:
                a.evaluator = a.evaluator_sha256 = None
                a.prepare_manifest = self.root / "never.json"
            report = pf.run(a, SPEC)
            entry = next(r for r in report["checks"] if r["name"] == "image_archive")
            self.assertEqual(entry["status"], "startup_only")
            self.assertIn("dev.eden.runtime-profile=sphinx-full", entry["next_step"])
            self.assertEqual(entry["sha256"], details["image_archive_sha256"])
            self.assertFalse(report["inputs_ready"])
            self.assertNotIn("grading", report)
            self.assertFalse((self.root / "never.json").exists())

    def test_external_grading_material_still_requires_independent_review(self):
        self.prepare_records(dual=True)
        a = self.args
        measured = b.load(a.evaluator)
        d = a.review_inputs = self.root / "grading"
        d.mkdir()
        (d / "evaluator").write_bytes(b"test evaluator identity only")
        fixtures = dict(schema=1, suite_sha256=measured["suite_sha256"], cases={
            case: {name: dict(decision=value, fixture_sha256=b.digest(name.encode()),
                              effect_sha256=b.digest(value.encode()))
                   for name, value in b.ORACLES[case].items()} for case in SPEC["cases"]})
        self.assertEqual(sum(map(len, fixtures["cases"].values())), 99)
        (d / "fixtures.json").write_bytes(b.encode(fixtures))
        baseline = dict(schema=1, receipts={c: b.digest(c.encode()) for c in SPEC["cases"]},
                        evaluator_binary_sha256=pf.file_digest(d / "evaluator"),
                        fixtures_sha256=pf.file_digest(d / "fixtures.json"),
                        **{k: measured[k] for k in ("image_archive_sha256", "engine_revision",
                                                   "controls", "cli_sha256")})
        (d / "installed-baseline.json").write_bytes(b.encode(baseline))
        a.evaluator = a.evaluator_sha256 = None
        a.prepare_manifest = self.root / "candidate.json"
        report = pf.run(a, SPEC)
        self.assertTrue(report["draft_written"])
        self.assertFalse(report["inputs_ready"])
        a.evaluator, a.prepare_manifest = a.prepare_manifest, None
        self.assertFalse(pf.run(a, SPEC)["inputs_ready"])
        a.evaluator_sha256 = pf.file_digest(a.evaluator)
        self.assertTrue(pf.run(a, SPEC)["inputs_ready"])
        a.freeze = self.root / "private-test.json"
        a.fireworks = True
        a.review_inputs = None
        blocked = pf.run(a, SPEC)
        self.assertFalse(blocked["inputs_ready"])
        self.assertEqual(blocked["checks"][-1]["status"], "missing")
        a.review_inputs = d
        with contextlib.redirect_stdout(io.StringIO()):
            study.check_inputs(a, SPEC)
        frozen = b.load(a.freeze)
        self.assertEqual((frozen["thinking"], frozen["fireworks"]), ("low", study.FIREWORKS))
        self.assertTrue(pf.run(a, frozen)["inputs_ready"])
        altered = dict(baseline, image_archive_sha256="a" * 64)
        (d / "installed-baseline.json").write_bytes(b.encode(altered))
        self.assertFalse(pf.run(a, frozen)["inputs_ready"])
        fixtures["cases"][SPEC["cases"][0]].popitem()
        (d / "fixtures.json").write_bytes(b.encode(fixtures))
        with self.assertRaisesRegex(ValueError, "incomplete fixture"):
            pf.reviewer_pins(d, measured)

    def test_indexed_archive_requires_the_manifest_digest_separately(self):
        self.prepare_records(dual=True)
        a = self.args
        self.assertTrue(pf.run(a, SPEC)["inputs_ready"])
        record = b.load(a.evaluator)
        record.pop("image_manifest_sha256")
        for other in (record, dict(record, image_manifest_sha256=record["image_config_sha256"])):
            a.evaluator.write_bytes(b.encode(other))
            a.evaluator_sha256 = b.digest(a.evaluator.read_bytes())
            report = pf.run(a, SPEC)
            self.assertFalse(report["inputs_ready"])
            self.assertEqual(next(c["status"] for c in report["checks"] if c["name"] == "image_archive"),
                             "mismatch")

    def test_freeze_then_recheck_with_no_commands(self):
        self.prepare_records()
        a = self.args
        a.freeze = self.root / "reviewed.json"
        argv = ["preflight", "--eden", str(a.eden), "--sdk", str(a.sdk), "--controls", str(a.controls),
                "--image", str(a.image), "--calibration", str(a.calibration), "--evaluator", str(a.evaluator)]
        freeze = argv + ["--evaluator-sha256", a.evaluator_sha256, "--freeze", str(a.freeze)]
        with patch.object(controls.subprocess, "run", side_effect=AssertionError), \
                contextlib.redirect_stdout(io.StringIO()):
            study.main(freeze)
            with self.assertRaises(FileExistsError):
                study.main(freeze)
            study.main([*argv, "--round", str(a.freeze)])
            frozen = b.load(a.freeze)
            self.assertEqual(frozen["id"], "reviewed")
            self.assertEqual(frozen["grading"]["evaluator_sha256"], a.evaluator_sha256)
            a.evaluator_sha256 = None
            self.assertTrue(pf.run(a, frozen)["inputs_ready"])
            a.image.write_bytes(image(oci=True))
            self.assertFalse(pf.run(a, frozen)["inputs_ready"])
            with self.assertRaises(SystemExit) as stopped, patch.object(study, "reproduce") as replay:
                study.main(["pi-compare", *argv[1:], "--round", str(a.freeze), "--out", str(self.root / "ranked"),
                            "--reviewed", "unused", "--reviewed-sha256", "b" * 64, "one", "two"])
            self.assertEqual(stopped.exception.code, 1)
            replay.assert_not_called()
            self.assertFalse((self.root / "ranked").exists())
            a.evaluator_sha256 = "c" * 64
            with self.assertRaisesRegex(ValueError, "override"):
                pf.run(a, frozen)

    def test_workspace_check_binds_input_control_and_artifact(self):
        self.prepare_records()
        a = self.args
        folder = self.root / "project"
        options = ["workspace", "--sdk", str(a.sdk), "--case", SPEC["cases"][0]]
        check = [*options, "--check", str(folder), "--eden", str(a.eden)]
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            study.main([*options, "--out", str(folder)])
        meta = json.loads(output.getvalue())
        elf = a.eden.read_bytes() + b"example"
        b.save(folder / "patches/patch.bin", elf)
        receipt = dict(b.load(a.calibration), source_sha256=meta["source_sha256"],
                       vectors_sha256=b.digest((folder / "vectors.json").read_bytes()),
                       artifact_sha256=b.digest(elf), cases_passed=1, decisions_sha256=b.digest(bytes([0])))
        b.save(folder / "test.json", b.encode(receipt))
        symbols = SimpleNamespace(returncode=0, stdout="0 T " + b.HTTP_013["entrypoint"] + "\n")
        output = io.StringIO()
        with patch.object(b.subprocess, "run", return_value=symbols) as command, contextlib.redirect_stdout(output):
            study.main(check)
            self.assertEqual(command.call_args.args[0][0], "nm")
            evidence = json.loads(output.getvalue())
            self.assertEqual(evidence["binding"], {k: meta[k] for k in ("case", "input_sha256", "source_sha256")})
            self.assertEqual(evidence["build"]["artifact_bytes"], len(elf))
            self.assertIsNone(evidence["observations"])
            for name in ("src/lib.rs", "sdk/release.json", "vectors.json", "patches/patch.bin"):
                path = folder / name
                original = path.read_bytes()
                path.write_bytes(original + b"discard")
                with self.subTest(name=name), self.assertRaises(ValueError):
                    study.main(check)
                path.write_bytes(original)
            (folder / "test.json").write_bytes(b.encode(dict(receipt, decisions_sha256="e" * 64)))
            with self.assertRaisesRegex(ValueError, "outcomes"):
                study.main(check)
            self.assertEqual(command.call_count, 1)

    def test_preflight_lists_all_gaps_and_never_writes_on_failure(self):
        self.prepare_records()
        a = self.args
        a.freeze = self.root / "blocked.json"
        a.eden.write_bytes(a.eden.read_bytes() + b"changed")
        a.image.write_bytes(image(revision="c" * 40))
        first, second, third = SPEC["cases"][:3]
        (a.controls / (first + ".json")).unlink()
        (a.controls / (second + ".version.json")).write_bytes(b"{}")
        file = a.controls / (third + ".version.json")
        file.write_bytes(file.read_bytes() + b"\n")
        output = io.StringIO()
        with self.assertRaises(SystemExit), contextlib.redirect_stdout(output):
            study.check_inputs(a, SPEC)
        rows = {item["name"]: item["status"] for item in json.loads(output.getvalue())["checks"]}
        self.assertEqual(len(rows), 19)
        self.assertEqual((rows[first], rows[second], rows[third]), ("missing", "invalid", "mismatch"))
        self.assertEqual((rows["cli"], rows["image_archive"]), ("mismatch", "mismatch"))
        self.assertFalse(a.freeze.exists())

    def test_rebuilt_control_at_same_version_needs_new_freeze(self):
        self.prepare_records()
        a = self.args
        pin, cases, _ = software.inputs()
        case = next(k for k, v in cases.items() if "image" not in v)
        prepared = a.controls / (case + ".json")
        measured = a.controls / (case + ".version.json")
        image_id = "sha256:" + "d" * 64
        prepared.write_bytes(b.encode(dict(b.load(prepared), image_id=image_id)))
        measured.write_bytes(b.encode(dict(b.load(measured), image_id=image_id,
                                           prepared_sha256=b.digest(prepared.read_bytes()))))
        self.assertEqual(pf.control(a.controls, case, pin, cases), b.digest(measured.read_bytes()))
        report = pf.run(a, SPEC)
        self.assertFalse(report["inputs_ready"])
        self.assertEqual(next(c["status"] for c in report["checks"] if c["name"] == case), "mismatch")

    def test_no_self_approval_of_manifest(self):
        self.prepare_records()
        a = self.args
        for pin in (None, "c" * 64):
            a.evaluator_sha256 = pin
            self.assertFalse(pf.run(a, SPEC)["inputs_ready"])
        manifest = b.load(a.evaluator)
        manifest["engine_revision"] = "e" * 40
        a.evaluator.write_bytes(b.encode(manifest))
        a.evaluator_sha256 = b.digest(a.evaluator.read_bytes())
        self.assertFalse(pf.run(a, SPEC)["inputs_ready"])

    def test_wrong_starter_does_not_produce_an_operator_draft(self):
        self.prepare_records()
        a = self.args
        a.prepare_manifest = self.root / "bad.json"
        a.evaluator = a.evaluator_sha256 = None
        calibration = b.load(a.calibration)
        for changes in (dict(cases_passed=1), dict(source_sha256="7" * 64), dict(tier=True), dict(tier=1),
                        dict(toolchain="other"), dict(rustc_sha256="1" * 64),
                        dict(runtime=dict(calibration["runtime"], capabilities=15)),
                        dict(runtime=dict(calibration["runtime"], status="blocked")),
                        dict(runtime=dict(calibration["runtime"], profile="other")),
                        dict(decisions_sha256="a" * 64), dict(vectors_sha256="1" * 64),
                        dict(sdk_sha256=b.PROFILE["sdk_sha256"])):
            a.calibration.write_bytes(b.encode(dict(calibration, **changes)))
            checks = {c["name"]: c for c in pf.run(a, SPEC)["checks"]}
            self.assertEqual(checks["calibration"]["status"], "invalid")
            self.assertFalse(a.prepare_manifest.exists())


if __name__ == "__main__":
    unittest.main()
