#!/usr/bin/env python3
"""Exercise catalogue publication bookkeeping without invoking the CLI or Registry."""

from contextlib import redirect_stderr, redirect_stdout
from copy import deepcopy
from csv import DictReader, DictWriter
from hashlib import sha256
import importlib.util
from io import BytesIO, StringIO
import json
from pathlib import Path
import subprocess
import sys
import tarfile
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from epatch_inventory_identity import inventory_row_sha256


def load_script(name):
    """Load an existing script entry point without running its main routine."""
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(f"{name}.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


FINALIZER = load_script("finalize-epatch-catalogue")
PACKER = load_script("pack-epatch-catalogue")


class SupplementalIntakeTests(unittest.TestCase):
    PYJWT = "CVE-2026-102265"
    HELD = "CVE-2026-0342"

    def test_project_updates_pin_both_the_checkout_and_the_release(self):
        inventory = load_script("check-epatch-inventory")
        path = "projects/example"
        with TemporaryDirectory() as temp, patch.object(inventory, "ROOT", Path(temp)):
            inventory.git("init", "-q")
            project = Path(temp) / path
            project.mkdir(parents=True)
            example = project / "epatch.example.toml"
            source = project / "src.rs"

            def snapshot():
                inventory.git("add", path)
                inventory.git("-c", "user.name=Fixture", "-c", "user.email=test@example.org",
                              "commit", "-qm", "fixture", "--no-gpg-sign")
                return (inventory.git("rev-parse", "HEAD").strip(),
                        inventory.git("rev-parse", "HEAD:" + path).strip())

            example.write_text("original")
            source.write_text("same")
            prior, intake = snapshot()
            example.write_text("reviewed")
            release, tree = snapshot()
            updated = (tree, ("epatch.example.toml",))
            matches = inventory.current_project_matches
            self.assertTrue(matches(path, intake, updated))
            self.assertTrue(matches(path, intake, updated, release))
            self.assertFalse(matches(path, intake, updated, prior))
            example.write_text("unreviewed")
            self.assertFalse(matches(path, intake, updated))
            other, _ = snapshot()
            self.assertFalse(matches(path, intake, updated, other))
            example.write_text("original")
            (project / "README.md").write_text("example decisions")
            vectors = project / "vectors.json"
            vectors.write_text("[]")
            revision, tree = snapshot()
            files = inventory.REVIEWED_PROJECTS["CVE-2026-48710"][1]
            reviewed = (tree, files)
            self.assertTrue(matches(path, intake, reviewed))
            self.assertTrue(matches(path, intake, reviewed, revision))
            self.assertFalse(matches(path, intake, (tree, updated[1])))
            self.assertFalse(matches(path, intake, reviewed, release))
            vectors.write_text("[{}]")
            self.assertFalse(matches(path, intake, reviewed))
            other, _ = snapshot()
            self.assertFalse(matches(path, intake, reviewed, other))
            vectors.write_text("[]")
            source.write_text("changed")
            _, changed = snapshot()
            self.assertFalse(matches(path, intake, reviewed))
            self.assertFalse(matches(path, intake, (changed, files)))

    def test_project_and_sdk_reject_extra_inputs_but_allow_build_outputs(self):
        inventory = load_script("check-epatch-inventory")
        with TemporaryDirectory() as temporary:
            root = Path(temporary)
            project = root / "projects/example"
            sdk = root / "projects/sdk"
            project.mkdir(parents=True)
            sdk.mkdir()
            (project / "Cargo.toml").write_text("[package]\n")
            (sdk / "lib.rs").write_text("")
            ignores = Path(inventory.ROOT, "projects/.gitignore").read_bytes()
            (root / "projects/.gitignore").write_bytes(ignores)
            paths = ["projects/example", "projects/sdk", "projects/.gitignore"]
            with patch.object(inventory, "ROOT", root):
                inventory.git("init", "-q")
                inventory.git("add", "projects")
                tree = inventory.git("write-tree").strip()
                with patch.object(inventory, "SUPPLEMENT_COMMIT", tree):
                    (project / "dist").mkdir()
                    (project / "dist/runtime.tar").write_bytes(b"test")
                    self.assertTrue(inventory.reviewed_inputs_match(paths))
                    for extra in (project / "build.rs", sdk / "extra.rs"):
                        with self.subTest(extra=extra.name):
                            extra.write_text("")
                            self.assertFalse(inventory.reviewed_inputs_match(paths))
                            extra.unlink()
                    (sdk / "lib.rs").write_text("// changed\n")
                    self.assertFalse(inventory.reviewed_inputs_match(paths))

    def command(self, *args, tool=FINALIZER.__file__, status=0):
        result = subprocess.run([sys.executable, "-B", tool, *args], capture_output=True, text=True)
        self.assertEqual(result.returncode, status, result.stderr)
        return result.stderr if status else json.loads(result.stdout)

    def test_source_manifest_reports_current_project_tree_ids(self):
        inventory = load_script("check-epatch-inventory")
        manifest = self.command("--source-manifest", tool=FINALIZER.INVENTORY_CHECK)
        entries = manifest["supplemental"]["advisories"]
        with FINALIZER.SUPPLEMENT.open() as handle:
            pins = {row["advisory"]: row["pinned_source_commit"] for row in DictReader(handle)}
        self.assertCountEqual([entry["advisory"] for entry in entries], pins)
        self.assertEqual(manifest["supplemental"]["snapshots"],
                         [{"commit": c, "tree": t} for c, t in inventory.SUPPLEMENT_SNAPSHOTS])
        for entry in entries:
            with self.subTest(advisory=entry["advisory"]):
                self.assertEqual(entry["source_commit"], pins[entry["advisory"]])
                expected = ""
                if entry["source"].startswith("projects/"):
                    project = Path(entry["source"]).parent.parent.as_posix()
                    expected = inventory.git("rev-parse", "--verify", f"HEAD:{project}").strip()
                self.assertEqual(entry["project_tree"], expected)

    def test_shallow_checkout_can_list_all_intake_commits(self):
        inventory = load_script("check-epatch-inventory")
        expected = [inventory.SOURCE_COMMIT, *(c for c, _ in inventory.SUPPLEMENT_SNAPSHOTS)]
        for arg, commits in (("--source-commits", expected), ("--source-commit", expected[:1]),
                             ("--supplemental-commit", expected[1:2])):
            with self.subTest(arg=arg):
                raw = subprocess.check_output([sys.executable, "-B", FINALIZER.INVENTORY_CHECK, arg], text=True)
                self.assertEqual(raw.splitlines(), commits)

    def test_additions_keep_their_first_reviewed_source(self):
        inventory = load_script("check-epatch-inventory")
        first, second = inventory.SUPPLEMENT_SNAPSHOTS[:2]
        with patch.object(inventory, "SUPPLEMENT_SNAPSHOTS", (first, second)):
            early = {"original": "base", "prior": "early"}
            later = {"original": "updated", "prior": "later", "new": "fresh"}
            with patch.object(inventory, "source_directories", side_effect=[early, later]):
                self.assertEqual(inventory.supplemental_sources({"original"}), {
                    "prior": (first[0], "early"), "new": (second[0], "fresh")})
            del later["prior"]
            with patch.object(inventory, "source_directories", side_effect=[early, later]):
                with self.assertRaisesRegex(ValueError, "reviewed advisory missing"):
                    inventory.supplemental_sources({"original"})
        with self.assertRaisesRegex(ValueError, "root tree mismatch"):
            inventory.source_directories(second[0], first[1])

    def test_new_projects_are_for_explicit_planning_only(self):
        inventory = load_script("check-epatch-inventory")
        added_commits = {c for c, _ in inventory.SUPPLEMENT_SNAPSHOTS[1:]}
        with FINALIZER.SUPPLEMENT.open() as handle:
            added = [row["advisory"] for row in DictReader(handle) if row["pinned_source_commit"] in added_commits]
        self.assertEqual(len(added), 1149)
        args = [item for advisory in added for item in ("--advisory", advisory)]
        plan = self.command("--plan", *args)
        self.assertEqual(plan["groups"], [])
        self.assertEqual(plan["counts"], {"awaiting_qualification": 1149})
        self.assertCountEqual(plan["advisories"], added)
        for row in plan["advisories"].values():
            self.assertEqual(row["inventory"], "supplemental")
            self.assertEqual(row["missing_inputs"], ["release.epatch", "source.tar", "targets.json"])

    def test_original_batch_and_explicit_planning(self):
        batch = self.command("--all", "--plan")
        with FINALIZER.INVENTORY.open() as handle:
            expected = {r["advisory"]: inventory_row_sha256(r) for r in DictReader(handle)}
        self.assertEqual(len(expected), 300)
        self.assertEqual({k: v["inventory_row_sha256"] for k, v in batch["advisories"].items()}, expected)
        self.assertEqual(set(PACKER.catalogue_ids()), expected.keys())
        plan = self.command("--plan", "--advisory", self.PYJWT, "--advisory", self.HELD)
        self.assertEqual(plan["counts"], {"awaiting_qualification": 1, "held": 1})
        self.assertEqual(plan["groups"], [])
        self.assertEqual(plan["advisories"][self.PYJWT]["inventory"], "supplemental")
        self.assertEqual(plan["advisories"][self.PYJWT]["missing_inputs"],
                         ["release.epatch", "source.tar", "targets.json"])
        self.assertEqual(plan["advisories"][self.HELD]["missing_inputs"], [])
        for name in (self.PYJWT, "CVE-2099-9999"):
            error = self.command("--plan", "--advisory", self.PYJWT, "--advisory", name, status=2)
            self.assertIn("distinct entries", error)

    def test_receipt_requires_qualification_before_reading_private_inputs(self):
        with TemporaryDirectory() as temporary:
            root = Path(temporary)
            for name in (self.PYJWT, self.HELD, "CVE-2026-160657", "CVE-2099-9999"):
                message = self.command("--advisory", name, "--reconcile-runtime", VERSION,
                                       "--signed-inputs", root, "--receipt-trust", root / "absent.json",
                                       "--registry-metadata-dir", root, "--report", root / "report.json", status=1)
                reason = "separate intake" if name == "CVE-2099-9999" else "qualified without_lean"
                self.assertIn(reason, message)
                self.assertEqual(list(root.iterdir()), [])

    def test_supplemental_pins_and_holds(self):
        with FINALIZER.SUPPLEMENT.open() as handle:
            rows = list(DictReader(handle))
        self.assertEqual(len(rows), 1161)
        first, second = load_script("check-epatch-inventory").SUPPLEMENT_SNAPSHOTS[:2]
        with TemporaryDirectory() as temporary:
            test_file = Path(temporary) / "supplement.csv"
            for name, change, reason in (
                (self.PYJWT, {"pinned_source_commit": second[0]}, "identity mismatch"),
                ("CVE-2026-160657", {"pinned_source_commit": first[0]}, "identity mismatch"),
                ("CVE-2026-160657", {"pinned_project_tree_sha": "1" * 40}, "pin mismatch"),
                (self.PYJWT, {"pinned_project_tree_sha": "1" * 40}, "pin mismatch"),
                (self.PYJWT, {"pinned_module_sha256": "1" * 64}, "pin mismatch"),
                (self.PYJWT, {"pinned_sdk_sha256": "1" * 64}, "pin mismatch"),
                (self.PYJWT, {"pinned_source_tree_sha": "1" * 40}, "identity mismatch"),
                (self.PYJWT, {"advisory": "CVE-2014-8361"}, "not in the pinned Git tree"),
                (self.PYJWT, {"advisory": self.HELD}, "duplicate advisory"),
                (self.PYJWT, {"qualification_status": "qualified"}, "missing"),
                (self.HELD, {"qualification_status": "pending"}, "deployment hold"),
            ):
                with self.subTest(name=name, field=change):
                    with test_file.open("w", newline="") as handle:
                        writer = DictWriter(handle, fieldnames=list(rows[0]))
                        writer.writeheader()
                        writer.writerows(r | change if r["advisory"] == name else r for r in rows)
                    error = self.command("--supplemental-inventory", test_file,
                                         tool=FINALIZER.INVENTORY_CHECK, status=1)
                    self.assertIn(reason, error)


ADVISORY = "CVE-2099-1000"
OTHER = "CVE-2099-1001"
VERSION = "2035400f-c70f-4756-b36f-dffc8bbb46d3"
ARCHIVE = b"inert defensive catalogue package stand-in\n"
ORGANIZATION = "11111111-1111-4111-8111-111111111111"


class ProofReportTest(unittest.TestCase):
    def setUp(self):
        self.report = {"schema_version": 1, "advisory": ADVISORY, "theorem_count": 2}
        self.raw = (json.dumps(self.report) + "\n").encode()

    def test_machine_mode_separates_diagnostics_and_requires_a_completed_replay(self):
        checker = load_script("check-lean-proofs")
        args = ["check-lean-proofs.py", "--advisory", ADVISORY, "--lean-bin", "unused", "--json"]
        sdk = {"catalogue": lambda: {}, "verify_index": lambda _: None,
               "layouts": lambda *_: print("SDK diagnostic")}
        for fails in (False, True):
            out, err = StringIO(), StringIO()
            with (self.subTest(fails=fails), patch("sys.argv", args), patch.dict(checker.SDK, sdk),
                  patch.object(checker, "source_proofs", return_value={ADVISORY}),
                  patch.object(checker, "replay", return_value=2) as replay,
                  redirect_stdout(out), redirect_stderr(err)):
                if fails:
                    replay.side_effect = ValueError("inert replay refused")
                    with self.assertRaises(SystemExit) as exit_code:
                        checker.main()
                    self.assertNotEqual(exit_code.exception.code, 0)
                    self.assertEqual(out.getvalue(), "")
                else:
                    checker.main()
                    self.assertEqual(json.loads(out.getvalue()), self.report)
                self.assertIn("SDK diagnostic", err.getvalue())
                self.assertIs(replay.call_args.kwargs["diagnostics"], err)

    def test_report_requires_one_advisory_and_the_toolchain(self):
        checker = load_script("check-lean-proofs")
        for extra in ([], ["--advisory", ADVISORY], ["--lean-bin", "unused"]):
            out = StringIO()
            with (self.subTest(extra=extra), patch("sys.argv", ["check", "--json", *extra]),
                  redirect_stdout(out), redirect_stderr(StringIO()), self.assertRaises(SystemExit) as error):
                checker.main()
            self.assertEqual(error.exception.code, 2)
            self.assertEqual(out.getvalue(), "")

    def stage(self, output, code=0):
        result = subprocess.CompletedProcess([], code, stdout=output, stderr=self.raw)
        with patch.object(FINALIZER.subprocess, "run", return_value=result) as run:
            record = FINALIZER.stage_proofs(ADVISORY, None, SimpleNamespace(lean_bin="tools"))
        self.assertIn("--json", run.call_args.args[0])
        return record

    def test_proofs_hash_exact_stdout_and_require_the_selected_advisory(self):
        self.assertEqual(self.stage(self.raw), {"status": "ok", "report_sha256": sha256(self.raw).hexdigest(),
                                                "theorem_count": 2})
        self.assertEqual(self.stage(self.raw, code=1)["status"], "error")
        for bad in (b"", b"diagnostic only", b"[]", self.raw * 2, self.raw[:-2],
                    b'{"theorem_count":2,' + self.raw[1:]):
            with self.subTest(bad=bad):
                self.assertEqual(self.stage(bad)["status"], "error")
        for changed in ({"schema_version": True}, {"schema_version": 2}, {"advisory": OTHER},
                        {"theorem_count": True}, {"theorem_count": 0}, {"theorem_count": 1.5}):
            with self.subTest(changed=changed):
                self.assertEqual(self.stage(json.dumps(self.report | changed).encode())["status"], "error")


class SdkProducerTest(unittest.TestCase):
    def setUp(self):
        self.row = {"artifact_sha256": ""}
        self.ledger = SimpleNamespace(by_advisory={ADVISORY: self.row})
        self.args = SimpleNamespace(sdk_archive=Path("protocol-sdk.tar.gz"))

    def run_artifact(self):
        return FINALIZER.stage_artifact(ADVISORY, self.ledger, self.args)

    def test_rebuild_cannot_skip_archive_producer_or_artifact(self):
        with patch.object(FINALIZER, "run") as run:
            self.args.sdk_archive = None
            result = self.run_artifact()
            self.assertTrue(result["blocked"])
            self.assertIn("--sdk-archive", result["missing"][0])
            run.assert_not_called()
            self.args.sdk_archive = Path("unexpected-sdk.tar.gz")
            run.return_value = (1, "invalid archive")
            self.assertIn("SDK producer refused", self.run_artifact()["error"])
            run.return_value = (0, "no output")
            self.assertIn("no checked SDK artifact", self.run_artifact()["error"])

    def test_rebuild_checks_the_qualified_digest_and_removes_disposable_output(self):
        paths = []

        def produce(command):
            self.assertEqual(command[2:7], [FINALIZER.PRODUCER, "--advisory", ADVISORY,
                                            "--sdk", self.args.sdk_archive])
            self.assertIn("--compile", command)
            output = command[command.index("--output") + 1] / ADVISORY / "patches/patch.bin"
            self.assertFalse(output.exists())
            output.parent.mkdir(parents=True)
            output.write_bytes(ARCHIVE)
            paths.append(output)
            return 0, ""

        with patch.object(FINALIZER, "run", side_effect=produce):
            self.row["artifact_sha256"] = "4" * 64
            self.assertIn("differs from the qualified row", self.run_artifact()["error"])
            self.row["artifact_sha256"] = sha256(ARCHIVE).hexdigest()
            self.assertEqual(self.run_artifact(), {"status": "ok", "fields": self.row})
        self.assertEqual(len(set(paths)), 2)
        self.assertFalse(any(path.exists() for path in paths))

    def test_source_refuses_a_guard_hold_or_withdrawn_project(self):
        self.row.update(source_path=f"cve/{ADVISORY}", qualification_status="pending",
                        pinned_source_tree_sha="a" * 40, package_name="", package_version="")
        entry = dict(advisory=ADVISORY, source_tree=self.row["pinned_source_tree_sha"],
                     qualification_status="pending",
                     pinned_source_inputs=[{"path": f"cve/{ADVISORY}/http-request-filter/{name}"}
                                           for name in ("Cargo.toml", "patch.toml", "src/lib.rs")])
        manifest = json.dumps({"advisories": [entry]})
        with TemporaryDirectory() as scratch, patch.object(FINALIZER, "ROOT", Path(scratch)):
            candidate = FINALIZER.ROOT / self.row["source_path"] / "http-request-filter/epatch/candidate.json"
            candidate.parent.mkdir(parents=True)
            for state, guard in (("guard_hold", True), ("withdrawn", False)):
                candidate.write_text(json.dumps(dict(advisory=ADVISORY, migration="pending",
                                                     eligibility=state, guard_hold=guard)))
                with patch.object(FINALIZER, "run", side_effect=[(0, manifest), (0, "")]):
                    result = FINALIZER.stage_source(ADVISORY, self.ledger, self.args)
                    self.assertIn("deployment hold", result["error"])


class CataloguePublicationTest(unittest.TestCase):
    def setUp(self):
        scratch = self.enterContext(TemporaryDirectory())
        self.output = Path(scratch)
        self.destination = self.output / "replay-current" / ADVISORY
        self.receipt = self.destination / "registry-publish.json"
        self.registry_replay = self.destination / "registry-replay"
        self.registry_replay.mkdir(parents=True)

        self.archive_digest = sha256(ARCHIVE).hexdigest()
        self.archive = self.output / f"{ADVISORY}.epatch"
        self.archive.write_bytes(ARCHIVE)
        (self.destination / "registry.epatch").write_bytes(ARCHIVE)
        (self.registry_replay / "release.epatch").write_bytes(ARCHIVE)
        self.receipt.write_text(json.dumps({"release": {"version_id": VERSION}}), encoding="utf-8")
        (self.registry_replay / "receipt.json").write_text('{}\n', encoding="utf-8")
        self.fields = {
            "registry_version_uuid": VERSION,
            "registry_publish_receipt_sha256": FINALIZER.sha256_file(self.receipt),
            "registry_replay_receipt_sha256": FINALIZER.sha256_file(self.registry_replay / "receipt.json"),
        }
        self.provenance = {
            "status": "registry_replayed", "receipts": str(self.destination),
            "sha256": self.archive_digest, "size_bytes": len(ARCHIVE), **self.fields,
        }
        self.report = {
            "counts": {"registry_replayed": 1}, "advisories": {ADVISORY: self.provenance},
            "unprocessed": [],
        }

        self.identity = {
            "release_source_commit": "1" * 40, "patch_contract_sha256": "2" * 64,
            "patch_api_version": "1.0.0", "sphinx_version": "0.13.0",
            "sphinx_image_digest": "sha256:" + "3" * 64, "transport": "http1",
        }
        self.row = {
            "advisory": ADVISORY, "qualification_status": "qualified", "qualification_note": "",
            "package_name": "fixture", "package_version": "0.1.0", "publisher_namespace": "fixture",
            "epatch_sha256": self.archive_digest, "artifact_sha256": "4" * 64,
            "runtime_archive_sha256": "5" * 64, "proof_sha256": "6" * 64,
            "build_inputs_sha256": "7" * 64, "abi_sdk_sha256": "8" * 64,
            "runtime_activation_receipt_sha256": "9" * 64,
            **self.identity, **dict.fromkeys(self.fields, ""),
        }
        self.expected_row = dict(self.row)
        with patch.object(FINALIZER, "load_inventory", return_value=[self.row]):
            self.ledger = FINALIZER.Ledger()
        args = self.identity | {"release_commit": self.identity["release_source_commit"],
                                "contract_sha256": self.identity["patch_contract_sha256"]}
        self.args = SimpleNamespace(**args, output=self.output, signed_inputs=self.output / "blank",
                                    eden="unused", proof_public_key=self.output / "proof.der",
                                    replay_trust_dir=self.output / "trust", receipt_trust=None)
        for stage in ("source", "proofs", "artifact", "inputs", "pack", "replay"):
            self.enterContext(patch.object(FINALIZER, f"stage_{stage}", return_value={"status": "ok"}))

    def run_finalizer(self, report=None, *, state=None, exit_code=0):
        if state is None:
            state = Path(self.enterContext(TemporaryDirectory(dir=self.output))) / "state"
        current = [dict(self.expected_row)]
        with (patch.object(FINALIZER, "reconciliation_directory", return_value=state),
              patch.object(FINALIZER, "load_inventory", return_value=current),
              patch.object(FINALIZER, "run", return_value=(exit_code, json.dumps(
                  self.report if report is None else report))) as packer):
            result = FINALIZER.finalize(ADVISORY, self.ledger, self.args, publish=True)
        return result, packer

    def test_preserves_registry_readback_without_recording_unverified_publication(self):
        stale = self.output / "publishes" / ADVISORY
        stale.mkdir(parents=True)
        (stale / "registry-publish.json").write_text("stale", encoding="utf-8")

        result, packer = self.run_finalizer()

        self.assertEqual(result["status"], "awaiting_organization_receipt_verification")
        packer.assert_called_once()
        self.assertEqual(packer.call_args.args[0][-5:], ["--expected-inventory-row-sha256",
                         inventory_row_sha256(self.expected_row), "--publish", "--advisory", ADVISORY])
        receipt_path = Path(result["reconciliation_receipt"])
        receipt = json.loads(receipt_path.read_bytes())
        self.assertEqual(receipt["advisory"], ADVISORY)
        self.assertEqual(receipt["packer_receipts"], str(self.destination))
        self.assertEqual({key: receipt[key] for key in self.fields}, self.fields)
        self.assertEqual(receipt["status"], result["status"])
        self.assertEqual(receipt_path.stat().st_mode & 0o777, 0o600)
        self.assertEqual(self.row, self.expected_row)

    def test_refuses_to_retry_an_unresolved_upload_in_a_second_output_directory(self):
        state = self.output / "checkout-state"
        failed, packer = self.run_finalizer(state=state, exit_code=1)
        self.assertEqual(failed["status"], "refused")
        packer.assert_called_once()
        receipt = json.loads(Path(failed["reconciliation_receipt"]).read_bytes())
        self.assertEqual(receipt["status"], "registry_result_unresolved")
        self.args.output = self.output / "different-output"

        retried, packer = self.run_finalizer(state=state)

        self.assertEqual(retried["status"], "refused")
        self.assertIn("reconcile the existing Registry attempt", retried["stages"]["publish"]["error"])
        packer.assert_not_called()

    def test_refuses_to_retry_a_verified_readback_waiting_for_independent_review(self):
        state = self.output / "checkout-state"
        first, _ = self.run_finalizer(state=state)
        self.assertEqual(first["status"], "awaiting_organization_receipt_verification")
        second, packer = self.run_finalizer(state=state)
        self.assertEqual(second["status"], "refused")
        packer.assert_not_called()

    def test_refuses_wrong_advisory_and_incomplete_report(self):
        for replacement in ({"advisories": {OTHER: self.provenance}}, {"unprocessed": [OTHER]}):
            with self.subTest(replacement=replacement):
                result, _ = self.run_finalizer(self.report | replacement)
                self.assertEqual(result["status"], "refused")
                self.assertEqual(self.row, self.expected_row)

    def test_refuses_unverified_or_mismatched_provenance(self):
        for key, wrong in {
            "status": "replayed", "receipts": str(self.output), "sha256": "0" * 64,
            "size_bytes": len(ARCHIVE) - 1, "registry_version_uuid": "0" * 32,
            "registry_publish_receipt_sha256": "0" * 64,
            "registry_replay_receipt_sha256": "0" * 64,
        }.items():
            with self.subTest(field=key):
                report = deepcopy(self.report)
                report["advisories"][ADVISORY][key] = wrong
                result, _ = self.run_finalizer(report)
                self.assertEqual(result["status"], "refused")
                self.assertEqual(self.row, self.expected_row)

    def test_refuses_same_size_readback_with_different_bytes(self):
        (self.destination / "registry.epatch").write_bytes(b"x" * len(ARCHIVE))
        result, _ = self.run_finalizer()
        self.assertEqual(result["status"], "refused")
        self.assertEqual(self.row, self.expected_row)

    def test_refuses_release_drift_before_running_packer(self):
        self.args.sphinx_version = "0.11.1"
        result, packer = self.run_finalizer()
        self.assertEqual(result["status"], "refused")
        packer.assert_not_called()
        self.assertEqual(self.row, self.expected_row)
        local = FINALIZER.finalize(ADVISORY, self.ledger, self.args)
        self.assertEqual(local["status"], "refused")
        self.assertIn("selected release differs", local["stages"]["qualify"]["error"])

    def test_keeps_unqualified_advisory_out_of_publication(self):
        self.row["qualification_status"] = "pending"
        result, packer = self.run_finalizer()
        self.assertEqual(result["status"], "blocked")
        FINALIZER.stage_source.assert_not_called()
        packer.assert_not_called()

    def test_keeps_already_published_advisory_out_of_publication(self):
        self.row["qualification_status"] = "published"
        result, packer = self.run_finalizer()
        self.assertEqual(result["status"], "skipped")
        FINALIZER.stage_source.assert_not_called()
        packer.assert_not_called()

    def test_offline_replay_cannot_supply_missing_recorded_qualification(self):
        self.row["qualification_status"] = "pending"
        self.row["runtime_activation_receipt_sha256"] = ""
        FINALIZER.stage_replay.return_value = {"status": "ok", "offline_replay_receipt_sha256": "a" * 64}
        result = FINALIZER.finalize(ADVISORY, self.ledger, self.args)
        self.assertEqual(result["status"], "refused")
        self.assertIn("record independent qualification", result["stages"]["qualify"]["error"])
        self.assertEqual(self.row["runtime_activation_receipt_sha256"], "")
        self.assertEqual(self.row["qualification_status"], "pending")

    def test_failed_local_check_preserves_existing_installed_evidence(self):
        self.row["qualification_note"] = "installed activation proof from independent owner"
        self.expected_row = dict(self.row)
        FINALIZER.stage_pack.return_value = {"status": "error", "error": "fixture refuses"}
        result = FINALIZER.finalize(ADVISORY, self.ledger, self.args)
        self.assertEqual(result["status"], "refused")
        self.assertEqual(self.row, self.expected_row)

    def test_rejects_dry_run_with_publication_before_looking_up_inventory(self):
        args = ["finalize-epatch-catalogue.py", "--all", "--signed-inputs", "unused",
                "--output", "unused", "--proof-public-key", "unused",
                "--contract-sha256", "a" * 64,
                "--sphinx-version", "0.13.0", "--sphinx-image-digest", "sha256:" + "b" * 64, "--publish", "--dry-run"]
        diagnostic = StringIO()
        with patch("sys.argv", args), redirect_stderr(diagnostic):
            with patch.object(FINALIZER, "advisory_identifiers") as inventory:
                with self.assertRaises(SystemExit) as error:
                    FINALIZER.main()
        self.assertEqual(error.exception.code, 2)
        self.assertIn("--dry-run cannot be combined with --publish", diagnostic.getvalue())
        inventory.assert_not_called()

    def enable_batch(self):
        self.row["publisher_namespace"] = f"org/{ORGANIZATION}"
        self.expected_row = dict(self.row)
        self.args.receipt_trust = self.output / "receipt-trust.json"
        self.args.registry_metadata_dir = self.output / "metadata"
        self.args.receipt_organization_id = ORGANIZATION
        directory = self.args.signed_inputs / ADVISORY
        directory.mkdir(parents=True)
        for name in (*FINALIZER.SIGNED_INPUTS, *FINALIZER.PUBLISHER_INPUTS):
            (directory / name).write_bytes(b"inert input")
        trust = self.args.replay_trust_dir / ADVISORY
        trust.mkdir(parents=True)
        (trust / "trust.json").write_bytes(b"{}")

    def test_batch_plan_reports_all_inputs_holds_and_ready_groups(self):
        self.enable_batch()
        held = self.row | {"advisory": OTHER, "qualification_status": "blocked",
                           "qualification_note": "fixture hold"}
        pending = self.row | {"advisory": "CVE-2099-1002", "qualification_status": "pending"}
        fixture = SimpleNamespace(by_advisory={ADVISORY: self.row, OTHER: held, pending["advisory"]: pending})
        with patch.object(FINALIZER, "reconciliation_directory", return_value=self.output / "state"):
            result = FINALIZER.batch_plan(list(fixture.by_advisory), fixture,
                                          self.args.signed_inputs, self.args.replay_trust_dir)
        self.assertEqual(result["counts"], {"ready_for_verification": 1, "held": 1, "awaiting_qualification": 1})
        self.assertEqual(result["groups"][0]["advisories"], [ADVISORY])
        self.assertEqual(result["advisories"][OTHER]["qualification_note"], "fixture hold")
        self.assertEqual(result["advisories"][pending["advisory"]]["missing_inputs"],
                         [*FINALIZER.SIGNED_INPUTS, *FINALIZER.PUBLISHER_INPUTS, "trust.json"])
        self.assertEqual(result["published_this_run"], 0)
        self.assertFalse((self.output / "state").exists())
        FINALIZER.stage_proofs.assert_not_called()

    def test_batch_plan_keeps_empty_inputs_out_of_ready_group(self):
        self.enable_batch()
        (self.args.signed_inputs / ADVISORY / "proof.json").write_bytes(b"")
        with patch.object(FINALIZER, "reconciliation_directory", return_value=self.output / "state"):
            result = FINALIZER.batch_plan([ADVISORY], self.ledger, self.args.signed_inputs, self.args.replay_trust_dir)
        self.assertEqual(result["advisories"][ADVISORY]["missing_inputs"], ["proof.json"])
        self.assertEqual(result["groups"], [])

    def test_batch_reconciles_verified_readback_without_uploading_twice(self):
        self.enable_batch()
        state = self.output / "checkout-state"
        verification = {"organization_receipt_sha256": "a" * 64}
        with patch.object(FINALIZER, "verify_organization_receipt", side_effect=[None, verification]):
            first, initial_upload = self.run_finalizer(state=state)
            second, resumed_upload = self.run_finalizer(state=state)
        self.assertEqual(first["status"], "awaiting_organization_receipt_verification")
        self.assertEqual(second["status"], "registry_publication_verified")
        self.assertEqual(second["ledger_update"], {"expected_inventory_row_sha256": inventory_row_sha256(self.row),
                                                   "qualification_status": "published", **self.fields})
        self.assertEqual(json.loads(Path(second["reconciliation_receipt"]).read_bytes())
                         ["organization_verification"], verification)
        initial_upload.assert_called_once()
        resumed_upload.assert_not_called()
        FINALIZER.stage_proofs.assert_called_once()
        self.assertEqual(self.row, self.expected_row)

    def test_batch_keeps_ambiguous_attempt_out_of_upload_and_plan(self):
        self.enable_batch()
        state = self.output / "checkout-state"
        first, initial_upload = self.run_finalizer(state=state, exit_code=1)
        second, resumed_upload = self.run_finalizer(state=state)
        self.assertEqual(first["status"], "refused")
        self.assertEqual(second["status"], "refused")
        self.assertEqual(first["reconciliation_receipt"], second["reconciliation_receipt"])
        initial_upload.assert_called_once()
        resumed_upload.assert_not_called()
        with patch.object(FINALIZER, "reconciliation_directory", return_value=state):
            plan = FINALIZER.batch_plan([ADVISORY], self.ledger, self.args.signed_inputs, self.args.replay_trust_dir)
        self.assertEqual(plan["counts"], {"reconciliation_required": 1})
        self.assertEqual(plan["groups"], [])


class RuntimeMetadataTest(unittest.TestCase):
    def test_distinguishes_raw_runtime_and_packaged_runtime(self):
        """The signed publisher input is a raw manifest-first Runtime TAR."""
        manifest = {"namespace": "fixture", "name": "defensive-fixture", "version": "0.1.0"}
        contents = json.dumps(manifest).encode()
        with TemporaryDirectory() as scratch:
            runtime_path = Path(scratch) / "runtime.tar"
            package_path = Path(scratch) / "fixture.epatch"
            with tarfile.open(runtime_path, "w:") as runtime:
                member = tarfile.TarInfo("manifest.json")
                member.size = len(contents)
                runtime.addfile(member, BytesIO(contents))
            with tarfile.open(package_path, "w:") as package:
                package.add(runtime_path, arcname="runtime.tar")

            self.assertEqual(FINALIZER.read_manifest(runtime_path), manifest)
            self.assertEqual(FINALIZER.read_manifest(package_path, packed=True), manifest)

    def test_normalizes_invalid_empty_and_non_object_runtime_archives(self):
        with TemporaryDirectory() as scratch:
            path = Path(scratch) / "malformed.tar"
            path.write_bytes(b"malformed")
            with self.assertRaisesRegex(ValueError, "invalid Runtime manifest"):
                FINALIZER.read_manifest(path)
            with tarfile.open(path, "w:"):
                pass
            with self.assertRaisesRegex(ValueError, "must start with a regular manifest file"):
                FINALIZER.read_manifest(path)
            with self.assertRaisesRegex(ValueError, "invalid Runtime manifest"):
                FINALIZER.read_manifest(path, packed=True)
            with tarfile.open(path, "w:") as runtime:
                member = tarfile.TarInfo("manifest.json")
                member.size = 2
                runtime.addfile(member, BytesIO(b"[]"))
            with self.assertRaisesRegex(ValueError, "must contain a JSON object"):
                FINALIZER.read_manifest(path)


class InventorySnapshotTest(unittest.TestCase):
    def setUp(self):
        self.directory = Path(self.enterContext(TemporaryDirectory()))
        (self.directory / "docs").mkdir()
        self.inventory = self.directory / "docs" / "epatch-migration.csv"
        self.proof = self.directory / "placeholder.der"
        self.proof.touch()
        self.row = {"advisory": ADVISORY, "qualification_status": "qualified",
                    "qualification_note": "existing qualification", "publisher_namespace": "fixture",
                    "patch_contract_sha256": "a" * 64}
        self.enterContext(patch.object(PACKER, "ROOT", self.directory))
        self.enterContext(patch.object(PACKER, "catalogue_ids", return_value=[ADVISORY]))
        self.write_inventory(self.row)

    def write_inventory(self, row):
        with self.inventory.open("w", encoding="utf-8", newline="") as handle:
            writer = DictWriter(handle, fieldnames=list(row))
            writer.writeheader()
            writer.writerow(row)

    def packer_args(self):
        return ["pack-epatch-catalogue.py", "--inputs", str(self.directory),
                "--output", str(self.directory / "output"), "--proof-public-key", str(self.proof),
                "--contract-sha256", self.row["patch_contract_sha256"],
                "--replay-trust-dir", str(self.directory), "--publish", "--advisory", ADVISORY,
                "--expected-inventory-row-sha256", inventory_row_sha256(self.row)]

    def test_packer_refuses_inventory_drift_before_whoami(self):
        self.write_inventory(self.row | {"qualification_note": "concurrent change"})
        diagnostic = StringIO()
        with (patch("sys.argv", self.packer_args()), redirect_stderr(diagnostic),
              patch.object(PACKER, "run_cli") as cli):
            with self.assertRaises(SystemExit) as refusal:
                PACKER.main()
        self.assertEqual(refusal.exception.code, 2)
        self.assertIn("inventory row changed before publication", diagnostic.getvalue())
        cli.assert_not_called()

    def test_packer_uses_the_pinned_snapshot_after_whoami(self):
        def whoami(*args):
            self.assertEqual(args[1:], ("whoami", "--public"))
            self.write_inventory(self.row | {"qualification_note": "change after snapshot"})
            return '{"namespace":"fixture"}'

        with (patch("sys.argv", self.packer_args()), redirect_stdout(StringIO()),
              patch.object(PACKER, "run_cli", side_effect=whoami),
              patch.object(PACKER, "pack_advisory", return_value={"status": "packed"}),
              patch.object(PACKER, "replay_bundle", return_value="inert"),
              patch.object(PACKER, "publish_bundle", return_value={}) as publish):
            self.assertEqual(PACKER.main(), 0)
        self.assertEqual(publish.call_args.args[-2], self.row)

    def test_finalizer_reports_errors_without_rewriting_inventory(self):
        self.write_inventory(self.row | {"qualification_status": "blocked", "qualification_note": "original"})
        original = self.inventory.read_bytes()
        args = ["finalize-epatch-catalogue.py", "--advisory", ADVISORY,
                "--signed-inputs", str(self.directory), "--output", str(self.directory),
                "--proof-public-key", str(self.proof), "--contract-sha256", "a" * 64,
                "--sphinx-version", "0.13.0", "--sphinx-image-digest", "sha256:" + "b" * 64]
        with (patch("sys.argv", args), redirect_stdout(StringIO()),
              patch.object(FINALIZER, "INVENTORY", self.inventory),
              patch.object(FINALIZER, "advisory_identifiers", return_value=[ADVISORY]),
              patch.object(FINALIZER, "stage_source", return_value={"status": "error", "error": "refused"})):
            self.assertEqual(FINALIZER.main(), 1)
        self.assertEqual(self.inventory.read_bytes(), original)


if __name__ == "__main__":
    unittest.main()
