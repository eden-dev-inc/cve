#!/usr/bin/env python3
"""Offline catalogue tests with inert files, disposable identities and a verifier test double."""

from copy import deepcopy
import csv
from hashlib import sha256
import importlib
import json
from pathlib import Path
import subprocess
import tarfile
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import catalogue_layouts

from epatch_catalogue_receipt import coverage_digest
from epatch_inventory_identity import RUNTIME_COLUMNS, RUNTIME_RECEIPTS, inventory_row_sha256
from epatch_runtime_receipt import members, reconcile_runtime

FINALIZER = importlib.import_module("finalize-epatch-catalogue")
INVENTORY = importlib.import_module("check-epatch-inventory")
ADVISORY = "CVE-2099-1000"
ORG = "11111111-1111-4111-8111-111111111111"
KEY = "22222222-2222-4222-8222-222222222222"
VERSION = "33333333-3333-4333-8333-333333333333"
SOFTWARE = "44444444-4444-4444-8444-444444444444"
AUTHOR = "55555555-5555-4555-8555-555555555555"
# Check the subprocess boundary. Only the separately pinned Eden verifier can verify a release.
VERIFIER = b"""
import {readFileSync} from "node:fs"
const [runtime, receipt, org, id, statement, source, publisher] = process.argv.slice(2)
if (JSON.parse(readFileSync(receipt)).statement.organization.id !== id ||
    readFileSync(org, "utf8") !== "test org" || readFileSync(publisher, "utf8") !== "test publisher" ||
    JSON.parse(readFileSync(statement)).signature !== "test" ||
    !readFileSync(runtime).length || !readFileSync(source).length) process.exit(1)
console.log("Verified publisher signature with original ML-DSA-65 key")
"""


def digest(data):
    return sha256(data).hexdigest()


def encode(data):
    return json.dumps(data, sort_keys=True, separators=(",", ":")).encode()


def archive(files):
    """Use the same exact two-block trailer as the CLI."""
    result = bytearray()
    for name, data in files:
        entry = tarfile.TarInfo(name)
        entry.size = len(data)
        result.extend(entry.tobuf(format=tarfile.USTAR_FORMAT))
        result.extend(data)
        result.extend(bytes(-len(data) % 512))
    return bytes(result) + bytes(1024)


class RuntimeFixture(unittest.TestCase):
    CAPABILITIES = 11

    def setUp(self):
        scratch = TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.root = root = Path(scratch.name)
        self.directory = directory = root / ADVISORY
        directory.mkdir()
        name, version = "example-module", "0.1.0"
        path = f"projects/{name}/src/lib.rs"
        callback = b"// inert test input\n"
        readme, license_text, module = b"Fixture\n", b"MIT\n", b"inert bytes"
        (root / path).parent.mkdir(parents=True)
        (root / path).write_bytes(callback)
        (root / "projects" / name / "README.md").write_bytes(readme)
        (root / "projects" / name / "LICENSE").write_bytes(license_text)
        git = ["git", "-c", "user.name=Test", "-c", "user.email=fixture@example.invalid",
               "-c", "core.hooksPath=/dev/null", "-c", "commit.gpgsign=false"]
        for args in (["init", "-q"], ["add", "projects"], ["commit", "-qm", "Inert fixture"]):
            subprocess.check_call(git + args, cwd=root)
        commit = subprocess.check_output(git + ["rev-parse", "HEAD"], cwd=root, text=True).strip()
        self.plan = dict(advisory=ADVISORY, module=name, candidate_version=version, eligibility="local",
                         migration="qualified", sdk_archive_sha256=digest(b"sdk"), source=path,
                         source_sha256=digest(callback), required_capabilities=self.CAPABILITIES,
                         profile="native-http-proof-v1", abi_version=1,
                         stage="request", required_inputs=0, state_bytes=0,
                         entrypoint="eden_http_proof_remediation_v1")
        self.row = row = dict.fromkeys(INVENTORY.FIELDS.union(RUNTIME_COLUMNS), "")
        row.update(advisory=ADVISORY, source_path=f"cve/{ADVISORY}", release_source_commit=commit,
                   pinned_source_commit=INVENTORY.SOURCE_COMMIT, pinned_source_tree_sha="a" * 40,
                   release_mode="without_lean", qualification_status="qualified", package_name=name,
                   package_version=version, publisher_namespace="org/" + ORG, transport="http1",
                   patch_api_version="1.0.0", sphinx_version="1.0.0", sphinx_image_digest="sha256:" + digest(b"image"),
                   runtime_activation_receipt_sha256=digest(b"installed"), abi_sdk_sha256=digest(b"sdk"))
        candidate = root / row["source_path"] / "http-request-filter/epatch/candidate.json"
        candidate.parent.mkdir(parents=True)
        candidate.write_bytes(encode(self.plan))
        target = dict(software_id=SOFTWARE, affected_versions="<1.0.0", cve_ids=[ADVISORY])
        (directory / "targets.json").write_bytes(encode([target]))
        row["coverage_sha256"] = coverage_digest(directory / "targets.json")
        self.manifest = manifest = dict(
            schema_version=1, name=name, version=version, namespace="org/" + ORG, advisory=ADVISORY,
            publisher=dict(id=ORG, kind="research_org"), visibility="public", tenant_id=None, kind="rust_module",
            researchers=[dict(researcher_id=AUTHOR, role="author")],
            protocol="http", runtime_requirement="sphinx-http1-isolated-v1", artifact_sha256=digest(module),
            artifact_bytes=len(module), readme_sha256=digest(readme), permissions=[], signatures=[], license="MIT",
            remediation=dict(profile="http1-sdk-isolated-v1", version=1,
                             policy=dict(sdk_sha256=digest(b"sdk"), target="x86_64-unknown-linux-gnu")),
            compatibility=dict(stage="request", capabilities=self.CAPABILITIES, entrypoint=self.plan["entrypoint"],
                               required_inputs=0, native_manifest=None, native_manifest_sha256=None))
        files = [("manifest.json", encode(manifest)), ("README.md", readme), ("LICENSE", license_text),
                 ("patches/patch.bin", module)]
        self.runtime = runtime = archive([(f"{name}-{version}/{k}", v) for k, v in files])
        source = archive([("LICENSE", license_text), ("README.md", readme), ("src/lib.rs", callback)])
        (directory / "source.tar").write_bytes(source)
        self.download = root / f"{VERSION}.tar"
        self.download.write_bytes(runtime)
        publisher = encode(dict(statement=dict(key_id=KEY, key_fingerprint="sha256:" + digest(b"test publisher")),
                                signature="test"))
        bundle = archive([("publisher-statement.json", publisher), ("runtime.tar", runtime)])
        (directory / "release.epatch").write_bytes(bundle)
        row.update(artifact_sha256=digest(module), runtime_archive_sha256=digest(runtime),
                   publisher_source_sha256=digest(source), epatch_sha256=digest(bundle),
                   publisher_public_key_sha256=digest(b"test publisher"), organization_public_key_sha256=digest(b"test org"))
        statement = dict(type="eden.patch-registry.release.v2", version_id=VERSION, organization=dict(id=ORG),
                         submitted_by=dict(id=AUTHOR),
                         namespace="org/" + ORG, name=name, version=version, visibility="public",
                         archive_sha256=digest(runtime), source_commit="https://github.com/eden-dev-inc/cve/commit/" + commit,
                         coverage_sha256=row["coverage_sha256"])
        self.version = dict(id=VERSION, status="ready", admission="awaiting_verification", archive_sha256=digest(runtime),
                            artifact_sha256=digest(module), namespace="org/" + ORG, organization_id=ORG,
                            manifest_sha256=digest(encode(manifest)), manifest=manifest, proof_status="unsigned",
                            readme_sha256=digest(readme), claimed_cve_ids=[ADVISORY],
                            researchers=[dict(id=AUTHOR, role="author", identity_verified=True)],
                            provenance=dict(organization=dict(id=ORG), submitted_by=dict(id=AUTHOR),
                                            source_commit=statement["source_commit"]),
                            lean_verification="absent", publisher_key_fingerprint="sha256:" + digest(b"test publisher"),
                            coverage=[dict(software=dict(id=SOFTWARE), affected_versions="<1.0.0", claimed_cve_ids=[ADVISORY])],
                            countersignature=dict(statement=statement))
        self.metadata = root / f"{VERSION}.json"
        self.metadata.write_bytes(encode(dict(version=self.version)))
        self.pull = root / f"{VERSION}.pull.json"
        self.pull.write_bytes(encode(dict(operation="patch_pull", archive=dict(version_id=VERSION,
                                          sha256=digest(runtime), size_bytes=len(runtime)))))
        (root / "org.der").write_bytes(b"test org")
        (root / "publisher.der").write_bytes(b"test publisher")
        (root / "verifier.mjs").write_bytes(VERIFIER)
        self.trust = dict(environment="production", authorization="organization_detached_without_lean",
                          organization_id=ORG, organization_public_key_path="org.der",
                          organization_public_key_sha256=row["organization_public_key_sha256"],
                          publisher_key_id=KEY, publisher_public_key_path="publisher.der",
                          publisher_public_key_sha256=row["publisher_public_key_sha256"],
                          approved_row_sha256=inventory_row_sha256(row),
                          verifier_path="verifier.mjs", verifier_sha256=digest(VERIFIER))
        self.trust_path = root / "trust.json"
        self.trust_path.write_bytes(encode(self.trust))

    def readback(self):
        return reconcile_runtime(self.row, self.plan, VERSION, self.directory, self.root, self.trust_path, self.root)


class RuntimeTest(RuntimeFixture):
    def test_recovery_is_offline_and_idempotent(self):
        args = SimpleNamespace(signed_inputs=self.root, registry_metadata_dir=self.root, reconcile_runtime=VERSION,
                               receipt_trust=self.trust_path)
        ledger = SimpleNamespace(by_advisory={ADVISORY: self.row})
        with patch.object(FINALIZER, "ROOT", self.root), patch.object(FINALIZER, "load_inventory", return_value=[self.row]), \
                patch.object(FINALIZER, "stage_source", return_value={"status": "ok"}):
            plan = FINALIZER.batch_plan([ADVISORY], ledger, self.root, None)
            self.assertEqual(plan["counts"], {"runtime_readback_required": 1})
            self.assertEqual(plan["groups"], [])
            self.assertEqual(FINALIZER.finalize(ADVISORY, ledger, args, publish=True)["status"], "blocked")
            first = FINALIZER.runtime_update(ADVISORY, ledger, args)
            FINALIZER.start_publication(self.row, self.root)
            journal = FINALIZER.publication_attempt_path(FINALIZER.reconciliation_directory(), self.row)
            before = journal.read_bytes()
            self.assertEqual(FINALIZER.runtime_update(ADVISORY, ledger, args), first)
            self.assertEqual(journal.read_bytes(), before)
            self.assertEqual(first["registry_version_uuid"], VERSION)
            self.assertEqual(first.pop("expected_inventory_row_sha256"), inventory_row_sha256(self.row))
            self.assertEqual(set(first), {"qualification_status", "registry_version_uuid", *RUNTIME_RECEIPTS})
            self.assertEqual(INVENTORY.check_release({**self.row, **first}, "published"), [])
            journal.write_bytes(encode({**json.loads(before), "registry_version_uuid": SOFTWARE}))
            with self.assertRaisesRegex(ValueError, "conflicting"):
                FINALIZER.runtime_update(ADVISORY, ledger, args)

    def test_inventory_keeps_proof_identity_and_holds(self):
        old = {k: v for k, v in self.row.items() if k not in RUNTIME_COLUMNS}
        self.assertEqual(inventory_row_sha256(dict.fromkeys(RUNTIME_COLUMNS, "") | old), digest(encode(old)))
        self.assertTrue(INVENTORY.check_release(old, "qualified"))
        self.assertEqual(INVENTORY.check_release(self.row, "qualified"), [])
        for changes in ({"proof_sha256": "2" * 64}, {"patch_contract_sha256": "3" * 64}, {"transport": "http3"},
                        {"runtime_activation_receipt_sha256": ""}, {"release_mode": "draft"},
                        {"registry_version_uuid": VERSION}, {"release_mode": ""}):
            with self.subTest(changes=changes):
                self.assertTrue(INVENTORY.check_release(self.row | changes, "qualified"))
        self.assertTrue(INVENTORY.check_release(self.row, "published"))
        path = self.root / "ledger.csv"
        for status in ("pending", "blocked", "qualified"):
            with path.open("w", newline="") as out:
                writer = csv.DictWriter(out, list(self.row))
                writer.writeheader()
                writer.writerow(self.row | {"qualification_status": status, "qualification_note": "test"})
            sources = {ADVISORY: (INVENTORY.SOURCE_COMMIT, self.row["pinned_source_tree_sha"])}
            errors, _ = INVENTORY.check_inventory(path, sources)
            self.assertEqual(bool(errors), status != "qualified")

    def test_supplement_cannot_reuse_a_migration_release(self):
        published = self.row | self.readback() | {"qualification_status": "published"}
        path = self.root / "inventory.csv"
        with path.open("w", newline="") as stream:
            writer = csv.DictWriter(stream, list(published))
            writer.writeheader()
            writer.writerow(published)
        owners = {}
        sources = {ADVISORY: (INVENTORY.SOURCE_COMMIT, self.row["pinned_source_tree_sha"])}
        errors, _ = INVENTORY.check_inventory(path, sources, owners=owners)
        self.assertEqual(errors, [])
        with INVENTORY.SUPPLEMENT.open() as stream:
            extra = next(r for r in csv.DictReader(stream) if r["advisory"] == "CVE-2026-102265")
        source_fields = ("advisory", "source_path", "pinned_source_commit", "pinned_source_tree_sha")
        extra.update({k: v for k, v in published.items() if k not in source_fields})
        with path.open("w", newline="") as stream:
            writer = csv.DictWriter(stream, list(extra))
            writer.writeheader()
            writer.writerow(extra)
        with patch.object(INVENTORY, "check_supplement") as check:
            additions = {extra["advisory"]: (INVENTORY.SUPPLEMENT_COMMIT, extra["pinned_source_tree_sha"])}
            errors, _ = INVENTORY.check_inventory(path, additions, owners=owners, supplement=[])
        self.assertEqual(len(errors), 2)
        self.assertTrue(all("already recorded for " + ADVISORY in message for message in errors))
        check.assert_not_called()

    def test_rejects_missing_or_different_inputs(self):
        for path in (self.download, self.metadata, self.pull, self.directory / "source.tar",
                     self.directory / "release.epatch", self.directory / "targets.json",
                     self.root / "publisher.der", self.root / "org.der", self.root / "verifier.mjs"):
            with self.subTest(name=path.name):
                contents = path.read_bytes()
                path.unlink()
                with self.assertRaises(OSError):
                    self.readback()
                path.write_bytes(contents[:-1] + b"!")
                with self.assertRaises(ValueError):
                    self.readback()
                path.write_bytes(contents)
        original = json.loads(self.pull.read_bytes())
        for fields in ({"registry": "other"}, {"distribution_only": True}, {"archive": original["archive"] | {"version_id": ORG}}):
            self.pull.write_bytes(encode(original | fields))
            with self.assertRaises(ValueError):
                self.readback()

    def test_rejects_ineligible_or_mismatched_releases(self):
        for changes in ({"proof_status": "signed"}, {"lean_verification": "pending"}, {"status": "withdrawn"},
                        {"environment": "development"}, {"claimed_cve_ids": []}, {"distribution_only": True},
                        {"provenance": self.version["provenance"] | {"evidence": {"tier": "t1_replay"}}},
                        {"installable": False}, {"id": ORG},
                        {"organization_id": KEY}, {"coverage": []}, {"admission": "revoked"},
                        {"manifest": self.manifest | {"schema_version": True}}):
            with self.subTest(change=changes):
                self.metadata.write_bytes(encode(dict(version=self.version | changes)))
                with self.assertRaises(ValueError):
                    self.readback()
        for field in ("version_id", "name", "source_commit", "coverage_sha256"):
            altered = deepcopy(self.version)
            altered["countersignature"]["statement"][field] = "other"
            self.metadata.write_bytes(encode(dict(version=altered)))
            with self.assertRaises(ValueError):
                self.readback()

    def test_requires_matching_registry_provenance(self):
        original = self.version["provenance"]
        for value in (None, {}, False, original | {"organization": None},
                      original | {"organization": {"id": KEY}}, original | {"source_commit": None},
                      original | {"source_commit": original["source_commit"] + "0"},
                      original | {"submitted_by": {}}, original | {"submitted_by": {"id": KEY}}):
            with self.subTest(provenance=value):
                self.metadata.write_bytes(encode(dict(version=self.version | {"provenance": value})))
                with self.assertRaises(ValueError):
                    self.readback()
        missing = deepcopy(self.version)
        del missing["provenance"]
        self.metadata.write_bytes(encode(dict(version=missing)))
        with self.assertRaises(ValueError):
            self.readback()

    def test_display_names_are_not_account_identifiers(self):
        version = deepcopy(self.version)
        version["provenance"]["submitted_by"].update(display_name="Updated name", github_login="updated")
        version["provenance"]["organization"]["name"] = "New name"
        self.metadata.write_bytes(encode(dict(version=version)))
        self.assertEqual(self.readback()["registry_version_uuid"], VERSION)

    def test_requires_attributed_submitter(self):
        for submitter in (None, {}, {"id": KEY}):
            with self.subTest(submitter=submitter):
                version = deepcopy(self.version)
                version["countersignature"]["statement"]["submitted_by"] = submitter
                version["provenance"]["submitted_by"] = submitter
                version["researchers"] = [dict(id=KEY, role="author", identity_verified=True)]
                self.metadata.write_bytes(encode(dict(version=version)))
                with self.assertRaises(ValueError):
                    self.readback()
        for people in ([], [dict(id=KEY)], [dict(id=AUTHOR, identity_verified=False)]):
            with self.subTest(researchers=people):
                self.metadata.write_bytes(encode(dict(version=self.version | {"researchers": people})))
                with self.assertRaises(ValueError):
                    self.readback()

    def test_refuses_hold_relabel_and_incompatible_source(self):
        for changes in ({"guard_hold": "held"}, {"migration": "blocked"}, {"eligibility": "withdrawn"},
                        {"required_capabilities": 15}, {"source_sha256": digest(b"changed")}):
            with self.subTest(change=changes), self.assertRaises(ValueError):
                reconcile_runtime(self.row, self.plan | changes, VERSION, self.directory, self.root,
                                  self.trust_path, self.root)
        for changes in ({"qualification_status": "published"}, {"release_mode": ""},
                        {"release_source_commit": "a" * 40}, {"runtime_activation_receipt_sha256": ""}):
            with self.subTest(change=changes), self.assertRaises(ValueError):
                reconcile_runtime(self.row | changes, self.plan, VERSION, self.directory, self.root,
                                  self.trust_path, self.root)

    def test_conflicting_journal_and_duplicate_versions_stop_recovery(self):
        args = SimpleNamespace(signed_inputs=self.root, registry_metadata_dir=self.root, reconcile_runtime=VERSION,
                               receipt_trust=self.trust_path)
        ledger = SimpleNamespace(by_advisory={ADVISORY: self.row})
        with patch.object(FINALIZER, "ROOT", self.root), patch.object(FINALIZER, "stage_source", return_value={"status": "ok"}):
            with patch.object(FINALIZER, "load_inventory", return_value=[self.row, {"registry_version_uuid": VERSION}]):
                with self.assertRaisesRegex(ValueError, "already recorded"):
                    FINALIZER.runtime_update(ADVISORY, ledger, args)
            with patch.object(FINALIZER, "load_inventory", return_value=[self.row | {"qualification_status": "blocked"}]):
                with self.assertRaisesRegex(ValueError, "qualification changed"):
                    FINALIZER.runtime_update(ADVISORY, ledger, args)
            with patch.object(FINALIZER, "reconcile_runtime", side_effect=lambda *args: FINALIZER.start_publication(self.row, self.root)):
                with self.assertRaisesRegex(ValueError, "journal changed"):
                    FINALIZER.runtime_update(ADVISORY, ledger, args)

    def test_independent_authorization_and_signature_required(self):
        for changes in ({"authorization": "managed"}, {"environment": "staging"}, {"approved_row_sha256": "a" * 64},
                        {"publisher_key_id": ORG}, {"organization_id": KEY}):
            self.trust_path.write_bytes(encode(self.trust | changes))
            with self.assertRaises(ValueError):
                self.readback()
        for verifier in (b"process.exit(1)", b"console.log('Verified organization only')"):
            (self.root / "verifier.mjs").write_bytes(verifier)
            self.trust_path.write_bytes(encode(self.trust | {"verifier_sha256": digest(verifier)}))
            with self.assertRaises(ValueError):
                self.readback()

    def test_exact_archive_shape(self):
        for data in (archive([("other", b"x")]), archive([("ok", b"x"), ("extra", b"y")]),
                     archive([("ok", b"x")]) + b"unexpected", b"invalid"):
            with self.assertRaises(ValueError):
                members(data, ["ok"])


class EditableRuntimeTest(RuntimeFixture):
    CAPABILITIES = 15

    def test_editor_needs_both_review_and_exact_signed_declaration(self):
        with self.assertRaisesRegex(ValueError, "capabilities"):
            self.readback()
        pin = (self.plan["module"], self.plan["source_sha256"])
        with patch.dict(catalogue_layouts.EDIT_PROJECTS, {ADVISORY: pin}):
            self.assertEqual(self.readback()["registry_version_uuid"], VERSION)
            original = self.plan
            for change in ({"required_capabilities": 11}, {"required_capabilities": 15.0},
                           {"source_sha256": "a" * 64}, {"profile": "other"},
                           {"entrypoint": "other"}, {"abi_version": True}, {"guard_hold": True}):
                self.plan = original | change
                with self.subTest(change=change), self.assertRaises(ValueError):
                    self.readback()
        self.plan = original | {"required_capabilities": 11}
        with self.assertRaisesRegex(ValueError, "Runtime compatibility"):
            self.readback()


if __name__ == "__main__":
    unittest.main()
