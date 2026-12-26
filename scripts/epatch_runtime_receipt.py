"""Offline recovery of a qualified, publisher-signed HTTP/1 Runtime by immutable ID."""

from hashlib import sha256
from io import BytesIO
import json
import os
import subprocess
import tarfile

from catalogue_layouts import EDIT_PROJECTS, GUARD_HOLDS, WITHDRAWN, reviewed_editor

from epatch_catalogue_receipt import (
    KIB, MIB, canonical_uuid, check_digest, compact_json, coverage_digest,
    normalized_coverage_digest, read_bounded_file, read_json, read_receipt_trust,
    verify_snapshots,
)
from epatch_inventory_identity import RUNTIME_MODE, inventory_row_sha256


def require_fields(data, expected, role):
    """Compare signed coordinates without accepting missing fields or JSON booleans as integers."""
    actual = {k: data[k] for k in expected if k in data} if isinstance(data, dict) else None
    if json.dumps(actual, sort_keys=True, allow_nan=False) != json.dumps(expected, sort_keys=True, allow_nan=False):
        raise ValueError(f"{role} differs from the approved release")


def require_hosted_receipt(data):
    """The first-party CLI omits a Registry profile. Trust also pins both production keys."""
    if ("registry" in data or data.get("environment", "production") != "production"
            or data.get("distribution_only", False) is not False or data.get("installable", True) is not True):
        raise ValueError("expected a hosted production Runtime receipt")


def members(data, names):
    """Read only the exact, ordered regular files of a CLI archive. Never extract paths."""
    try:
        with tarfile.open(fileobj=BytesIO(data), mode="r:") as archive:
            result = []
            offset = 0
            for name in names:
                entry = archive.next()
                if (entry is None or entry.name != name or entry.type != tarfile.REGTYPE
                        or entry.offset_data != offset + 512 or not 0 < entry.size <= len(data)
                        or entry.pax_headers or entry.sparse is not None):
                    raise ValueError("unexpected release archive member")
                with archive.extractfile(entry) as stream:
                    result.append(stream.read())
                offset = entry.offset_data + (entry.size + 511) // 512 * 512
            if len(data) != offset + 1024 or any(data[offset:]):
                raise ValueError("unexpected release archive trailer")
            return result
    except tarfile.TarError as error:
        raise ValueError("invalid release archive") from error


def check_package(row, plan, runtime, source, organization, root):
    """Bind the inert module, SDK and published source to the reviewed Git tree."""
    prefix = f'{row["package_name"]}-{row["package_version"]}/'
    raw, readme, license_text, artifact = members(
        runtime, [prefix + path for path in ("manifest.json", "README.md", "LICENSE", "patches/patch.bin")])
    if len(raw) > 32 * KIB:
        raise ValueError("unexpected Runtime manifest size")
    package = read_json(raw, dict, "Runtime manifest")
    require_fields(package, {
        "schema_version": 1, "name": row["package_name"], "version": row["package_version"],
        "advisory": row["advisory"], "namespace": row["publisher_namespace"],
        "publisher": {"id": organization, "kind": "research_org"}, "visibility": "public", "tenant_id": None,
        "kind": "rust_module", "protocol": "http", "runtime_requirement": "sphinx-http1-isolated-v1",
        "artifact_sha256": row["artifact_sha256"], "artifact_bytes": len(artifact),
        "readme_sha256": sha256(readme).hexdigest(), "license": "MIT", "permissions": [], "signatures": [],
    }, "Runtime manifest")
    if "evidence_tier" in package or license_text != (package["license"] + "\n").encode():
        raise ValueError("unexpected Runtime tier or license")
    require_fields(package["remediation"], {
        "profile": "http1-sdk-isolated-v1", "version": 1,
        "policy": {"sdk_sha256": row["abi_sdk_sha256"], "target": "x86_64-unknown-linux-gnu"},
    }, "isolated HTTP/1 declaration")
    require_fields(package["compatibility"], {
        "stage": "request", "capabilities": plan["required_capabilities"],
        "entrypoint": plan["entrypoint"], "required_inputs": 0,
        "native_manifest": None, "native_manifest_sha256": None,
    }, "Runtime compatibility")
    check_digest(artifact, row["artifact_sha256"], "module")
    notice, original_readme, callback = members(source, ("LICENSE", "README.md", "src/lib.rs"))
    check_digest(callback, plan["source_sha256"], "publisher source")
    path = f'projects/{row["package_name"]}/src/lib.rs'
    if plan["source"] != path or original_readme != readme:
        raise ValueError("source path or README differs from the approved release")
    project = f'projects/{row["package_name"]}/'
    for name, data in (("LICENSE", notice), ("README.md", readme), ("src/lib.rs", callback)):
        blob = subprocess.check_output(
            ["git", "--no-replace-objects", "rev-parse", "--verify", f'{row["release_source_commit"]}:{project}{name}'],
            cwd=root, env={**os.environ, "GIT_NO_LAZY_FETCH": "1", "GIT_ALLOW_PROTOCOL": ""},
            stderr=subprocess.DEVNULL, timeout=15).strip()
        actual = subprocess.check_output(["git", "hash-object", "--stdin"], input=data, cwd=root, timeout=15).strip()
        if actual != blob:
            raise ValueError(f"publisher {name} differs from the release commit")
    return package, sha256(raw).hexdigest()


def check_provenance(version, statement, package):
    """Match immutable identities. Display names and GitHub handles can change."""
    provenance = version.get("provenance")
    require_fields(provenance, {"source_commit": statement["source_commit"]}, "Registry provenance")
    require_fields(provenance.get("organization"), {"id": statement["organization"]["id"]},
                   "Registry provenance organization")
    submitter = statement.get("submitted_by")
    author = canonical_uuid(submitter.get("id") if isinstance(submitter, dict) else None, "signed submitter")
    require_fields(provenance.get("submitted_by"), {"id": author}, "Registry provenance submitter")
    credited = package.get("researchers")
    if not isinstance(credited, list) or not any(
            isinstance(person, dict) and person.get("researcher_id") == author for person in credited):
        raise ValueError("signed submitter is absent from the approved Runtime manifest")
    researchers = version.get("researchers")
    if not isinstance(researchers, list) or not any(
            isinstance(person, dict) and person.get("id") == author and person.get("identity_verified") is True
            for person in researchers):
        raise ValueError("Registry attribution lacks the verified submitter")
    if provenance.get("evidence") is not None or version.get("evidence_tier") is not None:
        raise ValueError("unexpected tier evidence")


def check_version(row, version, version_id, organization, package, manifest_digest):
    """Join the ready version and active submitted targets to the countersigned coordinates."""
    require_fields(version, {
        "id": version_id, "status": "ready", "admission": "awaiting_verification",
        "archive_sha256": row["runtime_archive_sha256"], "artifact_sha256": row["artifact_sha256"],
        "namespace": row["publisher_namespace"], "organization_id": organization,
        "manifest_sha256": manifest_digest, "manifest": package, "readme_sha256": package["readme_sha256"],
        "proof_status": "unsigned",
        "lean_verification": "absent", "publisher_key_fingerprint": "sha256:" + row["publisher_public_key_sha256"],
    }, "Registry version")
    require_hosted_receipt(version)
    targets = [{"software_id": item["software"]["id"], "affected_versions": item["affected_versions"],
                "cve_ids": item["claimed_cve_ids"]} for item in version["coverage"]]
    claimed = sorted({cve for item in targets for cve in item["cve_ids"]})
    if (normalized_coverage_digest(targets) != row["coverage_sha256"] or version.get("claimed_cve_ids") != claimed
            or (row["advisory"].startswith("CVE-") and any(
                row["advisory"] not in item["cve_ids"] for item in targets))):
        raise ValueError("Registry targets differ from the approved advisory")
    receipt = version["countersignature"]
    require_fields(receipt["statement"], {
        "type": "eden.patch-registry.release.v2", "version_id": version_id,
        "namespace": row["publisher_namespace"], "name": row["package_name"], "version": row["package_version"],
        "visibility": "public", "archive_sha256": row["runtime_archive_sha256"],
        "source_commit": "https://github.com/eden-dev-inc/cve/commit/" + row["release_source_commit"],
        "coverage_sha256": row["coverage_sha256"],
    }, "Registry countersignature")
    require_fields(receipt["statement"]["organization"], {"id": organization}, "signing organization")
    check_provenance(version, receipt["statement"], package)
    return compact_json(receipt).encode()


def reconcile_runtime(row, plan, version_id, directory, metadata_dir, trust_path, root):
    """Return evidence for a proposed row. No login, submit, retry, journal or ledger writes."""
    version_id = canonical_uuid(version_id, "Registry version")
    if row.get("release_mode") != RUNTIME_MODE or row["qualification_status"] != "qualified":
        raise ValueError("signed Runtime reconciliation requires an explicitly qualified without_lean row")
    require_fields(plan, {
        "advisory": row["advisory"], "module": row["package_name"], "candidate_version": row["package_version"],
        "eligibility": "local", "migration": "qualified", "sdk_archive_sha256": row["abi_sdk_sha256"],
        "stage": "request", "required_inputs": 0, "state_bytes": 0,
    }, "catalogue plan")
    name = plan["advisory"]
    mask = plan["required_capabilities"]
    regular = type(mask) is int and mask in (3, 11) and name not in EDIT_PROJECTS
    if (plan.get("guard_hold") or name in GUARD_HOLDS or name in WITHDRAWN
            or not (regular or reviewed_editor(plan))):
        raise ValueError("the module is on hold or requires capabilities outside the isolated profile")
    trust = read_receipt_trust(trust_path, runtime=True)
    organization = trust["organization_id"]
    expected = inventory_row_sha256(row)
    require_fields(trust, {
        "approved_row_sha256": expected, "publisher_public_key_sha256": row["publisher_public_key_sha256"],
        "organization_public_key_sha256": row["organization_public_key_sha256"],
    }, "independent signing approval")
    if row["publisher_namespace"] != "org/" + organization:
        raise ValueError("unexpected publishing organization")
    if coverage_digest(directory / "targets.json") != row["coverage_sha256"]:
        raise ValueError("approved targets changed")
    bundle = read_bounded_file(directory / "release.epatch", 18 * MIB)
    check_digest(bundle, row["epatch_sha256"], "signed Runtime package")
    statement, runtime = members(bundle, ("publisher-statement.json", "runtime.tar"))
    check_digest(runtime, row["runtime_archive_sha256"], "signed Runtime")
    source = read_bounded_file(directory / "source.tar", 16 * MIB)
    check_digest(source, row["publisher_source_sha256"], "publisher archive")
    envelope = read_json(statement, dict, "publisher statement")
    require_fields(envelope["statement"], {
        "key_id": trust["publisher_key_id"], "key_fingerprint": "sha256:" + trust["publisher_public_key_sha256"],
    }, "publisher key")
    package, manifest_digest = check_package(row, plan, runtime, source, organization, root)

    metadata = read_bounded_file(metadata_dir / f"{version_id}.json", 512 * KIB)
    response = read_json(metadata, dict, "Registry version")
    require_hosted_receipt(response)
    receipt = check_version(row, response["version"], version_id, organization, package, manifest_digest)
    download = read_bounded_file(metadata_dir / f"{version_id}.tar", 17 * MIB)
    if download != runtime:
        raise ValueError("entitled download differs from the qualified Runtime")
    raw = read_bounded_file(metadata_dir / f"{version_id}.pull.json", 512 * KIB)
    pull = read_json(raw, dict, "CLI download receipt")
    require_fields(pull, {"operation": "patch_pull"}, "CLI download operation")
    require_hosted_receipt(pull)
    require_hosted_receipt(pull["archive"])
    require_fields(pull["archive"], {"version_id": version_id, "sha256": row["runtime_archive_sha256"],
                   "size_bytes": len(download)}, "CLI download receipt")
    verify_snapshots(trust["node"], {
        "verify-release.mjs": trust["verifier"], "organization.der": trust["public_key"],
        "publisher.der": trust["publisher_key"], "runtime.tar": download,
        "countersignature.json": receipt, "publisher-statement.json": statement, "publisher-source.tar": source,
    }, organization)
    return {"registry_version_uuid": version_id, "registry_download_receipt_sha256": sha256(raw).hexdigest(),
            "registry_version_metadata_sha256": sha256(metadata).hexdigest(),
            "organization_countersignature_sha256": sha256(receipt).hexdigest()}
