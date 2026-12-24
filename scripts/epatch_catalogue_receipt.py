"""Bind a Registry countersignature to the exact Tier 1 catalogue attempt.

The caller supplies an authorized version readback and independently pinned
verification inputs. This module performs no Registry requests or ledger writes.
"""

from hashlib import sha256
from io import BytesIO
import json
import os
from pathlib import Path
import re
from shutil import which
import stat
import subprocess
import tarfile
from tempfile import TemporaryDirectory
from uuid import UUID


KIB = 1024
MIB = 1024 * KIB
TRUST_FIELDS = {"verifier_path", "verifier_sha256", "organization_id", "organization_public_key_path",
                "organization_public_key_sha256"}


def read_bounded_file(path, limit):
    """Read one regular file through a held descriptor, with a role-specific cap."""
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as handle:
        info = os.fstat(handle.fileno())
        if not stat.S_ISREG(info.st_mode) or not 0 < info.st_size <= limit:
            raise ValueError("receipt input must be a bounded regular file")
        data = handle.read(limit + 1)
    if len(data) != info.st_size:
        raise ValueError("receipt input changed while being read")
    return data


def unique_object(pairs):
    """Reject ambiguous duplicate keys before using signed or trust metadata."""
    value = dict(pairs)
    if len(value) != len(pairs):
        raise ValueError("receipt JSON contains duplicate keys")
    return value


def read_json(data, kind, role):
    """Decode one explicit JSON shape without surfacing untrusted input text."""
    try:
        value = json.loads(data.decode("utf-8"), object_pairs_hook=unique_object)
    except (ValueError, RecursionError) as error:
        raise ValueError(f"invalid {role} JSON") from error
    if not isinstance(value, kind):
        raise ValueError(f"invalid {role} JSON shape")
    return value


def check_digest(data, expected, role):
    """Require an exact independently supplied SHA-256 for these bytes."""
    actual = sha256(data).hexdigest()
    if actual != expected:
        raise ValueError(f"{role} digest differs from its required pin")
    return actual


def read_receipt_trust(trust_path, *, runtime=False):
    """Read and verify the private verifier script and trusted public DER key.

    Relative input paths are interpreted alongside the trust JSON. The returned
    bytes can be snapshotted without executing sources from the signed input tree.
    """
    trust_path = Path(trust_path)
    data = read_bounded_file(trust_path, 16 * KIB)
    trust = read_json(data, dict, "organization receipt trust")
    extra_fields = {"environment", "authorization", "publisher_public_key_path", "publisher_public_key_sha256",
                    "publisher_key_id", "approved_row_sha256"} if runtime else set()
    if (set(trust) != TRUST_FIELDS | extra_fields
            or any(not isinstance(value, str) or not value for value in trust.values())):
        raise ValueError("incomplete or unexpected organization receipt trust settings")
    publisher_trust = {}
    if runtime:
        if trust["environment"] != "production":
            raise ValueError("a test Registry cannot establish production publication")
        if trust["authorization"] != "organization_detached_without_lean":
            raise ValueError("independent approval for a detached release without Lean is required")
        publisher = read_bounded_file(trust_path.parent / trust["publisher_public_key_path"], 4 * KIB)
        publisher_trust = {
            "publisher_key": publisher,
            "publisher_key_id": canonical_uuid(trust["publisher_key_id"], "publisher key"),
            "publisher_public_key_sha256": check_digest(publisher, trust["publisher_public_key_sha256"], "publisher key"),
            "approved_row_sha256": trust["approved_row_sha256"],
        }
    node = which("node")
    if node is None:
        raise ValueError("organization receipt verification requires the approved Node runtime on PATH")
    verifier = read_bounded_file(trust_path.parent / trust["verifier_path"], 64 * KIB)
    public_key = read_bounded_file(trust_path.parent / trust["organization_public_key_path"], KIB)
    return {
        **publisher_trust,
        "verifier": verifier,
        "public_key": public_key,
        "node": str(Path(node).resolve()),
        "organization_id": canonical_uuid(trust["organization_id"], "trusted organization"),
        "organization_receipt_trust_sha256": sha256(data).hexdigest(),
        "organization_receipt_verifier_sha256": check_digest(verifier, trust["verifier_sha256"], "verifier script"),
        "organization_public_key_sha256": check_digest(public_key, trust["organization_public_key_sha256"], "organization public key"),
    }


def canonical_uuid(value, role):
    """Require a non-nil UUID suitable for comparing identities and naming files."""
    try:
        parsed = UUID(value)
    except (AttributeError, TypeError, ValueError) as error:
        raise ValueError(f"invalid {role} UUID") from error
    if not parsed.int or str(parsed) != value:
        raise ValueError(f"invalid {role} UUID")
    return value


def compact_json(value):
    """Encode the ordered JSON fields used for Registry coverage hashing."""
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"), allow_nan=False)


def coverage_digest(path):
    """Match the Registry's sorted, normalized target-array commitment."""
    targets = read_json(read_bounded_file(path, 32 * KIB), list, "coverage targets")
    return normalized_coverage_digest(targets)


def normalized_coverage_digest(targets):
    """Hash the same coordinates for the approved targets and the independent readback."""
    normalized = {}
    for target in targets:
        if not isinstance(target, dict) or set(target) - {"software_id", "affected_versions", "cve_ids"}:
            raise ValueError("invalid Registry coverage target")
        software = target.get("software_id")
        affected = target.get("affected_versions")
        cves = target.get("cve_ids", [])
        if (not isinstance(software, str) or not isinstance(affected, str) or not affected
                or not isinstance(cves, list) or not all(isinstance(cve, str) for cve in cves)):
            raise ValueError("invalid Registry coverage target")
        software = canonical_uuid(software.lower(), "coverage software")
        # JavaScript compares the serialized coordinates as UTF-16 code units.
        order_key = compact_json([software, affected]).encode("utf-16-be")
        if order_key in normalized or len(set(cves)) != len(cves):
            raise ValueError("duplicate Registry coverage target or CVE")
        normalized[order_key] = {"software_id": software, "affected_versions": affected, "cve_ids": sorted(cves)}
    if not normalized:
        raise ValueError("organization release lacks coverage targets")
    canonical = compact_json([normalized[key] for key in sorted(normalized)])
    return sha256(canonical.encode("utf-8")).hexdigest()


def downloaded_runtime(destination, row):
    """Read the Runtime member only from the exact qualified Registry bundle."""
    bundle = read_bounded_file(destination / "registry.epatch", 32 * MIB)
    check_digest(bundle, row["epatch_sha256"], "Registry bundle")
    try:
        with tarfile.open(fileobj=BytesIO(bundle), mode="r:") as archive:
            members = [member for member in archive if member.name == "runtime.tar"]
            if len(members) != 1 or not members[0].isfile() or not 0 < members[0].size <= 17 * MIB:
                raise ValueError("Registry bundle requires one bounded Runtime member")
            with archive.extractfile(members[0]) as handle:
                runtime = handle.read(17 * MIB + 1)
    except tarfile.TarError as error:
        raise ValueError("invalid Registry bundle TAR") from error
    check_digest(runtime, row["runtime_archive_sha256"], "Runtime member")
    try:
        with tarfile.open(fileobj=BytesIO(runtime), mode="r:") as archive:
            manifest = archive.next()
            if manifest is None or not manifest.isfile() or not 0 < manifest.size <= 32 * KIB:
                raise ValueError("Runtime requires one bounded initial manifest")
            with archive.extractfile(manifest) as handle:
                package = read_json(handle.read(), dict, "Runtime manifest")
    except tarfile.TarError as error:
        raise ValueError("invalid Runtime TAR") from error
    if package.get("evidence_tier", "t1_replay") != "t1_replay":
        raise ValueError("batch publication requires Tier 1 Runtime evidence")
    return runtime


def check_receipt_identity(record, row, destination, metadata, organization):
    """Join the signed version, successful CLI response and stored attempt."""
    version_id = record["registry_version_uuid"]
    raw = read_bounded_file(destination / "registry-publish.json", 512 * KIB)
    check_digest(raw, record["registry_publish_receipt_sha256"], "Registry publication response")
    replay = read_bounded_file(destination / "registry-replay" / "receipt.json", MIB)
    check_digest(replay, record["registry_replay_receipt_sha256"], "Registry replay receipt")
    response = read_json(raw, dict, "CLI publication response")
    release = response.get("release")
    expected_cli = {"version_id": version_id, "sha256": row["runtime_archive_sha256"],
                    "organization_id": organization, "namespace": row["publisher_namespace"],
                    "publisher_id": organization, "visibility": "public"}
    if (response.get("operation") != "patch_publish" or not isinstance(release, dict)
            or any(release.get(key) != value for key, value in expected_cli.items())):
        raise ValueError("CLI publication response differs from the exact organization release")
    version = metadata.get("version")
    if (not isinstance(version, dict) or version.get("id") != version_id or version.get("status") != "ready"
            or version.get("archive_sha256") != row["runtime_archive_sha256"]):
        raise ValueError("Registry readback differs from the exact ready version")
    receipt = version.get("countersignature")
    statement = receipt.get("statement") if isinstance(receipt, dict) else None
    commit = row["release_source_commit"]
    if not isinstance(commit, str) or not re.fullmatch(r"[0-9a-f]{40}", commit):
        raise ValueError("invalid catalogue release source commit")
    expected_statement = {"version_id": version_id, "namespace": row["publisher_namespace"],
                          "name": row["package_name"], "version": row["package_version"], "visibility": "public",
                          "archive_sha256": row["runtime_archive_sha256"],
                          "source_commit": f"https://github.com/eden-dev-inc/cve/commit/{commit}"}
    if not isinstance(statement, dict) or any(statement.get(key) != value for key, value in expected_statement.items()):
        raise ValueError("organization countersignature names a different release")
    return receipt


def verify_organization_receipt(record, row, destination, signed_inputs, trust_path, metadata_dir):
    """Verify one settled Registry readback, or return None until it is available.

    The authorized reader supplies the exact GET version response as
    <UUID>.json in metadata_dir. signed_inputs contains one directory per
    advisory. The verifier performs local, pinned cryptographic checks and
    returns hashes only. Mismatched, malformed or unreadable inputs refuse.
    """
    version_id = canonical_uuid(record["registry_version_uuid"], "Registry version")
    try:
        raw_metadata = read_bounded_file(Path(metadata_dir) / f"{version_id}.json", 512 * KIB)
    except FileNotFoundError:
        return None
    metadata = read_json(raw_metadata, dict, "Registry version readback")
    destination = Path(destination)
    namespace = row["publisher_namespace"]
    if not isinstance(namespace, str) or not namespace.startswith("org/"):
        raise ValueError("organization countersignature requires an organization namespace")
    organization = canonical_uuid(namespace.removeprefix("org/"), "Registry organization")
    if any(record.get(key) != row[key] for key in ("advisory", "publisher_namespace", "package_name", "package_version",
                                                   "release_source_commit", "epatch_sha256")):
        raise ValueError("organization receipt attempt differs from the qualified row")
    receipt = check_receipt_identity(record, row, destination, metadata, organization)
    advisory = row["advisory"]
    if not re.fullmatch(r"CVE-[0-9]{4}-[0-9]+|GHSA(?:-[a-z0-9]{4}){3}", advisory):
        raise ValueError("invalid catalogue advisory")
    inputs = Path(signed_inputs) / advisory
    if receipt["statement"].get("coverage_sha256") != coverage_digest(inputs / "targets.json"):
        raise ValueError("organization countersignature coverage differs from the publication targets")
    trust = read_receipt_trust(trust_path)
    if trust["organization_id"] != organization:
        raise ValueError("organization receipt trust differs from the qualified publisher")
    snapshots = {
        "verify-release.mjs": trust.pop("verifier"),
        "organization.der": trust.pop("public_key"),
        "runtime.tar": downloaded_runtime(destination, row),
        "countersignature.json": compact_json(receipt).encode("utf-8"),
        "publisher-statement.json": read_bounded_file(inputs / "publisher-statement.json", 36 * KIB),
        "publisher-source.tar": read_bounded_file(inputs / "publisher-source.tar", 16 * MIB),
    }
    verify_snapshots(trust.pop("node"), snapshots, organization)
    return {
        **trust,
        "registry_version_metadata_sha256": sha256(raw_metadata).hexdigest(),
        "organization_countersignature_sha256": sha256(snapshots["countersignature.json"]).hexdigest(),
        "runtime_archive_sha256": row["runtime_archive_sha256"],
        "coverage_sha256": receipt["statement"]["coverage_sha256"],
    }


def verify_snapshots(node, snapshots, organization):
    """Run the pinned verifier with the original publisher key when checking signed Runtimes."""
    publisher = ["publisher.der"] if "publisher.der" in snapshots else []
    with TemporaryDirectory(prefix="epatch-organization-receipt-") as scratch:
        for name, data in snapshots.items():
            (Path(scratch) / name).write_bytes(data)
        try:
            result = subprocess.run(
                [node, "verify-release.mjs", "runtime.tar", "countersignature.json", "organization.der",
                 organization, "publisher-statement.json", "publisher-source.tar", *publisher],
                cwd=scratch, env={"PATH": os.defpath, "LANG": "C"}, timeout=30,
                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            )
        except subprocess.TimeoutExpired as error:
            raise ValueError("organization receipt verifier timed out") from error
        if result.returncode != 0:
            raise ValueError("organization receipt verifier refused the countersignature")
        if publisher and b"Verified publisher signature with original ML-DSA-65 key" not in result.stdout:
            raise ValueError("the pinned verifier must also verify the detached publisher signature")
