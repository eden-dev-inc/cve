#!/usr/bin/env python3
"""Pack, replay, and optionally publish signed catalogue inputs with the Eden CLI."""

import argparse
from collections import Counter
import csv
from hashlib import sha256
from io import BytesIO
import json
import os
from pathlib import Path
import subprocess
import sys
import tarfile
from tempfile import TemporaryDirectory, mkdtemp
from time import monotonic
from uuid import UUID

from epatch_inventory_identity import inventory_row_sha256


ROOT = Path(__file__).resolve().parents[1]
ATTACHMENTS = {
    "proof.json": "--proof",
    "build-inputs.tar": "--build-inputs",
    "bundle.json": "--bundle-signature",
}
PUBLISHER_INPUTS = ("targets.json", "publisher-statement.json", "publisher-source.tar")


def catalogue_ids():
    """Read the checked advisory identities from the existing inventory validator."""
    manifest = subprocess.check_output(
        [sys.executable, str(ROOT / "scripts/check-epatch-inventory.py"), "--source-manifest"],
    )
    return [row["advisory"] for row in json.loads(manifest)["advisories"]]


def bundle_manifest(path):
    """Read the Runtime manifest from an archive already verified by the CLI."""
    with tarfile.open(path, "r:") as package:
        runtime_bytes = package.extractfile("runtime.tar").read()
    with tarfile.open(fileobj=BytesIO(runtime_bytes), mode="r:") as runtime:
        member = runtime.getmembers()[0]
        return json.load(runtime.extractfile(member))


def pack_advisory(advisory, inputs, output, eden, proof_key, contract):
    """Verify both proof signatures and install one exact archive without replacing bytes."""
    directory = inputs / advisory
    missing = [name for name in ("runtime.tar", *ATTACHMENTS) if not (directory / name).is_file()]
    if missing:
        return {"status": "missing_inputs", "missing": missing}

    command = [eden, "patch", "bundle", "pack", directory / "runtime.tar",
               "--proof-public-key", proof_key, "--contract-sha256", contract]
    for name, flag in ATTACHMENTS.items():
        command.extend((flag, directory / name))

    destination = output / f"{advisory}.epatch"
    with TemporaryDirectory(prefix=".epatch-", dir=output) as scratch:
        packaged = Path(scratch) / "package.epatch"
        result = subprocess.run([*command, "--output", packaged], capture_output=True, text=True)
        if result.returncode:
            return {"status": "refused", "error": result.stderr.strip() or "Eden CLI pack failed"}
        if bundle_manifest(packaged)["advisory"] != advisory:
            return {"status": "refused", "error": "Signed Runtime advisory differs from the catalogue entry"}
        contents = packaged.read_bytes()
        try:
            os.link(packaged, destination)
            state = "packed"
        except FileExistsError:
            if (destination.is_symlink() or not destination.is_file()
                    or destination.stat().st_size != len(contents) or destination.read_bytes() != contents):
                return {"status": "refused", "error": "Existing output differs from the verified package"}
            state = "already_packed"
    return {"status": state, "sha256": sha256(contents).hexdigest(), "size_bytes": len(contents)}


def run_cli(eden, *args):
    """Return CLI stdout on success, with a bounded diagnostic on refusal."""
    result = subprocess.run([eden, "patch", *args], capture_output=True, text=True)
    if result.returncode:
        raise ValueError(result.stderr.strip()[-2000:] or "Eden CLI refused the operation")
    return result.stdout


def replay_bundle(eden, archive, pins, trust, destination):
    """Replay with the independent trust file and retain the exact bytes and CLI receipt."""
    run_cli(eden, "bundle", "replay", archive, *pins, "--trust", trust, "--output", destination)
    if (destination / "release.epatch").read_bytes() != archive.read_bytes():
        raise ValueError("Replayed bundle differs from the input bundle")
    return sha256((destination / "receipt.json").read_bytes()).hexdigest()


def publish_bundle(eden, archive, pins, trust, directory, destination, row, namespace):
    """Upload the qualified bytes and replay the exact Registry version into a new receipt directory."""
    release_fields = {
        "namespace": row["publisher_namespace"],
        "name": row["package_name"],
        "version": row["package_version"],
        "visibility": "public",
    }
    manifest = bundle_manifest(archive)
    if namespace != row["publisher_namespace"] or any(
        manifest.get(key) != value for key, value in release_fields.items()
    ):
        raise ValueError("The signed release, approved publisher and inventory must agree")
    contents = archive.read_bytes()
    if sha256(contents).hexdigest() != row["epatch_sha256"]:
        raise ValueError("Packed bundle digest differs from the qualified inventory")
    missing = [name for name in PUBLISHER_INPUTS if not (directory / name).is_file()]
    if missing:
        raise ValueError(f"Missing publication inputs: {', '.join(missing)}")

    started = monotonic()
    with TemporaryDirectory(prefix=".publish-", dir=destination) as scratch:
        runtime = Path(scratch) / "runtime.tar"
        attachments = []
        with tarfile.open(fileobj=BytesIO(contents), mode="r:") as package:
            for name in ("runtime.tar", *ATTACHMENTS):
                (Path(scratch) / name).write_bytes(package.extractfile(name).read())
                if name in ATTACHMENTS:
                    attachments.extend((ATTACHMENTS[name], Path(scratch) / name))
        response = run_cli(
            eden, "publish", runtime, "--package", row["package_name"], "--public",
            "--targets", directory / "targets.json", "--source-commit",
            f'https://github.com/eden-dev-inc/cve/commit/{row["release_source_commit"]}',
            *pins[2:], *attachments, "--publisher-statement", directory / "publisher-statement.json",
            "--publisher-source", directory / "publisher-source.tar",
        )
    receipt = destination / "registry-publish.json"
    receipt.write_text(response, encoding="utf-8")
    version_id = str(UUID(json.loads(response)["release"]["version_id"]))
    if not UUID(version_id).int:
        raise ValueError("Registry returned a nil version UUID")
    downloaded = destination / "registry.epatch"
    run_cli(eden, "pull", version_id, "--bundle", *pins, "--output", downloaded)
    if downloaded.read_bytes() != contents:
        raise ValueError(f"Registry version {version_id} returned different bundle bytes")
    replay_sha256 = replay_bundle(eden, downloaded, pins, trust, destination / "registry-replay")
    return {
        "registry_version_uuid": version_id,
        "registry_publish_receipt_sha256": sha256(receipt.read_bytes()).hexdigest(),
        "registry_replay_receipt_sha256": replay_sha256,
        "publish_and_readback_seconds": round(monotonic() - started, 3),
    }


def main():
    """Process the chosen catalogue entries and return failure for any missing or refused package."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--inputs", type=Path, required=True, help="Directory with signed inputs grouped by advisory")
    parser.add_argument("--output", type=Path, required=True, help="Local directory for verified .epatch files")
    parser.add_argument("--eden", default="eden", help="Released Eden CLI executable")
    parser.add_argument("--proof-public-key", type=Path, required=True,
                        help="Independently trusted proof key for the selected CLI and Contract")
    parser.add_argument("--contract-sha256", required=True, help="Independently selected Patch Contract digest")
    parser.add_argument("--advisory", action="append", help="Select an advisory in the supplied order. Repeat for a group.")
    parser.add_argument("--replay-trust-dir", type=Path, help="Independent verifier inputs at <directory>/<advisory>/trust.json")
    parser.add_argument("--publish", action="store_true", help="Publish explicitly selected qualified rows after successful replay")
    parser.add_argument("--expected-inventory-row-sha256",
                        help="Pin the exact inventory row for one selected publication")
    args = parser.parse_args()
    pin = args.contract_sha256
    if len(pin) != 64 or any(c not in "0123456789abcdef" for c in pin) or pin == "0" * 64:
        parser.error("--contract-sha256 must be a nonzero lowercase SHA-256")
    if not args.inputs.is_dir() or not args.proof_public_key.is_file():
        parser.error("--inputs must be a directory and --proof-public-key must be a file")
    if args.replay_trust_dir and not args.replay_trust_dir.is_dir():
        parser.error("--replay-trust-dir must be a directory")
    if args.publish and not (args.replay_trust_dir and args.advisory):
        parser.error("--publish requires --replay-trust-dir and explicit --advisory selections")
    expected_row = args.expected_inventory_row_sha256
    if expected_row is not None:
        if not args.publish or len(args.advisory) != 1:
            parser.error("--expected-inventory-row-sha256 requires one --publish advisory")
        if len(expected_row) != 64 or any(c not in "0123456789abcdef" for c in expected_row):
            parser.error("--expected-inventory-row-sha256 must be a lowercase SHA-256")

    try:
        valid = catalogue_ids()
        selected = args.advisory or valid
        if len(selected) != len(set(selected)) or set(selected) - set(valid):
            parser.error("--advisory must name distinct entries from the checked inventory")
        rows = {}
        namespace = None
        if args.publish:
            with (ROOT / "docs/epatch-migration.csv").open(encoding="utf-8", newline="") as inventory:
                rows = {row["advisory"]: row for row in csv.DictReader(inventory)}
            for advisory in selected:
                row = rows[advisory]
                if expected_row is not None and inventory_row_sha256(row) != expected_row:
                    parser.error(f"{advisory} inventory row changed before publication")
                if row["qualification_status"] != "qualified" or row["patch_contract_sha256"] != pin:
                    parser.error(f"{advisory} must be qualified under the selected Patch Contract to publish")
            namespace = json.loads(run_cli(args.eden, "whoami", "--public"))["namespace"]
            if any(rows[advisory]["publisher_namespace"] != namespace for advisory in selected):
                parser.error("The approved public publisher must match all selected inventory rows")
        args.output.mkdir(mode=0o700, exist_ok=True)
        run = Path(mkdtemp(prefix="replay-", dir=args.output)) if args.replay_trust_dir else None
        pins = ("--proof-public-key", args.proof_public_key, "--contract-sha256", pin)
        results = {}
        for advisory in selected:
            result = {}
            try:
                result = pack_advisory(
                    advisory, args.inputs, args.output, args.eden, args.proof_public_key, pin,
                )
                if run and result["status"] in {"packed", "already_packed"}:
                    trust = args.replay_trust_dir / advisory / "trust.json"
                    destination = run / advisory
                    destination.mkdir(mode=0o700)
                    result["receipts"] = str(destination)
                    archive = args.output / f"{advisory}.epatch"
                    started = monotonic()
                    result["local_replay_receipt_sha256"] = replay_bundle(
                        args.eden, archive, pins, trust, destination / "local",
                    )
                    result.update(status="replayed", replay_seconds=round(monotonic() - started, 3))
                    if args.publish:
                        result.update(publish_bundle(
                            args.eden, archive, pins, trust, args.inputs / advisory, destination,
                            rows[advisory], namespace,
                        ))
                        result["status"] = "registry_replayed"
            except (OSError, ValueError, KeyError, TypeError, tarfile.TarError) as error:
                result.update(status="refused", error=str(error))
            results[advisory] = result
            if args.publish and result["status"] != "registry_replayed":
                break
    except (OSError, ValueError, KeyError, subprocess.CalledProcessError) as error:
        parser.exit(1, f"{error}\n")

    counts = Counter(result["status"] for result in results.values())
    print(json.dumps({
        "counts": counts,
        "advisories": results,
        "unprocessed": [advisory for advisory in selected if advisory not in results],
    }, indent=2))
    return int(bool(counts["missing_inputs"] or counts["refused"]))


if __name__ == "__main__":
    sys.exit(main())
