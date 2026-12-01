#!/usr/bin/env python3
"""Assemble already signed catalogue inputs with the released Eden CLI."""

import argparse
from collections import Counter
from hashlib import sha256
from io import BytesIO
import json
import os
from pathlib import Path
import subprocess
import sys
import tarfile
from tempfile import TemporaryDirectory


ROOT = Path(__file__).resolve().parents[1]
ATTACHMENTS = {
    "proof.json": "--proof",
    "build-inputs.tar": "--build-inputs",
    "bundle.json": "--bundle-signature",
}


def catalogue_ids():
    """Read the checked advisory identities from the existing inventory validator."""
    manifest = subprocess.check_output(
        [sys.executable, str(ROOT / "scripts/check-epatch-inventory.py"), "--source-manifest"],
    )
    return [row["advisory"] for row in json.loads(manifest)["advisories"]]


def bundle_advisory(path):
    """Read the runtime's advisory from the verified CLI output bytes."""
    with tarfile.open(path, "r:") as package:
        runtime_bytes = package.extractfile("runtime.tar").read()
    with tarfile.open(fileobj=BytesIO(runtime_bytes), mode="r:") as runtime:
        member = runtime.getmembers()[0]
        manifest = json.load(runtime.extractfile(member))
    return manifest["advisory"]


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
        if bundle_advisory(packaged) != advisory:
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


def main():
    """Process the chosen catalogue entries and return failure for any missing or refused package."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--inputs", type=Path, required=True, help="Directory with signed inputs grouped by advisory")
    parser.add_argument("--output", type=Path, required=True, help="Local directory for verified .epatch files")
    parser.add_argument("--eden", default="eden", help="Released Eden CLI executable")
    parser.add_argument("--proof-public-key", type=Path, required=True, help="Independently trusted P-256 proof public key")
    parser.add_argument("--contract-sha256", required=True, help="Independently selected Patch Contract digest")
    parser.add_argument("--advisory", action="append", help="Select an advisory in the supplied order. Repeat for a group.")
    args = parser.parse_args()
    pin = args.contract_sha256
    if len(pin) != 64 or any(c not in "0123456789abcdef" for c in pin) or pin == "0" * 64:
        parser.error("--contract-sha256 must be a nonzero lowercase SHA-256")
    if not args.inputs.is_dir() or not args.proof_public_key.is_file():
        parser.error("--inputs must be a directory and --proof-public-key must be a file")

    try:
        valid = catalogue_ids()
        selected = args.advisory or valid
        if len(selected) != len(set(selected)) or set(selected) - set(valid):
            parser.error("--advisory must name distinct entries from the checked inventory")
        args.output.mkdir(mode=0o700, exist_ok=True)
        results = {}
        for advisory in selected:
            try:
                results[advisory] = pack_advisory(
                    advisory, args.inputs, args.output, args.eden, args.proof_public_key, pin,
                )
            except (OSError, ValueError, KeyError, tarfile.TarError) as error:
                results[advisory] = {"status": "refused", "error": str(error)}
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        parser.exit(1, f"{error}\n")

    counts = Counter(result["status"] for result in results.values())
    print(json.dumps({"counts": counts, "advisories": results}, indent=2))
    return int(bool(counts["missing_inputs"] or counts["refused"]))


if __name__ == "__main__":
    sys.exit(main())
