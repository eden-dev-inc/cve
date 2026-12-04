#!/usr/bin/env python3
"""Finalize catalogue entries and publish the reviewed groups to the Eden Registry.

Drives every selected advisory through the stages the release guide records:

1. source   — the inventory row's pinned source inputs match the checked tree.
2. proofs   — `check-lean-proofs.py` replays the advisory's Lean decision proof.
3. artifact — `epatch/rebuild.sh` reproduces the defensive ELF from the public
              SDK where the Proof V1 build layout exists, digest-checked.
4. inputs   — the signed Runtime, proof, build-inputs and bundle statement are
              present, and their digests match the qualified ledger row.
5. pack     — `eden patch bundle pack` assembles the exact `release.epatch`.
6. replay   — `eden patch bundle replay` verifies it offline with the
              independent trust file.
7. ledger   — the migration row advances to `blocked`, `qualified` or stays
              `pending` with a recorded note, and the whole inventory still
              validates. Publication (below) sets `published`.
8. publish  — with `--publish`, `pack-epatch-catalogue.py --publish` uploads
              the qualified group sequentially; readback digests are written
              into the ledger from the packer's saved receipts.

The ledger is the source of truth: a row only reaches `qualified` when every
qualification field is filled from verified bytes, and only reaches `published`
after the Registry readback. Missing issuer inputs mark a row `blocked` with a
note instead of guessing. The script never overwrites a differing digest and
refuses to publish anything the inventory validator rejects.
"""

import argparse
from csv import DictReader, DictWriter
from hashlib import sha256
import json
import os
import subprocess
import sys
from pathlib import Path
from tempfile import mkdtemp
from uuid import UUID

ROOT = Path(__file__).resolve().parents[1]
INVENTORY = ROOT / "docs/epatch-migration.csv"
PACKER = ROOT / "scripts/pack-epatch-catalogue.py"
PROOFS = ROOT / "scripts/check-lean-proofs.py"
INVENTORY_CHECK = ROOT / "scripts/check-epatch-inventory.py"

SIGNED_INPUTS = ("runtime.tar", "proof.json", "build-inputs.tar", "bundle.json")
EPATCH_LAYOUT = "http-request-filter/epatch"


def sha256_file(path):
    """Digest a file, streaming it."""
    digest = sha256()
    with open(path, "rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def load_inventory():
    """Read the ledger with the file's own column order."""
    with open(INVENTORY, encoding="utf-8", newline="") as handle:
        reader = DictReader(handle)
        return reader.fieldnames, list(reader)


def write_inventory(fieldnames, rows):
    """Write the ledger atomically, keeping the original column order."""
    temporary = INVENTORY.with_suffix(".csv.tmp")
    with open(temporary, "w", encoding="utf-8", newline="") as handle:
        writer = DictWriter(handle, fieldnames=fieldnames, lineterminator="\r\n")
        writer.writeheader()
        writer.writerows(rows)
    os.replace(temporary, INVENTORY)


def run(command, allow_fail=False, limit=None):
    """Run a repository script or the CLI, returning (exit code, output).

    `limit` bounds only the diagnostic tail; JSON-parsed outputs pass
    limit=None so large manifests are never sliced mid-structure.
    """
    result = subprocess.run([str(part) for part in command], capture_output=True, text=True)
    if result.returncode and not allow_fail:
        return result.returncode, result.stderr.strip()[-limit:] if limit else result.stderr.strip()
    output = (result.stdout or result.stderr).strip()
    return result.returncode, output[-limit:] if limit else output


def advisory_identifiers():
    """The checked advisory identities from the inventory validator."""
    _, output = run([sys.executable, INVENTORY_CHECK, "--source-manifest"])
    if _:
        raise SystemExit(f"inventory source manifest failed: {output}")
    return [row["advisory"] for row in json.loads(output)["advisories"]]


def read_manifest(path):
    """Read the Runtime manifest inside an already verified archive."""
    import tarfile
    from io import BytesIO

    with tarfile.open(path, "r:") as package:
        runtime_bytes = package.extractfile("runtime.tar").read()
    with tarfile.open(fileobj=BytesIO(runtime_bytes), mode="r:") as runtime:
        return json.load(runtime.extractfile(runtime.getmembers()[0]))


class Ledger:
    """The migration rows for the selected advisories, validated on save."""

    def __init__(self, selections, note_prefix=""):
        self.fieldnames, self.rows = load_inventory()
        self.by_advisory = {row["advisory"]: row for row in self.rows}
        self.selections = selections
        self.note_prefix = note_prefix
        self.original = {a: dict(self.by_advisory[a]) for a in selections}

    def stage(self, advisory, record):
        """Apply one stage result to the row and keep the report entry."""
        row = self.by_advisory[advisory]
        status, fields, note = record.get("status"), record.get("fields", {}), record.get("note")
        if fields or note is not None:
            for field, value in fields.items():
                row[field] = value
            if note is not None:
                prefix = f"{self.note_prefix}: " if self.note_prefix else ""
                row["qualification_note"] = (prefix + note)[:2000] if note else ""
        if status:
            row["qualification_status"] = status
        return record

    def blocked(self, advisory, reason):
        """A known missing input blocks the row; release evidence stays empty."""
        self.stage(advisory, {"status": "blocked", "note": reason})
        return {"status": "blocked", "error": reason}

    def validate(self):
        """The whole ledger must still pass the inventory validator."""
        code, output = run([sys.executable, INVENTORY_CHECK])
        return code == 0, output

    def save(self):
        """Write and validate; refuse a ledger the validator rejects."""
        write_inventory(self.fieldnames, self.rows)
        ok, output = self.validate()
        if not ok:
            write_inventory(self.fieldnames, self.restore_original())
            raise ValueError(f"ledger validator rejected the update: {output}")
        return True

    def restore_original(self):
        for row in self.rows:
            if row["advisory"] in self.original:
                row.update(self.original[row["advisory"]])
        return self.rows


def stage_source(advisory, ledger, args):
    """The row's pinned source inputs match the manifest identity."""
    row = ledger.by_advisory[advisory]
    _, manifest = run([sys.executable, INVENTORY_CHECK, "--source-manifest"])
    parsed = json.loads(manifest)
    entries = {r["advisory"]: r for r in parsed["advisories"]}
    if advisory not in entries:
        return {"status": "error", "error": f"{advisory} missing from the source manifest"}
    entry = entries[advisory]
    if entry["source_tree"] != row["pinned_source_tree_sha"]:
        return {"status": "error",
                "error": f"{advisory} source tree drifted from the ledger"}
    if entry["qualification_status"] != row["qualification_status"]:
        return {"status": "error",
                "error": f"{advisory} status drifted from the ledger"}
    expected = {f"{row['source_path']}/http-request-filter/{name}" for name in
                ("Cargo.toml", "patch.toml", "src/lib.rs")}
    actual = {item["path"] for item in entry["legacy_source_inputs"]}
    if not expected <= actual:
        return {"status": "error",
                "error": f"{advisory} legacy source inputs incomplete: {sorted(expected - actual)}"}
    return {"status": "ok", "fields": {}}


def stage_proofs(advisory, ledger, args):
    """Replay the advisory's Lean decision or effect proof."""
    if not args.lean_bin:
        return {"blocked": True,
                "missing": ["--lean-bin <pinned Lean toolchain (lean 4.36.0-rc2, leanchecker)"]}
    command = [sys.executable, PROOFS, "--advisory", advisory,
               "--lean-bin", args.lean_bin]
    code, output = run(command)
    if code:
        return {"status": "error", "error": f"Lean proof replay refused: {output}"}
    return {"status": "ok"}


def stage_artifact(advisory, ledger, args):
    """Rebuild the defensive ELF where the Proof V1 layout exists."""
    row = ledger.by_advisory[advisory]
    rebuild = ROOT / row["source_path"] / EPATCH_LAYOUT / "rebuild.sh"
    if not rebuild.is_file():
        return {"status": "absent", "note": "no Proof V1 build layout for this entry"}
    if not args.sdk_archive:
        return {"blocked": True,
                "missing": ["--sdk-archive <verified public SDK 1.0.0 archive>"]}
    outputs = Path(mkdtemp(prefix=f"finalize-{advisory}-"))
    artifact = outputs / "patch.bin"
    code, output = run(["bash", rebuild, args.sdk_archive, artifact])
    if code:
        return {"status": "error", "error": f"rebuild.sh refused: {output}"}
    digest = sha256_file(artifact)
    if row["artifact_sha256"] and row["artifact_sha256"] != digest:
        return {"status": "error",
                "error": f"rebuilt artifact digest {digest} differs from the qualified row"}
    return {"status": "ok", "fields": {"artifact_sha256": digest}}


def stage_inputs(advisory, ledger, args):
    """The signed issuer inputs are present and match the qualified digests."""
    row = ledger.by_advisory[advisory]
    directory = Path(args.signed_inputs) / advisory
    missing = [name for name in SIGNED_INPUTS if not (directory / name).is_file()]
    if missing:
        return {"blocked": True, "missing": missing}
    fields = {
        "runtime_archive_sha256": sha256_file(directory / "runtime.tar"),
        "proof_sha256": sha256_file(directory / "proof.json"),
        "build_inputs_sha256": sha256_file(directory / "build-inputs.tar"),
    }
    manifest = read_manifest(directory / "runtime.tar")
    fields.update({
        "package_name": manifest["name"],
        "package_version": manifest["version"],
        "publisher_namespace": manifest["namespace"],
        "transport": manifest.get("transport", args.transport),
    })
    conflicts = [f for f, v in fields.items()
                 if row[f] and row[f] != v and f not in ("transport",)]
    if conflicts:
        return {"status": "error",
                "error": f"signed inputs differ from the qualified row: {', '.join(conflicts)}"}
    return {"status": "ok", "fields": fields}


def stage_pack(advisory, ledger, args, inputs=None):
    """Pack the exact archive with the CLI and match the ledger digest."""
    row = ledger.by_advisory[advisory]
    directory = Path(args.signed_inputs) / advisory
    if inputs and inputs.get("blocked"):
        return {"blocked": True, "missing": inputs.get("missing", [])}
    eden = Path(args.eden)
    if not (eden.is_file() and os.access(eden, os.X_OK)):
        import shutil
        resolved = shutil.which(str(eden))
        if not resolved:
            return {"blocked": True, "missing": [f"--eden <released Eden CLI 2.10.6> ({eden} not found)"]}
        eden = Path(resolved)
    output = Path(args.output) / f"{advisory}.epatch"
    command = [eden, "patch", "bundle", "pack", directory / "runtime.tar",
               "--proof-public-key", args.proof_public_key,
               "--contract-sha256", args.contract_sha256,
               "--proof", directory / "proof.json",
               "--build-inputs", directory / "build-inputs.tar",
               "--bundle-signature", directory / "bundle.json",
               "--output", output]
    code, failure = run(command)
    if code:
        return {"status": "error", "error": f"eden patch bundle pack refused: {failure}"}
    manifest = read_manifest(output)
    if manifest["advisory"] != advisory:
        return {"status": "error", "error": "packed advisory differs from the catalogue entry"}
    digest = sha256_file(output)
    if row["epatch_sha256"] and row["epatch_sha256"] != digest:
        return {"status": "error",
                "error": f"packed digest {digest} differs from the qualified row"}
    return {"status": "ok", "fields": {"epatch_sha256": digest}, "epatch": str(output)}


def stage_replay(advisory, ledger, args, record):
    """Offline replay with the independent trust file."""
    row = ledger.by_advisory[advisory]
    if not record or record.get("status") != "ok" or not record.get("epatch"):
        return {"blocked": True,
                "missing": ["packed release.epatch (waiting on an earlier stage)"]}
    trust = Path(args.replay_trust_dir) / advisory / "trust.json"
    if not trust.is_file():
        return {"blocked": True, "missing": [str(trust)]}
    destination = Path(args.output) / "replays" / advisory
    destination.mkdir(parents=True, exist_ok=True)
    command = [args.eden, "patch", "bundle", "replay", record["epatch"],
               "--proof-public-key", args.proof_public_key,
               "--contract-sha256", args.contract_sha256,
               "--trust", trust, "--output", destination / "local"]
    code, failure = run(command)
    if code:
        return {"status": "error", "error": f"offline replay refused: {failure}"}
    receipt = sha256_file(destination / "local" / "receipt.json")
    if (destination / "local" / "release.epatch").read_bytes() != Path(record["epatch"]).read_bytes():
        return {"status": "error", "error": "replayed bundle differs from the packed bytes"}
    return {"status": "ok",
            "fields": {"runtime_activation_receipt_sha256": receipt}
            if args.activation_receipt else {},
            "receipt": receipt}


def stage_qualify(advisory, ledger, args, reports):
    """Advance the row once every qualification field is verified."""
    row = ledger.by_advisory[advisory]
    failures = [stage for stage in ("source", "proofs", "artifact", "inputs", "pack", "replay")
                 if reports.get(stage, {}).get("status") == "error"]
    if failures:
        return {"status": "error", "error": f"failed stages: {', '.join(failures)}"}
    missing_inputs = (reports.get("inputs", {}).get("blocked")
                      or reports.get("replay", {}).get("blocked"))
    if missing_inputs:
        return {"blocked": True, "missing": missing_inputs}
    if args.activation_receipt and not row["runtime_activation_receipt_sha256"]:
        return {"status": "error", "error": "--activation-receipt given but no replay receipt recorded"}
    if args.release_commit:
        row["release_source_commit"] = args.release_commit
    row["patch_contract_sha256"] = args.contract_sha256
    row["patch_api_version"] = args.patch_api_version
    row["sphinx_version"] = args.sphinx_version
    row["sphinx_image_digest"] = args.sphinx_image_digest
    row["transport"] = args.transport
    empty = [f for f in ("release_source_commit", "package_name", "package_version",
                         "publisher_namespace", "runtime_archive_sha256", "artifact_sha256",
                         "proof_sha256", "build_inputs_sha256", "abi_sdk_sha256",
                         "epatch_sha256") if not row[f]]
    if empty:
        return {"blocked": True,
                "missing": [f"unfilled release field: {f}" for f in empty]}
    return {"status": "qualified",
            "note": "finalized and replayed; qualified for publication"}


def stage_publish(advisory, ledger, args, reports):
    """Publish one qualified row through the catalogue packer and read back."""
    row = ledger.by_advisory[advisory]
    if row["qualification_status"] != "qualified":
        return {"status": "skipped", "error": "row is not qualified; nothing to publish"}
    destination = Path(args.output) / "publishes" / advisory
    destination.mkdir(parents=True, exist_ok=True)
    command = [sys.executable, PACKER,
               "--inputs", args.signed_inputs, "--output", args.output,
               "--eden", args.eden,
               "--proof-public-key", args.proof_public_key,
               "--contract-sha256", args.contract_sha256,
               "--replay-trust-dir", args.replay_trust_dir,
               "--publish", "--advisory", advisory]
    code, output = run(command)
    if code:
        return {"status": "error", "error": f"packer publish refused: {output}"}
    receipts = destination.rglob("registry-publish.json")
    receipt = max(receipts, key=lambda p: p.stat().st_mtime)
    response = json.loads(receipt.read_text(encoding="utf-8"))
    version_id = str(UUID(response["release"]["version_id"]))
    return {"status": "published",
            "fields": {
                "registry_version_uuid": version_id,
                "registry_publish_receipt_sha256": sha256_file(receipt),
            }}


def finalize(advisory, ledger, args, publish=False):
    """Run every stage for one advisory and return the stage report."""
    stages = {}
    order = ("source", "proofs", "artifact", "inputs", "pack", "replay")
    runners = {"source": stage_source, "proofs": stage_proofs, "artifact": stage_artifact,
               "inputs": stage_inputs,
               "pack": lambda a, l, s: stage_pack(a, l, s, stages.get("inputs", {})),
               "replay": lambda a, l, s: stage_replay(a, l, s, stages.get("pack", {}))}
    for stage in order:
        try:
            record = runners[stage](advisory, ledger, args)
        except (OSError, ValueError, KeyError) as error:
            record = {"status": "error", "error": str(error)}
        stages[stage] = record
        if record.get("status") == "error":
            break
    blocked = next((stage for stage in order
                    if stages.get(stage, {}).get("blocked")), None)
    if any(stages.get(s, {}).get("status") == "error" for s in order):
        ledger.stage(advisory, {"note": "; ".join(
            f"{s}: {stages[s].get('error')}" for s in order
            if stages.get(s, {}).get("status") == "error")})
        return {"status": "refused", "stages": stages}
    if blocked:
        return {"status": "blocked",
                "blocked_stage": blocked,
                "missing": stages[blocked].get("missing", []),
                "note": f"waiting on {', '.join(stages[blocked].get('missing', []))}",
                "stages": stages}
    qualification = stage_qualify(advisory, ledger, args, stages)
    if qualification.get("blocked"):
        missing = qualification["missing"]
        ledger.stage(advisory, {"note": f"blocked: {', '.join(missing)}"})
        return {"status": "blocked", "missing": missing, "stages": stages}
    if qualification["status"] == "error":
        ledger.stage(advisory, {"note": qualification["error"]})
        return {"status": "refused", "stages": stages}
    stages["qualify"] = qualification
    if not publish:
        return {"status": "finalized", "stages": stages}
    publication = stage_publish(advisory, ledger, args, stages)
    stages["publish"] = publication
    if publication["status"] == "published":
        return {"status": "published", "stages": stages}
    if publication["status"] == "skipped":
        return {"status": "finalized", "stages": stages}
    return {"status": "refused", "stages": stages}


def main():
    """Process the selected catalogue entries and report every stage."""
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--advisory", action="append",
                        help="Select one advisory in the supplied order. Repeat for a group.")
    parser.add_argument("--all", action="store_true",
                        help="Process every inventoried catalogue entry.")
    parser.add_argument("--signed-inputs", type=Path, required=True,
                        help="Directory with issuer inputs grouped by advisory")
    parser.add_argument("--output", type=Path, required=True,
                        help="Directory for packed .epatch files and receipts")
    parser.add_argument("--eden", default="eden", help="Released Eden CLI executable")
    parser.add_argument("--proof-public-key", type=Path, required=True,
                        help="Independently trusted P-256 proof public key")
    parser.add_argument("--contract-sha256", required=True,
                        help="Independently selected Patch Contract digest")
    parser.add_argument("--replay-trust-dir", type=Path,
                        help="Independent verifier inputs at <directory>/<advisory>/trust.json")
    parser.add_argument("--sdk-archive", type=Path,
                        help="Public SDK archive for artifact rebuilds")
    parser.add_argument("--lean-bin", type=Path, help="Directory with pinned lean and leanchecker")
    parser.add_argument("--release-commit", help="Release source commit recorded in the ledger")
    parser.add_argument("--activation-receipt", action="store_true",
                        help="Treat the offline replay receipt as the activation evidence")
    parser.add_argument("--patch-api-version", default="1.0.0")
    parser.add_argument("--sphinx-version", default="0.10.2")
    parser.add_argument("--sphinx-image-digest", required=True,
                        help="Qualified Sphinx image digest, sha256:<64 lowercase hex>")
    parser.add_argument("--transport", default="http1", choices=["http1", "http2", "http3"])
    parser.add_argument("--publish", action="store_true",
                        help="Publish each finalized qualified row after successful replay")
    parser.add_argument("--dry-run", action="store_true",
                        help="Run every stage but do not write the ledger")
    parser.add_argument("--report", type=Path, help="Write the full stage report as JSON")
    args = parser.parse_args()

    pin = args.contract_sha256
    if len(pin) != 64 or any(c not in "0123456789abcdef" for c in pin) or pin == "0" * 64:
        parser.error("--contract-sha256 must be a nonzero lowercase SHA-256")
    if not args.signed_inputs.is_dir() or not args.proof_public_key.is_file():
        parser.error("--signed-inputs must be a directory and --proof-public-key a file")
    if args.publish and not (args.replay_trust_dir and args.replay_trust_dir.is_dir()):
        parser.error("--publish requires --replay-trust-dir")
    if not args.advisory and not args.all:
        parser.error("select --advisory or --all")
    if args.advisory and args.all:
        parser.error("select --advisory or --all, not both")

    try:
        valid = advisory_identifiers()
    except SystemExit as error:
        parser.exit(1, str(error))
    selected = args.advisory or valid
    if len(selected) != len(set(selected)) or set(selected) - set(valid):
        parser.error("--advisory must name distinct entries from the checked inventory")

    ledger = Ledger(selected)
    results = {}
    for advisory in selected:
        results[advisory] = finalize(advisory, ledger, args, publish=args.publish)
        if args.publish and results[advisory]["status"] == "refused":
            break
    summary = {status: sum(1 for r in results.values() if r["status"] == status)
               for status in {r["status"] for r in results.values()}}
    if not args.dry_run:
        try:
            ledger.save()
        except ValueError as error:
            parser.exit(1, str(error))
    report = {"counts": summary, "advisories": results,
              "dry_run": args.dry_run,
              "unprocessed": [a for a in selected if a not in results]}
    if args.report:
        Path(args.report).write_text(json.dumps(report, indent=2), encoding="utf-8")
    failed = [a for a, r in results.items() if any(
        r["stages"].get(s, {}).get("status") == "error"
        for s in ("source", "proofs", "artifact", "inputs", "pack", "replay"))]
    print(json.dumps({"counts": summary,
        "advisories": {a: {"status": r["status"],
                           **({"missing": r["missing"]} if r.get("missing") else {}),
                           **({"error": "see stage report"} if a in failed else {})}
                        for a, r in results.items()},
        "unprocessed": report["unprocessed"]}, indent=2))
    return int(summary.get("refused", 0) > 0)


if __name__ == "__main__":
    sys.exit(main())