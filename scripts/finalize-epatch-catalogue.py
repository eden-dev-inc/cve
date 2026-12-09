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
7. ledger   — verify the recorded qualification and report any differences.
8. publish  — with `--publish`, `pack-epatch-catalogue.py --publish` uploads
              an already qualified package. Save verified Registry readback
              separately for independent organization receipt verification.

The ledger is the source of truth: a row only reaches `qualified` when every
qualification field is filled from verified bytes, and only reaches `published`
after Registry readback and independent organization receipt verification.
Offline replay records no installed activation. The script never overwrites
a differing digest and refuses to publish anything the inventory validator rejects.
"""

import argparse
from contextlib import ExitStack
from csv import DictReader
from hashlib import sha256
import json
import os
import subprocess
import sys
import tarfile
from pathlib import Path
from tempfile import NamedTemporaryFile, mkdtemp
from uuid import UUID

from epatch_inventory_identity import inventory_row_sha256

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
    """Read a snapshot of the catalogue ledger without changing it."""
    with open(INVENTORY, encoding="utf-8", newline="") as handle:
        return list(DictReader(handle))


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


def read_manifest(path, *, packed=False):
    """Read the first Runtime TAR member, unwrapping a verified bundle when requested."""
    try:
        with ExitStack() as opened:
            runtime = opened.enter_context(tarfile.open(path, "r:"))
            if packed:
                nested = runtime.getmember("runtime.tar")
                if not nested.isfile():
                    raise ValueError("runtime.tar must be a regular file")
                member = opened.enter_context(runtime.extractfile(nested))
                runtime = opened.enter_context(tarfile.open(fileobj=member, mode="r:"))
            first = runtime.next()
            if first is None or not first.isfile():
                raise ValueError("Runtime TAR must start with a regular manifest file")
            manifest = json.load(opened.enter_context(runtime.extractfile(first)))
            if not isinstance(manifest, dict):
                raise ValueError("Runtime manifest must contain a JSON object")
            return manifest
    except (tarfile.TarError, OSError, KeyError, ValueError) as error:
        raise ValueError(f"invalid Runtime manifest: {error}") from error


class Ledger:
    """The recorded migration rows used throughout local verification."""

    def __init__(self):
        self.by_advisory = {row["advisory"]: row for row in load_inventory()}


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
    manifest = read_manifest(output, packed=True)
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
            "offline_replay_receipt_sha256": receipt,
            "evidence": "offline bundle replay receipt"}


def stage_qualify(advisory, ledger, args, reports):
    """Return the selected release identity after checking qualification evidence."""
    row = ledger.by_advisory[advisory]
    failures = [stage for stage in ("source", "proofs", "artifact", "inputs", "pack", "replay")
                 if reports.get(stage, {}).get("status") == "error"]
    if failures:
        return {"status": "error", "error": f"failed stages: {', '.join(failures)}"}
    missing_inputs = (reports.get("inputs", {}).get("blocked")
                      or reports.get("replay", {}).get("blocked"))
    if missing_inputs:
        return {"blocked": True, "missing": missing_inputs}
    if row["qualification_status"] not in {"qualified", "published"} or not row["runtime_activation_receipt_sha256"]:
        return {"status": "error", "error": "record independent qualification in the inventory first"}
    fields = {
        "release_source_commit": args.release_commit or row["release_source_commit"],
        "patch_contract_sha256": args.contract_sha256,
        "patch_api_version": args.patch_api_version,
        "sphinx_version": args.sphinx_version,
        "sphinx_image_digest": args.sphinx_image_digest,
        "transport": args.transport,
    }
    if any(row[key] != value for key, value in fields.items()):
        return {"status": "error", "error": "selected release differs from the qualified inventory"}
    release = row | fields
    empty = [f for f in ("release_source_commit", "package_name", "package_version",
                         "publisher_namespace", "runtime_archive_sha256", "artifact_sha256",
                         "proof_sha256", "build_inputs_sha256", "abi_sdk_sha256",
                         "epatch_sha256") if not release[f]]
    if empty:
        return {"blocked": True,
                "missing": [f"unfilled release field: {f}" for f in empty]}
    return {"status": "qualified", "fields": fields,
            "note": "offline replay verified against recorded qualification"}


def publication_fields(advisory, report, output, archive_digest):
    """Bind the packer's one successful result to its exact readback and receipt bytes."""
    if set(report["advisories"]) != {advisory} or report["unprocessed"] != []:
        raise ValueError("packer result does not cover exactly the requested advisory")
    result = report["advisories"][advisory]
    if report["counts"] != {"registry_replayed": 1} or result["status"] != "registry_replayed":
        raise ValueError("packer did not verify Registry replay")

    destination = Path(result["receipts"]).resolve(strict=True)
    if (destination.parent.parent != output.resolve(strict=True)
            or not destination.parent.name.startswith("replay-") or destination.name != advisory):
        raise ValueError("packer receipt directory does not match the advisory and output directory")

    size = result["size_bytes"]
    if type(size) is not int or size <= 0 or result["sha256"] != archive_digest:
        raise ValueError("packer bundle identity does not match the qualified archive")
    for path in (output / f"{advisory}.epatch", destination / "registry.epatch",
                 destination / "registry-replay" / "release.epatch"):
        if path.stat().st_size != size or sha256_file(path) != archive_digest:
            raise ValueError("packed or replayed bytes do not match the qualified archive")

    publish_receipt = (destination / "registry-publish.json").read_bytes()
    publish_digest = sha256(publish_receipt).hexdigest()
    replay_digest = sha256_file(destination / "registry-replay" / "receipt.json")
    if (publish_digest != result["registry_publish_receipt_sha256"]
            or replay_digest != result["registry_replay_receipt_sha256"]):
        raise ValueError("packer receipt digests do not match the saved receipts")

    version_id = UUID(json.loads(publish_receipt)["release"]["version_id"])
    if not version_id.int or str(version_id) != result["registry_version_uuid"]:
        raise ValueError("packer Registry version does not match the publication receipt")
    return {
        "registry_version_uuid": str(version_id),
        "registry_publish_receipt_sha256": publish_digest,
        "registry_replay_receipt_sha256": replay_digest,
    }, destination


def reconciliation_directory():
    """Share publication attempt records among worktrees of the publisher's repository."""
    common = subprocess.check_output(
        ["git", "rev-parse", "--path-format=absolute", "--git-common-dir"],
        text=True, cwd=ROOT,
    ).strip()
    return Path(common) / "epatch-publication-reconciliation"


def sync_directory(path):
    """Persist changes to directory entries before allowing the next side effect."""
    directory = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)


def start_publication(row, output):
    """Create an exclusive, durable attempt record before invoking the packer."""
    directory = reconciliation_directory()
    directory.mkdir(mode=0o700, exist_ok=True)
    sync_directory(directory.parent)
    coordinates = {key: row[key] for key in ("publisher_namespace", "package_name", "package_version")}
    key = sha256(json.dumps(coordinates, sort_keys=True).encode()).hexdigest()
    path = directory / f"{key}.json"
    record = {
        "status": "registry_result_unresolved",
        **coordinates,
        **{field: row[field] for field in ("advisory", "epatch_sha256", "release_source_commit",
                                          "patch_contract_sha256")},
        "inventory_row_sha256": inventory_row_sha256(row),
        "packer_output": str(Path(output).resolve()),
    }
    try:
        descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError as error:
        raise ValueError(f"reconcile the existing Registry attempt before publishing again: {path}") from error
    with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
        json.dump(record, handle, indent=2)
        handle.flush()
        os.fsync(handle.fileno())
    sync_directory(directory)
    return path, record


def save_readback(path, record, fields, destination):
    """Atomically retain verified readback while independent countersignature review is pending."""
    record = record | fields | {
        "status": "awaiting_organization_receipt_verification",
        "packer_receipts": str(destination),
    }
    temporary = None
    try:
        with NamedTemporaryFile(mode="w", encoding="utf-8", dir=path.parent, delete=False) as handle:
            temporary = Path(handle.name)
            json.dump(record, handle, indent=2)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
        sync_directory(path.parent)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def stage_publish(advisory, ledger, args):
    """Publish one qualified release, leaving its ledger row for independent receipt review."""
    row = ledger.by_advisory[advisory]
    if any(row.get(key) for key in ("registry_version_uuid", "registry_publish_receipt_sha256",
                                    "registry_replay_receipt_sha256")):
        return {"status": "error", "error": "reconcile the recorded Registry evidence before publishing again"}
    try:
        if row not in load_inventory():
            raise ValueError("qualification changed since verification began")
        path, attempt = start_publication(row, args.output)
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        return {"status": "error", "error": str(error)}
    command = [sys.executable, PACKER,
               "--inputs", args.signed_inputs, "--output", args.output,
               "--eden", args.eden,
               "--proof-public-key", args.proof_public_key,
               "--contract-sha256", args.contract_sha256,
               "--replay-trust-dir", args.replay_trust_dir,
               "--expected-inventory-row-sha256", attempt["inventory_row_sha256"],
               "--publish", "--advisory", advisory]
    try:
        code, output = run(command)
        if code:
            raise ValueError(f"packer publish refused: {output}")
        fields, destination = publication_fields(advisory, json.loads(output), Path(args.output), row["epatch_sha256"])
        save_readback(path, attempt, fields, destination)
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as error:
        return {"status": "error", "error": f"Registry attempt requires reconciliation: {error}",
                "reconciliation_receipt": str(path)}
    return {"status": "awaiting_organization_receipt_verification",
            "reconciliation_receipt": str(path)}


def finalize(advisory, ledger, args, publish=False):
    """Run the local stages. Publication requires an already qualified inventory row."""
    if publish:
        recorded_status = ledger.by_advisory[advisory]["qualification_status"]
        if recorded_status == "published":
            return {"status": "skipped", "note": "already published", "stages": {}}
        if recorded_status != "qualified":
            return {"status": "blocked", "missing": ["qualification recorded in the inventory"],
                    "stages": {}}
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
        return {"status": "refused", "stages": stages}
    if blocked:
        return {"status": "blocked",
                "blocked_stage": blocked,
                "missing": stages[blocked].get("missing", []),
                "note": f"waiting on {', '.join(stages[blocked].get('missing', []))}",
                "stages": stages}
    qualification = stage_qualify(advisory, ledger, args, stages)
    if qualification.get("blocked"):
        return {"status": "blocked", "missing": qualification["missing"], "stages": stages}
    if qualification["status"] == "error":
        stages["qualify"] = qualification
        return {"status": "refused", "stages": stages}
    stages["qualify"] = qualification
    if not publish:
        return {"status": "finalized", "stages": stages}
    publication = stage_publish(advisory, ledger, args)
    stages["publish"] = publication
    status = "refused" if publication["status"] == "error" else publication["status"]
    result = {"status": status, "stages": stages}
    if publication.get("reconciliation_receipt"):
        result["reconciliation_receipt"] = publication["reconciliation_receipt"]
    return result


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
                        help="Independently trusted proof key for the selected CLI and Contract")
    parser.add_argument("--contract-sha256", required=True,
                        help="Independently selected Patch Contract digest")
    parser.add_argument("--replay-trust-dir", type=Path,
                        help="Independent verifier inputs at <directory>/<advisory>/trust.json")
    parser.add_argument("--sdk-archive", type=Path,
                        help="Public SDK archive for artifact rebuilds")
    parser.add_argument("--lean-bin", type=Path, help="Directory with pinned lean and leanchecker")
    parser.add_argument("--release-commit", help="Release source commit recorded in the ledger")
    parser.add_argument("--patch-api-version", default="1.0.0")
    parser.add_argument("--sphinx-version", default="0.10.2")
    parser.add_argument("--sphinx-image-digest", required=True,
                        help="Qualified Sphinx image digest, sha256:<64 lowercase hex>")
    parser.add_argument("--transport", default="http1", choices=["http1", "http2", "http3"])
    parser.add_argument("--publish", action="store_true",
                        help="Publish rows already qualified in the inventory after successful replay")
    parser.add_argument("--dry-run", action="store_true",
                        help="Run local verification without publishing")
    parser.add_argument("--report", type=Path, help="Write the full stage report as JSON")
    args = parser.parse_args()

    if args.dry_run and args.publish:
        parser.error("--dry-run cannot be combined with --publish")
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

    ledger = Ledger()
    if args.publish and args.advisory:
        unqualified = [a for a in selected
                       if ledger.by_advisory[a]["qualification_status"] not in {"qualified", "published"}]
        if unqualified:
            parser.error(f"--publish requires prior inventory qualification: {', '.join(unqualified)}")
    results = {}
    for advisory in selected:
        results[advisory] = finalize(advisory, ledger, args, publish=args.publish)
        if args.publish and results[advisory]["status"] in {
            "refused", "awaiting_organization_receipt_verification",
        }:
            break
    summary = {status: sum(1 for r in results.values() if r["status"] == status)
               for status in {r["status"] for r in results.values()}}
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
                           **({"reconciliation_receipt": r["reconciliation_receipt"]}
                              if r.get("reconciliation_receipt") else {}),
                           **({"error": "see stage report"} if a in failed else {})}
                        for a, r in results.items()},
        "unprocessed": report["unprocessed"]}, indent=2))
    return int(bool(summary.get("refused") or summary.get("awaiting_organization_receipt_verification")))


if __name__ == "__main__":
    sys.exit(main())
