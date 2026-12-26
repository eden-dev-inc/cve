#!/usr/bin/env python3
"""Check case provenance from the two local public Git snapshots without network access."""
import argparse
import csv
import hashlib
import io
import json
import re
import subprocess
from pathlib import Path


def require(condition, detail):
    if not condition:
        raise ValueError(detail)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("checkout", type=Path, help="catalogue clone containing both pinned commits")
    parser.add_argument("--build-index", type=Path, help="optional prior unsigned SDK build index")
    args = parser.parse_args()
    suite = json.loads(Path(__file__).with_name("suite.json").read_text())

    verify(args.checkout, suite, args.build_index)
    print(len(suite["cases"]), "references. Installed qualification of generated patches is separate.")


def verify(checkout, suite, build_index=None):
    def show(commit, path):
        require(re.fullmatch(r"[a-f0-9]{40}", commit), "expected commit")
        return subprocess.check_output(["git", "--no-replace-objects", "-C", str(checkout),
                                        "show", commit + ":" + path])

    def index(data):
        rows = list(csv.DictReader(io.StringIO(data.decode())))
        keyed = {row["advisory"]: row for row in rows}
        require(len(keyed) == len(rows), "duplicate advisory")
        return keyed

    sdk = index(show(suite["sdk_catalogue"], "proof/sdk-catalogue.csv"))
    compiled = index(build_index.read_bytes()) if build_index else None
    for case, spec in suite["cases"].items():
        row = sdk[case]
        source = f"cve/{case}/http-request-filter/src/lib.rs"
        case_study = "docs/case-studies/" + case.replace("-", "_") + ".md"
        original = show(suite["catalogue"], source)
        require(case.encode() in show(suite["catalogue"], case_study), case + " case study")
        require(original == show(suite["sdk_catalogue"], source)
                and hashlib.sha256(original).hexdigest() == row["original_sha256"],
                case + " reference changed")
        mask = "15" if "edit" in spec["checks"] else "11"
        require(row["migration"] == "pending" and row["schema_version"] == "1"
                and row["profile"] == "native-http-proof-v1" and row["abi_version"] == "1"
                and row["entrypoint"] == "eden_http_proof_remediation_v1"
                and row["required_capabilities"] == mask
                and re.fullmatch("[a-f0-9]{64}", row["source_sha256"]), case + " profile mismatch")
        if compiled is not None:
            record = compiled[case]
            require(record["result"] == "unsigned" and record["profile"] == row["profile"]
                    and record["source_sha256"] == row["source_sha256"]
                    and re.fullmatch("[a-f0-9]{64}", record["unsigned_elf_sha256"]),
                    case + " reference build mismatch")
        print(case, spec["product"], "mask", mask, "matched")


if __name__ == "__main__":
    main()
