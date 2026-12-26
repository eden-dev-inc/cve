#!/usr/bin/env python3
"""Build and exercise the SDK controls in private, offline Linux namespaces."""

import argparse
import csv
from hashlib import sha256
import json
from pathlib import Path
import re
import runpy
import subprocess
import tempfile

from catalogue_public import control_results

SDK = runpy.run_path(str(Path(__file__).with_name("prepare-sdk-catalogue.py")))
ROOT = SDK["ROOT"]


def exercise(archive, work):
    records = SDK["catalogue"]()
    SDK["verify_index"](records)
    SDK["layouts"](ROOT, records, SDK["candidate_bytes"], SDK["HTTP3"])
    driver_source = ROOT / "proof/sdk-controls.rs"
    results_index = control_results(records)
    selected = {k: records[k] for k in sorted(results_index)}
    files = SDK["sdk_files"](archive)
    release = json.loads(files["release.json"])
    for row, source in selected.values():
        SDK["materialize"](work, row, source, files)
    SDK["compile_all"](work, selected, release)
    compiler = SDK["sdk_compiler"](release, work)
    driver = work / "exercise"
    flags = [compiler, "--edition=2024", "--target", release["target"], "-C", "overflow-checks=yes"]
    sdk = work / next(iter(selected)) / "sdk/sdk"
    authoring = SDK["compile_authoring"](flags, sdk, work, work)
    SDK["run"](flags + [driver_source, *authoring, "-o", driver], work)
    with (work / "build-results.csv").open() as stream:
        results = list(csv.DictReader(stream))
    if [r["advisory"] for r in results] != list(selected):
        raise ValueError("incomplete build result set")
    for result in results:
        name = result["advisory"]
        row, _ = selected[name]
        patch = work / name / "patches/patch.bin"
        digest = sha256(patch.read_bytes()).hexdigest()
        if (result["source_sha256"] != row["source_sha256"] or result["result"] != "unsigned"
                or result["unsigned_elf_sha256"] != digest or result["profile"] != row["profile"]):
            raise ValueError(f"{name} build identity changed")
        # Only load a fresh build in a new private namespace. Refuse if any
        # isolation primitive fails. No host home, service, SDK or output mount.
        args = ["bwrap", "--unshare-all", "--unshare-user", "--disable-userns",
                "--assert-userns-disabled", "--cap-drop", "ALL", "--die-with-parent",
                "--new-session", "--clearenv", "--ro-bind", "/usr", "/usr",
                "--ro-bind-try", "/lib", "/lib", "--ro-bind-try", "/lib64", "/lib64",
                "--ro-bind", str(patch), "/patch.so", "--ro-bind", str(driver), "/exercise",
                "--remount-ro", "/", "--chdir", "/", "--", "/exercise", name,
                row["profile"], str(row["required_capabilities"])]
        try:
            result = subprocess.run(args, check=True, stdin=subprocess.DEVNULL,
                                    stdout=subprocess.PIPE, timeout=10, cwd=work)
        except (subprocess.CalledProcessError, subprocess.TimeoutExpired) as error:
            raise ValueError(f"{name} failed its isolated SDK controls") from error
        receipt = re.fullmatch(re.escape(name.encode()) + rb" ([1-9][0-9]{0,5})\n", result.stdout)
        if not receipt:
            raise ValueError(f"{name} did not complete its controls")
        expected = results_index[name]
        if digest != expected["artifact_sha256"] or int(receipt[1]) != int(expected["controls_passed"]):
            raise ValueError(f"{name}: SDK control count or artifact differs from the result index")
        print(f"{name}  {row['source_sha256']}  {digest}  {int(receipt[1])} offline controls passed")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sdk", required=True, type=Path)
    args = parser.parse_args()
    try:
        with tempfile.TemporaryDirectory(prefix="sdk-controls-") as temp:
            exercise(args.sdk, Path(temp))
    except (OSError, KeyError, ValueError) as error:
        parser.exit(1, f"{error}\n")


if __name__ == "__main__":
    main()
