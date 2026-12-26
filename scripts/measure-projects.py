#!/usr/bin/env python3
"""Measure CLI projects from a trusted checkout without changing the projects or the ledger."""

import argparse
import json
import os
from pathlib import Path
import re
import runpy
import shutil
import subprocess
import sys
import tempfile

import local_projects as local
from catalogue_layouts import eligibility, project_name
from catalogue_sdk import sdk_version


def invoke(executable, cwd, *args):
    result = subprocess.run([executable, *args], cwd=cwd, stdin=subprocess.DEVNULL,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=180,
                            env=dict(os.environ, EDEN_CLI_NO_UPDATE_CHECK="1"))
    if result.returncode:
        raise ValueError(f"eden {' '.join(args)} failed. {result.stderr.strip() or result.stdout.strip()}")
    return result.stdout.strip()


def patch(executable, cwd, verb, target="."):
    value = json.loads(invoke(executable, cwd, "patch", verb, target),
                       object_pairs_hook=local.unique_fields)
    local.require(isinstance(value, dict), f"Unexpected response from eden patch {verb}")
    return value


def identify(executable, root):
    version = invoke(executable, root, "--version").removeprefix("eden ")
    local.require(re.fullmatch(r"\d+\.\d+\.\d+", version), "Check eden --version")
    initial = patch(executable, root, "init", "starter")
    local.require(initial["sdk_manifest_sha256"] == local.MANIFEST
                  and initial["sdk_sha256"] == local.ARCHIVE and initial["sdk_version"] == sdk_version(),
                  "Starter and branch SDK differ. Check your CLI release and catalogue branch.")
    local.verify_sdk(root / "starter/sdk")
    return {"version": version, "binary_sha256": local.digest(local.read(executable))}


def measure(executable, version, root, row, source, binding, compiler, sample=None):
    name = row["advisory"]
    project = local.PROJECTS / project_name(row)
    count, refused, edited = local.verify_project(project, row, source, binding)
    # Include only the reviewed inputs. Never reuse an existing build or publisher declaration.
    with tempfile.TemporaryDirectory(dir=root) as scratch:
        folder = Path(scratch)
        files = local.project_files(row, source, binding, count, refused, edited)
        for filename in [*files, "vectors.json"]:
            target = folder / filename
            target.parent.mkdir(exist_ok=True)
            target.write_bytes(local.read(project / filename))
        (folder / "sdk").symlink_to("../sdk", target_is_directory=True)
        if sample is not None:
            raw = local.sample_bytes(sample)
            count, refused, edited = local.cases(raw, name)
            (folder / "vectors.json").write_bytes(raw)
        build = patch(executable, folder, "build")
        result = patch(executable, folder, "test")
        if sample is not None:
            local.require(result["artifact_sha256"] == sample["artifact_sha256"]
                          and result["decisions_sha256"] == sample["decisions_sha256"],
                          "Module or decisions differ from the reviewed route samples")
        artifact = local.read(folder / "patches/patch.bin")
        runtime = result["runtime"]
        actions = ["block", "sanitize"] if edited else ["block"]
        local.require(runtime["status"] == "isolated_compatible" and runtime["profile"] == "http1-sdk-isolated-v1"
                      and runtime["supported_actions"] == actions and result["scope"] == "local_author"
                      and result["target"] == "linux-amd64" and result["rustc_sha256"] == compiler,
                      "Check the runtime profile, supported actions, target and SDK compiler")
        local.require(build["artifact_sha256"] == result["artifact_sha256"] == local.digest(artifact)
                      and all(item["sdk_sha256"] == local.ARCHIVE and item["sdk_version"] == sdk_version()
                              and item["sdk_manifest_sha256"] == local.MANIFEST
                              and item["qualification"] == "unsigned" for item in (build, result))
                      and result["cli_version"] == version
                      and result["tier"] is None and result["cases_passed"] == count
                      and result["source_sha256"] == local.digest(source)
                      and result["vectors_sha256"] == (sample if sample is not None else binding)["vectors_sha256"],
                      "Build and test outputs do not match the project")
        return dict(patch_version=row["candidate_version"], artifact_bytes=len(artifact),
                    runtime_status=runtime["status"], supported_actions=runtime["supported_actions"],
                    cases_passed=count, expected_refusals=refused, expected_edits=edited,
                    **{key: result[key] for key in ("source_sha256", "vectors_sha256",
                                                    "decisions_sha256", "artifact_sha256")})


def run(advisory, *, route_samples=False):
    sdk = runpy.run_path(str(local.ROOT / "scripts/prepare-sdk-catalogue.py"))
    records = sdk["catalogue"]()
    sdk["verify_index"](records)
    local.verify_sdk(local.PROJECTS / "sdk")
    bindings = local.controls(local.CONTROLS)
    local.require(advisory is None or advisory in records, "Unknown advisory. Check projects/INDEX.md.")
    if advisory:
        status, reason = eligibility(records[advisory][0])
        local.require(status == "local", f"{advisory}: {reason}")
    samples = local.route_samples() if route_samples else {}
    if advisory and route_samples:
        local.require(advisory in samples, f"{advisory}: no route samples. Omit --route-samples for project cases.")
    tool = shutil.which("eden")
    local.require(tool, "Install the signed Eden CLI and check your PATH.")
    executable = Path(tool).resolve(strict=True)
    checks = {}
    excluded = {}
    with tempfile.TemporaryDirectory() as scratch:
        root = Path(scratch).resolve()
        shutil.copytree(local.PROJECTS / "sdk", root / "sdk")
        local.verify_sdk(root / "sdk")
        compiler = json.loads(local.read(root / "sdk/release.json"))["rustc_sha256"]
        cli = identify(executable, root)
        for name, (row, source) in records.items():
            if advisory and advisory != name:
                continue
            if route_samples and name not in samples:
                continue
            status, _ = eligibility(row)
            if status != "local":
                excluded[name] = status
                continue
            try:
                checks[name] = measure(executable, cli["version"], root, row, source, bindings[name], compiler,
                                       sample=samples.get(name))
            except (OSError, KeyError, ValueError, subprocess.SubprocessError) as error:
                raise ValueError(f"{name}: {error}") from error
            if len(checks) % 25 == 0:
                print(f"Checked {len(checks)} projects", file=sys.stderr)
        local.require(local.digest(local.read(executable)) == cli["binary_sha256"],
                      "CLI changed during measurement. Rerun with a stable installation.")
    if route_samples:
        local.require(checks.keys() == ({advisory} if advisory else samples.keys()) and not excluded,
                      "Incomplete route sample run")
    schema = "eden.catalogue.route-measurement.v1" if route_samples else "eden.catalogue.cli.v1"
    return dict(schema=schema, cli=cli, sdk_archive_sha256=local.ARCHIVE,
                sdk_manifest_sha256=local.MANIFEST, rustc_sha256=compiler, checks=checks, excluded=excluded)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--advisory", help="measure one CLI project by advisory ID")
    parser.add_argument("--route-samples", action="store_true",
                        help="replay synthetic route samples separately from the project cases")
    try:
        args = parser.parse_args()
        print(json.dumps(run(args.advisory, route_samples=args.route_samples), sort_keys=True, indent=2))
    except (OSError, KeyError, ValueError, TypeError, subprocess.SubprocessError) as error:
        sys.exit(f"CLI measurement stopped. {error}")
