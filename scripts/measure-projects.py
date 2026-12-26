#!/usr/bin/env python3
"""Measure CLI projects from a trusted checkout without changing the projects or the ledger."""

import argparse
from contextlib import redirect_stdout
import csv
import http.client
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


def public_json(host, path, limit):
    """Read bounded public metadata directly. Never follow redirects or send local credentials."""
    connection = http.client.HTTPSConnection(host, timeout=15)
    try:
        connection.request("GET", path, headers={"Accept": "application/json", "Cache-Control": "no-cache"})
        with connection.getresponse() as response:
            local.require(response.status == 200, f"{host} returned HTTP {response.status}")
            raw = response.read(limit + 1)
            local.require(len(raw) <= limit, f"Oversized response from {host}")
            return json.loads(raw, object_pairs_hook=local.unique_fields)
    finally:
        connection.close()


def check_public(executable):
    """Compare the installed CLI and latest available Full release to the reviewed branch."""
    target = local.release_target()
    cli = target["cli"]
    manifest = public_json("eden.dev", "/eden/releases/latest/manifest.json", 16384)
    local.require(json.dumps(manifest, sort_keys=True) == json.dumps(cli, sort_keys=True),
                  "Public CLI release differs from proof/release-target.json. Refresh the branch measurements.")
    local.require(executable.is_file() and executable.stat().st_size == cli["binary_size_bytes"]
                  and local.digest(local.read(executable)) == cli["binary_sha256"],
                  "Install the signed public Linux AMD64 CLI and check your PATH.")
    images = public_json("license.eden.dev", "/v1/public/sphinx/images", 1048576)
    local.require(type(images["schema_version"]) is int and images["schema_version"] == 1,
                  "Unrecognized public Sphinx catalogue schema.")
    image = target["sphinx"]
    candidates = {}
    for release in images["releases"]:
        for build in release["builds"]:
            if "-".join((build["arch"], build["variant"], build["form"])) != image["target"]:
                continue
            local.require(all(type(offer["installable"]) is bool for offer in build["offers"]),
                          "Invalid public Sphinx offer.")
            modes = {offer["mode"] for offer in build["offers"] if offer["installable"]}
            if not modes:
                continue
            version = release["version"]
            local.require(re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", version), "Unexpected Sphinx version.")
            key = tuple(map(int, version.split(".")))
            local.require(key not in candidates, "Ambiguous public Sphinx release. Check the image catalogue.")
            candidates[key] = version, build, modes
    local.require(candidates, "No installable Sphinx release for this target.")
    version, build, modes = candidates[max(candidates)]
    local.require(version == image["version"] and build["sha256"] == image["sha256"]
                  and type(build["sizeBytes"]) is int and build["sizeBytes"] == image["size_bytes"],
                  "Public Sphinx release differs from proof/release-target.json. Review the new image first.")
    local.require({"online", "offline"} <= modes, "Check availability of both Sphinx license modes.")
    return version


def compare_results(report, advisory):
    """A partial run compares just the requested project. A full run includes all exclusions."""
    expected = local.current_results()
    if advisory:
        expected = dict(expected, checks={advisory: expected["checks"].get(advisory)}, excluded={})
    for name, result in report["checks"].items():
        local.require(expected["checks"].get(name) == result,
                      f"{name}: measurements changed. Review source, cases, decisions and module bytes.")
    local.require(report == expected, "CLI inputs or project inventory changed. Review proof/cli-current.json.")


def check_standalone(sdk, records):
    """Check generated layouts and compile standalone sources without loading the modules."""
    sdk["layouts"](local.ROOT, records, sdk["candidate_bytes"], sdk["HTTP3"])
    reports = local.verify(records)
    # Keep the CLI measurement on stdout byte-compatible with proof/cli-current.json.
    with redirect_stdout(sys.stderr):
        local.compile_unlinked(sdk, records, reports)


def run(advisory, *, route_samples=False, verify_public=False):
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
    if verify_public:
        check_public(executable)
    checks = {}
    excluded = {}
    with tempfile.TemporaryDirectory() as scratch:
        root = Path(scratch).resolve()
        shutil.copytree(local.PROJECTS / "sdk", root / "sdk")
        local.verify_sdk(root / "sdk")
        compiler = json.loads(local.read(root / "sdk/release.json"))["rustc_sha256"]
        cli = identify(executable, root)
        if verify_public and not advisory:
            check_standalone(sdk, records)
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
    report = dict(schema=schema, cli=cli, sdk_archive_sha256=local.ARCHIVE,
                  sdk_manifest_sha256=local.MANIFEST, rustc_sha256=compiler, checks=checks, excluded=excluded)
    if verify_public:
        compare_results(report, advisory)
        version = check_public(executable)
        print(f"Matched public CLI {cli['version']}, starter SDK {sdk_version()} and Sphinx Full {version} "
              f"metadata. Reproduced {len(checks)} CLI projects, {len(excluded)} compile only. No listener tested.",
              file=sys.stderr)
    return report


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--advisory", help="measure one CLI project by advisory ID")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--route-samples", action="store_true",
                      help="replay synthetic route samples separately from the project cases")
    mode.add_argument("--check-public", action="store_true",
                      help="check public releases and project results, including standalone builds for a full run")
    try:
        args = parser.parse_args()
        print(json.dumps(run(args.advisory, route_samples=args.route_samples, verify_public=args.check_public),
                         sort_keys=True, indent=2))
    except (OSError, KeyError, ValueError, TypeError, csv.Error, subprocess.SubprocessError,
            http.client.HTTPException) as error:
        sys.exit(f"CLI measurement stopped. {error}")
