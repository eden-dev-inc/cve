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


class RuntimeCheckError(ValueError):
    """The CLI could not qualify this local module for an isolated listener."""


def verify_test(folder, build, result, version, source, vectors_sha256, count, edited, compiler):
    """Bind each CLI test to the measured build, exact fixtures and local SDK."""
    artifact = local.read(folder / "patches/patch.bin")
    runtime = result.get("runtime")
    if isinstance(runtime, dict) and runtime.get("status") == "blocked":
        code = runtime.get("code")
        if not isinstance(code, str) or not re.fullmatch(r"[A-Z][A-Z0-9_]{0,63}", code):
            code = "Runtime blocked"
        raise RuntimeCheckError(
            f"{code}. Run eden patch test PROJECT and follow runtime.next_step before packaging."
        )
    if not isinstance(runtime, dict) or not isinstance(runtime.get("supported_actions"), list):
        raise RuntimeCheckError(
            "Incomplete runtime report. Check eden --version and run eden patch test PROJECT."
        )
    if not edited and "sanitize" in runtime["supported_actions"]:
        raise ValueError("This module supports Sanitize. Include an exact edit in the project's vectors.json.")
    actions = ["block", "sanitize"] if edited else ["block"]
    local.require(runtime.get("status") == "isolated_compatible" and runtime.get("profile") == "http1-sdk-isolated-v1"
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
                  and result["vectors_sha256"] == vectors_sha256,
                  "Build and test outputs do not match the project")
    return len(artifact)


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
        vectors_sha256 = (sample if sample is not None else binding)["vectors_sha256"]
        size = verify_test(folder, build, result, version, source, vectors_sha256, count, edited, compiler)
        runtime = result["runtime"]
        return dict(patch_version=row["candidate_version"], artifact_bytes=size,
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


def traced_case(entry, seed, length):
    """Keep the reviewed application inputs and vary one neutral trace field."""
    frame = entry["request"]
    head, body = frame.split("\r\n\r\n", 1)
    local.require(not re.search(r"(?im)^x-example-trace[ \t]*:", head),
                  "X-Example-Trace already present. Check the original cases separately.")
    token = local.digest(f"{seed}:{length}:{frame}".encode())[:length]
    line = "\r\nX-Example-Trace: " + token
    case = dict(entry, request=head + line + "\r\n\r\n" + body)
    if entry["expected"] == "edit":
        delta = len(line.encode())
        case["edits"] = [dict(e, start=e["start"] + delta, end=e["end"] + delta)
                         for e in entry["edits"]]
        local.require(local.expected_delivery(case, True) == local.expected_delivery(entry, True),
                      "The expected edited body changed")
    return case


def json_controls(data):
    """Frame independently labelled JSON objects twice without consulting the module."""
    def number_value(token):
        number = float(token) if "." in token or "e" in token.lower() else int(token)
        local.require(repr(number) == token, "Use --controls for exact numeric spellings")
        return number

    local.require(0 < len(data) <= 1024 * 1024, "Use at most 1 MiB for JSON families")
    try:
        groups = json.loads(data.decode(), object_pairs_hook=local.unique_fields,
                            parse_int=number_value, parse_float=number_value)
    except RecursionError as error:
        raise ValueError("Use simpler JSON objects") from error
    labels = ("ordinary", "lookalike", "refuse")
    local.require(isinstance(groups, dict) and groups.keys() == {"path", *labels},
                  "JSON families require path, ordinary, lookalike and refuse")
    path = groups["path"]
    local.require(isinstance(path, str) and len(path) <= 2048
                  and re.fullmatch(r"/(?:[A-Za-z0-9_-]+/)*[A-Za-z0-9_-]*", path),
                  "Use a local path such as /orders. Use --controls for other request targets.")
    local.require(all(isinstance(groups[k], list) and groups[k] for k in labels),
                  "Include at least one object in each JSON family")
    counts = {k: len(groups[k]) for k in labels}
    local.require(sum(counts.values()) <= 32, "Use at most 32 objects for two layouts per example")
    seen = set()
    cases = []
    for label in labels:
        for obj in groups[label]:
            local.require(isinstance(obj, dict) and obj, f"{label}: use nonempty JSON objects")
            key = json.dumps(obj, sort_keys=True, allow_nan=False)
            local.require(key not in seen, "Repeated JSON object across examples")
            seen.add(key)
            for separators in ((",", ":"), (", ", ": ")):
                body = json.dumps(obj, ensure_ascii=False, separators=separators, allow_nan=False)
                frame = (f"POST {path} HTTP/1.1\r\nHost: example.invalid\r\n"
                         f"Content-Type: application/json\r\nContent-Length: {len(body.encode())}\r\n\r\n{body}")
                cases.append(dict(request=frame, expected="refuse" if label == "refuse" else "continue"))
    return json.dumps(cases, ensure_ascii=False, separators=(",", ":")).encode(), counts


def family_hint(counts, diagnostic):
    """Locate a one-based CLI case number without including any request bytes."""
    match = re.search(r"\bcase ([1-9][0-9]?) expected\b", diagnostic)
    if match:
        index, layout = divmod(int(match[1]) - 1, 2)
        for name, size in counts.items():
            if index < size:
                form = "spaced" if layout else "compact"
                return f"Check {name} example {index + 1} ({form} JSON). "
            index -= size
    return ""


def traffic_batches(raw, seed, extra=None):
    """Freeze all expectations before building or invoking the module."""
    local.require(0 <= seed < 2**64, "Use an unsigned 64-bit seed")
    seen = set()
    batches = {}

    def add(label, data):
        local.require(0 < len(data) <= 1024 * 1024, f"{label}: use at most 1 MiB")
        entries = json.loads(data.decode(), object_pairs_hook=local.unique_fields)
        editor = isinstance(entries, list) and any(isinstance(x, dict) and x.get("expected") == "edit"
                                                   for x in entries)
        local.cases(data, label, editable=editor)
        for entry in entries:
            local.require(entry["request"] not in seen, f"{label}: repeated request across batches")
            seen.add(entry["request"])
        counts = {d: sum(x["expected"] == d for x in entries) for d in ("continue", "refuse", "edit")}
        batches[label] = (data, counts)
        return entries

    for label, data in (("project", raw), ("controls", extra)):
        if data is None:
            continue
        entries = add(label, data)
        for variant, length in (("short", 12), ("long", 64)):
            cases = [traced_case(entry, seed, length) for entry in entries]
            add(f"{label}_{variant}", json.dumps(cases, ensure_ascii=False, separators=(",", ":")).encode())
    if extra is not None and batches["controls"][1]["edit"]:
        local.require(batches["project"][1]["edit"], "Include a reviewed edit in the project cases first")
    return batches


def check_traffic(project, seed, controls=None, json_families=None):
    """Exercise a single trusted project offline without modifying the author's files."""
    project = project.resolve(strict=True)
    local.require(not (controls and json_families), "Choose --controls or --json-families")
    extra = local.read(controls.resolve(strict=True)) if controls else None
    family_info = {}
    if json_families:
        path = json_families.resolve(strict=True)
        local.require(path.is_file() and path.stat().st_size <= 1024 * 1024,
                      "Use a regular JSON families file of at most 1 MiB")
        data = local.read(path)
        extra, counts = json_controls(data)
        family_info["json_families"] = dict(input_sha256=local.digest(data), examples=counts,
                                            layouts=["compact", "spaced"])
    batches = traffic_batches(local.read(project / "vectors.json"), seed, extra)
    source = local.read(project / "src/lib.rs")
    tool = shutil.which("eden")
    local.require(tool, "Install the signed Eden CLI and check your PATH.")
    executable = Path(tool).resolve(strict=True)
    binary = local.digest(local.read(executable))
    results = {}
    with tempfile.TemporaryDirectory() as scratch:
        root = Path(scratch).resolve()
        folder = root / "module"
        (folder / "src").mkdir(parents=True)
        (folder / "src/lib.rs").write_bytes(source)
        for name in ("patch.toml", "rust-toolchain.toml", "Cargo.toml"):
            (folder / name).write_bytes(local.read(project / name))
        sdk = (project / "sdk").resolve(strict=True)
        local.verify_sdk(sdk)
        shutil.copytree(sdk, folder / "sdk", symlinks=True)
        local.verify_sdk(folder / "sdk")
        compiler = json.loads(local.read(folder / "sdk/release.json"))["rustc_sha256"]
        version = invoke(executable, root, "--version").removeprefix("eden ")
        (folder / "vectors.json").write_bytes(batches["project"][0])
        build = patch(executable, folder, "build")
        editor = batches["project"][1]["edit"]
        for label, (data, counts) in batches.items():
            (folder / "vectors.json").write_bytes(data)
            try:
                result = patch(executable, folder, "test")
                verify_test(folder, build, result, version, source, local.digest(data), sum(counts.values()),
                            editor, compiler)
            except RuntimeCheckError as error:
                raise RuntimeCheckError(f"Traffic check stopped in {label} with seed {seed}. {error}") from error
            except (ValueError, KeyError, subprocess.SubprocessError) as error:
                hint = ""
                if json_families and label.startswith("controls"):
                    hint = family_hint(family_info["json_families"]["examples"], str(error))
                raise ValueError(f"Traffic check stopped in {label} with seed {seed}. "
                                 f"{hint}Review the case expectations and trace field. {error}") from error
            results[label] = dict(matched=counts, vectors_sha256=result["vectors_sha256"],
                                  decisions_sha256=result["decisions_sha256"])
        local.require(binary == local.digest(local.read(executable)), "CLI changed during the traffic check")
    covered = any(r["matched"]["refuse"] or r["matched"]["edit"] for r in results.values())
    return dict(schema="eden.catalogue.traffic.v1", seed=seed, cli_version=version, cli_sha256=binary,
                sdk_sha256=local.ARCHIVE, rustc_sha256=compiler, source_sha256=local.digest(source),
                artifact_sha256=build["artifact_sha256"], batches=results, listener_tested=False, tier=None,
                coverage="preservation_and_intervention" if covered else "preservation_only", **family_info)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--advisory", help="measure one CLI project by advisory ID")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--route-samples", action="store_true",
                      help="replay synthetic route samples separately from the project cases")
    mode.add_argument("--check-public", action="store_true",
                      help="check public releases and project results, including standalone builds for a full run")
    mode.add_argument("--traffic", type=Path, metavar="PROJECT", help="test synthetic HTTP/1 traffic on a local project")
    parser.add_argument("--seed", type=int, help="reproduce traffic variations (default 0)")
    controls = parser.add_mutually_exclusive_group()
    controls.add_argument("--controls", type=Path, help="additional independent synthetic vectors for --traffic")
    controls.add_argument("--json-families", type=Path, metavar="FILE",
                          help="frame ordinary, lookalike and refused JSON examples for --traffic")
    try:
        args = parser.parse_args()
        if args.traffic:
            if args.advisory:
                parser.error("--traffic takes the project path directly. Omit --advisory.")
            report = check_traffic(args.traffic, args.seed or 0, args.controls, args.json_families)
        else:
            if args.seed is not None or args.controls or args.json_families:
                parser.error("--seed, --controls and --json-families require --traffic PROJECT")
            report = run(args.advisory, route_samples=args.route_samples, verify_public=args.check_public)
        print(json.dumps(report, sort_keys=True, indent=2))
        if report.get("coverage") == "preservation_only":
            print("Only continued requests were tested. Add a reviewed refusal to vectors.json or --controls. "
                  "For Sanitize, put the first exact edit in the project's vectors.json.",
                  file=sys.stderr)
            sys.exit(2)
    except (OSError, KeyError, ValueError, TypeError, RecursionError, csv.Error, subprocess.SubprocessError,
            http.client.HTTPException) as error:
        sys.exit(f"CLI measurement stopped. {error}")
