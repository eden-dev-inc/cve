"""Check CLI projects and optionally compile entries without a local project.

The CLI consumes the checked-in projects directly. This module is for maintainers.
The default check never compiles Rust. No mode loads a compiled patch.
"""

import argparse
import csv
from hashlib import sha256
import io
import json
import os
from pathlib import Path
import re
import runpy
import shutil
import sys
import tempfile
import tomllib

from catalogue_layouts import GUARD_HOLDS

ROOT = Path(__file__).resolve().parents[1]
PROJECTS = ROOT / "projects"
CONTROLS = ROOT / "proof/local-controls.csv"
PREVIEW = ROOT / "proof/sphinx-preview-1.0.0.csv"
LOCAL_CHECKS = ROOT / "proof/local-checks-1.0.0.csv"
PREVIEW_FIELDS = [
    "advisory", "module", "source_profile", "source_sha256", "vectors_sha256",
    "artifact_sha256", "observation", "baseline_forwarded", "shadow_forwarded",
    "shadow_would_refuse", "enforced_forwarded", "enforced_refused",
    "refused_origin_hits", "worker_errors",
]
ARCHIVE = "8cb1de445fff57f8a6d552326e3c4f668e9dc87b74d44424d6d1fcd5f271fbfb"
MANIFEST = "9bc54859502b371c6674629536a49746ede29e4b19200a653db456459cb83c20"
PROFILE = b'schema = 1\nprofile = "local-http1-author"\n'
HEADERS = ["advisory", "source_sha256", "vectors_sha256", "reference", "purpose"]


def require(ok, message):
    if not ok:
        raise ValueError(message)


def read(path):
    require(not path.is_symlink() and path.resolve() == path and path.is_file(),
            f"Expected a regular file at {path}")
    return path.read_bytes()


def digest(data):
    return sha256(data).hexdigest()


def verify_sdk(root):
    """The pinned manifest names every other SDK member and its length."""
    raw = read(root / "release.json")
    require(digest(raw) == MANIFEST, "Restore the shared SDK release.json for CLI 2.38.0")
    members = json.loads(raw)["files"]
    found = set()
    for path in root.rglob("*"):
        require(not path.is_symlink(), f"Unexpected SDK link {path}")
        if not path.is_dir():
            found.add(path.relative_to(root).as_posix())
    require(found == set(members) | {"release.json"}, "Restore the exact contents of projects/sdk")
    for name, info in members.items():
        data = read(root / name)
        require(len(data) == info["size_bytes"] and digest(data) == info["sha256"],
                f"Restore the pinned SDK member {name}")


def version():
    value = read(PROJECTS / "VERSION").decode().strip()
    require(re.fullmatch(r"(?:0|[1-9][0-9]*)(?:\.(?:0|[1-9][0-9]*)){2}", value),
            "Expected a semantic version in projects/VERSION")
    return value


def history(name):
    path = ROOT / "docs/case-studies" / (name.replace("-", "_") + ".md")
    found = re.findall(r"^\| Evidence status \| ([^|]+) \|$", read(path).decode(), re.MULTILINE)
    require(len(found) == 1, f"{name}: document the case study's evidence status")
    return found[0]


def eligibility(row):
    """Compatibility with local test is independent of migration and release status."""
    name = row["advisory"]
    if "withdrawn" in history(name).lower():
        return "withdrawn", "The case study withdrew the module. A replacement guard needs independent review."
    guard = GUARD_HOLDS.get(name)
    if row["profile"] == "http3-native-incremental-v1":
        return "http3", "Use the HTTP/3 producer and semantic tests." + (f" {guard}" if guard else "")
    if guard:
        return "guard_hold", guard
    if row["required_capabilities"] & 4:
        return "edits", "Verify the edits and final request with an edit-capable host."
    require(row["profile"] == "native-http-proof-v1" and row["abi_version"] == 1
            and row["entrypoint"] == "eden_http_proof_remediation_v1"
            and row["required_capabilities"] in (3, 11), f"{name}: unsupported local profile")
    return "local", "Build and test locally. Review scope and release status before use."


def unique_fields(items):
    result = dict(items)
    require(len(result) == len(items), "Duplicate JSON field in vectors.json")
    return result


def cases(data, name):
    """Reject placeholder cases and broken lengths. Eden validates full HTTP framing."""
    require(0 < len(data) <= 1024 * 1024, f"{name}: use at most 1 MiB for vectors.json")
    entries = json.loads(data.decode(), object_pairs_hook=unique_fields)
    require(isinstance(entries, list) and 1 <= len(entries) <= 64,
            f"{name}: supply 1 to 64 local cases")
    seen = set()
    for n, entry in enumerate(entries, 1):
        label = f"{name} case {n}"
        require(isinstance(entry, dict) and entry.keys() == {"request", "expected"}
                and isinstance(entry["request"], str) and entry["expected"] in ("continue", "refuse"),
                f"{label}: use request and expected with continue or refuse")
        request = entry["request"]
        require(request not in seen, f"{label}: duplicate request")
        seen.add(request)
        head, separator, body = request.encode().partition(b"\r\n\r\n")
        lines = head.split(b"\r\n")
        require(separator and re.fullmatch(rb"\S+ \S+ HTTP/1\.1", lines[0])
                and all(b"\n" not in line and b"\r" not in line and b":" in line for line in lines[1:]),
                f"{label}: supply one complete HTTP/1.1 request with CRLF")
        lengths = [v.strip() for k, _, v in (h.partition(b":") for h in lines[1:])
                   if k.lower() == b"content-length"]
        require(lengths == [str(len(body)).encode()] or (not lengths and not body),
                f"{label}: check the Content-Length in bytes")
        require(not (lines[0] == b"POST /route HTTP/1.1" and b"x-test:" in head.lower()
                     and body == b"body"), f"{label}: replace the SDK starter with module controls")
    require(any(v["expected"] == "continue" for v in entries),
            f"{name}: include an ordinary request that must continue")
    return len(entries), sum(v["expected"] == "refuse" for v in entries)


def controls(path):
    table = csv.DictReader(io.StringIO(read(path).decode()))
    require(table.fieldnames == HEADERS, "Check proof/local-controls.csv columns")
    rows = {}
    for entry in table:
        name = entry["advisory"]
        require(None not in entry and all(entry.values()) and name not in rows,
                f"{name}: expected one complete local control record")
        ref = Path(entry["reference"])
        require(not ref.is_absolute() and ".." not in ref.parts and
                (ref.parts[:2] == ("cve", name) or ref == Path("proof/sdk-controls.rs")
                 or ref == Path("docs/case-studies", name.replace("-", "_") + ".md")),
                f"{name}: use a control reference for this advisory")
        require(read(ROOT / ref), f"{name}: missing control reference")
        require(entry["purpose"].isprintable() and len(entry["purpose"]) <= 300,
                f"{name}: explain the controls in a single sentence")
        rows[name] = entry
    return rows


def project_name(row):
    name = row["module"]
    require(re.fullmatch(r"[a-z0-9]+(?:-[a-z0-9]+)*", name) and name != "sdk",
            f'{row["advisory"]}: invalid project name')
    return name


def project_files(row, source, control):
    """Derive source and metadata only. Expected decisions are independently authored."""
    name = row["advisory"]
    slug = project_name(row)
    require(eligibility(row)[0] == "local", f"{name}: requires a separate profile")
    require(digest(source) == row["source_sha256"] == control["source_sha256"],
            f"{name}: review the cases for the changed SDK source and update {CONTROLS.name}")
    adapter = ROOT / "cve" / name / "http-request-filter"
    meta = tomllib.loads(read(adapter / "epatch/epatch.toml.in").decode())
    cargo = read(PROJECTS / "sdk/examples/authored-http1/Cargo.toml").decode()
    cargo = (cargo.replace('"eden-authored-http1-example"', json.dumps(slug))
             .replace('[workspace]\n', '[workspace]\nexclude = ["sdk"]\n')
             .replace('"0.1.0"', json.dumps(row["candidate_version"]))
             .replace('license = "Apache-2.0"', 'license = "MIT"')
             .replace('path = "../.."', 'path = "sdk"'))
    limits = "Local HTTP/1 control cases only. Review the advisory scope and test your application before deployment."
    example = read(PROJECTS / "epatch.example.toml.in").decode()
    fields = {k: meta[k] for k in ("name", "version", "title", "summary", "advisory")}
    fields.update(license="MIT", affected_component="REVIEW_COMPONENT",
                  affected_versions="REVIEW_VERSIONS", limitations=limits,
                  capabilities=row["required_capabilities"])
    for key, value in fields.items():
        pattern = rf'^{key} = ".*"$' if isinstance(value, str) else rf"^{key} = [0-9]+$"
        result = f"{key} = {json.dumps(value, ensure_ascii=False)}"
        example, count = re.subn(pattern, lambda _: result, example, flags=re.MULTILINE)
        require(count == 1, f"Check the example field {key}")
    manifest = tomllib.loads(example)
    require(manifest["visibility"] == "tenant_private" and
            manifest["remediation"]["profile"] == "http1-sdk-isolated-v1" and
            manifest["remediation"]["policy"]["sdk_sha256"] == ARCHIVE and
            manifest["compatibility"]["capabilities"] == row["required_capabilities"],
            f"{name}: check the local release example")
    hold = "\n**Release held.** Resolve the recorded migration hold before release.\n" if row["migration"] == "blocked" else ""
    study = name.replace("-", "_") + ".md"
    past = history(name).replace("; ", ", ").replace(": ", " · ")
    about = f"""# {meta['title']}

{meta['summary']}
{hold}
[Earlier evidence](../../docs/case-studies/{study}) · {past}

[Advisory and limits](../../cve/{name}/README.md) · [Local setup](../README.md) · [Release status](../INDEX.md)

## Check this module

From here, run `eden patch build .` and `eden patch test .` with Eden CLI 2.38.0.
{control['purpose']}

{limits} A local pass grants no verification tier or Lean evidence.
The private release example is inactive. Review all publisher and coverage fields before sharing.
"""
    return {
        "src/lib.rs": source,
        "patch.toml": PROFILE,
        "Cargo.toml": cargo.encode(),
        "rust-toolchain.toml": read(PROJECTS / "sdk/rust-toolchain.toml"),
        "README.md": about.encode(),
        "LICENSE": read(ROOT / "PATCH-LICENSE"),
        "epatch.example.toml": example.encode(),
    }


def preview_results(path, checks):
    """Read the historical image checks without running a compiler or a listener."""
    reader = csv.DictReader(io.StringIO(read(path).decode()))
    require(reader.fieldnames == PREVIEW_FIELDS, f"Check the columns in {path.name}")
    originals = {}
    for check in csv.DictReader(io.StringIO(read(checks).decode())):
        key = check["advisory"]
        require(key and key not in originals, f"Check advisory IDs in {checks.name}")
        originals[key] = check
    results = {}
    for item in reader:
        name = item["advisory"]
        require(name and name not in results and None not in item and None not in item.values()
                and item["module"] and item["source_profile"],
                f"{name}: expected one complete preview record")
        for field in ("source_sha256", "artifact_sha256"):
            require(re.fullmatch("[0-9a-f]{64}", item[field]), f"{name}: invalid preview {field}")
        counters = [item[key] for key in PREVIEW_FIELDS[7:]]
        if item["observation"] == "compile_only":
            require(not any(counters) and not item["vectors_sha256"],
                    f"{name}: compile-only records cannot claim listener observations")
        else:
            require(item["observation"] == "listener" and item["source_profile"] == "native-http-proof-v1"
                    and re.fullmatch("[0-9a-f]{64}", item["vectors_sha256"])
                    and all(re.fullmatch("0|[1-9][0-9]?", count) for count in counters),
                    f"{name}: invalid listener result")
            total, shadow, observed, allowed, refused, hits, errors = map(int, counters)
            require(0 < total <= 64 and allowed > 0 and total == shadow == allowed + refused
                    and observed == refused and hits == errors == 0,
                    f"{name}: inconsistent preview counts")
            prior = originals.pop(name, None)
            require(prior and all(item[key] == prior[key] for key in
                                  ("source_sha256", "vectors_sha256", "artifact_sha256"))
                    and item["baseline_forwarded"] == prior["cases_passed"]
                    and item["enforced_refused"] == prior["expected_refusals"],
                    f"{name}: listener inputs or decisions differ from {checks.name}")
        results[name] = item
    require(not originals, f"Missing listener records for {sorted(originals)}")
    return results


def preview_match(row, report, vectors, observation):
    """Do not inherit a historical result after changing code, profile or fixtures."""
    if not observation or (
        row["module"], row["profile"], row["source_sha256"], vectors
    ) != (
        observation["module"], observation["source_profile"], observation["source_sha256"],
        observation["vectors_sha256"]
    ):
        return "unmeasured"
    if report["path"] is None:
        return "compile_only" if observation["observation"] == "compile_only" else "unmeasured"
    require(observation["observation"] == "listener"
            and int(observation["baseline_forwarded"]) == report["cases"]
            and int(observation["enforced_refused"]) == report["refusal_cases"],
            f'{row["advisory"]}: preview counts differ from the recorded cases')
    return "listener"


def index(records, reports):
    lines = [
        f"# Local project index · {version()}",
        "",
        "Find the advisory, then open the matching folder. See the [setup and limitations](README.md).",
        "The Cases column shows the total number of examples. The Refusals column shows how many should be rejected.",
        "Zero refusals means the examples only check continued traffic.",
        "The [Sphinx 0.13 preview](PREVIEW.md) column reports a listener check, a compile-only check or no matching measurement.",
        "The ledger records historical release status. Respect each hold.",
        "",
        "| Advisory | Local project or reason | Cases | Refusals | Sphinx 0.13 preview | Ledger |",
        "| --- | --- | ---: | ---: | --- | --- |",
    ]
    for name, (row, _) in records.items():
        result = reports[name]
        slug = row["module"]
        note = result["next_step"] if result["path"] is None else f"[{slug}]({slug}/)"
        advisory = f"[{name}](../cve/{name}/README.md)"
        label = result["preview"].replace("_", " ")
        lines.append(f'| {advisory} | {note} | {result["cases"]} | {result["refusal_cases"]} | {label} | {row["migration"]} |')
    return ("\n".join(lines) + "\n").encode()


def verify_project(project, row, source, control, output=None):
    name = row["advisory"]
    raw = read(project / "vectors.json")
    count, refused = cases(raw, name)
    require(digest(raw) == control["vectors_sha256"],
            f"{name}: review the expected decisions and update vectors_sha256 in {CONTROLS.name}")
    files = project_files(row, source, control)
    if output:
        target = output / project.name
        (target / "src").mkdir(parents=True)
        for filename, data in files.items():
            (target / filename).write_bytes(data)
        (target / "sdk").symlink_to("../sdk", target_is_directory=True)
        (target / "vectors.json").write_bytes(raw)
    else:
        for filename, data in files.items():
            require(read(project / filename) == data, f"{name}: stale {project.name}/{filename}")
        link = project / "sdk"
        require(link.is_symlink() and os.readlink(link) == "../sdk", f"{name}: restore sdk -> ../sdk")
    return count, refused


def verify(records, output=None):
    verify_sdk(PROJECTS / "sdk")
    bindings = controls(CONTROLS)
    observations = preview_results(PREVIEW, LOCAL_CHECKS)
    reports = {}
    seen = set()
    for name, (row, source) in records.items():
        slug = project_name(row)
        require(slug not in seen, f"{name}: duplicate local project name {slug}")
        seen.add(slug)
        state, action = eligibility(row)
        project = PROJECTS / slug
        report = dict(status=state, next_step=action, path=None, cases=0, refusal_cases=0,
                      historical_status=history(name))
        vectors = ""
        if state == "local":
            require(name in bindings, f"{name}: add expected cases and a binding to {CONTROLS.name}")
            vectors = bindings[name]["vectors_sha256"]
            count, refused = verify_project(project, row, source, bindings.pop(name), output)
            report.update(path=f"projects/{slug}", cases=count, refusal_cases=refused)
        else:
            require(not project.exists() and not project.is_symlink(), f"{name}: {action}")
        report["preview"] = preview_match(row, report, vectors, observations.get(name))
        report["preview_artifact_sha256"] = (None if report["preview"] == "unmeasured"
                                             else observations[name]["artifact_sha256"])
        reports[name] = report
    require(not bindings, f"Remove stale local control bindings for {sorted(bindings)}")
    expected = {records[n][0]["module"] for n, r in reports.items() if r["path"]} | {"sdk"}
    actual = {p.name for p in PROJECTS.iterdir() if p.is_dir() or p.is_symlink()}
    require(actual == expected, f"Unexpected or absent project folders {sorted(actual ^ expected)}")
    table = index(records, reports)
    if output:
        (output / "INDEX.md").write_bytes(table)
    else:
        require(read(PROJECTS / "INDEX.md") == table, "Refresh projects/INDEX.md")
    return reports


def compile_unlinked(sdk, records, reports):
    """Inspect unsigned ELFs in scratch. Keep holds and the historical producer intact."""
    selected = {name: entry for name, entry in records.items() if reports[name]["path"] is None}
    if not selected:
        return
    with tempfile.TemporaryDirectory(prefix="eden-compat-") as scratch:
        root = Path(scratch).resolve()
        shared = root / "sdk"
        shutil.copytree(PROJECTS / "sdk", shared, symlinks=True)
        verify_sdk(shared)
        release = json.loads(read(shared / "release.json"))
        for name, (row, source) in selected.items():
            require(sdk["ADVISORY"].fullmatch(name) and name == row["advisory"],
                    "Unexpected advisory in SDK compatibility work")
            require(digest(source) == row["source_sha256"], f"{name}: stale SDK source")
            project = root / name
            (project / "src").mkdir(parents=True)
            (project / "patches").mkdir()
            (project / "src/lib.rs").write_bytes(source)
            (project / "sdk").symlink_to("../sdk", target_is_directory=True)
        sdk["compile_all"](root, selected, release)
        with (root / "build-results.csv").open(newline="", encoding="utf-8") as stream:
            checked = list(csv.DictReader(stream))
        require([item["advisory"] for item in checked] == list(selected),
                "Incomplete compatibility results")
        for item in checked:
            name = item["advisory"]
            row = selected[name][0]
            elf = read(root / name / "patches/patch.bin")
            require(item["result"] == "unsigned" and item["profile"] == row["profile"]
                    and item["source_sha256"] == row["source_sha256"]
                    and item["unsigned_elf_sha256"] == digest(elf),
                    f"{name}: compatibility result does not match the build")
            require(reports[name]["preview_artifact_sha256"] in (None, digest(elf)),
                    f"{name}: compiled bytes differ from the preview. Check the compiler and linker.")
            print(name, reports[name]["status"], digest(elf), "compile only")


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    action = parser.add_mutually_exclusive_group()
    action.add_argument("--render", type=Path, metavar="NEW_DIRECTORY",
                        help="write a fresh preview of derived project files for review")
    action.add_argument("--compile-unlinked", action="store_true",
                        help="in a trusted checkout, compile and inspect the remaining sources without installing them")
    args = parser.parse_args()
    try:
        sdk = runpy.run_path(str(ROOT / "scripts/prepare-sdk-catalogue.py"))
        records = sdk["catalogue"]()
        sdk["verify_index"](records)
        sdk["layouts"](ROOT, records, sdk["candidate_bytes"], sdk["HTTP3"])
        if args.render:
            args.render.mkdir()
        results = verify(records, args.render)
        print(f'{sum(r["path"] is not None for r in results.values())} projects, '
              f'{sum(r["cases"] for r in results.values())} local cases')
        if args.compile_unlinked:
            os.environ.update(CARGO_NET_OFFLINE="true", RUSTUP_AUTO_INSTALL="0")
            compile_unlinked(sdk, records, results)
    except (OSError, ValueError, KeyError, TypeError, csv.Error) as error:
        sys.exit(str(error))


if __name__ == "__main__":
    main()
