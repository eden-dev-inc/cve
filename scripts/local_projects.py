"""Check CLI projects and optionally compile entries without a local project.

The CLI consumes the checked-in projects directly. This module is for maintainers.
The default check never compiles Rust. No mode loads a compiled patch.
"""

import argparse
import csv
from functools import cache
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

from catalogue_layouts import (
    GUARD_HOLDS, current_source, eligibility, project_name, read_module, reviewed_editor, runtime_readme,
)
from catalogue_sdk import SDK_ARCHIVE as ARCHIVE, SDK_MANIFEST as MANIFEST, sdk_version

ROOT = Path(__file__).resolve().parents[1]
PROJECTS = ROOT / "projects"
CONTROLS = ROOT / "proof/local-controls.csv"
BRANCH_RECORD = ROOT / "proof/branch-checks.json"
CURRENT_RECORD = ROOT / "proof/cli-current.json"
PRIOR_CHECKS = ROOT / "proof/listener-prior-checks.json"
PRIOR_SHA256 = "f262ff7761d8b8356ebe82f96e1372caf89a66a3f4f6654a0eda1bfcbda24373"
LISTENER_BASE_SHA256 = "1a71515a5201836c25aac46f78d3f0f8a8652bcbc59fcb19ba68b4716a62e613"
CURRENT_SHA256 = "4eab81037d13a93948ac275650692f8c46f672bfa214de455557e6949f3eb9ec"
ROUTE_SAMPLES = ROOT / "proof/route-samples.json"
ROUTE_SHA256 = "f13b1198e30ceb39b361e920b136c032af89d2f7faee44d750e1947d113241c0"
RELEASE_TARGET = ROOT / "proof/release-target.json"
TARGET_LISTENER = ROOT / "proof/listener-current.json"
TARGET_SHA256 = "28aca63fc04cb6bc7bc13050d73c525682bb57ef38e9204c9854aaf595ae6e11"
# These projects need follow-up after a listener or application check.
# Keep warnings until the original issue is understood and a reviewer clears it.
# A passing project run cannot clear a disagreement in separate controls.
# Remove a review only after verifying the corrected module and the disputed behavior.
SUPPLEMENTAL_REVIEW = {
    "CVE-2026-111560": "Shadow installation returned HTTP 422 with PATCH_MODULE_INVALID. Verify module installation on an isolated listener.",
    "CVE-2025-24016": "An ordinary request returned HTTP 503 after direct installation. Resolve the listener error and verify the affected application path.",
    "CVE-2024-5223": "This route checks raw tag openings in the body. Encoded content and file rendering need application checks.",
    "CVE-2026-9859": "This route checks JSON member names. Confirm the board endpoint and the permissions your application enforces.",
    "CVE-2026-44578": "This API route checks literal URL schemes. Verify the actual upgrade path and proxy behavior independently.",
    "CVE-2026-119171": "Use only for JSON carts requiring integer counts. Check your add-on, route and accepted number formats.",
    "CVE-2026-123668": "Use only for JSON checkout requests requiring integer counts. Check your route and accepted number formats.",
}
TRAFFIC_REVIEW = {
    "CVE-2026-115560", "CVE-2026-126714",
    "CVE-2026-109163", "CVE-2026-111497", "CVE-2026-126251", "CVE-2026-128014",
    "CVE-2026-128124", "CVE-2026-128126", "CVE-2026-128127", "CVE-2026-128130", "CVE-2026-128131",
}
BRANCH_SHA256 = "3235c2e1edb0df3e7f02e0f05d212503775bdff2cc74824b5e8e09d9e97e642c"
# Keep each listener tied to the cases and executable used when it ran.
PREVIEW_RECORD = ROOT / "proof/preview-2.38.2.json"
CLI_RECORD = ROOT / "proof/preview-2.41.0.json"
ORIGINAL_RELEASE = ROOT / "proof/cli-2.41.1.json"
RELEASE_RECORD = ROOT / "proof/cli-encoding-2.41.1.json"
PREVIEW = ROOT / "proof/sphinx-preview-2.38.2.csv"
PREVIEW_CHECKS = ROOT / "proof/local-checks-2.38.2.csv"
LOCAL_CHECKS = ROOT / "proof/local-encoding-2.41.1.csv"
SERVICE_CHECKS = ROOT / "proof/service-encoding-2.41.1.csv"
SERVICE_SHA256 = "dbd9897e9e586037b14a22e535ee53a9e5cb367c52680206c50f79c7431b2ec1"
SPHINX_RECORD = ROOT / "proof/sphinx-released-0.13.0.json"
SPHINX_CHECKS = SPHINX_RECORD.with_suffix(".csv")
SPHINX_SHA256 = "2566fc8a1beee3ab7ea95db657348142ece25aa12fb70b6c9a4cc13b503cb0be"

PIN_FIELDS = ["sdk_archive_sha256", "sdk_manifest_sha256", "patch_version"]
CHECK_FIELDS = [
    "advisory", "source_sha256", "vectors_sha256", "cases_passed", "expected_refusals",
    "decisions_sha256", "artifact_sha256", "artifact_bytes", *PIN_FIELDS,
]
PREVIEW_FIELDS = [
    "advisory", "module", "source_profile", "source_sha256", "vectors_sha256",
    "artifact_sha256", "observation", "baseline_forwarded", "shadow_forwarded",
    "shadow_would_refuse", "enforced_forwarded", "enforced_refused",
    "refused_origin_hits", "worker_errors", *PIN_FIELDS,
]
PROFILE = f'schema = 1\nprofile = "local-http1-author"\nsdk_sha256 = "{ARCHIVE}"\n'.encode()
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
    require(digest(raw) == MANIFEST, "Restore the shared SDK release.json that matches the project pin")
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


def unique_fields(items):
    result = dict(items)
    require(len(result) == len(items), "Duplicate JSON field")
    return result


def body_edits(edits, frame, body, label):
    """Check a plain-text editor's expectations in the original request byte space."""
    require(isinstance(edits, list) and 1 <= len(edits) <= 32, f"{label}: supply 1 to 32 edits")
    previous = len(frame) - len(body)
    total = 0
    for edit in edits:
        require(isinstance(edit, dict) and edit.keys() == {"start", "end", "replacement"}
                and type(edit["start"]) is int and type(edit["end"]) is int
                and isinstance(edit["replacement"], str), f"{label}: invalid edit fields")
        start, end = edit["start"], edit["end"]
        require(previous <= start < end <= len(frame), f"{label}: use ordered, disjoint body byte ranges")
        try:
            frame[start:end].decode("utf-8")
        except UnicodeDecodeError as error:
            raise ValueError(f"{label}: edit splits a UTF-8 character") from error
        replacement = edit["replacement"].encode()
        require(frame[start:end] != replacement, f"{label}: edit must change the selected bytes")
        total += len(replacement)
        previous = end
    require(total <= 65536, f"{label}: limit total replacement bytes to 65536")


def cases(data, name, *, editable=False):
    """Reject placeholder cases and broken lengths. Eden validates full HTTP framing."""
    require(0 < len(data) <= 1024 * 1024, f"{name}: use at most 1 MiB for vectors.json")
    entries = json.loads(data.decode(), object_pairs_hook=unique_fields)
    require(isinstance(entries, list) and 1 <= len(entries) <= 64,
            f"{name}: supply 1 to 64 local cases")
    seen = set()
    edited = 0
    for n, entry in enumerate(entries, 1):
        label = f"{name} case {n}"
        require(isinstance(entry, dict), f"{label}: expected a request case")
        edit = editable and entry.get("expected") == "edit"
        fields = {"request", "expected", "edits"} if edit else {"request", "expected"}
        require(entry.keys() == fields and isinstance(entry["request"], str)
                and (edit or entry["expected"] in ("continue", "refuse")),
                f"{label}: check the expected decision and edit fields for this module")
        request = entry["request"]
        require(request not in seen, f"{label}: duplicate request")
        seen.add(request)
        frame = request.encode()
        head, separator, body = frame.partition(b"\r\n\r\n")
        lines = head.split(b"\r\n")
        require(separator and re.fullmatch(rb"\S+ \S+ HTTP/1\.1", lines[0])
                and all(b"\n" not in line and b"\r" not in line and b":" in line for line in lines[1:]),
                f"{label}: supply one complete HTTP/1.1 request with CRLF")
        lengths = [v.strip() for k, _, v in (h.partition(b":") for h in lines[1:])
                   if k.lower() == b"content-length"]
        require(lengths == [str(len(body)).encode()] or (not lengths and not body),
                f"{label}: check the Content-Length in bytes")
        if edit:
            types = [v.strip().lower() for k, _, v in (h.partition(b":") for h in lines[1:])
                     if k.lower() == b"content-type"]
            require(types == [b"text/plain"], f"{label}: use plain text for body edits")
            body_edits(entry["edits"], frame, body, label)
            edited += 1
        require(not (lines[0] == b"POST /route HTTP/1.1" and b"x-test:" in head.lower()
                     and body == b"body"), f"{label}: replace the SDK starter with module controls")
    require(any(v["expected"] == "continue" for v in entries),
            f"{name}: include an ordinary request that must continue")
    require(not editable or edited, f"{name}: include at least one expected edit")
    return len(entries), sum(v["expected"] == "refuse" for v in entries), edited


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


def sample_bytes(sample):
    """Reproduce the exact vectors consumed by the CLI."""
    return json.dumps(sample["vectors"], separators=(",", ":")).encode()


def verify_route_samples(record, measured):
    """Keep synthetic compatibility observations separate from protection cases."""
    require(record["schema"] == "eden.catalogue.route-samples.v1"
            and record["cli_record_sha256"] == CURRENT_SHA256,
            "Recheck route samples against the current CLI sweep")
    samples = record["checks"]
    require(isinstance(samples, dict) and samples and samples.keys() <= measured.keys(),
            "Route samples must identify measured projects")
    for name, sample in samples.items():
        raw = sample_bytes(sample)
        _, refusals, _ = cases(raw, name)
        decisions = bytes(v["expected"] == "refuse" for v in sample["vectors"])
        require(refusals and measured[name]["supported_actions"] == ["block"]
                and sample["artifact_sha256"] == measured[name]["artifact_sha256"]
                and sample["vectors_sha256"] == digest(raw)
                and sample["decisions_sha256"] == digest(decisions),
                f"{name}: review the route samples, module and decisions")
    return samples


@cache
def route_samples():
    raw = read(ROUTE_SAMPLES)
    require(digest(raw) == ROUTE_SHA256, "Review changed route samples")
    return verify_route_samples(json.loads(raw, object_pairs_hook=unique_fields), current_results()["checks"])


def release_warnings(row, refused, edited):
    """Keep the release decision and observed limits visible outside the index."""
    warnings = []
    if row["migration"] == "blocked":
        warnings.append("Release held.")
    if not refused and not edited:
        warnings.append("Only pass-through cases supplied. Protection remains unverified.")
    if row["advisory"] in SUPPLEMENTAL_REVIEW:
        warnings.append("Supplemental check unresolved. Do not deploy.")
    if row["advisory"] in TRAFFIC_REVIEW:
        warnings.append("A prior test blocked an ordinary request. Try shadow mode first.")
    if row["advisory"] in route_samples():
        warnings.append("Blocked a route sample.")
    return warnings


def project_files(row, source, control, count, refused, edited):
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
    if edited:
        limits = ("Only exact marker matches in eligible unsigned plain text on POST /api/log HTTP/1.1 "
                  "are covered. Other request lines pass unchanged. Upgrade the application.")
    example = read(PROJECTS / "epatch.example.toml.in").decode()
    fields = {k: meta[k] for k in ("name", "version", "title", "summary", "advisory", "license")}
    warnings = release_warnings(row, refused, edited)
    fields["summary"] = " ".join([*warnings, meta["summary"]])
    # The Registry preview returns the first 320 characters, without limitations.
    require(len(fields["summary"]) <= 320,
            f"{name}: shorten the advisory summary to keep the release warnings visible")
    fields.update(affected_component="REVIEW_COMPONENT",
                  affected_versions="REVIEW_VERSIONS", limitations=" ".join([*warnings, limits]),
                  capabilities=row["required_capabilities"])
    for key, value in fields.items():
        pattern = rf'^{key} = ".*"$' if isinstance(value, str) else rf"^{key} = [0-9]+$"
        result = f"{key} = {json.dumps(value, ensure_ascii=False)}"
        example, replacements = re.subn(pattern, lambda _: result, example, flags=re.MULTILINE)
        require(replacements == 1, f"Check the example field {key}")
    manifest = tomllib.loads(example)
    require(manifest["visibility"] == "tenant_private" and
            manifest["remediation"]["profile"] == "http1-sdk-isolated-v1" and
            manifest["remediation"]["policy"]["sdk_sha256"] == ARCHIVE and
            manifest["compatibility"]["sdk_requirement"] == sdk_version() and
            manifest["compatibility"]["capabilities"] == row["required_capabilities"],
            f"{name}: check the local release example")
    hold = "\n**Release held.** Resolve the advisory hold before release.\n" if row["migration"] == "blocked" else ""
    if name in SUPPLEMENTAL_REVIEW:
        hold += (f"\n**Do not deploy.** {SUPPLEMENTAL_REVIEW[name]} "
                 "Review the supplemental check before signing or enforcing this module.\n")
    if name in TRAFFIC_REVIEW:
        hold += ("\n**Check ordinary traffic.** A prior test refused an ordinary request. "
                 "[Review the example](../../docs/verification/request-compatibility.md#ordinary-refusals) "
                 "and check your application in shadow mode first.\n")
    if name in route_samples():
        hold += ("\n**Check the route.** An earlier emulator run refused a synthetic request. "
                 "[Replay the samples](../../docs/verification/request-compatibility.md#route-samples) "
                 "and check what your application accepts before enforcement.\n")
    coverage = (f"{refused} expected refusals." if refused > 1 else "One expected refusal.")
    if not refused:
        coverage = "Only ordinary traffic is covered. These cases cannot demonstrate mitigation."
    if edited:
        coverage = (f"{edited} expect exact edits, {refused} expect refusal and {count - edited - refused} "
                    "expect unchanged delivery. Local tests check proposals only.\n\n"
                    "[Choose Block or Sanitize](../README.md#choose-block-or-sanitize) on a test listener. "
                    "Block is the default. Sanitize requires support from the CLI and the running listener. "
                    "Verify the corrected bytes, byte length and delivery count at your application.")
    notice = read(ROOT / "PATCH-LICENSE")
    about = f"""# {meta['title']}

{meta['summary']}
{hold}
[Current source](src/lib.rs) · [Advisory and limits](../../cve/{name}/README.md) · [Release status](../INDEX.md)

Use this project with the [protocol SDK](../README.md#which-sdk-do-these-modules-use).
The SDK archive digest in `patch.toml` must match the shared SDK and release example.

## Check this module

[Check your tools](../README.md#check-your-tools). For the first build, run `eden patch build .` and `eden patch test .` here.
To retest, run `eden patch test .` alone. Before rebuilding, [move the old artifact aside](../README.md#rebuild-a-project).
The [test file](vectors.json) contains {count} {"case" if count == 1 else "cases"}. {coverage}
{control['purpose']}

{limits} A local pass grants no verification tier or Lean evidence.
The private release example is inactive. Review all publisher and coverage fields before sharing.
"""
    return {
        "src/lib.rs": source,
        "patch.toml": PROFILE,
        "Cargo.toml": cargo.encode(),
        "rust-toolchain.toml": read(PROJECTS / "sdk/rust-toolchain.toml"),
        "README.md": runtime_readme(about, notice, models=read_module(adapter).get("generation_models")),
        "LICENSE": notice,
        "epatch.example.toml": example.encode(),
    }


def check_rows(path):
    """Read a single measured run without replacing any advisory's results."""
    reader = csv.DictReader(io.StringIO(read(path).decode()))
    require(reader.fieldnames == CHECK_FIELDS, f"Check the columns in {path.name}")
    results = {}
    for check in reader:
        name = check["advisory"]
        require(name and name not in results, f"Check advisory IDs in {path.name}")
        require(None not in check and all(check.values()), f"{name}: incomplete CLI result")
        results[name] = check
    return results


def branch_results():
    """A reviewed observation identifies the test binary, never the CLI to install."""
    raw = read(BRANCH_RECORD)
    require(digest(raw) == BRANCH_SHA256, "Review changed branch measurements")
    record = json.loads(raw, object_pairs_hook=unique_fields)
    require(re.fullmatch(r"[0-9]+[.][0-9]+[.][0-9]+", record["cli_version"])
            and re.fullmatch("[0-9a-f]{64}", record["cli_sha256"]), "Missing branch CLI identity")
    measured = {}
    for row in record["checks"]:
        name = row["advisory"]
        require(set(row) == set(CHECK_FIELDS) and name not in measured, "Invalid branch result")
        measured[name] = {key: str(value) for key, value in row.items()}
    return record["cli_version"], measured


def release_target():
    """Identity of the image under review. No installed behavior is inferred."""
    raw = read(RELEASE_TARGET)
    require(digest(raw) == TARGET_SHA256, "Review the published release metadata")
    target = json.loads(raw, object_pairs_hook=unique_fields)
    require(target["schema"] == "eden.catalogue.release-target.v1"
            and target["sdk_manifest_sha256"] == MANIFEST, "Release target uses a different SDK")
    return target


def current_results():
    """Bind the current project sweep to its measured CLI, independently of past listeners."""
    raw = read(CURRENT_RECORD)
    require(digest(raw) == CURRENT_SHA256, "Review the CLI measurements for this branch")
    report = json.loads(raw, object_pairs_hook=unique_fields)
    cli = release_target()["cli"]
    require(report["schema"] == "eden.catalogue.cli.v1"
            and report["cli"] == {key: cli[key] for key in ("version", "binary_sha256")}
            and report["rustc_sha256"] == json.loads(read(PROJECTS / "sdk/release.json"))["rustc_sha256"]
            and report["sdk_archive_sha256"] == ARCHIVE and report["sdk_manifest_sha256"] == MANIFEST,
            "CLI or SDK identity differs from the reviewed release")
    return report


def verify_measurement(row, result, vectors, observation):
    """Refuse stale cases, source, version or decision counts even for editable projects."""
    name = row["advisory"]
    require(observation["source_sha256"] == row["source_sha256"]
            and observation["vectors_sha256"] == vectors
            and observation["patch_version"] == row["candidate_version"]
            and observation["runtime_status"] == "isolated_compatible"
            and observation["supported_actions"] == result["project_actions"]
            and all(type(observation[key]) is int and observation[key] == result[field]
                    for key, field in (("cases_passed", "cases"), ("expected_refusals", "refusal_cases"),
                                       ("expected_edits", "edit_cases")))
            and type(observation["artifact_bytes"]) is int and observation["artifact_bytes"] > 0
            and all(re.fullmatch("[0-9a-f]{64}", observation[key]) and observation[key] != "0" * 64
                    for key in ("artifact_sha256", "decisions_sha256")),
            f"{name}: refresh the CLI observation for this source, version and cases")


def extended_cases(name, vectors, check, measured):
    """Keep the earlier input and decision hashes verifiable when appending cases."""
    entries = json.loads(vectors)
    prior_count = int(check["cases_passed"])
    prefix = entries[:prior_count]
    require(0 < prior_count < len(entries)
            and check["vectors_sha256"] == digest((json.dumps(prefix, indent=2) + "\n").encode())
            and check["expected_refusals"] == str(sum(v["expected"] == "refuse" for v in prefix))
            and check["decisions_sha256"] == digest(bytes(v["expected"] == "refuse" for v in prefix)),
            f"{name}: preserve the earlier cases and decisions before appending new cases")
    require(measured is not None and all(str(measured[k]) == check[k] for k in
            ("source_sha256", "patch_version", "artifact_sha256", "artifact_bytes")),
            f"{name}: additional cases must use the same measured module")
    fields = ("vectors_sha256", "cases_passed", "expected_refusals", "decisions_sha256")
    return check | {k: str(measured[k]) for k in fields}


def local_results(path, records, *, replacements=None, measurements=None):
    """Require matching inputs for every project, including any reviewed replacement."""
    results = check_rows(path)
    for name, row in (replacements or {}).items():
        require(name in results and row["source_sha256"] != results[name]["source_sha256"]
                and row["patch_version"] != results[name]["patch_version"],
                f"{name}: review the changed source and bump its candidate version")
        results[name] = row
    for name, check in results.items():
        require(name in records, f"Check advisory IDs in {path.name}")
        row, source = records[name]
        require(eligibility(row)[0] == "local"
                and check["sdk_archive_sha256"] == ARCHIVE and check["sdk_manifest_sha256"] == MANIFEST
                and check["patch_version"] == row["candidate_version"]
                and check["source_sha256"] == row["source_sha256"] == digest(source)
                and re.fullmatch("[0-9a-f]{64}", check["artifact_sha256"]) and check["artifact_sha256"] != "0" * 64
                and re.fullmatch("[1-9][0-9]*", check["artifact_bytes"]),
                f"{name}: invalid CLI result, source, version or SDK")
        vectors = read(PROJECTS / project_name(row) / "vectors.json")
        count, refused, _ = cases(vectors, name)
        if measurements is not None and check["vectors_sha256"] != digest(vectors):
            check = extended_cases(name, vectors, check, measurements.get(name))
            results[name] = check
        decisions = bytes(v["expected"] == "refuse" for v in json.loads(vectors))
        require(check["vectors_sha256"] == digest(vectors) and check["cases_passed"] == str(count)
                and check["expected_refusals"] == str(refused)
                and check["decisions_sha256"] == digest(decisions),
                f"{name}: CLI cases or decision digest differ from expected cases")
    return results


def service_results(path, records, checks):
    """Keep the isolated Service fixture distinct from installed releases."""
    raw = read(path)
    require(digest(raw) == SERVICE_SHA256, f"Restore the measured Service fixture results in {path.name}")
    return listener_results(raw, records, checks)


def listener_results(raw, records, checks, revision=None):
    """Bind all six stages to each tested project and the recorded source."""
    seen = set()
    for item in csv.DictReader(io.StringIO(raw.decode())):
        name = item["advisory"]
        require(name in checks and name not in seen, f"{name}: unexpected listener result")
        seen.add(name)
        check = checks[name]
        require(item["module"] == records[name][0]["module"]
                and re.fullmatch("[0-9a-f]{40}", item["recorded_revision"])
                and (revision is None or item["recorded_revision"] == revision)
                and all(item[k] == check[k] for k in ("source_sha256", "vectors_sha256", "artifact_sha256"))
                and re.fullmatch("[0-9a-f]{64}", item["observations_sha256"]),
                f"{name}: listener inputs differ from the measured CLI project")
        count, refused = check["cases_passed"], check["expected_refusals"]
        forwarded = str(int(count) - int(refused))
        require(all(item[k] == count for k in ("cases", "baseline_forwarded", "shadow_forwarded",
                                               "removed_forwarded", "cleared_forwarded"))
                and item["shadow_would_refuse"] == item["promoted_http_403"] == item["direct_http_403"] == refused
                and item["promoted_http_200"] == item["direct_http_200"] == forwarded
                and item["refused_origin_hits"] == item["worker_errors"] == "0",
                f"{name}: listener decisions differ from the CLI cases")
    require(seen == checks.keys(), "Missing listener results for the tested CLI projects")
    return seen


def released_results(records, checks):
    """Select measured outcomes without turning a continuation into a refusal test."""
    raw = read(SPHINX_RECORD)
    require(digest(raw) == SPHINX_SHA256, "Restore the reviewed Sphinx release record")
    receipt = json.loads(raw)
    table = read(SPHINX_CHECKS)
    inputs = {SPHINX_CHECKS.name: digest(table), LOCAL_CHECKS.name: digest(read(LOCAL_CHECKS))}
    require(receipt["proof_files_sha256"] == inputs, "Sphinx observations differ from the recorded inputs")
    seen = listener_results(table, records, checks, receipt["catalogue_revision"])
    outcomes = {}
    for name in seen:
        cases = int(checks[name]["cases_passed"])
        refused = int(checks[name]["expected_refusals"])
        outcomes[name] = ("continuations_only" if refused == 0 else
                          "refusals_only" if refused == cases else "both_decisions")
    return outcomes


def expected_delivery(case, corrected):
    """Return the receiver fingerprint and the exact number of body bytes."""
    frame = case["request"].encode()
    head, body = frame.split(b"\r\n\r\n", 1)
    method_target = head.split(b"\r\n", 1)[0].rsplit(b" ", 1)[0]
    if corrected:
        # cases() already checked disjoint original offsets, framing and UTF-8 boundaries.
        cursor = len(head) + 4
        parts = []
        for edit in case["edits"]:
            parts.extend((frame[cursor:edit["start"]], edit["replacement"].encode()))
            cursor = edit["end"]
        body = b"".join([*parts, frame[cursor:]])
    return digest(method_target + b"\0" + body), len(body)


def check_editor_receiver(label, case, receiver, size):
    """Require origin observations even when an installed editor leaves a request alone."""
    if size is None:
        require(receiver is None, f"{label}: refused request has a receiver record")
        return
    head = case["request"].encode().split(b"\r\n\r\n", 1)[0]
    headers = [line.partition(b":") for line in head.split(b"\r\n")[1:]]
    tests = [digest(value.strip(b" \t")) for name, _, value in headers if name.lower() == b"x-test"]
    has_length = any(name.lower() == b"content-length" for name, _, _ in headers)
    require(isinstance(receiver, dict) and receiver.keys() == {"length", "test_sha256"},
            f"{label}: record the editor's received length and X-Test digests")
    length = receiver["length"]
    require((type(length) is int and length == size) or (length is None and size == 0 and not has_length),
            f"{label}: check Content-Length against the received body bytes")
    require(receiver["test_sha256"] == tests, f"{label}: check the received X-Test fields in order")


def check_deliveries(name, vectors, events):
    """Check ordered observations of one tested module, including removal and direct install."""
    editor = any(case["expected"] == "edit" for case in vectors)
    action = "sanitize" if editor else "block"
    phases = [
        ("baseline", None, None), ("shadow", "shadow", action),
        ("promoted", "enforce", action), ("removed", None, None),
        ("direct", "enforce", action), ("cleared", None, None),
    ]
    if editor:
        phases.extend([("default", "enforce", "block"), ("restored", None, None)])
    require(isinstance(events, list) and len(events) == len(phases) * len(vectors),
            f"{name}: incomplete or extra listener observations")
    fields = {"stage", "index", "mode", "action", "decision", "wire_sha256", "original_sha256",
              "status", "deliveries", "delivered_sha256", "edited", "counters"}
    if editor:
        fields.add("receiver")
    for phase, (stage, mode, choice) in enumerate(phases):
        continued = refused = proposed = 0
        for i, case in enumerate(vectors):
            event = events[phase * len(vectors) + i]
            label = f"{name} {stage} case {i + 1}"
            decision = case["expected"]
            original, original_size = expected_delivery(case, False)
            if editor and isinstance(event, dict):
                require("receiver" in event, f"{label}: missing editor receiver observation")
            require(isinstance(event, dict) and event.keys() == fields and event["stage"] == stage
                    and type(event["index"]) is int and event["index"] == i
                    and event["mode"] == mode and event["action"] == choice and event["decision"] == decision
                    and event["wire_sha256"] == digest(case["request"].encode())
                    and event["original_sha256"] == original, f"{label}: wrong listener inputs or action")
            edit = decision == "edit"
            denied = decision == "refuse" or (edit and choice == "block")
            blocked = mode == "enforce" and denied
            changed = mode == "enforce" and edit and choice == "sanitize"
            delivered, size = expected_delivery(case, True) if changed else (original, original_size)
            require(type(event["status"]) is int and event["status"] == (403 if blocked else 200)
                    and type(event["deliveries"]) is int and event["deliveries"] == (0 if blocked else 1)
                    and event["edited"] is changed and (not changed or delivered != original)
                    and event["delivered_sha256"] == (None if blocked else delivered),
                    f"{label}: unexpected response, delivery count or receiver bytes")
            if editor:
                check_editor_receiver(label, case, event["receiver"], None if blocked else size)
            continued += decision == "continue"
            refused += denied
            proposed += edit
            counters = event["counters"]
            require((counters is None if mode is None else
                     counters == [continued, refused, proposed] and all(type(n) is int for n in counters)),
                    f"{label}: unexpected listener counters")
    if editor:
        return "block_and_sanitize"
    return "both_decisions" if any(case["expected"] == "refuse" for case in vectors) else "continuations_only"


def listener_measurements(records, checks, record_sha256, installed):
    """Match a listener to its complete, exact CLI run before using any observations."""
    if record_sha256 == CURRENT_SHA256:
        return checks
    # Recover the CLI cohort from the historical checks and the pinned
    # listener observations. Intake of later projects must never extend it.
    report = current_results()
    measured = check_rows(LOCAL_CHECKS).keys() | installed.keys()
    require(measured <= checks.keys(), "Listener report must match its measured projects")
    original = {name: checks[name] for name in measured}
    raw = read(PRIOR_CHECKS)
    require(digest(raw) == PRIOR_SHA256, "Review earlier listener measurements")
    prior = json.loads(raw, object_pairs_hook=unique_fields)
    require(isinstance(prior, dict) and prior.keys() <= original.keys(),
            "Listener report must match its measured projects")
    for name, item in prior.items():
        current = original[name]
        identity = ("patch_version", "source_sha256", "artifact_sha256")
        if all(item[key] == current[key] for key in identity):
            # A longer test list cannot inherit the shorter listener run.
            vectors = read(PROJECTS / project_name(records[name][0]) / "vectors.json")
            previous = {key: str(value) for key, value in item.items()}
            extended_cases(name, vectors, previous, current)
            count, refused, edits = cases(vectors, name)
            decisions = bytes(v["expected"] == "refuse" for v in json.loads(vectors))
            expected = dict(item, cases_passed=count, expected_refusals=refused, expected_edits=edits,
                            vectors_sha256=digest(vectors), decisions_sha256=digest(decisions))
            require(current == expected, f"{name}: remeasure the appended cases")
        else:
            require(all(item[key] != current[key] for key in identity),
                    f"{name}: check the earlier and current module identities")
        original[name] = item
    # Only the recorded installer can be used to reconstruct a prior run.
    # The report digest below binds its executable, SDK, cases and all decisions.
    installer = release_target().get("listener_cli")
    require(isinstance(installer, dict) and installer.keys() >= {"version", "binary_sha256"},
            "Identify the CLI used for the retained listener run")
    report = dict(report, checks=original, cli={key: installer[key] for key in ("version", "binary_sha256")})
    encoded = (json.dumps(report, sort_keys=True, indent=2) + "\n").encode()
    require(digest(encoded) == record_sha256 == LISTENER_BASE_SHA256,
            "Listener report must match the selected archive and measured CLI projects")
    return original


def target_results(records, checks):
    """Only independently reviewed observations pinned alongside this exact release count."""
    target = release_target()
    if "listener_sha256" not in target:
        require(not TARGET_LISTENER.exists() and not TARGET_LISTENER.is_symlink(),
                "Unreviewed listener report. Keep private observations outside proof")
        return {}
    raw = read(TARGET_LISTENER)
    require(digest(raw) == target["listener_sha256"], "Restore the reviewed listener report")
    receipt = json.loads(raw, object_pairs_hook=unique_fields)
    installer = target.get("listener_cli", target["cli"])
    require(isinstance(receipt, dict) and receipt.keys() == {
                "schema", "archive_sha256", "archive_bytes", "cli_sha256", "cli_record_sha256", "advisories"}
            and receipt["schema"] == "eden.catalogue.listener.v1"
            and receipt["archive_sha256"] == target["sphinx"]["sha256"]
            and type(receipt["archive_bytes"]) is int and receipt["archive_bytes"] == target["sphinx"]["size_bytes"]
            and isinstance(installer, dict) and receipt["cli_sha256"] == installer.get("binary_sha256")
            and (receipt["cli_record_sha256"] != CURRENT_SHA256 or installer == target["cli"]),
            "Listener report must match the selected archive and measured CLI projects")
    results = receipt["advisories"]
    require(receipt["cli_record_sha256"] in (LISTENER_BASE_SHA256, CURRENT_SHA256),
            "Listener report must match the selected archive and measured CLI projects")
    require(isinstance(results, dict) and results and results.keys() <= checks.keys(),
            "Listener report needs measured projects only")
    outcomes = {}
    for name, result in results.items():
        check = checks[name]
        require(isinstance(result, dict) and result.keys() == {"artifact_sha256", "worker_errors", "events"}
                and result["artifact_sha256"] == check["artifact_sha256"]
                and type(result["worker_errors"]) is int and result["worker_errors"] == 0,
                f"{name}: check the installed executable and worker errors")
        raw_cases = read(PROJECTS / project_name(records[name][0]) / "vectors.json")
        require(digest(raw_cases) == check["vectors_sha256"], f"{name}: listener cases changed")
        outcomes[name] = check_deliveries(name, json.loads(raw_cases), result["events"])
    measured = listener_measurements(records, checks, receipt["cli_record_sha256"], results)
    require(results.keys() <= measured.keys(), "Listener report needs measured projects only")
    require(all(measured[name] == checks[name] for name in results),
            "Exclude superseded listener results until the revised module has been checked")
    return outcomes


def preview_results(path, checks):
    """Listeners require a matching CLI result. A local test may precede listener verification."""
    reader = csv.DictReader(io.StringIO(read(path).decode()))
    require(reader.fieldnames == PREVIEW_FIELDS, f"Check the columns in {path.name}")
    results = {}
    for item in reader:
        name = item["advisory"]
        require(name and name not in results and None not in item and None not in item.values()
                and item["module"] and item["source_profile"],
                f"{name}: expected one complete preview record")
        for field in ("source_sha256", "artifact_sha256"):
            require(re.fullmatch("[0-9a-f]{64}", item[field]), f"{name}: invalid preview {field}")
        require(item["sdk_archive_sha256"] == ARCHIVE and item["sdk_manifest_sha256"] == MANIFEST
                and item["patch_version"], f"{name}: wrong preview SDK or missing patch version")
        counters = [item[key] for key in PREVIEW_FIELDS[7:14]]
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
            prior = checks.get(name)
            require(prior and all(item[key] == prior[key] for key in
                                  ("source_sha256", "vectors_sha256", "artifact_sha256", *PIN_FIELDS))
                    and item["baseline_forwarded"] == prior["cases_passed"]
                    and item["enforced_refused"] == prior["expected_refusals"],
                    f"{name}: listener inputs or decisions lack a matching CLI result")
        results[name] = item
    return results


def preview_match(row, report, vectors, observation):
    """Only report a result for the measured release, source, profile and cases."""
    if observation and observation["observation"] == "compile_only":
        # The original compilation had no cases, even if a project was added later.
        vectors = ""
    if not observation or (
        row["module"], row["profile"], row["source_sha256"], vectors, ARCHIVE, MANIFEST, row["candidate_version"]
    ) != (
        observation["module"], observation["source_profile"], observation["source_sha256"],
        observation["vectors_sha256"], *(observation[k] for k in PIN_FIELDS)
    ):
        return "unmeasured"
    if report["path"] is None or observation["observation"] == "compile_only":
        return "compile_only" if observation["observation"] == "compile_only" else "unmeasured"
    require(observation["observation"] == "listener"
            and int(observation["baseline_forwarded"]) == report["cases"]
            and int(observation["enforced_refused"]) == report["refusal_cases"],
            f'{row["advisory"]}: preview counts differ from the recorded cases')
    return "listener"


def index(records, reports, *, preview=False):
    target = release_target()
    previous = json.loads(read(SPHINX_RECORD))
    available = [r for r in reports.values() if r["path"]]
    continued = sum(not r["refusal_cases"] and not r["edit_cases"] for r in available)
    lines = [
        f"# Local project index · {version()}",
        "",
        "Use the linked project or source with the [protocol SDK](README.md#which-sdk-do-these-modules-use).",
        "Each advisory has one current source. The SDK archive and manifest digests must both match.",
        "The Cases column shows the total number of examples. The Refusals column shows how many should be rejected.",
        f"Of {len(available)} CLI projects, {continued} check continued traffic only. "
        "They need separate tests of the proposed protection. Edit counts describe proposals in the emulator.",
        "Projects without EDIT can continue or refuse requests. Only a reviewed correction can offer [Sanitize](README.md#choose-block-or-sanitize).",
        ("**Unmeasured preview.** Review the project files and measure the branch before updating the published index."
         if preview else f"CLI check uses [measured CLI results](../proof/{CURRENT_RECORD.name}) for {target['cli']['version']}. "
        "Run the [branch check](README.md#check-the-branch) again after changing tools or source."),
        f"The [target image](../proof/{RELEASE_TARGET.name}) is Full {target['sphinx']['version']} for Linux AMD64. "
        "See the release target for the installer used in the retained listener checks. "
        "Pending means the project has no verified listener result on that image. An unavailable project needs a separate workflow.",
        f"The [earlier image](../proof/{SPHINX_RECORD.name}) ran [these projects](../proof/{RELEASE_RECORD.name}) on an isolated HTTP/1 listener.",
        f"See [per-project results](../proof/{SPHINX_CHECKS.name}) and [how to repeat the checks](PREVIEW.md#released-sphinx-image).",
        f"[Earlier CLI results](../proof/{LOCAL_CHECKS.name}) and [Service fixture results](../proof/{SERVICE_CHECKS.name}) cover only the projects measured in those runs.",
        "The [Service fixture](PREVIEW.md#service-fixture) used an isolated test build. The [Sphinx preview](PREVIEW.md#private-listener-run) column covers only the earlier image.",
        "Check [release intake](../docs/patch-readiness.md#release-intake) before use. Each hold applies independently.",
        "",
        f"| Advisory | Local project or reason | Cases | Refusals | CLI check | Target {target['sphinx']['version']} | Earlier {previous['sphinx']['version']} | Service fixture | Sphinx preview | Ledger |",
        "| --- | --- | ---: | ---: | --- | --- | --- | --- | --- | --- |",
    ]
    for name, (row, _) in records.items():
        result = reports[name]
        slug = row["module"]
        note = (f'[Source](../{result["source"]}) · {result["next_step"]}' if result["path"] is None
                else f"[{slug}]({slug}/)")
        advisory = f"[{name}](../cve/{name}/README.md)"
        label = result["preview"].replace("_", " ")
        status = row["migration"] or "No ledger entry"
        if name in GUARD_HOLDS or name in SUPPLEMENTAL_REVIEW:
            note = "**Do not deploy.** " + note
        if result["ordinary_refusal_warning"]:
            note += " · [Review ordinary refusals](../docs/verification/request-compatibility.md#ordinary-refusals)"
        if result["route_samples"]:
            note += " · [Review route samples](../docs/verification/request-compatibility.md#route-samples)"
        if result["edit_cases"]:
            note += f' · Block or Sanitize · {result["edit_cases"]} edits'
        lines.append(f'| {advisory} | {note} | {result["cases"]} | {result["refusal_cases"]} | '
                     f'{result["cli"]} | {result["target_listener"]} | {result["sphinx_release"].replace("_", " ")} | '
                     f'{result["service_fixture"]} | {label} | {status} |')
    return ("\n".join(lines) + "\n").encode()


def verify_project(project, row, source, control, output=None):
    name = row["advisory"]
    raw = read(project / "vectors.json")
    count, refused, edited = cases(raw, name, editable=reviewed_editor(row))
    require(digest(raw) == control["vectors_sha256"],
            f"{name}: review the expected decisions and update vectors_sha256 in {CONTROLS.name}")
    files = project_files(row, source, control, count, refused, edited)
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
    return count, refused, edited


def prepare_projects(records, output):
    """Review project files before consulting the measurements they produce."""
    bindings = controls(CONTROLS)
    reports = {}
    seen = set()
    for name, (row, source) in records.items():
        slug = project_name(row)
        require(slug not in seen, f"{name}: duplicate local project name {slug}")
        seen.add(slug)
        state, action = eligibility(row)
        project = PROJECTS / slug
        current = current_source(row, state)
        report = dict(status=state, next_step=action, path=None, cases=0, refusal_cases=0, edit_cases=0,
                      project_actions=[], source=str(current), ordinary_refusal_warning=name in TRAFFIC_REVIEW,
                      supplemental_review=SUPPLEMENTAL_REVIEW.get(name), route_samples=None)
        if name in route_samples():
            vectors = route_samples()[name]["vectors"]
            report["route_samples"] = dict(cases=len(vectors),
                                           refused=sum(v["expected"] == "refuse" for v in vectors))
        if state == "local":
            require(name in bindings, f"{name}: add expected cases and a binding to {CONTROLS.name}")
            report["vectors_sha256"] = bindings[name]["vectors_sha256"]
            count, refused, edited = verify_project(project, row, source, bindings.pop(name), output)
            report.update(path=f"projects/{slug}", cases=count, refusal_cases=refused, edit_cases=edited,
                          project_actions=["block", "sanitize"] if edited else ["block"])
            if not edited:
                report["next_step"] += " This module declares no edit operation."
        else:
            require(not project.exists() and not project.is_symlink(), f"{name}: {action}")
            require(read(ROOT / current) == source and digest(source) == row["source_sha256"],
                    f"{name}: stale SDK source {current}")
        reports[name] = report
    require(not bindings, f"Remove stale local control bindings for {sorted(bindings)}")
    expected = {records[n][0]["module"] for n, r in reports.items() if r["path"]} | {"sdk"}
    actual = {p.name for p in PROJECTS.iterdir() if p.is_dir() or p.is_symlink()}
    require(actual == expected, f"Unexpected or absent project folders {sorted(actual ^ expected)}")
    return reports


def matches_inputs(row, report, observation):
    return (observation is not None
            and observation["source_sha256"] == row["source_sha256"]
            and observation["vectors_sha256"] == report["vectors_sha256"]
            and observation["patch_version"] == row["candidate_version"])


def verify(records, output=None):
    verify_sdk(PROJECTS / "sdk")
    reports = prepare_projects(records, output)
    observed = current_results()
    measured = observed["checks"]
    excluded = observed["excluded"]
    require(isinstance(measured, dict) and isinstance(excluded, dict) and measured.keys().isdisjoint(excluded),
            "Check CLI measurement and exclusion tables")
    complete = measured.keys() | excluded.keys() == records.keys()
    if output and (not complete or any(
            not matches_inputs(records[name][0], item, measured.get(name)) if item["path"]
            else excluded.get(name) != item["status"] for name, item in reports.items())):
        # A partial render is for authoring only. Never mix old observations with new inputs.
        for item in reports.values():
            item.update(route_samples=None, cli="unmeasured" if item["path"] else "unavailable",
                        target_listener="pending" if item["path"] else "unavailable",
                        service_fixture="unmeasured", sphinx_release="unmeasured", preview="unmeasured")
        (output / "INDEX.md").write_bytes(index(records, reports, preview=True))
        return reports
    require(complete,
            "Every advisory needs one CLI measurement or a standalone reason")
    branch_version, branch = branch_results()
    checks = local_results(LOCAL_CHECKS, records, replacements=branch, measurements=measured)
    prior = check_rows(PREVIEW_CHECKS)
    # Validate both complete historical runs before selecting still-applicable rows.
    original = check_rows(LOCAL_CHECKS)
    changed = {name for name in checks if checks[name] != original[name]}
    fixture = service_results(SERVICE_CHECKS, records, original) - changed
    released = released_results(records, original)
    installed = target_results(records, measured)
    for name in changed:
        released.pop(name)
    observations = preview_results(PREVIEW, prior)
    require(prior.keys() == {k for k, v in observations.items() if v["observation"] == "listener"},
            "The listener run must have its original CLI results")
    require(observations.keys() <= records.keys(), "Remove observations for unknown advisories")
    for name, report in reports.items():
        row = records[name][0]
        slug = project_name(row)
        state = report["status"]
        vectors = report.get("vectors_sha256", "")
        if state == "local":
            observation = measured[name]
            verify_measurement(row, report, vectors, observation)
            if name in checks:
                require(all(str(observation[key]) == checks[name][key]
                            for key in ("artifact_sha256", "artifact_bytes", "decisions_sha256")),
                        f"{name}: executable or decisions changed since the earlier CLI check")
            report.update(cli="passed", cli_artifact_sha256=observation["artifact_sha256"],
                          decisions_sha256=observation["decisions_sha256"], target_listener=installed.get(name, "pending"),
                          continuations_only=not report["refusal_cases"] and not report["edit_cases"])
        else:
            require(excluded.get(name) == state, f"{name}: incorrect CLI exclusion")
            report.update(cli="unavailable", cli_artifact_sha256=None, target_listener="unavailable",
                          continuations_only=None)
        if name in branch:
            report["branch_cli"] = dict(version=branch_version, artifact_sha256=branch[name]["artifact_sha256"])
        report["service_fixture"] = "passed" if name in fixture else "unmeasured"
        report["sphinx_release"] = released.get(name, "unmeasured")
        report["preview"] = preview_match(row, report, vectors, observations.get(name))
        if name in observations and report["preview"] == "unmeasured":
            # Only a newly tested source or case change can supersede a listener run.
            require(name in checks and name in prior
                    and observations[name]["module"] == slug
                    and observations[name]["source_profile"] == row["profile"]
                    and all(original[name][key] == prior[name][key] for key in PIN_FIELDS)
                    and any(checks[name][key] != prior[name][key] for key in ("source_sha256", "vectors_sha256")),
                    f"{name}: unexpected change to the measured profile or inputs")
        if name in prior:
            require(name in checks, f"{name}: missing current CLI result")
            if checks[name]["source_sha256"] == prior[name]["source_sha256"]:
                require(all(checks[name][k] == prior[name][k] for k in ("artifact_sha256", "artifact_bytes")),
                        f"{name}: unchanged source produced a different executable")
        report["preview_artifact_sha256"] = (None if report["preview"] == "unmeasured"
                                             else observations[name]["artifact_sha256"])
    table = index(records, reports)
    if output:
        (output / "INDEX.md").write_bytes(table)
    else:
        require(read(PROJECTS / "INDEX.md") == table, "Refresh projects/INDEX.md")
    return reports


def compile_unlinked(sdk, records, reports):
    """Inspect unsigned ELFs in scratch. Preserve all holds."""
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
            if args.render.resolve().is_relative_to(ROOT):
                raise ValueError("choose a new output outside the checkout")
            args.render.mkdir(mode=0o700)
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
