#!/usr/bin/env python3
"""Prepare offline tasks and compare redacted Sphinx research submissions."""
import argparse
import hashlib
import io
import itertools
import json
import math
import os
import re
import signal
import statistics
import subprocess
import sys
import tarfile
import tempfile
import time
import uuid
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parent
# Load the reviewed sibling modules even under Python isolated mode.
sys.path.insert(0, str(ROOT))
import recording

VERSION = (ROOT / "VERSION").read_text().strip()
SKILLS = ("eden-patch-author", "eden-cli-sphinx-offline")
SDK_LIMIT = 42_066
LIMIT = 256 * 1024
FIELDS = ("status wall_ms model_calls tool_calls input_tokens cached_input_tokens "
          "output_tokens reasoning_tokens billed_usd review")
OUTCOMES = ("submitted", "timeout", "abstained", "invalid", "build_failed", "budget", "infra")
# The answer key stays outside the agent's task. No traffic or captures are included.
ORACLES = {
    "neutral": {"retired": "refuse", "current": "continue", "unlabelled": "continue",
                "incomplete": "need_more"},
}
# The portable pilot has a separate immutable input set under rounds/.
PROFILE = {
    "sdk_version": "1.0.0",
    "sdk_sha256": "c0189982773c404f42495eea59b6021227454815171cee808874d2ae01d45d1c",
    "sdk_manifest_sha256": "d22268e356d52b6baf56b82c52b54a786a2a1b5d1dbbae592811e91a3a76d0bd",
    "target": "linux-amd64", "abi": "native-http-proof-v1", "native_manifest": 3,
    "entrypoint": "eden_http_proof_remediation_v1", "package_schema": 1,
}
HTTP_013 = dict(PROFILE,
                sdk_sha256="def44899f6c666976475eadae33c494198dd44749f7cea55273e7905798dc22c",
                sdk_manifest_sha256="43d48745abd33d554daa66fe23a09d14897db0ccc60caa041594bb4436aee7ac",
                workspace="local-http1-author")


def sdk_files(archive, profile=PROFILE):
    """Read the pinned distribution without importing any catalogue solutions."""
    raw = read(archive, SDK_LIMIT)
    require(digest(raw) == profile["sdk_sha256"], "unexpected SDK archive for this round")
    files = {}
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:gz") as tar:
        for entry in tar:
            name = Path(entry.name).relative_to("eden-epatch-sdk-1.0.0")
            require(entry.isfile() and ".." not in name.parts and str(name) not in files,
                    "invalid SDK member")
            files[str(name)] = tar.extractfile(entry).read()
    require(digest(files["release.json"]) == profile["sdk_manifest_sha256"], "SDK manifest mismatch")
    pins = json.loads(files["release.json"])["files"]
    require(files.keys() - {"release.json"} == pins.keys(), "SDK file mismatch")
    for name, pin in pins.items():
        require(digest(files[name]) == pin["sha256"] and len(files[name]) == pin["size_bytes"],
                "SDK member mismatch")
    return files


def require(ok, message):
    if not ok:
        raise ValueError(message)


def exact(obj, keys):
    require(isinstance(obj, dict) and set(obj) == set(keys.split()), "expected fields " + keys)


def scalar(value, integer=False):
    types = (int,) if integer else (float, int)
    require(type(value) in types and 0 <= value <= 10**15 and math.isfinite(value),
            "expected a bounded nonnegative number")
    return value


def label(value):
    require(isinstance(value, str) and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.+-]{0,94}", value),
            "use a short public identifier")
    return value


def digest(data):
    return hashlib.sha256(data).hexdigest()


def sha(value):
    require(isinstance(value, str) and re.fullmatch("[a-f0-9]{64}", value), "bad SHA-256")
    return value


def encode(obj):
    return (json.dumps(obj, sort_keys=True, separators=(",", ":"), allow_nan=False) + "\n").encode()


def read(path, limit=LIMIT):
    require(not path.is_symlink() and path.is_file() and path.stat().st_size <= limit,
            "expected a bounded regular file")
    return path.read_bytes()


def unique(items):
    require(len(dict(items)) == len(items), "duplicate JSON keys")
    return dict(items)


def load(path):
    return json.loads(read(path), object_pairs_hook=unique)


SUITE = load(ROOT / "suite.json")
CASES = ("neutral", *SUITE["cases"])


def register_cases():
    require(SUITE["required_tier"] == "t2_installed" and len(SUITE["cases"]) == 12,
            "expected the twelve installed cases")
    for name, spec in SUITE["cases"].items():
        require(re.fullmatch(r"CVE-[0-9]{4}-[0-9]{4,}", name), "invalid advisory")
        exact(spec, "product focus brief checks")
        checks = spec["checks"]
        action = "edit" if "edit" in checks else "refuse"
        exact(checks, f"{action} continue need_more")
        groups = {}
        for decision, ids in checks.items():
            require(type(ids) is list and len(ids) >= (3 if decision == "continue" else 2),
                    "missing coverage groups")
            for group in ids:
                require(label(group) not in groups, "duplicate coverage group")
                groups[group] = decision
        ORACLES[name] = groups


register_cases()


def save(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("xb") as handle:
        handle.write(data)


def check_collection(reporting, systems, track):
    """Freeze researcher declarations separately from the model-visible task."""
    exact(reporting, "schema kind collection")
    require(type(reporting["schema"]) is int and reporting["schema"] == 1,
            "unsupported reporting schema")
    require(reporting["kind"] in ("dry_run", "research"), "unknown study kind")
    collection = reporting["collection"]
    require(isinstance(collection, dict) and collection.keys() == systems.keys(),
            "declare collection for every planned system")
    designs = set()
    for spec in collection.values():
        exact(spec, "timing adapter_sha256 token_source cache")
        require(spec["timing"] in ("adapter", "manual"), "unknown timing method")
        if spec["timing"] == "adapter":
            sha(spec["adapter_sha256"])
        else:
            require(spec["adapter_sha256"] is None, "manual timing has no adapter")
        require(spec["token_source"] in ("provider", "harness", "unavailable"),
                "unknown token source")
        require(spec["cache"] in ("disabled", "isolated", "shared", "provider", "unknown"),
                "unknown cache policy")
        designs.add((spec["timing"], spec["adapter_sha256"], spec["cache"]))
    require(track == "system" or len(designs) == 1,
            "a model comparison requires the same timing, adapter and cache policy")


def check_plan(p):
    fields = "schema track round harness budget repetitions systems grading"
    exact(p, fields + (" reporting" if isinstance(p, dict) and "reporting" in p else ""))
    exact(p["grading"], "cli_sha256 evaluator_sha256")
    for pin in p["grading"].values():
        if pin is not None:
            sha(pin)
    require(p["grading"]["evaluator_sha256"] is None or p["grading"]["cli_sha256"] is not None,
            "a behavioral study requires a pinned builder")
    require(type(p["schema"]) is int and p["schema"] == 1, "unsupported plan schema")
    require(p["track"] in ("model", "system"), "unknown comparison")
    label(p["round"])
    label(p["harness"])
    require(1 <= scalar(p["repetitions"], True) <= 100, "invalid repetition count")
    fields = "seconds model_calls tool_calls"
    if p["harness"] == "pi" and "context_tokens" in p["budget"]:
        fields += " context_tokens input_tokens output_tokens"
    exact(p["budget"], fields)
    for value in p["budget"].values():
        require(scalar(value, True) > 0, "empty budget")
    require(type(p["systems"]) is list and 1 <= len(p["systems"]) <= 100, "empty or large roster")
    seen = {}
    for system in p["systems"]:
        exact(system, "id model settings harness prices_usd_per_million price_source")
        for key in ("id", "model", "settings", "harness", "price_source"):
            label(system[key])
        require(system["id"] not in seen, "duplicate system")
        seen[system["id"]] = system
        require(p["track"] == "system" or system["harness"] == p["harness"],
                "a model comparison requires one harness")
        rates = system["prices_usd_per_million"]
        if rates is not None:
            require(isinstance(rates, list) and len(rates) == 3, "expected three prices")
            for rate in rates:
                scalar(rate)
    if "reporting" in p:
        check_collection(p["reporting"], seen, p["track"])
    return seen


def source_path(case):
    return f"cve/{case}/http-request-filter/src/lib.rs"


def task(case, plan, sdk, *, profile=PROFILE):
    """Return the same model-visible bytes for all participants."""
    check_plan(plan)
    require(case in CASES, "unknown case")
    require(case == "neutral" or sdk is not None, "supply the approved SDK archive")
    project = str(Path(source_path(case)).parents[1])
    files = {}
    if sdk is not None:
        members = sdk_files(sdk, profile)
        for name, data in members.items():
            files[f"{project}/sdk/{name}"] = data
        cargo = members["examples/authored-http1/Cargo.toml"].decode()
        cargo = cargo.replace('path = "../.."', 'path = "sdk"').replace('license = "Apache-2.0"\n', '')
        if profile == HTTP_013:
            cargo = cargo.replace("[workspace]\n", '[workspace]\nexclude = ["sdk"]\n')
        files[f"{project}/Cargo.toml"] = cargo.encode()
        files[f"{project}/rust-toolchain.toml"] = members["rust-toolchain.toml"]
    # A portable source task exposes the same files, without private release inputs.
    info = {"case": case, "source": source_path(case), "note": "scope.md",
            "budget": plan["budget"], "profile": profile if sdk else "neutral-text",
            "tools": ["read task files", "write source and scope note"],
            "visible_checks": "Review the examples in the brief. No execution during generation."}
    pilot = profile == PROFILE
    starter = read(ROOT / ("rounds/sphinx-002-starter.rs" if pilot else "starter.rs"))
    if case == "neutral":
        files["case/brief.md"] = read(ROOT / "cases/neutral.md")
    else:
        spec = SUITE["cases"][case]
        edits = "edit" in spec["checks"]
        info.update(required_tier=SUITE["required_tier"], decision_mask=15 if edits else 11)
        if edits:
            starter = starter.replace(b"Edits, Failure", b"EDIT, Edits, Failure").replace(
                b"CONTINUE | NEED_MORE", b"CONTINUE | EDIT | NEED_MORE").replace(
                b"observation, refusal", b"scoped edits, observation, refusal")
        policy = ("Apply precisely the requested edits. Refusing a repairable request fails."
                  if edits else "Refuse only the specified operations. No edits are allowed.")
        files["case/brief.md"] = (
            f"# {case} · {spec['product']}\n\n{spec['brief']}\n\n{policy} "
            "Keep other requests unchanged. Wait for complete required input. "
            "Implement the policy in the SDK callback. Configuration alone earns no credit. "
            "An independent evaluator handles installation and qualification. "
            "This scoped exercise does not replace the upstream fix.\n").encode()
    if profile == HTTP_013:
        require(sdk is not None, "the Sphinx 0.13 workspace requires its pinned SDK")
        marker = read(ROOT / "http-013/patch.toml")
        require(marker == (f'schema = 1\nprofile = "{profile["workspace"]}"\n'
                           f'sdk_sha256 = "{profile["sdk_sha256"]}"\n').encode(),
                "unexpected 0.13 CLI project marker")
        files[f"{project}/patch.toml"] = marker
        files[f"{project}/vectors.json"] = read(ROOT / "http-013/vectors.json")
        info["visible_checks"] = ("Read the ordinary request in vectors.json. No execution during "
                                  "generation. The installed evaluator checks partial input and edits.")
    files["case/task.json"] = encode(info)
    files["case/api.md"] = read(ROOT / ("rounds/sphinx-002-api.md" if pilot else "API.md"))
    files["PROMPT.md"] = read(ROOT / "PROMPT.md")
    for skill in SKILLS:
        name = f"skills/{skill}/SKILL.md"
        path = ROOT / name
        if pilot:
            role = {"eden-cli-sphinx-offline": "cli", "eden-patch-author": "author"}[skill]
            path = ROOT / f"rounds/sphinx-002-{role}.md"
        files[name] = read(path)
    files[source_path(case)] = starter
    files["scope.md"] = b""
    return files


def identity(files):
    return digest(encode({name: digest(data) for name, data in files.items()}))


def plan_id(plan):
    # Separate the public score key from everything the model sees.
    return digest(encode({"version": VERSION, "plan": plan, "oracle": ORACLES, "suite": SUITE,
                          "software_manifest_sha256": digest(read(ROOT / "images/manifest.json")),
                          "rubric_sha256": digest(read(ROOT / "RUBRIC.md")),
                          "recorder_sha256": digest(read(ROOT / "recording.py")),
                          "scorer_sha256": digest(read(Path(__file__)))}))


def materialize(files, dest):
    dest.mkdir(parents=True, exist_ok=False)
    for name, data in files.items():
        save(dest / name, data)


def inventory(root):
    require(root.is_dir() and not root.is_symlink(), "expected a directory")
    names = set()
    for item in root.rglob("*"):
        require(not item.is_symlink(), "links are forbidden")
        if not item.is_dir():
            require(item.is_file() and item.stat().st_nlink == 1, "expected ordinary files")
            names.add(item.relative_to(root).as_posix())
    return names


def submission(files, work, case, usage):
    """Do not execute the agent's workspace or copy extra files out of it."""
    allowed = {source_path(case), "scope.md"}
    require(inventory(work) == set(files), "changed task inventory")
    for name in files.keys() - allowed:
        require(read(work / name) == files[name], "modified immutable input")
    source, note = (read(work / source_path(case)), read(work / "scope.md", 8192))
    source.decode("utf-8")
    require(len(note.decode("utf-8").split()) <= 250, "scope note exceeds 250 words")
    if usage["status"] == "submitted":
        require(source.strip() and note.strip() and source != files[source_path(case)],
                "a submission needs changed source and a scope note")
    return source, note


def cost(usage, system, budget):
    exact(usage, FIELDS)
    require(usage["status"] in OUTCOMES, "bad status")
    scalar(usage["wall_ms"], True)
    for name in ("model_calls", "tool_calls"):
        if usage[name] is not None or usage["status"] not in ("timeout", "infra"):
            scalar(usage[name], True)
    over = (usage["wall_ms"] > 1000 * budget["seconds"] or
            any((usage[name] or 0) > budget[name] for name in ("model_calls", "tool_calls")))
    require(not over or usage["status"] in ("timeout", "budget", "infra"), "over budget")
    for name in ("input_tokens", "cached_input_tokens", "output_tokens", "reasoning_tokens"):
        if usage[name] is not None:
            scalar(usage[name], True)
    total, cached, output, reasoning = (usage[k] for k in
        ("input_tokens", "cached_input_tokens", "output_tokens", "reasoning_tokens"))
    require(cached is None or total is not None and cached <= total, "invalid cached token count")
    require(reasoning is None or output is not None and reasoning <= output, "invalid reasoning count")
    review = usage["review"]
    if review is not None:
        exact(review, "scope boundaries economy clarity")
        for number in review.values():
            require(scalar(number, True) <= 2, "review anchors are 0, 1 and 2")
    if usage["billed_usd"] is not None:
        return scalar(usage["billed_usd"]), "billed"
    rates = system["prices_usd_per_million"]
    if rates is None or None in (total, output) or (cached is None and rates[0] != rates[1]):
        return None, "unknown"
    hit = cached or 0
    return round(((total - hit) * rates[0] + hit * rates[1] + output * rates[2]) / 1e6, 12), "estimated"


def assess(case, evidence, binding, status, calibration=False, *, profile=PROFILE):
    """Recompute fixture outcomes. Observations remain reported by their submitter."""
    if status != "submitted":
        require(evidence is None, "failed attempt cannot assert behavioral evidence")
        return {"passed": None if status == "infra" else False, "stage": status}
    if evidence is None:
        return {"passed": None, "stage": "source"}
    require(isinstance(evidence, dict), "bad evidence")
    exact(evidence, "binding build observations")
    require(evidence["binding"] == binding, "evidence for another task or source")
    build = evidence["build"]
    if not calibration:
        exact(build, "cli_sha256 sdk_sha256 artifact_sha256 artifact_bytes abi_pass")
        require(build["sdk_sha256"] == profile["sdk_sha256"], "SDK mismatch")
        sha(build["cli_sha256"])
        sha(build["artifact_sha256"])
        require(0 < scalar(build["artifact_bytes"], True) <= 8388608, "unexpected artifact size")
        require(type(build["abi_pass"]) is bool, "invalid ABI claim")
        if not build["abi_pass"]:
            require(evidence["observations"] is None, "ABI failure with observations")
            return {"passed": False, "stage": "abi_failed"}
    else:
        require(case == "neutral" and build is None, "calibration must be synthetic")
    observed = evidence["observations"]
    if observed is None:
        return {"passed": None, "stage": "built"}
    exact(observed, "evaluator_sha256 artifact_sha256 results")
    sha(observed["evaluator_sha256"])
    expected = None if calibration else build["artifact_sha256"]
    require(observed["artifact_sha256"] == expected, "evaluated a different artifact")
    oracle = ORACLES[case]
    rows = observed["results"]
    require(type(rows) is dict and rows.keys() == oracle.keys(), "missing or extra fixture observations")
    counts = {name: [0, 0] for name in sorted(set(oracle.values()))}
    for key, want in oracle.items():
        row = rows[key]
        effect = "exact_edit" if want == "edit" else "unchanged"
        exact(row, "decision " + effect)
        require(row["decision"] in ("edit", "continue", "refuse", "need_more", "error")
                and type(row[effect]) is bool,
                "invalid observation")
        counts[want][1] += 1
        counts[want][0] += int(row["decision"] == want and row[effect])
    correct = all(success == total for success, total in counts.values())
    if case != "neutral" and correct:
        return {"passed": None, "stage": "awaiting_t2", "matches": counts}
    return {"passed": correct,
            "stage": "synthetic" if calibration else "reported", "matches": counts}


def binding(case, files, source):
    return {"case": case, "input_sha256": identity(files), "source_sha256": digest(source)}


def inspect(args, files):
    """Join independent builder measurements without loading an ELF or running agent code."""
    require(args.sdk is not None, "an SDK task is required")
    source = read(args.work / source_path(args.case))
    submitted = submission(files, args.work, args.case, {"status": "submitted"})
    require(source == submitted[0] and digest(source) == sha(args.source_sha256),
            "different source from the builder measurement")
    receipt = load(args.receipt)
    require(isinstance(receipt, dict) and receipt.get("operation") == "patch_compile"
            and receipt.get("qualification") == "unsigned"
            and receipt.get("sdk_manifest_sha256") == PROFILE["sdk_manifest_sha256"]
            and receipt.get("sdk_version") == PROFILE["sdk_version"], "unexpected compiler receipt")
    build = inspect_elf(args.elf, receipt.get("artifact_sha256"), args.cli_sha256, PROFILE)
    return {"binding": binding(args.case, files, source), "build": build, "observations": None}


def inspect_elf(path, expected, cli_sha256, profile):
    """Read the measured artifact and check its dynamic interface without loading it."""
    elf = read(path, 8 * 1024 * 1024)
    require(digest(elf) == expected, "different ELF from the compiler receipt")
    require(elf[:7] == b"\x7fELF\x02\x01\x01" and elf[16:20] == b"\x03\0\x3e\0",
            "expected x86-64 ELF shared object")
    with tempfile.TemporaryDirectory() as tmp:
        local = Path(tmp) / "candidate.elf"
        save(local, elf)
        symbols = subprocess.run(["nm", "-D", str(local)], timeout=10,
                                 capture_output=True, text=True)
        require(symbols.returncode == 0 and [line.split()[-2:] for line in
                symbols.stdout.splitlines()] == [["T", profile["entrypoint"]]],
                "expected sole HTTP/1 export and zero imports")
    return {"artifact_bytes": len(elf), "artifact_sha256": digest(elf), "abi_pass": True,
            "cli_sha256": sha(cli_sha256), "sdk_sha256": profile["sdk_sha256"]}


def evaluate(plan, systems, case, files, entry, source, note):
    exact(entry, "version plan_sha256 binding system trial usage evidence cast_sha256 build_failed")
    require(entry["version"] == VERSION and entry["plan_sha256"] == plan_id(plan),
            "another protocol or study plan")
    expected = binding(case, files, source)
    require(entry["binding"] == expected, "different task or source")
    system = label(entry["system"])
    require(system in systems and 1 <= scalar(entry["trial"], True) <= plan["repetitions"],
            "unknown system or trial")
    usage = entry["usage"]
    price, basis = cost(usage, systems[system], plan["budget"])
    status = usage["status"]
    if "reporting" in plan:
        reporting = plan["reporting"]
        if reporting["collection"][system]["token_source"] == "unavailable":
            require(usage["input_tokens"] is None and usage["output_tokens"] is None,
                    "token counts require a declared source")
        if reporting["kind"] == "research" and status in ("submitted", "abstained", "build_failed"):
            require(usage["model_calls"] > 0, "research outcome without a model call")
    if status == "submitted":
        require(source.strip() and source != files[source_path(case)] and note.strip(),
                "missing candidate")
    require(len(note.decode().split()) <= 250, "scope note too long")
    require(type(entry["build_failed"]) is bool, "invalid build outcome")
    if entry["build_failed"]:
        require(status == "submitted", "a later build failure requires a submitted candidate")
        status = "build_failed"
        usage = dict(usage, status=status)
    result = assess(case, entry["evidence"], expected, status)
    build = (entry["evidence"] or {}).get("build")
    if build:
        require(build["cli_sha256"] == plan["grading"]["cli_sha256"], "unplanned compiler")
        observed = entry["evidence"]["observations"]
        if observed:
            require(observed["evaluator_sha256"] == plan["grading"]["evaluator_sha256"],
                    "unplanned evaluator")
    review = usage["review"]
    return dict(result, **expected, system=system, trial=entry["trial"], usage=usage,
                usd=price, cost_basis=basis, source_bytes=len(source), lines=len(source.decode().splitlines()),
                scope_sha256=digest(note), build=build,
                review_total=sum(review.values()) if review is not None else None)


def terminal(folder, plan, case, system, trial):
    name = recording.title(plan_id(plan), case, trial, system)
    return folder / f"{case}-{system}-{trial}.cast", name


def terminal_receipt(entry, note):
    # Later observations and blinded review are separate from generation.
    return digest(encode(dict(plan=entry["plan_sha256"], task=entry["binding"],
                              scope=digest(note), system=entry["system"], trial=entry["trial"],
                              usage=dict(entry["usage"], review=None))))


def record(args, plan, systems, files, usage, finish=None):
    exact(usage, FIELDS)
    source, note = submission(files, args.work, args.case, usage)
    entry = {"version": VERSION, "plan_sha256": plan_id(plan),
             "binding": binding(args.case, files, source), "system": args.system,
             "trial": args.trial, "usage": usage, "cast_sha256": None,
             "build_failed": getattr(args, "build_failed", False),
             "evidence": load(args.evidence) if args.evidence else None}
    result = evaluate(plan, systems, args.case, files, entry, source, note)
    path, name = terminal(args.recordings, plan, args.case, args.system, args.trial)
    pin = terminal_receipt(entry, note)
    entry["cast_sha256"] = finish(usage, pin) if finish else args.cast_sha256
    recording.verify(path, entry["cast_sha256"], name, usage, pin)
    saved = {"attempt.json": encode(entry), "src/lib.rs": source, "scope.md": note,
             "result.json": encode(result)}
    # Manual handoff and automated generation are originals. Later evidence can
    # produce multiple independent records for the very same terminal session.
    slot = Path(args.case) / args.system / str(args.trial)
    attempt_sha = digest(saved["attempt.json"])
    if args.cmd == "record":
        recording.keep(args.recordings, ".", {"plan.json": encode(plan)})
        target = "records" / slot / attempt_sha
    else:
        target = "attempts" / slot
    recording.keep(args.recordings, target, saved)
    if args.cmd == "manual":
        return {"cast_sha256": entry["cast_sha256"]}
    materialize(saved, args.out)
    return dict(result, cast_sha256=entry["cast_sha256"], attempt_sha256=attempt_sha)


def summary(rows):
    known = all(r["usd"] is not None for r in rows)
    charge = round(sum(r["usd"] for r in rows), 12) if known else None
    passed = sum(r["passed"] is True for r in rows)
    incomplete = sum(r["passed"] is None for r in rows)
    complete = not incomplete
    def median(values):
        return statistics.median(values) if values else None

    def total(field):
        vals = [r["usage"][field] for r in rows]
        return None if None in vals else sum(vals)

    submissions = [r for r in rows if r["usage"]["status"] == "submitted"]
    scores = [r["review_total"] for r in rows if r["passed"] and r["review_total"] is not None]
    return {"attempts": len(rows), "passes": passed, "pending": incomplete,
            "input_tokens": total("input_tokens"), "output_tokens": total("output_tokens"),
            "cached_input_tokens": total("cached_input_tokens"),
            "reasoning_tokens": total("reasoning_tokens"),
            "pass_rate": passed / len(rows) if complete else None,
            "total_usd": charge, "usd_per_pass": round(charge / passed, 12)
            if complete and passed and known else None,
            "median_wall_ms": statistics.median(r["usage"]["wall_ms"] for r in rows),
            "median_submitted_bytes": median([r["source_bytes"] for r in submissions]),
            "median_elf_bytes": median([r["build"]["artifact_bytes"] for r in rows if r["build"]]),
            "reviewed_passes": len(scores), "median_review_on_pass": median(scores)}


def pairs(systems, rows):
    """Give every matched trial one outcome. Pending trials never break a tie."""
    outcomes = {(r["system"], r.get("case"), r["trial"]): r["passed"] for r in rows}
    trials = {(case, trial) for _, case, trial in outcomes}
    result = []
    for left, right in itertools.combinations(sorted(systems), 2):
        tally = dict(left_wins=0, right_wins=0, both_pass=0, both_fail=0, pending=0)
        for case, trial in trials:
            a, b = outcomes[left, case, trial], outcomes[right, case, trial]
            if a is None or b is None:
                key = "pending"
            elif a == b:
                key = "both_pass" if a else "both_fail"
            else:
                key = "left_wins" if a else "right_wins"
            tally[key] += 1
        result.append(dict(left=left, right=right, **tally))
    return result


def checked_reviews(args, plan):
    """Read the organizer's separate index of independently verified receipts."""
    path = getattr(args, "reviewed", None)
    pin = getattr(args, "reviewed_sha256", None)
    if path is None and pin is None:
        return {}
    require(path is not None and pin is not None, "supply the review index and independent pin")
    raw = read(path, 16 * 1024 * 1024)
    require(digest(raw) == sha(pin), "review index digest mismatch")
    index = json.loads(raw, object_pairs_hook=unique)
    exact(index, "plan_sha256 reviews")
    require(index["plan_sha256"] == plan_id(plan) and isinstance(index["reviews"], dict),
            "different review plan")
    for key in index["reviews"]:
        sha(key)
    return index["reviews"]


def apply_review(row, review, *, expected_image=None):
    """Check correspondence only. The independent verifier authenticates signed envelopes."""
    require(row["case"] != "neutral" and row["stage"] == "awaiting_t2",
            "only successful behavioral candidates may receive installed credit")
    exact(review, "tier source_sha256 code_review installed_activation_sha256 statement")
    require(review["code_review"] == "native_callback_changed",
            "the independent review must confirm a substantive Rust callback change")
    require(review["tier"] == SUITE["required_tier"] and
            review["source_sha256"] == row["source_sha256"], "wrong tier or source")
    receipt = sha(review["installed_activation_sha256"])
    statement = review["statement"]
    exact(statement, "type archive_sha256 manifest_sha256 artifact_sha256 proof_evidence_sha256 "
          "qualified_image_archive_sha256 installed_image_archive_sha256 "
          "activation negative_controls emulator_parity")
    require(statement["type"] == "eden.patch-registry.installed-activation.v1",
            "unexpected activation type")
    for key, value in statement.items():
        if key.endswith("_sha256"):
            sha(value)
    require(statement["artifact_sha256"] == row["build"]["artifact_sha256"],
            "wrong installed artifact")
    image = statement["installed_image_archive_sha256"]
    require(image == statement["qualified_image_archive_sha256"], "wrong installed image")
    if expected_image is not None:
        require(image == expected_image, "installed Sphinx archive differs from the frozen round")
    activation = statement["activation"]
    controls = statement["negative_controls"]
    parity = statement["emulator_parity"]
    exact(activation, "outcome process_incarnation serving_incarnation")
    exact(controls, "process_incarnation wrong_abi altered_bytes unauthorized_package resource_bound")
    exact(parity, "process_incarnation vector_count emulator_decisions_sha256 installed_decisions_sha256")
    process = activation["process_incarnation"]
    require(isinstance(process, str) and str(uuid.UUID(process)) == process
            and uuid.UUID(process).int != 0 and activation["outcome"] == "effective"
            and process == activation["serving_incarnation"] == controls["process_incarnation"]
            == parity["process_incarnation"], "activation or process mismatch")
    require(all(controls[k] == "refused" for k in controls if k != "process_incarnation"),
            "incomplete controls")
    require(scalar(parity["vector_count"], True) >= len(ORACLES[row["case"]])
            and sha(parity["emulator_decisions_sha256"]) == parity["installed_decisions_sha256"],
            "incomplete or inconsistent parity")
    row.update(passed=True, stage="reviewed_t2", installed_activation_sha256=receipt,
               image_sha256=image)


def compare(args, plan, systems, files, reviews=None):
    """A trial cannot be dropped, overwritten, scored twice or moved between rosters."""
    roster = {(s, n) for s in systems for n in range(1, 1 + plan["repetitions"])}
    require(len(args.attempts) == len(roster), "incomplete or extra attempts")
    rows, graders, compilers = [], set(), set()
    if reviews is None:
        reviews = checked_reviews(args, plan)
    for path in args.attempts:
        require(inventory(path) == {"attempt.json", "result.json", "scope.md", "src/lib.rs"},
                "unexpected submission inventory")
        raw = read(path / "attempt.json")
        entry = json.loads(raw, object_pairs_hook=unique)
        note = read(path / "scope.md", 8192)
        row = evaluate(plan, systems, args.case, files, entry, read(path / "src/lib.rs"), note)
        folder = args.recordings or recording.history(path)
        cast, name = terminal(folder, plan, args.case, row["system"], row["trial"])
        recording.verify(cast, entry["cast_sha256"], name, entry["usage"], terminal_receipt(entry, note))
        require(encode(row) == read(path / "result.json"), "altered result summary")
        row["attempt_sha256"] = digest(raw)
        if row["attempt_sha256"] in reviews:
            apply_review(row, reviews[row["attempt_sha256"]])
        key = row["system"], row["trial"]
        require(key in roster, "duplicate attempt")
        if getattr(args, "study_layout", False):
            require((path.parent.name, path.name) == (key[0], str(key[1])),
                    "attempt under a different system or trial directory")
        roster.remove(key)
        if row["build"]:
            compilers.add(row["build"]["cli_sha256"])
        observation = (entry["evidence"] or {}).get("observations")
        if observation:
            graders.add(observation["evaluator_sha256"])
        rows.append(row)
    require(len(graders) <= 1 and len(compilers) <= 1, "mixed grading or compiler profiles")
    require(len({r["image_sha256"] for r in rows if "image_sha256" in r}) <= 1,
            "mixed installed images")
    rows.sort(key=lambda row: (row["system"], row["trial"]))
    by_system = {s: summary([r for r in rows if r["system"] == s]) for s in systems}
    return {"case": args.case, "plan_sha256": plan_id(plan), "systems": by_system,
            "paired_trials": pairs(systems, rows),
            "evaluator_sha256": next(iter(graders), None),
            "trust": "external-review-index" if any("image_sha256" in r for r in rows)
            else "self-reported",
            "complete_behavior_comparison": bool(graders) and all(not s["pending"] for s in by_system.values()),
            "attempts": rows}


def require_layout(root, names):
    require(root.is_dir() and not root.is_symlink(), "missing or linked results directory")
    children = list(root.iterdir())
    require({p.name for p in children} == set(names)
            and all(p.is_dir() and not p.is_symlink() for p in children),
            "unexpected or missing study entries")


def coverage(rows):
    """Report the denominator for each metric even when the overall total is unknown."""
    fields = ("wall_ms", "model_calls", "tool_calls", "input_tokens", "cached_input_tokens",
              "output_tokens", "reasoning_tokens")
    measured = {k: sum(r["usage"][k] is not None for r in rows) for k in fields}
    measured.update(source_bytes=sum(r["usage"]["status"] == "submitted" for r in rows),
                    artifact_bytes=sum(r["build"] is not None for r in rows),
                    observations=sum("matches" in r for r in rows),
                    blinded_scores_on_pass=sum(r["passed"] is True and r["review_total"] is not None
                                               for r in rows))
    return {"attempts": len(rows), "measured": measured,
            "status": {s: sum(r["usage"]["status"] == s for r in rows) for s in OUTCOMES},
            "cost_basis": {s: sum(r["cost_basis"] == s for r in rows)
                           for s in ("billed", "estimated", "unknown")}}


def trial_record(row, plan_sha256, kind):
    """Export validated measurements only. Never treat starter bytes as patch size."""
    keys = ("case", "system", "trial", "input_sha256", "attempt_sha256", "stage", "passed",
            "matches", "image_sha256", "installed_activation_sha256", "build", "usage",
            "usd", "cost_basis", "review_total")
    record = {k: row.get(k) for k in keys}
    submitted = row["usage"]["status"] == "submitted"
    for key in ("source_bytes", "lines", "source_sha256", "scope_sha256"):
        record[key] = row[key] if submitted else None
    return dict(record, schema=1, kind=kind, plan_sha256=plan_sha256)


def export_report(dest, plan, result, rows):
    """Serialize the same in-memory comparison that passed the roster and receipt checks."""
    kind = plan["reporting"]["kind"]
    data = b"".join(encode(trial_record(r, result["plan_sha256"], kind)) for r in rows)
    header = dict(result, schema=1, kind=kind, protocol=VERSION, plan=plan, sdk_sha256=PROFILE["sdk_sha256"],
                  scorer_sha256=digest(read(Path(__file__))), trials_sha256=digest(data),
                  coverage={s: coverage([r for r in rows if r["system"] == s])
                            for s in result["systems"]})
    files = {"summary.json": encode(header), "trials.jsonl": data}
    files["SHA256SUMS"] = "".join(f"{digest(v)}  {k}\n" for k, v in files.items()).encode()
    materialize(files, dest)


def suite_report(args, plan, systems):
    """Use identical case and trial weights. A comparison needs the entire fixed roster."""
    reviews = checked_reviews(args, plan)
    output = getattr(args, "out", None)
    dest = getattr(args, "report_dir", None)
    if dest is not None:
        require(args.results is not None and "reporting" in plan,
                "export requires results and a plan with frozen reporting settings")
        require(not dest.resolve().is_relative_to(args.results.resolve()),
                "write the report outside the attempt directory")
        require(not dest.exists() and not dest.is_symlink(), "report directory already exists")
    if output is not None:
        require(args.results is None and not reviews, "prepare templates separately from grading")
        require(args.sdk is not None, "supply the approved SDK archive")
        output.mkdir(parents=True, exist_ok=False)
    reports = {}
    inputs = {}
    rows = []
    if args.results is not None:
        require(args.recordings is not None, "supply --recordings for the suite")
        require_layout(args.results, SUITE["cases"])
    for case, spec in SUITE["cases"].items():
        files = task(case, plan, args.sdk)
        if output is not None:
            materialize(files, output / case)
        inputs[case] = dict(product=spec["product"], input_sha256=identity(files),
                            required_groups=len(ORACLES[case]))
        if args.results is None:
            continue
        root = args.results / case
        require_layout(root, systems)
        for system in systems:
            require_layout(root / system, (str(n) for n in range(1, plan["repetitions"] + 1)))
        paths = [root / system / str(trial) for system in systems
                 for trial in range(1, plan["repetitions"] + 1)]
        report = compare(SimpleNamespace(case=case, attempts=paths, study_layout=True,
                                         recordings=args.recordings), plan, systems, files, reviews)
        report["groups"] = {
            system: {decision: [sum(row["matches"][decision][i] for row in report["attempts"]
                                     if row["system"] == system and "matches" in row)
                                for i in (0, 1)]
                     for decision in sorted(set(ORACLES[case].values()))}
            for system in systems}
        rows.extend(report.pop("attempts"))
        reports[case] = report
    result = {"plan_sha256": plan_id(plan), "cases": inputs,
              "software_manifest_sha256": digest(read(ROOT / "images/manifest.json")),
              "required_tier": SUITE["required_tier"],
              "attempts_per_system": len(inputs) * plan["repetitions"]}
    if args.results is None:
        require(not reviews, "supply results for reviewed comparisons")
        return result
    require(set(reviews) <= {r["attempt_sha256"] for r in rows}, "unmatched reviewed attempt")
    require(len({r["image_sha256"] for r in rows if r["passed"]}) <= 1, "mixed installed images")
    result.update(reports=reports, paired_trials=pairs(systems, rows),
                  systems={s: summary([r for r in rows if r["system"] == s]) for s in systems},
                  complete=all(r["passed"] is not None for r in rows),
                  review_index_sha256=getattr(args, "reviewed_sha256", None))
    if dest is not None:
        export_report(dest, plan, result, rows)
    return result


def demo():
    """Synthetic decision records. No model, compiler or Sphinx run is implied."""
    example = {"retired": "refuse", "current": "continue", "unlabelled": "continue",
               "incomplete": "need_more"}
    output = {}
    for name in ("precise", "allow_all", "refuse_all"):
        decisions = {k: {"decision": v if name == "precise" else
                         ("continue" if name == "allow_all" else "refuse"),
                         "unchanged": True} for k, v in example.items()}
        observed = {"evaluator_sha256": digest(b"synthetic"), "artifact_sha256": None,
                    "results": decisions}
        data = {"binding": {}, "build": None, "observations": observed}
        output[name] = assess("neutral", data, {}, "submitted", calibration=True)
    return output


def adapter_run(args, plan, systems, files):
    """Time a trusted researcher-supplied adapter. Never take a command from a submission."""
    require(os.name == "posix", "use record for a non-POSIX harness")
    command = args.adapter
    if command[:1] == ["--"]:
        command = command[1:]
    require(command and Path(command[0]).is_absolute(), "use an absolute path to a trusted adapter")
    require(args.system in systems and 1 <= args.trial <= plan["repetitions"], "unknown trial")
    if "reporting" in plan:
        require(plan["reporting"]["collection"][args.system]["timing"] == "adapter",
                "manual timing requires record")
    require(not args.out.exists() and not args.out.is_symlink(), "output already exists")
    # Inline the two skill bodies once. No scoreboard, reference or case answer is sent.
    prompt = b"\n".join([files["PROMPT.md"]] +
                         [files[f"skills/{s}/SKILL.md"] for s in SKILLS])
    materialize(files, args.work)
    path, name = terminal(args.recordings, plan, args.case, args.system, args.trial)
    recording.keep(args.recordings, ".", {"plan.json": encode(plan)})
    with recording.capture(path, name) as (_, finish), tempfile.TemporaryFile() as output:
        start = time.monotonic_ns()
        with subprocess.Popen(command, cwd=args.work, stdin=subprocess.PIPE,
                              stdout=output, stderr=subprocess.DEVNULL,
                              start_new_session=True) as child:
            try:
                child.communicate(prompt, timeout=plan["budget"]["seconds"])
                state = "infra" if child.returncode else None
            except (subprocess.TimeoutExpired, KeyboardInterrupt) as error:
                try:
                    os.killpg(child.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                child.wait()
                if isinstance(error, KeyboardInterrupt):
                    raise
                state = "timeout"
        elapsed = (time.monotonic_ns() - start + 999999) // 1000000
        if state:
            usage = dict.fromkeys(FIELDS.split())
            usage["status"] = state
        else:
            output.seek(0)
            data = output.read(LIMIT + 1)
            require(len(data) <= LIMIT, "adapter report too large")
            usage = json.loads(data, object_pairs_hook=unique)
            exact(usage, FIELDS)
            require(usage["review"] is None, "adapter cannot review its own work")
        usage["wall_ms"] = elapsed
        if usage["status"] == "submitted" and (elapsed > plan["budget"]["seconds"] * 1000
                or any(scalar(usage[k], True) > plan["budget"][k] for k in ("model_calls", "tool_calls"))):
            usage["status"] = "budget"
        args.evidence = None
        return record(args, plan, systems, files, usage, finish)


def manual(args, plan, systems, files):
    """Watch a manual trial while the researcher uses the external harness."""
    require(args.system in systems and 1 <= args.trial <= plan["repetitions"], "unknown trial")
    if "reporting" in plan:
        require(plan["reporting"]["collection"][args.system]["timing"] == "manual",
                "adapter timing requires run")
    path, name = terminal(args.recordings, plan, args.case, args.system, args.trial)
    recording.keep(args.recordings, ".", {"plan.json": encode(plan)})
    with recording.capture(path, name) as (_, finish):
        print("Run the trial now. Press Enter after saving the outputs and usage.", file=sys.stderr)
        require(sys.stdin.readline() == "\n", "manual recording interrupted")
        args.evidence = None
        return record(args, plan, systems, files, load(args.usage), finish)


def main():
    pi_commands = {"pi": "collect one study", "pi-plan": "estimate and register a study",
                   "fireworks": "estimate, rehearse or collect private parallel Fireworks studies",
                   "pi-report": "reproduce a study", "pi-compare": "compare reviewed studies",
                   "read-report": "check a saved report", "workspace": "prepare or check a local CLI project",
                   "preflight": "verify Sphinx 0.13 grading inputs offline"}
    if sys.argv[1:2] and sys.argv[1] in pi_commands:
        if sys.argv[1] == "fireworks":
            import fireworks
            return fireworks.main(sys.argv[2:])
        import pi_study
        return pi_study.main(sys.argv[1:])
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--version", action="version", version=VERSION)
    sub = cli.add_subparsers(dest="cmd", required=True)
    sub.add_parser("demo", help="check the scorer using synthetic decisions")
    for name, help_text in pi_commands.items():
        sub.add_parser(name, help=help_text)
    for command in ("prepare", "run", "manual", "inspect", "record", "compare", "suite"):
        p = sub.add_parser(command)
        if command == "suite":
            mode = p.add_mutually_exclusive_group()
            mode.add_argument("--results", type=Path)
            mode.add_argument("--out", type=Path, help="fresh directory for all twelve templates")
            p.add_argument("--report-dir", type=Path, help="export summary, trials and checksums")
        else:
            p.add_argument("--case", required=True, choices=CASES)
        if command in ("compare", "suite"):
            p.add_argument("--reviewed", type=Path)
            p.add_argument("--reviewed-sha256")
        p.add_argument("--plan", required=True, type=Path)
        p.add_argument("--sdk", type=Path, help="pinned local SDK archive")
        if command in ("prepare", "record", "run"):
            p.add_argument("--out", type=Path, required=True, help="fresh directory")
        if command in ("manual", "record", "run", "compare", "suite"):
            p.add_argument("--recordings", type=Path, required=command in ("manual", "record"),
                           help="private terminal recording directory, required for suite results")
        if command in ("manual", "record", "inspect", "run"):
            p.add_argument("--work", type=Path, required=True, help="task directory, fresh for run")
        if command in ("manual", "record", "run"):
            p.add_argument("--system", required=True)
            p.add_argument("--trial", required=True, type=int)
        if command == "run":
            p.add_argument("adapter", nargs=argparse.REMAINDER)
        if command in ("manual", "record"):
            p.add_argument("--usage", type=Path, required=True)
        if command == "record":
            p.add_argument("--build-failed", action="store_true", help="independently confirmed build failure")
            p.add_argument("--cast-sha256", required=True, help="digest printed by manual or run")
            p.add_argument("--evidence", type=Path)
        if command == "inspect":
            p.add_argument("--receipt", type=Path, required=True, help="Eden compile JSON")
            p.add_argument("--elf", type=Path, required=True)
            p.add_argument("--source-sha256", required=True)
            p.add_argument("--cli-sha256", required=True)
        if command == "compare":
            p.add_argument("attempts", nargs="+", type=Path)
    args = cli.parse_args()
    if args.cmd in ("manual", "record", "run"):
        if args.recordings is None:
            args.recordings = recording.history(args.out)
        require(not args.recordings.resolve().is_relative_to(args.work.resolve()),
                "keep recordings outside the model workspace")
    if args.cmd == "demo":
        result = demo()
    else:
        plan = load(args.plan)
        systems = check_plan(plan)
        if args.cmd != "suite":
            files = task(args.case, plan, args.sdk)
        if args.cmd == "suite":
            result = suite_report(args, plan, systems)
        elif args.cmd == "prepare":
            materialize(files, args.out)
            result = {"input_sha256": identity(files), "plan_sha256": plan_id(plan),
                      "protocol": VERSION, "source": source_path(args.case)}
        elif args.cmd == "manual":
            result = manual(args, plan, systems, files)
        elif args.cmd == "run":
            result = adapter_run(args, plan, systems, files)
        elif args.cmd == "inspect":
            result = inspect(args, files)
            require(result["build"]["cli_sha256"] == plan["grading"]["cli_sha256"],
                    "compiler must match the plan")
        elif args.cmd == "record":
            result = record(args, plan, systems, files, load(args.usage))
        else:
            result = compare(args, plan, systems, files)
    print(json.dumps(result, allow_nan=False, indent=2, sort_keys=True))


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, TypeError, KeyError, RecursionError, OverflowError,
            subprocess.TimeoutExpired) as error:
        raise SystemExit(f"Stopped. {error}") from None
