"""Pi reference round. Generation, report reproduction and organizer review are separate."""
import argparse
import json
import os
import platform
import re
import tempfile
import urllib.request
import uuid
from decimal import Decimal, ROUND_CEILING
from datetime import datetime
from pathlib import Path

import bench as b
import pi_runtime as pi
import pi_reports as reports
import software

SDK_URL = ("https://raw.githubusercontent.com/eden-dev-inc/cve/"
           "eba0312286e480095bbcab0d194ebd0509911288/sdk/releases/1.0.0/eden-epatch-sdk-1.0.0.tar.gz")


def check_cohort(spec, cases):
    baseline = b.load(b.ROOT / "rounds/sphinx-002.json")
    b.require(spec["cases"] == sorted(cases) and len(cases) == 12, "round roster mismatch")
    if spec["cohort"] == "withheld":
        b.require(spec["id"] != baseline["id"] and set(cases).isdisjoint(baseline["cases"]),
                  "withheld round must use a new ID and disjoint cases")
    else:
        b.require(spec["cohort"] == "public" and spec["cases"] == baseline["cases"],
                  "different public roster")


def pin_round(spec, sdk):
    b.exact(spec, "schema id cohort cases pi budget repetitions thinking order_seed grading")
    check_cohort(spec, b.SUITE["cases"])
    software.inputs()
    b.require(type(spec["schema"]) is int and spec["schema"] == 2, "expected round schema 2")
    b.require(b.scalar(spec["repetitions"], True) == 3, "reference round requires three repeats")
    b.label(spec["order_seed"])
    b.require(spec["thinking"] in ("off", "minimal", "low", "medium", "high"), "bad thinking level")
    pin = spec["pi"]
    b.exact(pin, "version integrity lock_sha256 adapter_sha256 installed_sha256")
    b.require(re.fullmatch(r"\d+\.\d+\.\d+", pin["version"]), "exact Pi version required")
    for field in ("adapter_sha256", "lock_sha256", "installed_sha256"):
        b.sha(pin[field])
    locked = b.load(b.ROOT / "package-lock.json")["packages"]["node_modules/" + pi.SDK_NAME]
    b.require(pin["version"] == locked["version"] and pin["integrity"] == locked["integrity"]
              and pin["lock_sha256"] == b.digest(b.read(b.ROOT / "package-lock.json"))
              and pin["adapter_sha256"] == b.digest(b.read(pi.ADAPTER)), "round needs its pinned kit")
    # Reuse the original SDK and prompt materializer. No model identity reaches the task.
    budget = spec["budget"]
    b.exact(budget, "seconds model_calls tool_calls context_tokens input_tokens output_tokens")
    plan = dict(schema=1, track="model", round=spec["id"], harness="pi",
                budget=spec["budget"], repetitions=spec["repetitions"], grading=spec["grading"],
                systems=[dict(id="reference", model="reference", harness="pi", settings=spec["thinking"],
                              prices_usd_per_million=None, price_source="none")])
    b.check_plan(plan)
    b.require(32 <= budget["output_tokens"] <= budget["context_tokens"] // 2
              and budget["context_tokens"] <= budget["input_tokens"] <= 10**8, "invalid token limits")
    b.require(spec["budget"]["model_calls"] <= 100 and spec["budget"]["tool_calls"] <= 500,
              "unsupported call budget")
    cases = {case: b.task(case, plan, sdk) for case in b.CASES}
    common = dict(round=spec, tasks={case: b.identity(files) for case, files in cases.items()},
                  harness=dict(name="pi", version=pin["version"], tools=["read_task", "write_output"],
                               timing="process_monotonic_ms", cache_retention="none",
                               automatic_retries=False, compaction=False, session="in_memory"),
                  protocol=b.VERSION, sdk_sha256=b.PROFILE["sdk_sha256"],
                  scorer=b.plan_id(plan), required_tier=b.SUITE["required_tier"],
                  code={name: b.digest(b.read(b.ROOT / name)) for name in
                        ("pi_study.py", "pi_runtime.py", "pi_reports.py", "pi_html.py", "software.py")})
    return dict(common, round_sha256=b.digest(b.encode(common))), cases


def roster(spec):
    slots = [(case, trial) for case in b.SUITE["cases"] for trial in range(1, 4)]
    return sorted(slots, key=lambda slot: b.digest(b.encode([spec["order_seed"], *slot])))


def quote(budget, prices, count):
    """Reserve one complete attempt at the highest applicable published input rate."""
    rates = [Decimal(str(rate)) for rate in prices["rates"]]
    cost = budget["input_tokens"] * max(rates[:4]) + budget["output_tokens"] * rates[4]
    micros = int(cost.to_integral_value(rounding=ROUND_CEILING))
    return {"attempt_microusd": micros, "study_microusd": count * micros}


def plan_for(common, model, runtime, pricing, *, study_id=None, exposure=None, max_usd=None):
    provider, sep, snapshot = model.partition("/")
    b.require(sep and provider in pi.PROVIDERS and re.fullmatch(r"[A-Za-z0-9][\w.+:-]{0,127}", snapshot)
              and "latest" not in snapshot.lower(), "expected supported provider/model-snapshot")
    dry = provider == "offline"
    if dry:
        b.require(snapshot in ("fixture-a", "fixture-b") and pricing is None, "unknown offline fixture")
        b.require(exposure is None and max_usd is None, "offline fixtures are free")
    else:
        b.require(exposure in ("unknown", "possible", "known", "none_declared"),
                  "declare possible prior exposure to the public cases")
        b.require(pricing is not None and max_usd is not None and b.scalar(max_usd) > 0,
                  "supply pricing and a positive USD limit")
    if study_id is None:
        study_id = str(uuid.uuid4())
    b.require(isinstance(study_id, str), "missing study ID")
    parsed = uuid.UUID(study_id)
    b.require(parsed.version == 4 and str(parsed) == study_id, "expected a study UUIDv4")
    b.exact(runtime, "node os arch")
    b.require(re.fullmatch(r"\d+\.\d+\.\d+", runtime["node"])
              and tuple(map(int, runtime["node"].split("."))) >= (22, 19, 0), "invalid Node version")
    b.label(runtime["os"])
    b.label(runtime["arch"])
    if pricing is not None:
        b.exact(pricing, "source effective_date rates")
        b.label(pricing["source"])
        datetime.strptime(pricing["effective_date"], "%Y-%m-%d")
        b.require(type(pricing["rates"]) is list and len(pricing["rates"]) == 5, "five rates required")
        for rate in pricing["rates"]:
            b.scalar(rate)
        b.require(pricing["rates"][0] > 0 and pricing["rates"][4] > 0,
                  "use positive input and output rates")
    reservation = quote(common["round"]["budget"], pricing, len(roster(common["round"]))) if pricing else None
    if reservation:
        b.require(Decimal(str(max_usd)) * 10**6 >= reservation["attempt_microusd"],
                  "USD limit cannot reserve one full attempt")
    return dict(common, schema=2, study_id=study_id, exposure=exposure,
                max_usd=max_usd, reservation=reservation, kind="dry_run" if dry else "research", runtime=runtime,
                token_source="synthetic" if dry else "provider",
                model=dict(provider=provider, snapshot=snapshot), pricing=pricing)


def read_plan(path, common):
    supplied = b.load(path)
    model = supplied["model"]
    plan = plan_for(common, model["provider"] + "/" + model["snapshot"], supplied["runtime"],
                    supplied["pricing"], study_id=supplied["study_id"], exposure=supplied["exposure"],
                    max_usd=supplied["max_usd"])
    b.require(b.encode(plan) == b.read(path), "different round, model or kit")
    return plan


def measures(plan, entry):
    """Recompute every counter from the reduced event log. No submitted code is loaded."""
    usage = entry["usage"]
    b.require(type(entry["events"]) is list and len(entry["events"]) <= 1000, "invalid event count")
    expected = pi.reduce_events(entry["events"], usage["status"], usage["wall_ms"],
                                plan["round"]["budget"])
    b.require(b.encode(usage) == b.encode(expected), "altered measurement")
    if plan["kind"] == "research" and usage["status"] == "submitted":
        b.require(usage["input_tokens"] is not None and usage["output_tokens"] is not None,
                  "incomplete token metering")
    for field in ("started", "finished"):
        stamp = datetime.fromisoformat(entry[field])
        b.require(stamp.tzinfo is not None and stamp.utcoffset().total_seconds() == 0,
                  "UTC collection times required")
    b.require(datetime.fromisoformat(entry["finished"]) >= datetime.fromisoformat(entry["started"]),
              "invalid clock order")
    return usage


def attempt(plan, files, slot, sequence, directory, node=None, stopped=False):
    case, trial = slot
    profile = plan["round"]["pi"]
    key = dict(schema=2, kind=plan["kind"], plan_sha256=b.digest(b.encode(plan)),
               round_sha256=plan["round_sha256"], case=case, trial=trial, order=sequence,
               harness="pi", harness_version=profile["version"], adapter_sha256=profile["adapter_sha256"],
               runtime=plan["runtime"], model=plan["model"], input_sha256=plan["tasks"][case])
    if node:
        if stopped:
            source, note, stamp = files[b.source_path(case)], b"", pi.now()
            usage = pi.reduce_events([], "spend_limit", 0, plan["round"]["budget"])
            telemetry = dict(started=stamp, finished=stamp, events=[], usage=usage)
        else:
            source, note, telemetry = pi.execute(files, plan, node)
        entry = dict(key, **telemetry, source_sha256=b.digest(source), scope_sha256=b.digest(note))
    else:
        b.require(b.inventory(directory) == {"attempt.json", "src/lib.rs", "scope.md"},
                  "unexpected attempt contents")
        entry = b.load(directory / "attempt.json")
        source, note = b.read(directory / "src/lib.rs"), b.read(directory / "scope.md", 8192)
        b.exact(entry, " ".join(key) + " source_sha256 scope_sha256 started finished events usage")
        b.require(b.encode({k: entry[k] for k in key}) == b.encode(key)
                  and entry["source_sha256"] == b.digest(source) and entry["scope_sha256"] == b.digest(note)
                  and b.encode(entry) == b.read(directory / "attempt.json"), "attempt binding mismatch")
    usage = measures(plan, entry)
    status = usage["status"]
    b.require((status == "spend_limit") == stopped, "incorrect spending stop")
    if stopped:
        b.require(source == files[b.source_path(case)] and not note, "unstarted attempt has outputs")
    if status == "submitted":
        b.require(source.strip() and source != files[b.source_path(case)] and note.strip()
                  and len(note.decode().split()) <= 250, "not a valid submission")
    if node:
        b.materialize({"attempt.json": b.encode(entry), "src/lib.rs": source, "scope.md": note}, directory)
    usd, basis = pi.charges(usage, plan["pricing"])
    result = (dict(passed=None, stage="spend_limit") if stopped else b.assess(case, None, {}, status))
    stop = next((e["stop"] for e in reversed(entry["events"]) if e["type"] == "usage"), None)
    return dict(key, **result, attempt_sha256=b.digest(b.encode(entry)), usage=usage,
                stop_reason=status if status in ("timeout", "budget", "infra", "spend_limit") else stop,
                started=entry["started"], finished=entry["finished"], usd=usd, cost_basis=basis,
                source_bytes=len(source) if status == "submitted" else None,
                lines=len(source.decode().splitlines()) if status == "submitted" else None,
                source_sha256=entry["source_sha256"], scope_sha256=entry["scope_sha256"],
                build=None, review=None, review_total=None)


def collect(plan, cases, root, node=None):
    """Apply the same spending decisions during generation and independent replay."""
    remaining = Decimal(str(plan["max_usd"] or 0))
    reserve = Decimal((plan["reservation"] or {}).get("attempt_microusd", 0)) / 10**6
    rows = []
    for n, slot in enumerate(roster(plan["round"]), 1):
        case, trial = slot
        folder = root / "attempts" / case / str(trial)
        row = attempt(plan, cases[case], slot, n, folder, node, remaining < reserve)
        rows.append(row)
        if node:
            print(f"{n}/36 {case} trial {trial} {row['usage']['status']}", flush=True)
        if reserve:
            cost = row["usd"]
            if cost is None or Decimal(str(cost)) > reserve or row["usage"]["status"] == "infra":
                remaining = Decimal(0)
            else:
                # Round up per attempt so rounding cannot create extra spending capacity.
                remaining -= Decimal(str(cost)).quantize(Decimal("0.000001"), rounding=ROUND_CEILING)
    return rows


def generate(args, common, cases):
    node, version = pi.node_runtime()
    runtime = dict(node=version, os=platform.system(), arch=platform.machine())
    if args.registration:
        b.require(not any(v is not None for v in (args.pricing, args.exposure, args.max_usd)),
                  "registration already specifies prices, limit and exposure")
        plan = read_plan(args.registration, common)
        b.require(plan["runtime"] == runtime, "registered runtime changed")
    else:
        pricing = b.load(args.pricing) if args.pricing else None
        plan = plan_for(common, args.model, runtime, pricing, exposure=args.exposure, max_usd=args.max_usd)
    b.require(not args.out.exists() and not args.out.is_symlink(), "use a fresh output directory")
    print(f"Study {plan['study_id']}  Plan SHA-256 {b.digest(b.encode(plan))}", flush=True)
    if plan["reservation"]:
        maximum = plan["reservation"]["study_microusd"] / 1e6
        print(f"Conservative 36-attempt estimate up to ${maximum:.6f} at supplied rates. "
              f"Spending limit ${plan['max_usd']}.", flush=True)
    if not all(plan["round"]["grading"].values()):
        print("Source collection only. This round cannot rank.", flush=True)
    if args.command == "pi-plan":
        b.save(args.out, b.encode(plan))
        print("Plan saved. Timestamp the digest before generation. No model calls.")
        return
    control = dict(plan, model={"provider": "offline", "snapshot": "fixture-a"}, kind="dry_run")
    _, _, check = pi.execute(cases["neutral"], control, node)
    b.require(check["usage"]["status"] == "abstained" and check["usage"]["tool_calls"] == 2,
              "neutral SDK calibration failed")
    provider = plan["model"]["provider"]
    if provider != "offline":
        b.require(bool(os.environ.get(pi.PROVIDERS[provider])), "provider configuration unavailable")
    if args.registration:
        marker = args.registration.with_name(args.registration.name + ".started")
        b.require(not marker.exists(), "registration already started")
        b.save(marker, b.encode({"plan_sha256": b.digest(b.encode(plan)), "started": pi.now()}))
    b.materialize({"plan.json": b.encode(plan)}, args.out)
    rows = collect(plan, cases, args.out, node)
    b.materialize(reports.files(plan, rows), args.out / "report")
    print("Report saved. Independent review pending." if plan["kind"] == "research"
          else "Offline SDK rehearsal only. No ranking or provider spend.")


def reproduce(path, common, cases):
    b.require(not path.is_symlink() and {f.name for f in path.iterdir()} == {"plan.json", "attempts", "report"},
              "unexpected study files")
    b.require_layout(path / "attempts", b.SUITE["cases"])
    plan = read_plan(path / "plan.json", common)
    for case in b.SUITE["cases"]:
        b.require_layout(path / "attempts" / case, {"1", "2", "3"})
    rows = collect(plan, cases, path)
    data = reports.files(plan, rows)
    b.require(b.inventory(path / "report") == set(data), "unexpected report files")
    for name, content in data.items():
        b.require(b.read(path / "report" / name, 16 << 20) == content, "report reproduction failed")
    return plan, rows, data


def main(argv):
    command = argv[0]
    parser = argparse.ArgumentParser(prog="bench.py " + command)
    if command == "read-report":
        parser.add_argument("folder", type=Path)
        print(json.dumps(reports.read_report(parser.parse_args(argv[1:]).folder), sort_keys=True))
        return
    parser.add_argument("--round", type=Path, required=True)
    parser.add_argument("--sdk", type=Path, help="verified local SDK archive, otherwise fetch pinned bytes")
    parser.add_argument("--out", type=Path, required=True)
    if command in ("pi", "pi-plan"):
        choice = parser.add_mutually_exclusive_group(required=True)
        choice.add_argument("--model", help="provider/snapshot or offline/fixture-a")
        if command == "pi":
            choice.add_argument("--registration", type=Path)
        parser.set_defaults(command=command, registration=None)
        parser.add_argument("--exposure", choices=("unknown", "possible", "known", "none_declared"))
        parser.add_argument("--max-usd", type=float)
        parser.add_argument("--pricing", type=Path)
    else:
        parser.add_argument("studies", type=Path, nargs="+" if command == "pi-compare" else 1)
        if command == "pi-compare":
            parser.add_argument("--reviewed", type=Path, required=True)
            parser.add_argument("--reviewed-sha256", required=True)
    args = parser.parse_args(argv[1:])
    with tempfile.TemporaryDirectory() as tmp:
        sdk = args.sdk
        if sdk is None:
            sdk = Path(tmp) / "sdk.tar.gz"
            with urllib.request.urlopen(SDK_URL, timeout=30) as response:
                b.save(sdk, response.read(40088))
        common, cases = pin_round(b.load(args.round), sdk)
        if command in ("pi", "pi-plan"):
            return generate(args, common, cases)
        b.require(all(not args.out.resolve().is_relative_to(d.resolve()) for d in args.studies),
                  "use a fresh output outside each submission")
        studies = [reproduce(path, common, cases) for path in args.studies]
        if command == "pi-report":
            b.materialize(studies[0][2], args.out)
            print("Reproduced all 36 records and checksums.")
        else:
            reports.compare(args, common, studies)
