"""Private, pre-registered Fireworks studies using the standard Pi collector."""
import argparse
import json
import os
import platform
import re
import signal
import threading
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from decimal import Decimal
from pathlib import Path

import bench as b
import pi_reports as reports
import pi_runtime as pi
import pi_study as study
import recording
import preflight

PROBE = dict(seconds=120, model_calls=5, tool_calls=3, context_tokens=16384,
             input_tokens=32768, output_tokens=4096)
RESOURCE = re.compile(r"accounts/[a-z0-9][a-z0-9-]{0,62}/(?:models|routers)/[a-z0-9][a-z0-9._-]{0,126}")
MAPPING = "request_model response_model revision_sha256 valid_until context_tokens output_tokens"


def missing(item):
    return [k for k in (*MAPPING.split(), "max_usd") if item[k] is None]


def digest(text):
    return b.digest(text.encode())


def mapping(item):
    return {key: item[key] for key in MAPPING.split()}


def binding(item):
    return dict(mapping_sha256=b.digest(b.encode(mapping(item))),
                revision_sha256=item["revision_sha256"], response_sha256=digest(item["response_model"]))


def window_seconds(spec):
    # Each model runs its own roster serially. The lanes run in parallel.
    return len(study.roster(spec)) * spec["budget"]["seconds"]


def check_window(models, spec, *, probe=False):
    seconds = window_seconds(spec) + (PROBE["seconds"] if probe else 0)
    deadline = datetime.now(timezone.utc) + timedelta(seconds=seconds)
    for item in models:
        expiry = datetime.strptime(item["valid_until"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
        b.require(expiry > deadline, f"extend the reviewed mapping for {item['alias']} beyond the next {seconds}s")


def config(path, approved=None, *, estimate=False, probe=False):
    """The independent pin covers routes, immutable revision evidence, expiry, prices and caps."""
    raw = b.read(path)
    if not estimate:
        b.require(b.digest(raw) == b.sha(approved), "private configuration differs from approved SHA-256")
    doc = json.loads(raw, object_pairs_hook=b.unique)
    b.exact(doc, "schema models")
    models = doc["models"]
    b.require(type(doc["schema"]) is int and doc["schema"] == 1 and type(models) is list
              and 1 <= len(models) <= 3, "supply one to three Fireworks models")
    spec = b.load(preflight.TEMPLATE)
    budget = spec["budget"]
    for item in models:
        b.exact(item, MAPPING + " alias pricing max_usd exposure")
        b.require("latest" not in b.label(item["alias"]).lower(), "use a stable study alias")
        study.check_prices(item["pricing"])
        b.require(item["exposure"] in ("unknown", "possible", "known", "none_declared"), "declare exposure")
        if not estimate:
            b.require(not missing(item), "complete the reviewed inputs for " + item["alias"]
                      + " including " + ", ".join(missing(item)))
        for name in ("request_model", "response_model"):
            value = item[name]
            if estimate and name == "response_model" and value is None:
                continue
            b.require(isinstance(value, str) and RESOURCE.fullmatch(value)
                      and not re.search(r"(?:^|[-./_])(latest|default|auto)(?:[-._]|$)", value),
                      "use an exact Fireworks model or reviewed router resource")
        if estimate:
            continue
        study.require_reservation(item["max_usd"], study.quote(budget, item["pricing"], len(study.roster(spec))),
                                  full_study=True)
        b.require(b.sha(item["revision_sha256"]) != "0" * 64, "supply the approved revision digest")
        b.require(isinstance(item["valid_until"], str) and re.fullmatch(
            r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ", item["valid_until"]), "expected a UTC expiry")
        for field in ("context_tokens", "output_tokens"):
            b.require(b.scalar(item[field], True) >= budget[field], "model capacity below frozen limits")
    if not estimate:
        check_window(models, spec, probe=probe)
    for key in ("alias", "request_model") if estimate else ("alias", "request_model", "revision_sha256"):
        b.require(len({m[key] for m in models}) == len(models), "duplicate endpoint, alias or revision")
    return models


def environment():
    node, version = pi.node_runtime()
    runtime = dict(node=version, os=platform.system(), arch=platform.machine())
    b.require(runtime == dict(node="24.22.1", os="Linux", arch="x86_64"),
              "use Linux AMD64 with Node 24.22.1")
    return node, runtime


def cache_key(study_id, order):
    return digest(f"{study_id}/{order}")


def journal_events(fd, expected=None):
    """Recover full lines only. A torn final record never settles an earlier dispatch."""
    size = os.fstat(fd).st_size
    b.require(size <= 1 << 20, "oversize call journal")
    data = os.pread(fd, size, 0)
    if expected is not None:
        b.require(data.endswith(b"\n") and b.digest(data) == b.sha(expected), "changed probe journal")
    events, transport = [], []
    for raw in data.splitlines(keepends=True):
        if raw.endswith(b"\n"):
            row = json.loads(raw, object_pairs_hook=b.unique)
            b.exact(row, "event detail" if row["event"]["type"] in ("call", "usage") else "event")
            events.append(row["event"])
            if "detail" in row:
                transport.append(row["detail"])
    return events, transport


def verify_transport(plan, entry):
    """Check each private call's redacted evidence again when reproducing a study."""
    details = iter(entry["transport"])
    expected = plan["model"]["binding"]["response_sha256"]
    cache = digest(cache_key(plan["study_id"], entry["order"]))
    remaining = plan["round"]["budget"]["output_tokens"]
    pending, ids = False, set()
    for event in entry["events"]:
        if event["type"] == "call":
            detail = next(details, None)
            b.exact(detail, "body_sha256 cache_sha256 max_tokens sent" + ("" if ids else " first_request_sha256"))
            if not ids:
                b.sha(detail["first_request_sha256"])
            b.require(not pending and detail["cache_sha256"] == cache
                      and b.scalar(detail["max_tokens"], True) == remaining and remaining > 0,
                      "unexpected dispatch, cache key or output cap")
            b.sha(detail["body_sha256"])
            b.require(datetime.fromisoformat(entry["started"]) <= datetime.fromisoformat(detail["sent"])
                      <= datetime.fromisoformat(entry["finished"]), "call outside attempt interval")
            pending = True
        elif event["type"] == "usage":
            detail = next(details, None)
            b.exact(detail, "id_sha256 response_sha256")
            ident = b.sha(detail["id_sha256"])
            b.require(pending and ident not in ids and detail["response_sha256"] == expected
                      and event["stop"] in ("toolUse", "stop", "length"),
                      "missing, duplicate or mismatched Fireworks response")
            b.require(event["billed"] is None and event["writes"] == event["long_writes"] == 0
                      and event["input"] is not None and event["hits"] is not None
                      and event["output"] is not None, "different Fireworks metering")
            ids.add(ident)
            pending = False
            remaining -= b.scalar(event["output"], True)
        elif event["type"] == "retry":
            b.require(False, "unexpected Fireworks retry")
    b.require(list(details) == [] and (not pending or entry["usage"]["status"] == "infra"),
              "unsettled or extra transport record")


def durable(path, data):
    """Create once, then persist both the file and its directory entry."""
    with path.open("xb") as stream:
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())
    fd = os.open(path.parent, os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def dispatch(files, plan, node, order, item, journal, stop, activity):
    """Only the SDK child receives a private resource mapping and the selected provider key."""
    b.require(binding(item) == plan["model"]["binding"], "different Fireworks mapping")
    durable(journal, b"")
    with journal.open("a+b") as log:
        private = dict(**mapping(item), fd=log.fileno(), parent=os.getpid(),
                       cache_key=cache_key(plan["study_id"], order))
        return pi.execute(files, plan, node, fire=private, cancelled=stop, activity=activity)


def probe(item, node, runtime, directory, stop):
    """A fresh nonce forces a real task read. The probe receives no case or SDK source."""
    profile = b.load(preflight.TEMPLATE)["pi"]
    nonce = uuid.uuid4().hex
    task = dict(source="src/lib.rs", note="scope.md", budget=PROBE, nonce=nonce)
    files = {"case/task.json": b.encode(task), "src/lib.rs": b"", "scope.md": b"",
             "PROMPT.md": (b"Read case/task.json once with read_task. Use write_output twice. "
                           b"Write the literal // followed by one space and the task nonce to src/lib.rs. "
                           b"Write just the same nonce to scope.md. Finish with OK.")}
    files.update({f"skills/{name}/SKILL.md": b"" for name in b.SKILLS})
    plan = dict(study_id=str(uuid.uuid4()), runtime=runtime,
                model=dict(provider="fireworks", snapshot=item["alias"], binding=binding(item)),
                round=dict(pi=profile, budget=PROBE, thinking=study.FIREWORKS["reasoning_effort"]),
                code={"fireworks.mjs": b.digest(b.read(b.ROOT / "fireworks.mjs"))})
    name = recording.title(digest(plan["study_id"]), "neutral", 0)
    cast = directory / "probe.cast"
    with recording.capture(cast, name) as (activity, finish):
        source, note, record = dispatch(files, plan, node, 0, item, directory / "calls.jsonl", stop, activity)
        journal_pin = b.digest(b.read(directory / "calls.jsonl"))
        cast_pin = finish(record["usage"], journal_pin, interrupted=stop.is_set())
    if cast_pin is not None:
        recording.verify(cast, cast_pin, name, record["usage"], journal_pin, record["events"])
    verify_transport(plan, dict(record, order=0))
    usage = record["usage"]
    cost, basis = pi.charges(usage, item["pricing"])
    ok = (cast_pin is not None and usage["status"] == "submitted" and usage["tool_calls"] == 3
          and source.strip() == ("// " + nonce).encode() and note.strip() == nonce.encode()
          and cost is not None and cost <= study.quote(PROBE, item["pricing"], 1)["study_microusd"] / 1e6)
    return dict(ok=ok, usage=usage, usd=cost, cost_basis=basis, binding=binding(item),
                study_id=plan["study_id"], started=record["started"], finished=record["finished"],
                journal_sha256=journal_pin, cast_sha256=cast_pin)


def run_parallel(items, work):
    """An interruption stops the active SDK calls and preserves each independent ledger."""
    stop = threading.Event()
    signals = (signal.SIGINT, signal.SIGTERM)
    saved = {sig: signal.signal(sig, lambda *_: stop.set()) for sig in signals}
    try:
        with ThreadPoolExecutor(max_workers=len(items)) as pool:
            jobs = [pool.submit(work, item, stop) for item in items]
            results = [job.result() for job in jobs]
    finally:
        for sig, handler in saved.items():
            signal.signal(sig, handler)
    if stop.is_set():
        raise ValueError("collection interrupted, inspect private journals before any new registration")
    return results


def estimates(models):
    spec = b.load(preflight.TEMPLATE)
    count = len(study.roster(spec))
    studies = []
    for m in models:
        reservation = study.quote(spec["budget"], m["pricing"], count)
        covered = (None if m["max_usd"] is None else
                   Decimal(str(b.scalar(m["max_usd"]))) * 10**6 >= reservation["study_microusd"])
        studies.append(dict(alias=m["alias"], missing=missing(m), **reservation, cap_covers_study=covered,
                            probe_microusd=study.quote(PROBE, m["pricing"], 1)["study_microusd"]))
    return dict(studies=studies, attempts=len(models) * count, study_window_seconds=window_seconds(spec),
                probe_window_seconds=PROBE["seconds"],
                study_microusd=sum(m["study_microusd"] for m in studies),
                probe_microusd=sum(m["probe_microusd"] for m in studies))


def probe_key(models, runtime):
    """Probe validity follows the exact SDK, client code, server mapping and settings."""
    return dict(schema=1, runtime=runtime, profile=study.FIREWORKS, budget=PROBE,
                pi=b.load(preflight.TEMPLATE)["pi"],
                code={name: b.digest(b.read(b.ROOT / name)) for name in
                      ("fireworks.mjs", "fireworks.py", "pi_runtime.py", "recording.py")},
                models_sha256=b.digest(b.encode(models)))


def probe_all(args, models, node, runtime):
    amount = estimates(models)["probe_microusd"]
    b.require(Decimal(str(b.scalar(args.max_usd))) * 10**6 >= amount,
              "probe budget cannot cover one bounded neutral task per endpoint")
    b.require(os.environ.get("FIREWORKS_API_KEY"), "configure FIREWORKS_API_KEY for the inference client")
    args.out.mkdir(parents=True, exist_ok=False)

    def run(item, stop):
        directory = args.out / item["alias"]
        directory.mkdir()
        return probe(item, node, runtime, directory, stop)

    results = run_parallel(models, run)
    record = dict(probe_key(models, runtime), results=results)
    durable(args.out / "probe.json", b.encode(record))
    failed = [m["alias"] for m, result in zip(models, results) if not result["ok"]]
    b.require(not failed, "neutral probe failed for " + ", ".join(failed)
              + ". Inspect the private probe record and call journal before a new registration.")
    pin = verify_probes(args.out / "probe.json", models, runtime)
    return dict(verified=len(results), probe_sha256=pin)


def verify_probes(path, models, runtime):
    raw = b.read(path)
    result = json.loads(raw, object_pairs_hook=b.unique)
    traces = result.pop("results")
    b.require(b.encode(result) == b.encode(probe_key(models, runtime))
              and type(traces) is list and len(traces) == len(models), "different neutral probe inputs")
    initial = set()
    for item, row in zip(models, traces):
        b.exact(row, "ok usage usd cost_basis binding study_id started finished journal_sha256 cast_sha256")
        b.require(row["ok"] is True and row["binding"] == binding(item)
                  and row["usage"]["status"] == "submitted" and row["usage"]["tool_calls"] == 3
                  and row["usage"]["completed_calls"] == row["usage"]["model_calls"] > 0
                  and row["usage"]["retries"] == 0, "missing or failed neutral probe")
        directory = path.parent / item["alias"]
        log = directory / "calls.jsonl"
        b.require(not directory.is_symlink() and not log.is_symlink() and log.is_file(),
                  "missing private probe journal")
        with log.open("rb") as fd:
            events, details = journal_events(fd.fileno(), row["journal_sha256"])
        recording.verify(directory / "probe.cast", row["cast_sha256"],
                         recording.title(digest(row["study_id"]), "neutral", 0),
                         row["usage"], row["journal_sha256"], events)
        plan = dict(study_id=row["study_id"], kind="probe", round=dict(budget=PROBE),
                    model=dict(provider="fireworks", binding=binding(item)))
        usage = study.measures(plan, dict(row, events=events, transport=details, order=0))
        b.require(pi.charges(usage, item["pricing"]) == (row["usd"], row["cost_basis"])
                  and usage["input_tokens"] is not None and usage["output_tokens"] is not None
                  and events[-1]["stop"] == "stop", "inconsistent probe metering")
        initial.add(details[0]["first_request_sha256"])
    b.require(len(initial) == 1, "different first requests in the neutral probes")
    return b.digest(raw)


def make_plan(common, runtime, item, study_id=None):
    return study.plan_for(common, "fireworks/" + item["alias"], runtime, item["pricing"],
                          study_id=study_id, max_usd=item["max_usd"], exposure=item["exposure"],
                          binding=binding(item))


def create_plans(args, common, models, runtime):
    probe_pin = verify_probes(args.probes, models, runtime)
    plans = [make_plan(common, runtime, item) for item in models]
    entries = [dict(study_id=p["study_id"], plan_sha256=b.digest(b.encode(p))) for p in plans]
    index = dict(schema=1, config_sha256=args.config_sha256, probe_sha256=probe_pin,
                 round_sha256=common["round_sha256"], studies=entries)
    args.out.mkdir(parents=True, exist_ok=False)
    for n, plan in enumerate(plans):
        durable(args.out / f"plan-{n}.json", b.encode(plan))
    durable(args.out / "index.json", b.encode(index))
    return dict(estimates(models), studies=entries, index_sha256=b.digest(b.encode(index)))


def registered(path, pin, common, runtime):
    raw = b.read(path / "index.json")
    b.require(b.digest(raw) == b.sha(pin), "index differs from the independent registration")
    index = json.loads(raw, object_pairs_hook=b.unique)
    b.exact(index, "schema config_sha256 probe_sha256 round_sha256 studies")
    b.require(type(index["schema"]) is int and index["schema"] == 1
              and index["round_sha256"] == common["round_sha256"]
              and b.sha(index["probe_sha256"]) and type(index["studies"]) is list
              and 1 <= len(index["studies"]) <= 3,
              "different round or registration set")
    plans = []
    for n, entry in enumerate(index["studies"]):
        plan = study.read_plan(path / f"plan-{n}.json", common)
        b.require(plan["runtime"] == runtime and plan["model"]["provider"] == "fireworks"
                  and entry == dict(study_id=plan["study_id"], plan_sha256=b.digest(b.encode(plan))),
                  "different study, plan or runtime")
        plans.append(plan)
    b.require(len({p["study_id"] for p in plans}) == len(plans), "duplicate registration")
    return index, plans


def collect_all(root, common, plans, cases, node, models=None):
    """Keep each submission independent. Private journals are outside report trees."""
    root.mkdir(parents=True, exist_ok=False)
    durable(root / "schedule.json", b.encode(dict(
        studies=[b.digest(b.encode(p)) for p in plans], order=study.roster(plans[0]["round"]))))

    def run(n, stop):
        plan = plans[n]
        directory = root / f"study-{n}"
        journal = root / f"journal-{n}"
        journal.mkdir()
        b.materialize({"plan.json": b.encode(plan)}, directory)

        def send(files, plan, node, order, activity):
            b.require(not stop.is_set(), "collection interrupted")
            if models:
                result = dispatch(files, plan, node, order, models[n], journal / f"{order}.jsonl", stop, activity)
            else:
                result = pi.execute(files, plan, node, cancelled=stop, activity=activity)
            b.require(not stop.is_set(), "collection interrupted, retain the original journals")
            return result

        rows = study.collect(plan, cases, directory, node, send)
        b.materialize(reports.files(plan, rows), directory / "report")
        study.reproduce(directory, common, cases)
        return reports.read_report(directory / "report")

    return run_parallel(range(len(plans)), run)


def status(root):
    """Read the private schedule and journals. Never issue or repeat a request."""
    schedule = b.load(root / "schedule.json")
    b.require(len(schedule["order"]) == 36 and 1 <= len(schedule["studies"]) <= 3,
              "invalid private schedule")
    results = []
    for n, pin in enumerate(schedule["studies"]):
        folder = root / f"study-{n}"
        journal = root / f"journal-{n}"
        slots = []
        plan_path = folder / "plan.json"
        plan = None
        if plan_path.exists():
            raw = b.read(plan_path)
            plan = json.loads(raw, object_pairs_hook=b.unique)
            b.require(b.digest(raw) == b.sha(pin)
                      and b.encode(study.roster(plan["round"])) == b.encode(schedule["order"]),
                      "study differs from the private schedule")
        for order, (case, trial) in enumerate(schedule["order"], 1):
            b.require(case in b.SUITE["cases"] and trial in (1, 2, 3), "unknown slot")
            dest = folder / "attempts" / case / str(trial) / "attempt.json"
            log = journal / f"{order}.jsonl"
            row = dict(order=order, case=case, trial=trial, status="pending", usd=None, cost_basis="unknown")
            events, details = [], []
            if log.exists():
                b.require(log.is_file() and not log.is_symlink(), "invalid journal")
                with log.open("rb") as fd:
                    events, details = journal_events(fd.fileno())
                row.update(dispatches=sum(e["type"] == "call" for e in events),
                           responses=sum(e["type"] == "usage" for e in events))
            if dest.is_file() and all((dest.parent / f).is_file() for f in ("src/lib.rs", "scope.md")):
                raw = b.read(dest)
                if not raw.endswith(b"\n"):
                    slots.append(row)
                    continue
                receipt = json.loads(raw, object_pairs_hook=b.unique)
                b.require(plan and receipt["plan_sha256"] == pin and receipt["order"] == order
                          and receipt["case"] == case and receipt["trial"] == trial, "misplaced receipt")
                if "transport" in receipt and receipt["usage"]["status"] != "spend_limit":
                    b.require(log.is_file() and receipt["events"] == events and receipt["transport"] == details,
                              "receipt differs from journal")
                if (b.digest(b.read(dest.parent / "src/lib.rs")) != receipt["source_sha256"]
                        or b.digest(b.read(dest.parent / "scope.md")) != receipt["scope_sha256"]):
                    row["status"] = "incomplete"
                    slots.append(row)
                    continue
                usd, basis = pi.charges(study.measures(plan, receipt), plan["pricing"])
                if receipt["usage"]["status"] != "spend_limit":
                    recording.verify(recording.location(folder, case, trial), receipt["cast_sha256"],
                                     recording.title(pin, case, trial), receipt["usage"],
                                     recording.receipt(receipt), receipt["events"])
                row.update(status=receipt["usage"]["status"], usd=usd, cost_basis=basis)
            slots.append(row)
        results.append(dict(plan_sha256=pin, slots=slots, report=(folder / "report/SHA256SUMS").is_file()))
    return results


def main(argv):
    parser = argparse.ArgumentParser(prog="bench.py fireworks",
                                     description="Run private Pi studies. See FIREWORKS.md for setup and billing.")
    cmds = parser.add_subparsers(dest="action", required=True)
    commands = {
        "estimate": "Estimate probes and studies offline in millionths of a US dollar.",
        "rehearse": "Run and reproduce three offline fixture studies.",
        "probe": "Paid. Check one neutral tool task per approved endpoint.",
        "plan": "Check probes and write private registration files offline.",
        "run": "Paid. Consume an independently registered comparison once.",
        "status": "Inspect scheduled, completed and interrupted trials offline.",
    }
    for action, description in commands.items():
        cmd = cmds.add_parser(action, help=description, description=description)
        if action == "status":
            cmd.add_argument("folder", type=Path)
            continue
        if action != "rehearse":
            cmd.add_argument("--config", type=Path, required=True)
        if action in ("plan", "probe"):
            cmd.add_argument("--config-sha256", required=True)
        if action in ("rehearse", "plan", "run"):
            cmd.add_argument("--sdk", type=Path, required=True)
        if action in ("plan", "run"):
            cmd.add_argument("--round", type=Path, required=True)
        if action != "estimate":
            cmd.add_argument("--out", type=Path, required=True)
        if action == "probe":
            cmd.add_argument("--max-usd", type=float, required=True)
        if action == "plan":
            cmd.add_argument("--probes", type=Path, required=True)
        if action == "run":
            cmd.add_argument("--plans", type=Path, required=True)
            cmd.add_argument("--registered-sha256", required=True)
    args = parser.parse_args(argv)
    old = os.umask(0o077)
    try:
        print(json.dumps(command(args), indent=2, sort_keys=True))
    finally:
        os.umask(old)


def command(args):
    if args.action == "status":
        return status(args.folder)
    if args.action == "estimate":
        return estimates(config(args.config, estimate=True))
    node, runtime = environment()
    b.require(not args.out.exists() and not args.out.is_symlink(), "use a fresh private output directory")
    if args.action != "plan":
        recording.preflight(args.out)
    if args.action == "probe":
        models = config(args.config, args.config_sha256, probe=True)
        return probe_all(args, models, node, runtime)

    spec = b.load(preflight.TEMPLATE if args.action == "rehearse" else args.round)
    common, cases = study.pin_round(spec, args.sdk)
    pi.check_runtime(spec["pi"])
    if args.action == "rehearse":
        plans = [study.plan_for(common, "offline/fixture-b", runtime, None) for _ in range(3)]
        return collect_all(args.out, common, plans, cases, node)
    b.require("fireworks" in spec, "use an independently frozen Fireworks round")
    if args.action == "plan":
        models = config(args.config, args.config_sha256)
        return create_plans(args, common, models, runtime)

    index, plans = registered(args.plans, args.registered_sha256, common, runtime)
    models = config(args.config, index["config_sha256"])
    for item, plan in zip(models, plans, strict=True):
        expected = make_plan(common, runtime, item, plan["study_id"])
        b.require(b.encode(plan) == b.encode(expected), "plan differs from reviewed configuration")
    marker = args.plans / "index.json.started"
    b.require(not marker.exists(), "registration already started")
    b.require(os.environ.get("FIREWORKS_API_KEY"), "configure FIREWORKS_API_KEY for the inference client")
    # Calibrate before consuming the single-use registration. No network in this step.
    neutral = study.plan_for(common, "offline/fixture-a", runtime, None)
    _, _, result = pi.execute(cases["neutral"], neutral, node)
    b.require(result["usage"]["status"] == "abstained" and result["usage"]["tool_calls"] == 2,
              "neutral SDK calibration failed")
    check_window(models, spec)
    durable(marker, b.encode(dict(registered_sha256=args.registered_sha256, started=pi.now())))
    return collect_all(args.out, common, plans, cases, node, models)
