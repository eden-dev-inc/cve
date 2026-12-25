#!/usr/bin/env python3
"""Freeze, collect and replay private signed-in calibrations. No real CVE scores."""
import argparse
from datetime import datetime, timezone
import os
from pathlib import Path
import re
import subprocess
import sys
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
import author_tools
import bench as b
import calibration_agent as agent
import calibration_cases as cases
import calibration_worker as worker
import comparative
import console
import recording
import service_outcomes as outcomes
from bench import require
from service_outcomes import pin, verified

SKILL = "rounds/calibration-tools.md"
PROFILE = "signed-in-fictional-v1"


def materials(models, starts, seed, frozen_at=None):
    require(1 <= b.scalar(starts, True) <= 5, "use one to five fresh starts")
    require(1 <= len(outcomes.labels(models)) <= 9 and
            all(re.fullmatch("gpt-[a-z0-9.-]+", m) for m in models), "use distinct GPT model names")
    b.scalar(seed, True)
    skill = b.read(ROOT / SKILL).decode()
    banks = {}
    for case in cases.BRIEFS:
        rows = cases.bank(case, seed)
        banks[case] = dict(packet=cases.packet(case, skill), rows=rows, panel=cases.panel(case, rows))
    code = comparative.code_pins()
    for name in (SKILL, "requirements.txt", "console.py", "service_outcomes.py",
                 "calibrate.py", "calibration_cases.py", "calibration_worker.py", "calibration_agent.py",
                 "calibration_report.py", "calibration.html", "outcome_report.py"):
        code[name] = b.digest(b.read(ROOT / name))
    order = list(comparative.schedule(banks, models, starts, seed))
    plan = dict(profile=PROFILE, kit=b.VERSION, code=code, seed=seed, models=models, starts=starts,
                frozen_at=frozen_at, sdk_sha256=b.HTTP_013["sdk_sha256"],
                cli_sha256=author_tools.CLI_SHA256, reasoning="client default",
                banks={k: pin(v) for k, v in banks.items()}, mode="Block", registered=False,
                flags=agent.FLAGS, schema=agent.SCHEMA, timeout_seconds=240,
                schedule=[[*job, step] for step in outcomes.STEPS for job in order])
    return plan, banks


def private(path):
    require(not path.is_symlink() and not path.resolve().is_relative_to(ROOT.parent),
            "keep private history and reports outside the repository")
    return path.resolve()


def freeze(root, models, starts, seed):
    plan, banks = materials(models, starts, seed, datetime.now(timezone.utc).isoformat())
    comparative.new_root(private(root))
    for case, bank in banks.items():
        comparative.save(root, case + ".json", bank)
    comparative.save(root, "plan.json", plan)
    print(f"Fictional calibration · {len(plan['schedule'])} signed-in sessions · 200 distinct requests")
    print("Plan SHA-256", pin(plan))
    return pin(plan)


def restore(root, digest):
    private(root)
    recording.private_dir(root)
    plan = verified(root / "plan.json", digest)
    expected, banks = materials(plan["models"], plan["starts"], plan["seed"], plan["frozen_at"])
    require(pin(expected) == digest, "changed plan, kit or case generator")
    for case, bank in banks.items():
        verified(root / (case + ".json"), pin(bank))
    return plan, banks


def prompt(bank, key, previous):
    data = bank["packet"].copy()
    if key[-1] > 1:
        entry, check = previous[tuple(key[:3])]
        require(entry["key"] == [*key[:3], key[-1] - 1], "wrong revision parent")
        rows = [x for x in bank["rows"] if x["practice"]]
        data["own_work"] = worker.feedback(entry["answer"], rows, check)
    return data


def service_rows(case, bank, calls):
    if not calls:
        return []
    hidden = [row for row in bank["rows"] if row["selected"]]
    results = []
    for row, sample, call in zip(hidden, bank["panel"]["samples"], calls, strict=True):
        require(pin([row["request"], row["split"]]) == sample["request_sha256"] and
                row["split"] == (call["prefix"] is not None), "misaligned observation")
        observed = cases.serve(case, cases.wire(row["request"]), worker.final(call), row["split"])
        results.append(dict(sample_sha256=sample["baseline"]["sample_sha256"], **observed))
    return results


def attempt_dir(root, index):
    return root / "attempts" / f"{index:03d}"


def worker_check(operation, *args):
    try:
        return operation(*args)
    except (OSError, ValueError, subprocess.SubprocessError, KeyboardInterrupt) as error:
        # The candidate has already spent quota. Keep the receipt and mark the gap.
        detail = type(error).__name__
        if isinstance(error, ValueError):
            detail += " " + str(error)[:160]
        print("Local worker stopped", type(error).__name__, flush=True)
        return dict(observer="worker_error", calls=[], parity=None,
                    build=dict(status="unavailable", diagnostic=detail))


def stopped(entry, check):
    return entry["outcome"] in agent.STOP or check["observer"] in ("worker_error", "order_disagreement")


def collect(root, digest, plan, banks, binary, client, tools):
    previous, sessions, receipts = {}, set(), []
    for index, key in enumerate(plan["schedule"], 1):
        bank = banks[key[0]]
        folder = attempt_dir(root, index)
        packet = prompt(bank, key, previous)
        print(f"{index}/{len(plan['schedule'])}", *key, flush=True)
        saved = agent.collect(folder, digest, key, packet, binary, plan["timeout_seconds"])
        entry = agent.verify(folder, digest, key, packet, sessions, pin(saved))
        rows = [r for r in bank["rows"] if r["practice"]]
        check = worker_check(worker.practice, entry["answer"], rows, tools)
        comparative.save(folder, "practice.json", check)
        previous[tuple(key[:3])] = (entry, check)
        receipts.append(dict(entry=pin(entry), practice=pin(check)))
        print(entry["outcome"], check["observer"], check["build"]["status"],
              check["build"].get("runtime"), entry["usage"]["input_tokens"],
              entry["usage"]["output_tokens"], *entry["diagnostics"], flush=True)
        if stopped(entry, check):
            break

    # No hidden request is evaluated with any submission until the entire collection closes.
    closed = dict(study=digest, client=client, receipts=receipts,
                  closed_at=datetime.now(timezone.utc).isoformat())
    comparative.save(root, "closed.json", closed)
    print("Collection closed", pin(closed), flush=True)
    traces = []
    for index, receipt in enumerate(receipts, 1):
        folder = attempt_dir(root, index)
        entry = verified(folder / "attempt.json", receipt["entry"])
        check = verified(folder / "practice.json", receipt["practice"])
        case = entry["key"][0]
        bank = banks[case]
        rows = [r for r in bank["rows"] if r["selected"]]
        evidence = worker_check(worker.hidden, entry["answer"], rows, tools, check)
        trace = dict(entry=receipt["entry"], **evidence, rows=service_rows(case, bank, evidence["calls"]))
        comparative.save(folder, "hidden.json", trace)
        traces.append(pin(trace))
        print(f"Offline {index}/{len(receipts)}", trace["observer"], len(trace["rows"]), flush=True)
    history = dict(closed=pin(closed), traces=traces)
    comparative.save(root, "history.json", history)
    print("History SHA-256", pin(history), flush=True)
    return 3 if stopped(entry, check) else 0


def command(root, digest, count):
    plan, banks = restore(root, digest)
    require(count == len(plan["schedule"]), "confirm the exact session count from freeze")
    require(not (root / "attempts").exists() and not (root / "closed.json").exists(),
            "collection already started, never retry a session")
    args = SimpleNamespace(history=root, study=digest, trial="collection")
    if os.environ.get("EDEN_CALIBRATION_PTY") == digest:
        require(os.isatty(1) and (console.location(args) / "console.cast").is_file(),
                "recording required")
        binary, client = agent.client()
        tools = worker.prepare(Path(os.environ["EVAL_ADVISORY_CLI"]), Path(os.environ["EVAL_013_SDK"]))
        recording.preflight(root / "attempts" / "probe")
        print("ChatGPT calibration only", client["version"], client["sha256"], flush=True)
        return collect(root, digest, plan, banks, binary, client, tools)
    require(all(os.environ.get(k) for k in ("EVAL_ADVISORY_CLI", "EVAL_013_SDK")),
            "set EVAL_ADVISORY_CLI and EVAL_013_SDK")
    env = {name: os.environ[name] for name in ("HOME", "PATH", "TMPDIR", "CODEX_HOME",
                                               "EVAL_ADVISORY_CLI", "EVAL_013_SDK") if name in os.environ}
    env.update(EDEN_CALIBRATION_PTY=digest, LANG="C.UTF-8")
    argv = [sys.executable, "-IB", str(ROOT / "calibrate.py"), "run", str(root),
            "--plan", digest, "--confirm-sessions", str(count)]
    code = console.record_command(args, argv, env)
    require(code in (0, 3), "collection incomplete, preserve partial records")
    args.receipt = console.fingerprint(console.location(args) / "receipt.json")
    require(console.verify(args) == (code, 0), "incomplete console")
    seal = dict(study=digest, receipt=args.receipt, history=console.fingerprint(root / "history.json"))
    comparative.save(root, "seal.json", seal)
    print("Seal SHA-256", pin(seal))
    return code


def replay(root, seal_sha):
    """Recheck the chain and recompute application results. Never run the model or its code."""
    seal = verified(root / "seal.json", seal_sha)
    digest = seal["study"]
    plan, banks = restore(root, digest)
    args = SimpleNamespace(history=root, study=digest, trial="collection", receipt=seal["receipt"])
    status, omissions = console.verify(args)
    history = verified(root / "history.json", seal["history"])
    closed = verified(root / "closed.json", history["closed"])
    size = len(closed["receipts"])
    require(closed["study"] == digest and 0 < size <= len(plan["schedule"]), "bad closed schedule")
    previous, sessions, records = {}, set(), []
    for index, (receipt, sha) in enumerate(zip(closed["receipts"], history["traces"], strict=True), 1):
        key = plan["schedule"][index-1]
        bank = banks[key[0]]
        folder = attempt_dir(root, index)
        entry = agent.verify(folder, digest, key, prompt(bank, key, previous), sessions, receipt["entry"])
        check = verified(folder / "practice.json", receipt["practice"])
        previous[tuple(key[:3])] = (entry, check)
        trace = verified(folder / "hidden.json", sha)
        require(trace["entry"] == pin(entry) and
                pin(service_rows(key[0], bank, trace["calls"])) == pin(trace["rows"]),
                "service trace changed")
        records.append((entry, check, trace))
        if stopped(entry, check):
            require(index == size, "continued after interruption")
    interrupted = stopped(entry, check)
    require(set((root / "attempts").iterdir()) == {attempt_dir(root, i+1) for i in range(size)},
            "missing or unexpected attempt folders")
    require((size == len(plan["schedule"]) or interrupted) and
            status == (3 if interrupted else 0) and omissions == 0, "missing session or console")
    return plan, banks, dict(closed["client"], closed_at=closed["closed_at"]), records


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="action", required=True)
    setup = commands.add_parser("freeze", help="prepare offline controls without signing in")
    setup.add_argument("--model", dest="models", action="append", required=True)
    setup.add_argument("--starts", type=int, default=1)
    setup.add_argument("--seed", type=int, default=490)
    run = commands.add_parser("run", help="spend signed-in quota once for the displayed plan")
    run.add_argument("--plan", required=True)
    run.add_argument("--confirm-sessions", type=int, required=True)
    report = commands.add_parser("report", help="reproduce the report offline")
    report.add_argument("--seal", required=True)
    report.add_argument("--out", type=Path, required=True)
    for command_parser in (setup, run, report):
        command_parser.add_argument("history", type=Path)
    args = parser.parse_args()
    os.umask(0o077)
    root = private(args.history)
    if args.action == "freeze":
        freeze(root, args.models, args.starts, args.seed)
    elif args.action == "run":
        return command(root, args.plan, args.confirm_sessions)
    else:
        import calibration_report
        material = replay(root, args.seal)
        calibration_report.publish(private(args.out), args.seal, *material)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit("Interrupted. Preserve the private history and check for outstanding processes.")
    except (OSError, TypeError, ValueError, KeyError, RecursionError) as error:
        sys.exit(f"Calibration stopped: {error}")
