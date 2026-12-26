#!/usr/bin/env python3
"""Freeze, collect and replay privately recorded fictional patch authoring sessions."""
import argparse
from concurrent.futures import ThreadPoolExecutor, wait, FIRST_COMPLETED
from datetime import datetime, timezone
import os
from pathlib import Path
import re
import secrets
import subprocess
import sys
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
import author_tools
import bench as b
import calibration_agent as agent
import calibration_worker as local
import comparative
import console
import recording
import service_outcomes as outcomes
import synthetic_cases as cases
import synthetic_worker as worker
from bench import require
from service_outcomes import pin, verified

PROFILE = "fictional-exact-v1"
PANELS = {"pilot": cases.PILOT, "comparison": cases.COMPARISON}
TIMEOUT = 480


def private(root):
    require(not root.is_symlink() and not root.resolve().is_relative_to(ROOT.parent),
            "keep private history outside the repository")
    return root.resolve()


def tools():
    require(all(os.environ.get(k) for k in ("EVAL_SYNTHETIC_CLI", "EVAL_013_SDK")),
            "set EVAL_SYNTHETIC_CLI and EVAL_013_SDK")
    return local.prepare(Path(os.environ["EVAL_SYNTHETIC_CLI"]), Path(os.environ["EVAL_013_SDK"]),
                         synthetic=True)


def protocol():
    files = ["VERSION", "requirements.txt", "http-013/patch.toml", "http-013/observe.rs",
             cases.SKILL, "synthetic.py", "synthetic_cases.py", "synthetic_worker.py",
             "calibration_agent.py", "calibration_worker.py", "calibration_cases.py", "author_tools.py",
             "sdk_evaluator.py", "service_outcomes.py", "recording.py", "console.py",
             "bench.py", "comparative.py", "openai_text.py"]
    files += [str(path.relative_to(ROOT)) for path in (ROOT / "synthetic_services").glob("*.py")]
    return {name: b.digest(b.read(ROOT / name)) for name in files}


def materials(panel, models, starts, seed, workers):
    require(1 <= b.scalar(starts, True) <= 5 and 1 <= b.scalar(workers, True) <= 4,
            "use 1–5 starts and 1–4 workers")
    require(1 <= len(outcomes.labels(models)) <= 9 and
            all(re.fullmatch("gpt-[a-z0-9.-]+", name) for name in models), "use distinct GPT names")
    require(panel in PANELS and len(PANELS[panel]) == (3 if panel == "pilot" else 12),
            "incomplete panel")
    banks = {case: cases.bank(case, seed) for case in PANELS[panel]}
    # Every model sees the same tasks. Finish a whole round before any revision.
    order = list(comparative.schedule(banks, models, starts, seed))
    plan = dict(profile=PROFILE, kit=b.VERSION, registered=False, code=protocol(), panel=panel,
                models=models, starts=starts, seed=seed, workers=workers, reasoning="client default",
                flags=agent.FLAGS, schema=agent.SCHEMA, timeout_seconds=TIMEOUT,
                sdk_sha256=b.HTTP_013["sdk_sha256"], cli_sha256=author_tools.EDIT_CLI_SHA256,
                banks={case: pin(bank) for case, bank in banks.items()},
                schedule=[[*job, step] for step in outcomes.STEPS for job in order])
    return plan, banks


def restore(root, digest):
    plan = verified(root / "plan.json", digest)
    rebuilt, banks = materials(*(plan[k] for k in ("panel", "models", "starts", "seed", "workers")))
    require(pin(rebuilt) == digest, "changed plan, kit or generator")
    for case, bank in banks.items():
        verified(root / (case + ".json"), pin(bank))
    return plan, banks


def prompt(bank, key, parents):
    packet = bank["packet"].copy()
    if key[-1] > 1:
        entry, practice = parents[tuple(key[:3])]
        require(entry["key"] == [*key[:3], key[-1] - 1], "wrong revision parent")
        rows = [r for r in bank["rows"] if r["practice"]]
        packet["own_work"] = worker.feedback(key[0], rows, entry["answer"], practice)
    return packet


def check(answer, case, bank, prepared, *, practice):
    rows = [r for r in bank["rows"] if r["practice" if practice else "selected"]]
    try:
        return worker.check(answer["source"] if answer else None, case, rows, prepared, practice=practice)
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        # An unavailable worker cannot turn a missing observation into a wrong answer.
        reason = str(error)[:160] if isinstance(error, ValueError) else type(error).__name__
        return dict(observer="worker_error", calls=[], elapsed_ms=None,
                    build=dict(status="unavailable", diagnostic=reason))


def folder(root, index):
    return root / "attempts" / f"{index:04d}"


def verify_console(root, digest, trial, receipt, status=0):
    args = SimpleNamespace(history=root, trial=trial, study=digest, receipt=receipt)
    require(console.verify(args) == (status, 0), "incomplete operator recording")


def recorded(root, digest, trial, command, operation):
    """Run the work under a PTY. The controller seals only an intact, omission-free cast."""
    args = SimpleNamespace(history=root, trial=trial, study=digest)
    if os.environ.get("EDEN_SYNTHETIC_PTY") == digest + trial:
        require(os.isatty(1) and (console.location(args) / "console.cast").is_file(),
                "missing command recorder")
        return operation(), None
    names = ("HOME", "PATH", "TMPDIR", "CODEX_HOME", "EVAL_SYNTHETIC_CLI", "EVAL_013_SDK")
    env = {name: os.environ[name] for name in names if name in os.environ}
    env.update(EDEN_SYNTHETIC_PTY=digest + trial, LANG="C.UTF-8")
    argv = [sys.executable, "-IB", str(ROOT / command[0]), *command[1:]]
    status = console.record_command(args, argv, env)
    receipt = console.fingerprint(console.location(args) / "receipt.json")
    verify_console(root, digest, trial, receipt, status)
    require(status in (0, 3), "incomplete operation, preserve the partial history")
    return status, receipt


def freeze(args, root):
    seed = args.seed if args.seed is not None else secrets.randbits(128)
    plan, banks = materials(args.panel, args.model, args.starts, seed, args.workers)
    digest = pin(plan)
    if not os.environ.get("EDEN_SYNTHETIC_PTY"):
        comparative.new_root(root)

    def write():
        for case, bank in banks.items():
            comparative.save(root, case + ".json", bank)
        comparative.save(root, "plan.json", plan)
        print(f"Frozen {args.panel} · {len(banks)} cases · {len(plan['schedule'])} sessions")
        print("Plan SHA-256", digest)
        return 0

    cmd = ["synthetic.py", "freeze", str(root), "--panel", args.panel, "--starts", str(args.starts),
           "--seed", str(seed), "--workers", str(args.workers)]
    for name in args.model:
        cmd.extend(["--model", name])
    status, receipt = recorded(root, digest, "freeze", cmd, write)
    if receipt:
        comparative.save(root, "frozen.json", dict(plan=digest, receipt=receipt))
    return status


def stopped(entry, result):
    return entry["outcome"] in agent.STOP or result["observer"] in ("worker_error", "order_disagreement")


def history(root, digest, plan, banks, checkpoint):
    """Replay the ordered receipt chain. Keep only the latest parent per independent start."""
    frozen = b.load(root / "frozen.json")
    require(frozen["plan"] == digest, "wrong frozen history")
    verify_console(root, digest, "freeze", frozen["receipt"])
    sessions, parents, entries = set(), {}, []
    seals = sorted((root / "batches").glob("*.json"))
    previous, client = pin(frozen), None
    for number, path in enumerate(seals, 1):
        require(path.name == f"{number:04d}.json", "non-contiguous batches")
        seal = b.load(path)
        trial = f"run-{number:04d}"
        require(seal["previous"] == previous, "broken batch chain")
        batch = verified(root / trial / "batch.json", seal["batch"])
        require(batch["study"] == digest and (not client or client == batch["client"])
                and 0 < len(batch["calls"]) <= len(plan["schedule"]) - len(entries), "wrong batch")
        client = batch["client"]
        interrupted = False
        for record in batch["calls"]:
            key = plan["schedule"][len(entries)]
            packet = prompt(banks[key[0]], key, parents)
            dest = folder(root, len(entries) + 1)
            entry = agent.verify(dest, digest, key, packet, sessions, record["entry"])
            practice = verified(dest / "practice.json", record["practice"])
            if entry["answer"]:
                require(b.read(dest / "lib.rs") == entry["answer"]["source"].encode(), "source changed")
            parents[tuple(key[:3])] = (entry, practice)
            entries.append(record)
            interrupted |= stopped(entry, practice)
        verify_console(root, digest, trial, seal["receipt"], 3 if interrupted else 0)
        previous = pin(seal)
    require((previous if seals else digest) == checkpoint, "supply the latest checkpoint")
    require(set((root / "attempts").glob("*")) == {folder(root, i+1) for i in range(len(entries))},
            "unsealed attempt, preserve it and do not retry")
    return len(seals) + 1, previous, client, sessions, parents, entries


def dispatch(root, digest, plan, banks, through, state, trial):
    _, _, expected_client, sessions, parents, prior = state
    prepared = tools()
    binary, client = agent.client()
    require(not expected_client or expected_client == client, "signed-in client changed")
    recording.preflight(root / "attempts" / "probe")
    print("Signed-in ChatGPT", client["version"], client["sha256"], flush=True)
    jobs, calls = {}, {}
    index, interrupted = len(prior), False
    schedule = plan["schedule"]
    # Only independent signed-in clients run concurrently. Serialize the offline workers.
    with ThreadPoolExecutor(max_workers=plan["workers"]) as pool:
        while jobs or (index < through and not interrupted):
            while not interrupted and index < through and len(jobs) < plan["workers"]:
                key = schedule[index]
                if jobs and key[-1] != schedule[index - 1][-1]:
                    break
                index += 1
                packet = prompt(banks[key[0]], key, parents)
                dest = folder(root, index)
                print(f"Start {index}/{len(schedule)}", *key, flush=True)
                task = pool.submit(agent.collect, dest, digest, key, packet, binary, TIMEOUT)
                jobs[task] = index, dest, key, packet
            completed, _ = wait(jobs, return_when=FIRST_COMPLETED)
            for task in completed:
                i, dest, key, packet = jobs.pop(task)
                entry = agent.verify(dest, digest, key, packet, sessions, pin(task.result()))
                if entry["answer"]:
                    recording.keep(dest, ".", {"lib.rs": entry["answer"]["source"].encode()})
                result = check(entry["answer"], key[0], banks[key[0]], prepared, practice=True)
                comparative.save(dest, "practice.json", result)
                parents[tuple(key[:3])] = (entry, result)
                calls[i] = dict(entry=pin(entry), practice=pin(result))
                print("Finish", i, entry["outcome"], result["observer"], result["build"]["status"],
                      result["build"].get("runtime"), entry["usage"]["input_tokens"],
                      entry["usage"]["output_tokens"], *entry["diagnostics"], flush=True)
                interrupted |= stopped(entry, result)
    batch = dict(study=digest, client=client, calls=[calls[i] for i in range(len(prior)+1, index+1)],
                 closed_at=datetime.now(timezone.utc).isoformat())
    comparative.save(root / trial, "batch.json", batch)
    print("Closed through", index, "of", len(schedule), pin(batch), flush=True)
    return 3 if interrupted else 0


def run(args, root):
    digest = b.sha(args.plan)
    plan, banks = restore(root, digest)
    total = len(plan["schedule"])
    require(args.confirm_sessions == total, "confirm the full session cap printed by freeze")
    require(not (root / "closed.json").exists(), "collection has closed")
    checkpoint = b.sha(args.checkpoint or digest)
    state = history(root, digest, plan, banks, checkpoint)
    number, previous = state[:2]
    through = args.through if args.through is not None else total
    require(len(state[-1]) < through <= total, "invalid collection limit")
    trial = f"run-{number:04d}"
    argv = ["synthetic.py", "run", str(root), "--plan", digest, "--checkpoint", checkpoint,
            "--confirm-sessions", str(total), "--through", str(through)]
    status, receipt = recorded(root, digest, trial, argv,
                               lambda: dispatch(root, digest, plan, banks, through, state, trial))
    if receipt:
        batch = console.fingerprint(root / trial / "batch.json")
        seal = dict(previous=previous, batch=batch, receipt=receipt)
        comparative.save(root / "batches", f"{number:04d}.json", seal)
        print("Checkpoint SHA-256", pin(seal))
    return status


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    actions = parser.add_subparsers(dest="action", required=True)
    new = actions.add_parser("freeze")
    new.add_argument("root", type=Path)
    new.add_argument("--model", action="append", required=True)
    new.add_argument("--panel", choices=PANELS, required=True)
    new.add_argument("--starts", type=int, required=True)
    new.add_argument("--seed", type=int)
    new.add_argument("--workers", type=int, default=1)
    collect = actions.add_parser("run")
    collect.add_argument("root", type=Path)
    collect.add_argument("--plan", required=True)
    collect.add_argument("--checkpoint")
    collect.add_argument("--confirm-sessions", type=int, required=True)
    collect.add_argument("--through", type=int)
    actions.add_parser("list")
    brief = actions.add_parser("brief", help="return only the permitted fresh-start packet")
    brief.add_argument("case", choices=sorted(cases.APPLICATIONS))
    args = parser.parse_args()
    if args.action == "brief":
        sys.stdout.buffer.write(b.encode(cases.packet(args.case)))
        return 0
    if args.action == "list":
        for case, (n, module) in sorted(cases.APPLICATIONS.items()):
            print(case, cases.mode(n), module.PRODUCT, module.BRIEFS[n].split(".")[0])
        return 0
    return (freeze if args.action == "freeze" else run)(args, private(args.root))


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, ValueError, KeyError, subprocess.SubprocessError) as error:
        sys.exit(str(error))
