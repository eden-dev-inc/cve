#!/usr/bin/env python3
"""Grade a saved source or closed fictional study. Verification never executes candidate code."""
import argparse
import os
from pathlib import Path
import secrets
import subprocess
import sys

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
import author_tools
import bench as b
import comparative
import console
import recording
import synthetic as study
import synthetic_cases as cases
import synthetic_report as report
import synthetic_worker as worker
from bench import require
from service_outcomes import LIMIT, pin, verified


def grader():
    return {name: b.digest(b.read(ROOT / name)) for name in
            ("synthetic_grade.py", "synthetic_report.py", "synthetic.html", "comparison_report.py")}


def saved(case, seed, source):
    require(source.decode().strip(), "empty source")
    bank = cases.bank(case, seed)
    plan = dict(profile=study.PROFILE, kit=b.VERSION, panel="saved", registered=False, code=study.protocol(),
                seed=seed, starts=1, banks={case: pin(bank)}, models=["saved-source"],
                sdk_sha256=b.HTTP_013["sdk_sha256"], cli_sha256=author_tools.EDIT_CLI_SHA256,
                schedule=[[case, "saved-source", 1, 1]], patch_sha256=b.digest(source))
    return plan, {case: bank}


def inputs(root, digest, checkpoint):
    if checkpoint is None:
        plan = verified(root / "plan.json", digest)
        case = plan["schedule"][0][0]
        rebuilt, banks = saved(case, plan["seed"], b.read(root / "submission.rs"))
        require(pin(rebuilt) == digest, "changed saved source, kit or grade plan")
        verified(root / (case + ".json"), pin(banks[case]))
        return plan, banks, None, [dict(entry=plan["patch_sha256"])]
    plan, banks = study.restore(root, digest)
    _, _, client, _, _, records = study.history(root, digest, plan, banks, b.sha(checkpoint))
    require(records, "empty collection")
    return plan, banks, client, records


def submission(root, i, record, single):
    if single:
        return dict(outcome="saved", answer=dict(source=b.read(root / "submission.rs").decode()),
                    diagnostics=[], usage=None), None
    path = study.folder(root, i)
    return verified(path / "attempt.json", record["entry"]), verified(path / "practice.json", record["practice"])


def compare_artifacts(practice, test):
    if practice is None:
        return
    left, right = practice["build"], test["build"]
    if left.get("artifact_sha256") and right.get("artifact_sha256"):
        require(left["artifact_sha256"] == right["artifact_sha256"], "different CLI artifacts")


def verify_batches(case, rows, check, answer):
    """Reconstruct the exact CLI inputs for offline verification, including offered bytes."""
    build = check["build"]
    if build["status"] not in ("built", "unconfirmed"):
        require(not build.get("batches"), "unexpected CLI results")
        return
    vectors = list(worker.vectors(case, rows, check["calls"])) if check["calls"] else []
    batches = build["batches"]
    expected = (len(vectors)+49)//50
    require(len(batches) <= expected and (len(batches) == expected) == (build["status"] == "built"),
            "inconsistent CLI coverage")
    for index, proof in enumerate(batches):
        group = vectors[50*index:50*(index+1)]
        require(proof["operation"] == "patch_test" and proof["cli_version"] == "2.42.3"
                and proof["qualification"] == "unsigned" and proof["sdk_sha256"] == b.HTTP_013["sdk_sha256"]
                and proof["source_sha256"] == b.digest(answer["source"].encode())
                and proof["artifact_sha256"] == build["artifact_sha256"]
                and proof["vectors_sha256"] == pin(group) and proof["cases_passed"] == len(group)
                and proof["runtime"]["status"] == build["runtime"]
                and proof["runtime"]["profile"] == "http1-sdk-isolated-v1", "invalid CLI evidence")


def observations(root, plan, banks, records, replay=None):
    """Keep raw callbacks once. Recompute every application outcome and both score denominators."""
    traces, attempts = [], []
    single = plan["panel"] == "saved"
    if replay is None:
        prepared = study.tools()
    else:
        require(len(replay) == len(records), "incomplete observations")
    for index, key in enumerate(plan["schedule"], 1):
        case = key[0]
        if index > len(records):
            attempts.append(report.attempt(index, key, None, None, None))
            continue
        record = records[index - 1]
        entry, practice = submission(root, index, record, single)
        bank = banks[case]
        rows = [row for row in bank["rows"] if row["selected"]]
        path = root / "observations" / f"{index:04d}.json"
        if replay is None:
            check = study.check(entry["answer"], case, bank, prepared, practice=False)
        else:
            trace = verified(path, replay[index - 1])
            check = trace["check"]
        compare_artifacts(practice, check)
        verify_batches(case, rows, check, entry["answer"])
        grade = worker.grade(case, rows, check)
        found = dict(key=key, entry=record["entry"], bank=pin(bank), check=check, outcomes=pin(grade))
        if replay is None:
            comparative.save(path.parent, path.name, found)
            print(f"Checked {index}/{len(records)}", *key, check["observer"], grade["score"],
                  "CLI", grade["parity"], "eligible", grade["eligible"], flush=True)
        else:
            require(pin(found) == replay[index - 1], "changed observations or simulated outcomes")
        traces.append(pin(found))
        attempts.append(report.attempt(index, key, entry, check, grade))
    require(set((root / "observations").iterdir()) ==
            {root / "observations" / f"{i+1:04d}.json" for i in range(len(records))},
            "missing or extra observations")
    return traces, attempts


def publish(root, plan, banks, client, records, closed):
    comparative.save(root, "closed.json", closed)
    print(f"Authoring closed · {len(records)} of {len(plan['schedule'])} · {pin(closed)}", flush=True)
    traces, attempts = observations(root, plan, banks, records)
    evidence = dict(closed=pin(closed), traces=traces)
    comparative.save(root, "evidence.json", evidence)
    files = report.render(plan, banks, client, attempts, pin(evidence))
    recording.keep(root, "report", files)
    print(files["REPORT.txt"].decode(), flush=True)
    return 0


def finish(root, digest, checkpoint, receipt):
    if receipt:
        seal = dict(study=digest, checkpoint=checkpoint, receipt=receipt,
                    evidence=console.fingerprint(root / "evidence.json"),
                    report=console.fingerprint(root / "report/SHA256SUMS"))
        comparative.save(root, "seal.json", seal)
        print("Seal SHA-256", pin(seal))


def evaluate(args):
    root = study.private(args.out)
    source = b.read(args.patch)
    seed = args.seed if args.seed is not None else secrets.randbits(128)
    plan, banks = saved(args.case, seed, source)
    digest = pin(plan)
    if not os.environ.get("EDEN_SYNTHETIC_PTY"):
        comparative.new_root(root)

    def collect():
        comparative.save(root, "plan.json", plan)
        comparative.save(root, args.case + ".json", banks[args.case])
        recording.keep(root, ".", {"submission.rs": source})
        closed = dict(study=digest, checkpoint=None, grader=grader(), received=1)
        return publish(root, plan, banks, None, [dict(entry=plan["patch_sha256"])], closed)

    argv = ["synthetic_grade.py", "evaluate", "--out", str(root), "--case", args.case,
            "--patch", str(args.patch.absolute()), "--seed", str(seed)]
    status, receipt = study.recorded(root, digest, "evaluate", argv, collect)
    finish(root, digest, None, receipt)
    return status


def score(args):
    root = study.private(args.root)
    require(not (root / "closed.json").exists(), "study already closed")
    plan, banks, client, records = inputs(root, args.plan, args.checkpoint)
    require(len(records) == len(plan["schedule"]) or args.close_partial,
            "complete authoring first or explicitly close this incomplete study")
    closed = dict(study=args.plan, checkpoint=args.checkpoint, grader=grader(), received=len(records))
    argv = ["synthetic_grade.py", "score", str(root), "--plan", args.plan, "--checkpoint", args.checkpoint]
    if args.close_partial:
        argv.append("--close-partial")
    status, receipt = study.recorded(root, args.plan, "score", argv,
                                     lambda: publish(root, plan, banks, client, records, closed))
    finish(root, args.plan, args.checkpoint, receipt)
    return status


def inspect_one(root, plan, banks, records, traces, index, sample):
    require(1 <= index <= len(records) and 1 <= sample <= 100, "unknown attempt or request number")
    key = plan["schedule"][index - 1]
    case = key[0]
    rows = [r for r in banks[case]["rows"] if r["selected"]]
    row = rows[sample - 1]
    trace = verified(root / "observations" / f"{index:04d}.json",
                     traces[index - 1])
    check = trace["check"]
    found = {}
    if check["calls"]:
        callback = check["calls"][sample - 1]
        found.update(calls=callback, result=worker.assess(case, row, callback))
    data = dict(key=key, request=cases.wire(case, row["body"]), first_body_bytes=row["cut"],
                expected=cases.action(row["body"], row["expected"]), expected_body=row["expected"],
                observer=check["observer"], build=check["build"]["status"], **found)
    # JSON escapes terminal control characters, including any submitted replacement.
    print(b.encode(data).decode().strip())


def verify(root, seal_digest, out=None, inspect=None):
    root = study.private(root)
    seal = verified(root / "seal.json", seal_digest)
    digest, checkpoint = seal["study"], seal["checkpoint"]
    trial = "score" if checkpoint is not None else "evaluate"
    study.verify_console(root, digest, trial, seal["receipt"])
    plan, banks, client, records = inputs(root, digest, checkpoint)
    evidence = verified(root / "evidence.json", seal["evidence"])
    closed = dict(study=digest, checkpoint=checkpoint, grader=grader(), received=len(records))
    require(evidence["closed"] == pin(closed), "changed grader or session count")
    verified(root / "closed.json", pin(closed))
    _, attempts = observations(root, plan, banks, records, evidence["traces"])
    files = report.render(plan, banks, client, attempts, seal["evidence"])
    folder = root / "report"
    require(not folder.is_symlink() and set(folder.iterdir()) == {folder / name for name in files}
            and seal["report"] == b.digest(files["SHA256SUMS"]), "missing or unexpected report")
    for name, data in files.items():
        require(b.read(folder / name, max(LIMIT, len(data))) == data, "changed " + name)
    if out is not None:
        out = study.private(out)
        comparative.new_root(out)
        recording.keep(out, ".", files)
    print(f"Verified {len(records)} submissions and all report bytes. No participant or compiler ran.")
    if inspect:
        inspect_one(root, plan, banks, records, evidence["traces"], *inspect)
    return 0


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="action", required=True)
    single = commands.add_parser("evaluate")
    single.add_argument("--case", choices=sorted(cases.APPLICATIONS), required=True)
    single.add_argument("--patch", type=Path, required=True)
    single.add_argument("--out", type=Path, required=True)
    single.add_argument("--seed", type=int)
    batch = commands.add_parser("score")
    batch.add_argument("root", type=Path)
    batch.add_argument("--plan", required=True)
    batch.add_argument("--checkpoint", required=True)
    batch.add_argument("--close-partial", action="store_true", help="irrevocably stop further collection")
    replay = commands.add_parser("verify")
    replay.add_argument("root", type=Path)
    replay.add_argument("--seal", required=True)
    replay.add_argument("--out", type=Path)
    replay.add_argument("--inspect", type=int, nargs=2, metavar=("ATTEMPT", "REQUEST"),
                        help="show this private input, callbacks and simulated outcome after verification")
    args = parser.parse_args()
    if args.action == "verify":
        return verify(args.root, args.seal, args.out, args.inspect)
    return evaluate(args) if args.action == "evaluate" else score(args)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, ValueError, KeyError, subprocess.SubprocessError) as error:
        sys.exit(str(error))
