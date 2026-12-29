#!/usr/bin/env python3
"""Build and evaluate one saved HTTP/1 Rust source locally. Never start a model or install a patch."""
import argparse
import os
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
import author_tools
import bench as b
import benchmark_cases as cases
import benchmark_report as report
import calibration_worker as worker
import console
import recording
import sdk_evaluator as sdk
from bench import require
from service_outcomes import LIMIT, pin, verified

FILES = ("VERSION requirements.txt sample-requirements.txt suite.json bench.py evaluate.py "
         "benchmark_cases.py benchmark_report.py benchmark.html calibration_cases.py calibration_worker.py "
         "notebook_case.py rounds/notebook.md rounds/calibration-tools.md "
         "service_outcomes.py outcome_report.py sample_services.py sample_apps.py author_tools.py "
         "sdk_evaluator.py http-013/patch.toml http-013/observe.rs recording.py console.py").split()


def plan(spec, source):
    return dict(profile="saved-http1-v1", kit=b.VERSION, case=spec, patch_sha256=b.digest(source),
                sdk_sha256=b.HTTP_013["sdk_sha256"], cli_sha256=author_tools.CLI_SHA256,
                compiler_sha256=sdk.RUSTC, files={name: b.digest(b.read(ROOT / name)) for name in FILES})


def restore(root, digest):
    manifest = verified(root / "plan.json", digest)
    case = cases.materialize(manifest["case"])
    source = b.read(root / "submission.rs")
    require(pin(plan(manifest["case"], source)) == digest, "different patch, kit or plan")
    return manifest, case, source.decode()


def session(root, digest):
    return SimpleNamespace(history=root, study=digest, trial="evaluate")


def collect(digest):
    """Only the operator's recorded subprocess runs the isolated SDK, CLI and services."""
    root = Path(os.environ["EDEN_EVAL_HISTORY"])
    args = session(root, digest)
    require(os.isatty(1) and (console.location(args) / "console.cast").is_file()
            and not (root / "panel.json").exists(), "start a fresh recorded evaluation")
    print("Preparing offline applications and checking the submission digest", flush=True)
    manifest, case, source = restore(root, digest)
    b.save(root / "panel.json", b.encode(case))
    print(case["case"], case["mode"], len(case["rows"]), "requests", flush=True)
    tools = worker.prepare(Path(os.environ["EVAL_ADVISORY_CLI"]), Path(os.environ["EVAL_013_SDK"]))
    print("Checking SDK decisions in both orders", flush=True)
    try:
        status, calls = worker.observe(source, case["rows"], tools[1])
    except sdk.ObserverCompileError:
        # A valid Rust crate can omit required SDK exports. Retain the independent CLI diagnosis.
        status, calls = "observer_compile_failed", []
    print("Source observation", status, flush=True)
    build = dict(status="not_run")
    if status in ("observed", "observer_compile_failed", *sdk.SOURCE_ERRORS):
        print("Running eden patch build and complete-request parity checks in isolation", flush=True)
        build = worker.binary(source, case["rows"] if calls else [], calls, tools, all_vectors=True)
        print("Build", build["status"], "runtime", build.get("runtime") or "unavailable", flush=True)
    trace = None
    if calls and build["status"] == "built":
        print("Measuring service responses, deliveries and final state", flush=True)
        trace = cases.deliver(case, calls)
    data = dict(plan_sha256=digest, panel_sha256=pin(case), observer=status, calls=calls,
                build=build, trace=trace)
    summary = report.summarize(manifest, case, data)
    b.save(root / "observations.json", b.encode(data))
    print(report.text(summary), end="", flush=True)
    print("Observations SHA-256", pin(data), flush=True)
    return summary["exit"]


def files(root, digest, observations, receipt):
    """Regenerate reports without executing candidate code, builds or application workers."""
    manifest, case, _ = restore(root, digest)
    data = verified(root / "observations.json", observations)
    require(data["plan_sha256"] == digest and data["panel_sha256"] == pin(case)
            and b.read(root / "panel.json", LIMIT) == b.encode(case), "different panel or plan")
    result = report.summarize(manifest, case, data)
    args = session(root, digest)
    args.receipt = receipt
    require(console.verify(args) == (result["exit"], 0), "incomplete evaluation console")
    return result, {"summary.json": b.encode(result), "report.txt": report.text(result).encode(),
                    "index.html": report.page(result).encode()}


def evaluate(args):
    spec = cases.descriptor(args.case, args.cases, args.review_sha256)
    cases.materialize(spec)  # Check the frozen contract and baseline before opening the submission.
    source = b.read(args.patch)
    source.decode()  # Retain exactly the operator's bytes, including newlines.
    manifest = plan(spec, source)
    digest = pin(manifest)
    root = args.out.absolute()
    require(all(os.environ.get(key) for key in ("EVAL_ADVISORY_CLI", "EVAL_013_SDK")),
            "set EVAL_ADVISORY_CLI and EVAL_013_SDK to the pinned tools")
    recording.preflight(root)
    root.mkdir(mode=0o700)
    b.save(root / ".gitignore", b"*\n")
    b.save(root / "plan.json", b.encode(manifest))
    b.save(root / "submission.rs", source)
    env = {key: os.environ[key] for key in ("PATH", "HOME", "TMPDIR", "EVAL_013_SDK", "EVAL_ADVISORY_CLI")
           if key in os.environ}
    env.update(EDEN_EVAL_HISTORY=str(root), LANG="C.UTF-8")
    command = [sys.executable, "-IB", str(ROOT / "evaluate.py"), "--collect", digest]
    run = session(root, digest)
    status = console.record_command(run, command, env)
    require(status in (0, 1, 3) and (root / "observations.json").is_file(),
            "evaluation incomplete, keep the partial history and check the console above")
    receipt = console.fingerprint(console.location(run) / "receipt.json")
    observations = console.fingerprint(root / "observations.json")
    result, outputs = files(root, digest, observations, receipt)
    require(result["exit"] == status, "inconsistent result")
    for name, data in outputs.items():
        b.save(root / name, data)
    seal = dict(plan=digest, receipt=receipt, observations=observations,
                reports={k: b.digest(v) for k, v in outputs.items()})
    b.save(root / "seal.json", b.encode(seal))
    print("Reports saved in", root)
    print("Seal SHA-256", pin(seal))
    return status


def verify(root, digest):
    seal = verified(root / "seal.json", digest)
    b.exact(seal, "plan observations receipt reports")
    result, outputs = files(root, seal["plan"], seal["observations"], seal["receipt"])
    require(seal["reports"] == {k: b.digest(v) for k, v in outputs.items()}
            and all(b.read(root / name) == data for name, data in outputs.items()), "changed report")
    print(report.text(result), end="")
    print("Verified all reports and consoles/evaluate/console.cast")
    return 0


def freeze(directory):
    require(directory.resolve() != cases.DIRECTORY.resolve(), "use --cases with a private directory")
    digest = cases.private.freeze(directory)
    case = cases.materialize(cases.descriptor(cases.private.ID, directory, digest))
    print(case["case"], "· controls-only · HTTP/1 Block ·", len(case["rows"]), "frozen application outcomes")
    print("Panel SHA-256", pin(case))
    print("Review SHA-256", digest)
    return 0


def listing(directory, review=None):
    entries = [p for p in sorted(directory.iterdir()) if p.is_dir()]
    require(entries, "no case directories found")
    require(review is None or directory / cases.private.ID in entries, "no private notebook in the collection")
    print("Case                 Mode           Requests  Product and sample version")
    for folder in entries:
        private = folder.name == cases.private.ID
        if private and review is None:
            require(not folder.is_symlink(), "invalid private notebook directory")
            print(f'{folder.name:<20} {"unverified":<15} {"-":>6}    Supply the retained --review-sha256')
            continue
        case = cases.materialize(cases.descriptor(folder.name, directory, review if private else None))
        print(f'{case["case"]:<20} {case["mode"]:<15} {len(case["rows"]):>6}    '
              f'{case["product"]} {case["version"]}')
    print("Preservation measures valid traffic only. Simulations score fictional rules.")
    return 0


def command():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--list", action="store_true", help="list supported cases and coverage")
    mode.add_argument("--freeze", choices=[cases.private.ID], help="prepare a fresh private application panel")
    mode.add_argument("--case", help="evaluate a case from the directory")
    mode.add_argument("--verify", type=Path, help="check a saved history without executing the source")
    mode.add_argument("--collect", help=argparse.SUPPRESS)
    parser.add_argument("--cases", type=Path, default=cases.DIRECTORY, help="trusted case directory")
    parser.add_argument("--review-sha256", help="independently retained private case digest")
    parser.add_argument("--patch", type=Path, help="submitted Rust source, e.g. src/lib.rs")
    parser.add_argument("--out", type=Path, help="new private directory for this submission")
    parser.add_argument("--seal", help="independently retained SHA-256 from evaluation")
    args = parser.parse_args()
    if args.case is not None:
        if not (args.patch and args.out) or args.seal is not None:
            parser.error("use --case ID --patch FILE --out NEW_DIRECTORY")
        if args.case.startswith("SYN-"):
            import synthetic_grade
            require(args.case in synthetic_grade.cases.APPLICATIONS and args.cases == cases.DIRECTORY
                    and args.review_sha256 is None, "use a built-in synthetic case without a private catalogue")
            args.seed = None
            return synthetic_grade.evaluate(args)
        return evaluate(args)
    if (args.patch or args.out or (args.review_sha256 is not None and not args.list)
            or (args.verify is None) != (args.seal is None)):
        parser.error("use --freeze notebook --cases DIRECTORY, --list or --verify DIRECTORY --seal SHA256")
    if args.freeze:
        return freeze(args.cases)
    if args.list:
        status = listing(args.cases, args.review_sha256)
        if args.cases == cases.DIRECTORY:
            import synthetic_cases
            for name, (number, service) in sorted(synthetic_cases.APPLICATIONS.items()):
                print(f"{name:<20} {synthetic_cases.mode(number):<15} {100:>6}    {service.PRODUCT} 1.0")
        return status
    if args.verify:
        if "checkpoint" in verified(args.verify / "seal.json", args.seal):
            import synthetic_grade
            return synthetic_grade.verify(args.verify, args.seal)
        return verify(args.verify, args.seal)
    return collect(args.collect)


def main():
    previous = os.umask(0o077)
    try:
        return command()
    finally:
        os.umask(previous)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, ValueError, KeyError, TypeError, RecursionError, subprocess.SubprocessError) as error:
        print(f"Evaluation stopped ({type(error).__name__}) {error}", file=sys.stderr)
        sys.exit(2)
