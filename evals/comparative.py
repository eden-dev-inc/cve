#!/usr/bin/env python3
"""Private, fixed-sample comparisons. Reproduction never invokes either adapter."""
import argparse
import json
import math
import os
import random
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import bench as b
import advisory
import author_tools
import sdk_evaluator as sdk_eval
import recording
import request_sets as sets
from bench import require
from request_sets import pin

TOKENS = ("input_tokens", "output_tokens", "cached_input_tokens", "reasoning_tokens")
USAGE = "status model_calls tool_calls billed_usd " + " ".join(TOKENS)
STEPS = 3


def save(root, name, obj):
    recording.keep(root, ".", {name: b.encode(obj)})


def new_root(root):
    require(not root.exists(), "use a new private directory")
    recording.private_dir(root)


def schedule(cases, models, starts, seed):
    rng = random.Random(seed)
    order = [(case, n) for case in sorted(cases) for n in range(1, starts + 1)]
    rng.shuffle(order)
    for case, n in order:
        for model in rng.sample(models, len(models)):
            yield case, model, n


def code_pins():
    return {name: b.digest(b.read(b.ROOT / name)) for name in
            ("VERSION", "bench.py", "recording.py", "request_sets.py", "comparative.py",
             "advisory.py", "author_tools.py", "sdk_evaluator.py", sdk_eval.DRIVER, advisory.SKILL, "http-013/patch.toml",
             "comparison_report.py", "comparison_charts.html", "check_catalogue.py",
             "suite.json", "PROMPT.md", "rounds/sphinx-002-independent.md",
             "rounds/sphinx-002-api.md", "rounds/sphinx-002-starter.rs")}


def freeze(args):
    models = b.load(args.models)
    require(type(models) is list and 1 <= len(models) <= 100 and
            len({b.label(m) for m in models}) == len(models), "invalid roster")
    profile = getattr(args, "profile", None) or (
        sets.ADVISORY if args.cohort == "full" else sets.LEGACY)
    cases, pins = sets.freeze(args.bank, args.cohort, args.checkout, profile, args.seed)
    if profile == sets.INDEPENDENT:
        for spec in cases.values():
            independent_task(spec)
    starts = 1 if args.cohort == "pilot" else 5
    require(0 < args.seconds <= 3600, "invalid time budget")
    plan = dict(schema=2, profile=profile, cohort=args.cohort, cases=cases, panels=pins, models=models,
                seed=args.seed, seconds=args.seconds, starts=starts, steps=STEPS,
                code=code_pins(), adapter=b.digest(b.read(args.adapter)),
                evaluator=b.digest(b.read(args.evaluator)), sdk=b.PROFILE["sdk_sha256"])
    if profile == sets.ADVISORY:
        plan.update(sdk=b.HTTP_013["sdk_sha256"], cli=author_tools.CLI_SHA256)
        if plan["evaluator"] == plan["code"]["sdk_evaluator.py"]:
            plan["grader"] = "sdk-http1-v1"
        else:
            require(args.cohort == "rehearsal", "register sdk_evaluator.py for advisory studies")
        advisory.approval(args, plan)
    else:
        require(not getattr(args, "approval", None) and not getattr(args, "approval_sha256", None),
                "case approval requires advisory-100")
    require(len(b.encode(plan)) <= sets.MAX_BYTES, "oversized study plan")
    root = args.history
    new_root(root)
    for case, spec in cases.items():
        pack = sets.samples(args.bank, case, spec, profile, args.seed)
        require(pin(pack) == pins[case], "corpus changed during freeze")
        if plan.get("grader"):
            sdk_eval.validate_panel(pack["hidden"])
        save(root, f"panels/{case}.json", pack)
    save(root, "plan.json", plan)
    return pin(plan)


def restore(root, expected):
    plan = sets.load(root / "plan.json")
    require(pin(plan) == b.sha(expected), "plan digest mismatch")
    require(plan["code"] == code_pins(), "use the matching kit revision")
    sets.check_suite(plan["cohort"], plan["cases"], plan["profile"])
    if plan["profile"] == sets.ADVISORY:
        advisory.check_approval(plan)
    return plan


def panel(root, plan, case):
    data = sets.load(root / "panels" / (case + ".json"))
    require(pin(data) == plan["panels"][case], "changed request set")
    return data


def task(case, spec, sdk):
    # Use the verified SDK and the same portable starter as generic generation.
    members = b.sdk_files(sdk)
    source = (b.ROOT / "rounds/sphinx-002-starter.rs").read_text()
    if spec["intervention"] == "edit":
        source = source.replace("Edits, Failure", "EDIT, Edits, Failure").replace(
            "CONTINUE | NEED_MORE", "CONTINUE | EDIT | NEED_MORE").replace(
            "observation, refusal", "scoped edits, observation, refusal")
    return dict(case=case, **spec, instructions=(b.ROOT / "PROMPT.md").read_text(),
                api=(b.ROOT / "rounds/sphinx-002-api.md").read_text(), starter=source,
                sdk={k: v.decode() for k, v in members.items() if k.endswith(".rs")})


def independent_task(spec):
    """Allow only the neutral contract and behavior. No ID, reference, SDK examples or starter."""
    product = re.escape(spec["product"])
    brief = re.sub(rf"(?<!\w){product}(?!\w)", "the service", spec["brief"], flags=re.I)
    require(not re.search(r"\b(?:CVE|GHSA)-", brief, re.I), "remove advisory IDs from the brief")
    return dict(instructions=(b.ROOT / "rounds/sphinx-002-independent.md").read_text(), brief=brief)


def independent_turn(model, task, prior=None, review=None):
    # The model label is routing metadata. Only input is sent as a single new provider turn.
    content = task.copy()
    if prior is not None:
        content.update(previous=prior, feedback=review)
    return dict(model=model, input=content)


def invoke(program, expected, payload, seconds, fresh=False):
    # Operator-installed adapters are trusted code. Only their JSON stdin is participant data.
    require(b.digest(b.read(program)) == expected, "changed adapter")
    with tempfile.TemporaryDirectory() as work:
        env = None
        if fresh:
            env = dict(HOME=work, TMPDIR=work, PATH=os.defpath, XDG_CONFIG_HOME=work,
                       XDG_CACHE_HOME=work, XDG_DATA_HOME=work, XDG_STATE_HOME=work)
        result = subprocess.run([sys.executable, "-IB", str(program.resolve())], cwd=work,
                                env=env, input=b.encode(payload), stdout=subprocess.PIPE,
                                stderr=subprocess.DEVNULL, timeout=seconds, check=True)
    require(len(result.stdout) <= sets.MAX_BYTES, "oversized adapter response")
    return json.loads(result.stdout, object_pairs_hook=b.unique)


def validate_response(response, content=None):
    independent = content is not None
    b.exact(response, "source scope usage input_sha256" if independent else "source scope usage")
    u = response["usage"]
    b.exact(u, USAGE + " active_ms" if independent else USAGE)
    if independent:
        require(response["input_sha256"] == pin(content), "wrong model input receipt")
        if u["active_ms"] is not None:
            b.scalar(u["active_ms"], True)
        require(u["model_calls"] == 1 and u["tool_calls"] == 0, "expected one fresh call")
    require(u["status"] in b.OUTCOMES, "invalid attempt status")
    require(isinstance(response["source"], str) and isinstance(response["scope"], str) and
            (u["status"] != "submitted" or response["source"].strip()), "empty submission")
    for k in (*TOKENS, "model_calls", "tool_calls", "billed_usd"):
        if u[k] is not None:
            b.scalar(u[k], k != "billed_usd")
    for subset, total in zip(TOKENS[2:], TOKENS[:2]):
        if u[subset] is not None:
            require(u[total] is not None and u[subset] <= u[total], "token subset exceeds total")
    require(u["model_calls"] in (0, 1, None) and u["tool_calls"] in (0, None),
            "expected one text-only attempt")
    require(len(b.encode(response)) <= b.LIMIT // 2, "oversized submission")


def check_observation(result, rows):
    b.exact(result, "eligible diagnostics observed")
    require(type(result["eligible"]) in (bool, type(None)) and
            type(result["diagnostics"]) is str and len(result["diagnostics"]) <= 4096,
            "invalid build record")
    actual = result["observed"]
    if actual is None:
        require(result["eligible"] is False or
                (result["eligible"] is None and result["diagnostics"] == sdk_eval.COMPILE_ERROR),
                "missing observations")
    else:
        require(type(actual) is list and len(actual) == len(rows), "incomplete observations")
        for answer in actual:
            sets.action(answer)


def evaluate(args, plan, case, response, rows):
    if response["usage"]["status"] != "submitted":
        return None
    if plan.get("grader") == "sdk-http1-v1":
        result = sdk_eval.grade(response["source"], rows, args.sdk)
    else:
        result = invoke(args.evaluator, plan["evaluator"],
                        dict(case=case, source=response["source"],
                             requests=[r["request"] for r in rows]), plan["seconds"])
    check_observation(result, rows)
    return result


def feedback(rows, result):
    if result is None:
        return None
    require(all(r["split"] == "practice" for r in rows), "feedback requires practice only")
    failures = []
    if result["observed"] is not None:
        groups = {k: [] for k in sets.STRATA}
        for r, answer in zip(rows, result["observed"], strict=True):
            if r["expected"] != answer:
                groups[r["role"]].append(dict(request=r["request"], expected=r["expected"],
                                               observed=answer))
        while len(failures) < 5 and any(groups.values()):
            for group in groups.values():
                if group and len(failures) < 5:
                    failures.append(group.pop(0))
    return dict(diagnostics=result["diagnostics"], examples=failures)


def title(digest, case, model, start, step):
    return f"Study {digest[:16]}  {case}  system {pin(model)[:12]}  start {start}  revision {step}"


def address(case, model, start, step):
    return f"attempts/{case}/{model}/{start}/{step}"


def generate(args, plan, key, prompt, parent, tools=None):
    root = args.history
    folder = root / address(*key)
    recording.private_dir(folder)
    with recording.capture(folder / "terminal.cast", title(args.pin, *key)) as (activity, finish):
        started = time.monotonic()
        calls = []
        try:
            if plan["profile"] == sets.ADVISORY:
                def send(turn, remaining):
                    return invoke(args.adapter, plan["adapter"], turn, remaining, fresh=True)
                response = advisory.author(prompt, send, tools, validate_response, activity,
                                           plan["seconds"], calls)
            else:
                response = invoke(args.adapter, plan["adapter"], prompt, plan["seconds"],
                                  fresh="input" in prompt)
                validate_response(response, prompt.get("input"))
        except (subprocess.SubprocessError, ValueError, OSError, TypeError):
            # A broken transport is never a model loss. Preserve the slot and unknown usage.
            response = dict(source="", scope="", usage=dict.fromkeys(USAGE.split()))
            response["usage"]["status"] = "infra"
        usage = dict(response["usage"], wall_ms=math.ceil((time.monotonic() - started) * 1000))
        entry = dict(key=list(key), parent=parent, prompt_sha256=pin(prompt),
                     response=response, wall_ms=usage["wall_ms"])
        if plan["profile"] == sets.ADVISORY:
            entry["calls"] = calls
        entry["cast_sha256"] = finish(usage, recording.receipt(entry))
        save(folder, "attempt.json", entry)
    return entry


def load_entry(root, digest, key, parent, expected=None, unaided=False):
    folder = root / address(*key)
    entry = sets.load(folder / "attempt.json")
    require(entry["key"] == list(key) and entry["parent"] == parent, "changed revision chain")
    if expected is not None:
        require(entry["prompt_sha256"] == pin(expected), "unexpected model context")
    events = []
    if unaided:
        response, events = advisory.replay(expected, entry["calls"], validate_response)
        require(response == entry["response"], "changed author history")
    else:
        validate_response(entry["response"], expected["input"] if expected is not None else None)
    usage = dict(entry["response"]["usage"], wall_ms=entry["wall_ms"])
    recording.verify(folder / "terminal.cast", entry["cast_sha256"], title(digest, *key),
                     usage, recording.receipt(entry), events)
    return entry


def collect(args, plan):
    root = args.history
    unaided = plan["profile"] == sets.ADVISORY
    require(b.digest(b.read(args.adapter)) == plan["adapter"], "wrong adapter")
    tools = None
    if unaided:
        tools = author_tools.prepare(args.eden, args.sdk)
    else:
        require(args.evaluator and b.digest(b.read(args.evaluator)) == plan["evaluator"], "wrong adapter")
        b.sdk_files(args.sdk)
    recording.preflight(root / "attempts")
    require(not (root / "attempts").exists(), "use a fresh history for a repeat")
    # Check the entire inventory before starting any provider call.
    for case in plan["cases"]:
        panel(root, plan, case)
    receipts = []
    independent = plan["profile"] == sets.INDEPENDENT
    for case, model, start in schedule(plan["cases"], plan["models"], plan["starts"], plan["seed"]):
        spec = plan["cases"][case]
        if unaided:
            initial = advisory.task(case, spec)
        else:
            rows = panel(root, plan, case)["practice"]
            initial = independent_task(spec) if independent else task(case, spec, args.sdk)
        previous = parent = review = None
        for step in range(1, STEPS + 1):
            key = case, model, start, step
            if unaided:
                prompt = advisory.prompt(model, initial, previous)
            elif independent:
                prompt = independent_turn(model, initial, previous, review)
            else:
                prompt = dict(model=model, task=initial, previous=previous, feedback=review)
            entry = generate(args, plan, key, prompt, parent, tools)
            response = entry["response"]
            require(response["usage"]["status"] != "infra", "interrupted collection, retain history")
            if unaided:
                previous = advisory.previous(entry["calls"])
                parent = pin(entry)
            else:
                result = evaluate(args, plan, case, response, rows)
                record = dict(attempt=pin(entry), practice=result)
                save(root / address(*key), "practice.json", record)
                parent = pin(record)
                review = feedback(rows, result)
                previous = {k: response[k] for k in ("source", "scope")}
            receipts.append(parent)
    save(root, "collected.json", dict(plan=args.pin, receipts=pin(receipts)))


def records(args, plan):
    root = args.history
    unaided = plan["profile"] == sets.ADVISORY
    collected = b.load(root / "collected.json")
    receipts = []
    for case, model, start in schedule(plan["cases"], plan["models"], plan["starts"], plan["seed"]):
        parent = previous = review = None
        independent = plan["profile"] == sets.INDEPENDENT
        if unaided:
            initial = advisory.task(case, plan["cases"][case])
        elif independent:
            initial = independent_task(plan["cases"][case])
        pack = panel(root, plan, case)
        for step in range(1, STEPS + 1):
            key = case, model, start, step
            path = root / address(*key)
            if unaided:
                expected = advisory.prompt(model, initial, previous)
                entry = load_entry(root, args.pin, key, parent, expected, unaided=True)
                previous = advisory.previous(entry["calls"])
                parent = pin(entry)
                receipts.append(parent)
                yield key, entry, path, pack["hidden"]
                continue
            expected = independent_turn(model, initial, previous, review) if independent else None
            entry = load_entry(root, args.pin, key, parent, expected)
            record = sets.load(path / "practice.json")
            require(pin(entry) == record["attempt"], "practice record mismatch")
            if entry["response"]["usage"]["status"] == "submitted":
                check_observation(record["practice"], pack["practice"])
            else:
                require(record["practice"] is None, "unexpected practice record")
            if independent:
                previous = {k: entry["response"][k] for k in ("source", "scope")}
                review = feedback(pack["practice"], record["practice"])
            parent = pin(record)
            receipts.append(parent)
            yield key, entry, path, pack["hidden"]
    require(collected == dict(plan=args.pin, receipts=pin(receipts)), "collection digest mismatch")


def score(args, plan):
    require(not (args.history / "scored.json").exists(), "already scored")
    require(b.digest(b.read(args.evaluator)) == plan["evaluator"], "wrong evaluator")
    for _ in records(args, plan):
        pass
    receipts = []
    for key, entry, path, rows in records(args, plan):
        # Scoring consumes no inference. Keep completed work if a later evaluator fails.
        target = path / "hidden.json"
        if target.exists():
            record = sets.load(target)
            require(record["attempt"] == pin(entry) and record["panel"] == plan["panels"][key[0]],
                    "mismatched previous measurement")
            if entry["response"]["usage"]["status"] == "submitted":
                check_observation(record["hidden"], rows)
            else:
                require(record["hidden"] is None, "unexpected previous measurement")
        else:
            result = evaluate(args, plan, key[0], entry["response"], rows)
            record = dict(attempt=pin(entry), panel=plan["panels"][key[0]], hidden=result)
            save(path, "hidden.json", record)
        receipts.append(pin(record))
    seal = dict(plan=args.pin, collected=pin(b.load(args.history / "collected.json")),
                receipts=pin(receipts))
    save(args.history, "scored.json", seal)
    return pin(seal)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    subs = parser.add_subparsers(dest="command", required=True)
    for name in ("freeze", "collect", "score", "report"):
        p = subs.add_parser(name)
        p.add_argument("--history", type=Path, required=True)
        if name == "freeze":
            p.add_argument("--bank", type=Path, required=True)
            p.add_argument("--models", type=Path, required=True)
            p.add_argument("--checkout", type=Path, default=b.ROOT.parent)
            p.add_argument("--cohort", choices=["rehearsal", "pilot", "full"], required=True)
            p.add_argument("--profile", choices=[sets.ADVISORY, sets.INDEPENDENT, sets.LEGACY],
                           help="defaults to advisory-100 for full, legacy-512 otherwise")
            p.add_argument("--approval", type=Path)
            p.add_argument("--approval-sha256")
            p.add_argument("--seed", type=int, default=4839)
            p.add_argument("--seconds", type=int, default=900)
        else:
            p.add_argument("--pin", required=True)
        if name in ("freeze", "collect"):
            p.add_argument("--adapter", type=Path, required=True)
        if name in ("freeze", "collect", "score"):
            p.add_argument("--evaluator", type=Path, required=name != "collect")
        if name == "collect":
            p.add_argument("--sdk", type=Path, required=True)
            p.add_argument("--eden", type=Path, help="pinned local CLI for advisory-100")
        if name == "score":
            p.add_argument("--sdk", type=Path, help="pinned SDK for the registered HTTP/1 grader")
        if name == "report":
            p.add_argument("--reviews", type=Path)
            p.add_argument("--reviews-sha256")
            p.add_argument("--seal", required=True)
            p.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    os.umask(0o077)
    if args.command == "freeze":
        print(freeze(args))
        return
    plan = restore(args.history, args.pin)
    if args.command == "collect":
        collect(args, plan)
    elif args.command == "score":
        print(score(args, plan))
    else:
        import comparison_report
        comparison_report.report(args, plan, records(args, plan))


if __name__ == "__main__":
    main()
