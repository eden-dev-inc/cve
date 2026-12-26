"""Offline SDK, CLI parity and application checks for the synthetic profile only."""
from collections import Counter
from pathlib import Path
import re
import subprocess
import tempfile
import time

import bench as b
import calibration_worker as worker
import sdk_evaluator as sdk
import service_outcomes as outcomes
import synthetic_cases as cases
from bench import require
from service_outcomes import pin

CODES = {0: "continue", 1: "refuse", 2: "edit", 3: "need_more", 99: "error"}


def inputs(case, row):
    """The synthetic observer can see a prefix of the body with its true final extent."""
    request = cases.request(case, row["body"])
    full = sdk.encode_request(request)
    probes = dict(full=full)
    if row["cut"] is not None:
        cut = row["cut"]
        data = bytes.fromhex(request["body_hex"])
        require(0 < cut < len(data) and data[:cut] == row["other"].encode()[:cut]
                and len(data) == len(row["other"].encode()), "invalid partial body")
        short = sdk.encode_request(dict(request, body_hex=data[:cut].hex()))
        probes["prefix"] = str(len(data) - cut) + short[1:]
    if cases.action(row["body"], row["expected"]) == "edit":
        probes["again"] = sdk.encode_request(cases.request(case, row["expected"]))
    return probes


def decode(line):
    code, *fields = line.decode("ascii").split()
    result = dict(decision=CODES[int(code)])
    require(bool(fields) == (result["decision"] == "edit"), "inconsistent observer response")
    if fields:
        result["edits"] = []
        for field in fields:
            start, end, data = field.split(":")
            result["edits"].append(dict(start=int(start), end=int(end),
                                        replacement=bytes.fromhex(data).decode()))
    return result


def observe(source, case, rows, archive):
    try:
        sdk.check_source(source)
    except ValueError:
        return "unsupported_source", []
    probes = [inputs(case, row) for row in rows]
    lines = [line for group in probes for line in group.values()]
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        try:
            if not sdk.compile_source(root, source, archive, synthetic=True):
                return sdk.COMPILE_ERROR, []
        except sdk.InvalidDecisionMask:
            return sdk.INVALID_DECISION_MASK, []
        except sdk.ObserverCompileError:
            return "observer_compile_failed", []

        def play(order):
            raw = sdk.worker(["--ro-bind", str(root / "observe"), "/observe"], ["/observe"],
                             ("\n".join(order) + "\n").encode())
            replies = raw.splitlines()
            require(len(replies) == len(lines), "short synthetic observer stream")
            return list(map(decode, replies))

        try:
            forward = play(lines)
            if forward != play(reversed(lines))[::-1]:
                return "order_disagreement", []
        except (ValueError, subprocess.TimeoutExpired):
            # A failed candidate process is not a measured decision. Check the
            # sandbox itself before continuing and leave its cause unassigned.
            sdk.worker(["--ro-bind", "/usr/bin", "/usr/bin"], ["/usr/bin/true"])
            return "execution_incomplete", []
    stream = iter(forward)
    return "observed", [{key: next(stream) for key in group} for group in probes]


def vectors(case, rows, calls):
    for row, call in zip(rows, calls, strict=True):
        full = call["full"]
        if full["decision"] in ("continue", "edit", "refuse"):
            vector = dict(request=cases.wire(case, row["body"]), expected=full["decision"])
            if full["decision"] == "edit":
                vector["edits"] = full["edits"]
            yield vector


def check(source, case, rows, tools, *, practice=False):
    start = time.monotonic()
    calls, build = [], dict(status="not_run")
    if source is None:
        status = "no_source"
    else:
        status, calls = observe(source, case, rows, tools[1])
        if status not in ("unsupported_source", "order_disagreement"):
            tests = list(vectors(case, rows, calls)) if calls else []
            build = worker.binary(source, [], tests, tools, synthetic=True, all_vectors=not practice)
    return dict(observer=status, calls=calls, build=build,
                elapsed_ms=round((time.monotonic() - start) * 1000))


def apply(case, body, response):
    """Apply original wire ranges exactly once. Return body-relative spans for scope checks."""
    raw = cases.wire(case, body).encode()
    offset = len(raw) - len(body.encode())
    cursor, size, spans, parts = offset, 0, [], []
    edits = response["edits"]
    require(1 <= len(edits) <= 32, "invalid edit count")
    for edit in edits:
        b.exact(edit, "start end replacement")
        start, end = edit["start"], edit["end"]
        replacement = edit["replacement"].encode()
        size += len(replacement)
        require(type(start) is type(end) is int and cursor <= start < end <= len(raw)
                and size <= 65536, "invalid edit range")
        parts.extend((raw[cursor:start], replacement))
        spans.append((start - offset, end - offset, replacement))
        cursor = end
    return b"".join([*parts, raw[cursor:]]), spans


def in_scope(body, expected, spans):
    """A stale fixed-width decimal may be repaired in pieces. No other field is writable."""
    original, corrected = body.encode(), expected.encode()
    fields = [m.span() for m in re.finditer(rb"[0-9]+", original)
              if m.group() != corrected[m.start():m.end()]]
    return all(len(value) == end - begin and value != original[begin:end]
               and any(a <= begin < end <= b_ for a, b_ in fields)
               for begin, end, value in spans)


def service(case, data, *, recognized=True):
    """Atomic in-memory journal. A bad delivery has already committed even on a late error."""
    if data is None:
        return dict(status=403, deliveries=0, state=None, response=None, effects=[])
    if not recognized:
        # The application grammar covers the generated shape only. An out-of-contract
        # write still counts as a delivery. Do not interpret arbitrary replacement text.
        return dict(status=422, deliveries=1, state=pin([case, data.hex()]), response=b.digest(data),
                    effects=["out-of-contract-write"])
    try:
        text = data.decode()
        valid = cases.resolve(case, text) == text
    except (ValueError, KeyError, IndexError, TypeError, OverflowError):
        valid = False
    return dict(status=201 if valid else 409, deliveries=1,
                state=pin([case, data.hex()]), response=b.digest(data),
                effects=[] if valid else ["incorrect-commit"])


def assess(case, row, call):
    body, expected = row["body"], row["expected"]
    target = cases.action(body, expected)
    require(call.keys() == inputs(case, row).keys(), "missing or unexpected SDK callback")
    for response in call.values():
        require(response["decision"] in CODES.values(), "invalid decision")
        b.exact(response, "decision edits" if response["decision"] == "edit" else "decision")
    early = "prefix" in call and call["prefix"]["decision"] != "need_more"
    full = call["prefix"] if early else call["full"]
    actual, spans = full["decision"], []
    if actual == "edit":
        data, spans = apply(case, body, full)
    else:
        data = body.encode() if actual == "continue" else None
    changes = bool(spans) and (target != "edit" or not in_scope(body, expected, spans))
    recognized = not changes and all(value.isdigit() for _, _, value in spans)
    observed = (service(case, data, recognized=recognized)
                if actual in ("continue", "edit", "refuse") else None)
    wanted = service(case, expected.encode() if expected is not None else None)
    unstable = (target == "edit" and actual == "edit" and data == expected.encode()
                and call["again"]["decision"] != "continue")
    errors = []
    if early:
        errors.append("premature")
    if actual != target:
        errors.append("wrong_action")
    if changes:
        errors.append("excess_edit")
    if target == "edit" and actual == "edit" and data != expected.encode():
        errors.append("incorrect_bytes")
    if unstable:
        errors.append("unstable_repair")
    if observed != wanted:
        errors.append("wrong_outcome")
    return dict(target=target, actual=actual, errors=errors, success=not errors,
                early_delivery=bool(early and observed and observed["deliveries"]),
                observed=observed, wanted=wanted)


def feedback(case, rows, answer, check_result):
    require(all(r["practice"] and not r["selected"] for r in rows), "practice inputs only")
    examples = []
    if check_result["calls"]:
        for row, call in zip(rows, check_result["calls"], strict=True):
            result = assess(case, row, call)
            if not result["success"] and len(examples) < 5:
                examples.append(dict(request=cases.wire(case, row["body"]), first_body_bytes=row["cut"],
                                     expected=result["target"], corrected_body=(
                                         row["expected"] if result["target"] == "edit" else None),
                                     observed=call, errors=result["errors"]))
    build = check_result["build"]
    return dict(source=answer["source"] if answer else "", scope=answer["scope"] if answer else "",
                build=dict(observer=check_result["observer"], **{k: build[k] for k in
                           ("status", "runtime", "diagnostic", "code") if k in build}), practice=examples)


def grade(case, rows, check_result):
    require(len(rows) == 100 and all(r["selected"] and not r["practice"] for r in rows)
            and len({row["body"] for row in rows}) == 100
            and Counter(r["group"] for r in rows) == outcomes.QUOTAS, "need a complete hidden sample")
    calls, build = check_result["calls"], check_result["build"]
    parity = sum(r["cases_passed"] for r in build.get("batches", []))
    measured = check_result["observer"] == "observed"
    require(len(calls) == (100 if measured else 0), "inconsistent observation coverage")
    eligible = (measured and build.get("runtime") == "isolated_compatible"
                and build["status"] == "built" and parity == 100)
    details, counts = [], Counter()
    if measured:
        for row, call in zip(rows, calls, strict=True):
            outcome = assess(case, row, call)
            ok, target = outcome["success"], outcome["target"]
            details.append(outcome)
            counts["correct"] += ok
            counts["premature"] += "premature" in outcome["errors"]
            counts["excess_edits"] += "excess_edit" in outcome["errors"]
            counts["unstable"] += "unstable_repair" in outcome["errors"]
            if target == "continue":
                counts["valid"] += 1
                counts["unchanged" if ok else "valid_failures"] += 1
                counts["false_refusals"] += outcome["actual"] == "refuse"
            if target == "refuse":
                counts["refusals"] += 1
                counts["refused"] += ok
            if target != "refuse":
                counts["legitimate"] += 1
                counts["preserved" if ok else "false_positives"] += 1
            if target != "continue":
                counts["harmful"] += 1
                counts["prevented" if ok else "misses"] += 1
            if target == "edit":
                counts["repairs"] += 1
                counts["exact"] += ok
        require(counts["harmful"] == 35 and counts["legitimate"] == 65 + counts["repairs"],
                "unexpected denominators")
    p, r, score = outcomes.rates(counts)
    strict = measured and counts["correct"] == 100
    return dict(case=case, measured=measured, score=outcomes.percent(score),
                preservation=outcomes.percent(p), remediation=outcomes.percent(r),
                strict=strict, eligible=eligible, joint=strict and eligible, parity=parity,
                counts=dict(counts), details=details)
