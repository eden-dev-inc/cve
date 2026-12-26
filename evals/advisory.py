"""Advisory-only input, independent review and replayable local author turns."""
import json
import subprocess
import time

import bench as b
import transport
from bench import require
from request_sets import pin

SKILL = "rounds/advisory-tools.md"
MAX_CHECKS = 2


def task(case, spec):
    # Deliberate allowlist. No catalogue source, policy, grading fields or examples.
    return dict(cve=case, software=spec["product"], versions=spec["versions"],
                context=spec["context"], skill=b.read(b.ROOT / SKILL).decode())


def approval(args, plan):
    path = getattr(args, "approval", None)
    digest = getattr(args, "approval_sha256", None)
    require(path and digest, "supply independent case review and digest")
    raw = b.read(path)
    require(b.digest(raw) == b.sha(digest), "wrong case review digest")
    plan["approval"] = json.loads(raw, object_pairs_hook=b.unique)
    plan["approval_sha256"] = digest
    check_approval(plan)


def check_approval(plan):
    reviews = plan["approval"]
    require(type(reviews) is dict and reviews.keys() == plan["cases"].keys(),
            "review every advisory and its hidden outcomes")
    for case, spec in plan["cases"].items():
        review = reviews[case]
        fields = "author reviewer approved input_sha256 panel_sha256"
        if plan["cohort"] != "rehearsal":
            fields += " kind basis_sha256 cohorts_sha256 evidence_sha256"
        b.exact(review, fields)
        if "basis_sha256" in review:
            require(review["kind"] == ("control" if plan["controls_only"] else "advisory"),
                    "wrong review kind for this registration")
            require(review["cohorts_sha256"] == plan["cohorts_sha256"], "review covers other cohorts")
            b.sha(review["basis_sha256"])
            b.sha(review["evidence_sha256"])
        require(b.label(review["author"]).casefold() != b.label(review["reviewer"]).casefold()
                and review["approved"] is True, "independent approval required")
        require(review["input_sha256"] == pin(task(case, spec)) and
                review["panel_sha256"] == plan["panels"][case], "review covers different inputs")


def check_basis(root, plan, case, rows):
    """Keep citations and label rationale private. Freeze only their reviewed digest."""
    raw = b.read(root/"basis"/(case+".json"))
    require(b.digest(raw) == plan["approval"][case]["basis_sha256"], "changed review basis")
    validate_basis(raw, plan["cases"][case], rows, plan["controls_only"])


def validate_basis(raw, spec, rows, controls):
    basis = json.loads(raw, object_pairs_hook=b.unique)
    b.exact(basis, "source versions reasons")
    source = basis["source"]
    require(isinstance(source, str) and source.strip() and
            (controls or source.startswith("https://")),
            "missing advisory reference")
    require(basis["versions"] == spec["versions"], "wrong affected versions")
    keys = {pin([row["request"], row["expected"]]) for row in rows}
    reasons = basis["reasons"]
    require(type(reasons) is dict and reasons.keys() == keys and
            all(isinstance(note, str) and note.strip() for note in reasons.values()),
            "explain every reviewed observation")


def prompt(model, initial, own):
    content = initial if own is None else dict(initial, own_work=own)
    return dict(model=model, input=content)


def check_reply(reply, sent, validate):
    b.exact(reply, "source scope tests action usage input_sha256")
    validate({k: reply[k] for k in ("source", "scope", "usage", "input_sha256")}, sent["input"])
    require(reply["action"] in ("build", "test", "submit"), "unknown author action")
    tests = reply["tests"]
    require(isinstance(tests, list) and len(tests) <= 64 and
            (tests or reply["action"] != "test"), "expected author tests")
    for test in tests:
        b.exact(test, "request expected")
        require(isinstance(test["request"], str) and test["request"] and
                test["expected"] in ("continue", "refuse"), "invalid local test")
    require(len(b.encode(reply)) <= b.LIMIT, "oversized author turn")


def work(reply, result):
    own = {k: reply[k] for k in ("source", "scope", "tests")}
    if result is not None:
        b.exact(result, "action success output")
        require(result["action"] == reply["action"] and type(result["success"]) is bool
                and type(result["output"]) is str and len(result["output"]) <= 4096,
                "invalid tool observation")
        own["local"] = result
    return own


def wants_check(reply, index):
    return (reply["usage"]["status"] == "submitted" and reply["action"] != "submit"
            and index < MAX_CHECKS)


def replay(first, calls, validate, restored=0, pending=False):
    """Reconstruct every adapter input and total from the sealed sequence, without execution."""
    require(type(calls) is list and 1 <= len(calls) <= MAX_CHECKS + 1, "invalid call count")
    sent = first
    events = []
    for i, call in enumerate(calls):
        b.exact(call, "reply result outcome session")
        b.sha(call["session"])
        status = call["reply"]["usage"]["status"]
        require(call["outcome"] in ("submitted", "abstained", "invalid", "refusal") and
                status == ("abstained" if call["outcome"] == "refusal" else call["outcome"]),
                "invalid transport outcome")
        reply, result = call["reply"], call["result"]
        check_reply(reply, sent, validate)
        check = wants_check(reply, i)
        require(check == (result is not None) == (i + 1 < len(calls)), "invalid tool sequence")
        if i < restored:
            events.append(dict(type="restored"))
        else:
            events.extend([dict(type="call"), dict(type="usage")])
        if check:
            if i >= restored or (pending and i == restored-1):
                events.append(dict(type="author_" + reply["action"]))
            sent = dict(model=first["model"], input=dict(first["input"], own_work=work(reply, result)))
    usage = dict(status=reply["usage"]["status"], model_calls=len(calls), tool_calls=len(calls)-1)
    for name in ("input_tokens", "output_tokens", "cached_input_tokens", "reasoning_tokens",
                 "billed_usd", "active_ms"):
        values = [call["reply"]["usage"][name] for call in calls]
        usage[name] = sum(values) if None not in values else None
    response = dict(source=reply["source"], scope=reply["scope"], usage=usage,
                    input_sha256=pin(first["input"]))
    return response, events


def previous(calls):
    own = work(calls[-1]["reply"], None)
    if len(calls) > 1:
        last = calls[-2]
        own["last_check"] = work(last["reply"], last["result"])
    return own


def author(first, invoke, check, validate, activity, seconds, calls):
    deadline = time.monotonic() + seconds
    sent = first
    for i in range(MAX_CHECKS + 1):
        if i < len(calls):
            activity("restored")
        else:
            activity("call")
            calls.append(invoke(sent, deadline - time.monotonic()))
            activity("usage")
        call = calls[i]
        reply = call["reply"]
        check_reply(reply, sent, validate)
        if not wants_check(reply, i):
            break
        if call["result"] is None:
            activity("author_" + reply["action"])
            try:
                result = check(reply, deadline - time.monotonic())
                work(reply, result)
            except (OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError):
                raise transport.Interrupted("local_resource") from None
            call["result"] = result
        sent = dict(model=first["model"], input=dict(first["input"],
                    own_work=work(reply, call["result"])))
    return replay(first, calls, validate)[0]
