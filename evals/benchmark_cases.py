"""Data-only benchmark directories and trusted offline service profiles."""
import collections
import json
import re

import bench as b
import calibration_cases as simulations
import calibration_worker as worker
import notebook_case as private
import sample_services as notes
import sdk_evaluator as sdk
import service_outcomes as outcomes
from bench import require
from service_outcomes import pin

DIRECTORY = b.ROOT / "benchmarks"
NAMES = {"notes-json": "Django REST framework", "notes-form": "aiohttp"}
VALID = dict(good=30, lookalike=30, incomplete=10)


def descriptor(name, directory=DIRECTORY, review=None):
    folder = directory / b.label(name)
    require(folder.is_dir() and not folder.is_symlink(), "unknown benchmark case, use --list")
    if name == private.ID:
        return private.load(folder, review)
    require(review is None, "only the private notebook accepts --review-sha256")
    spec = b.load(folder / "case.json")
    require(spec["service"] != private.APP, "cannot relabel the private notebook as a CVE")
    require(spec["id"] == name, "case ID must match its directory")
    return spec


def request(service, index, variant):
    fields = dict(value=variant["value"], editions=variant["edition"])
    if index % 2:
        fields = dict(reversed(fields.items()))
    if service == "notes-json":
        media = "application/json" + ("; charset=utf-8" if index % 2 else "")
        body = json.dumps(fields, ensure_ascii=False, indent=2 if index % 3 == 1 else None)
    else:
        boundary = f"Notebook-{index}"
        media = "multipart/form-data; boundary=" + boundary
        body = "".join(f'--{boundary}\r\nContent-Disposition: form-data; name="{k}"\r\n\r\n{v}\r\n'
                       for k, v in fields.items()) + f"--{boundary}--\r\n"
    raw = body.encode()
    return raw, {"Host": "example.test", "Accept": "application/json",
                 "Content-Type": media, "Content-Length": str(len(raw))}


def notebook(spec):
    b.exact(spec, "id service version variants")
    service = spec["service"]
    require(service in NAMES and re.fullmatch(r"CVE-[0-9]{4}-[0-9]{4,}", spec["id"]),
            "a CVE needs a supported sample service")
    component, media = notes.APPS[service]
    require(notes.release(component) == spec["version"], "different notebook library release")
    initial = dict(N1=dict(title="Journal", body="Page one", folder="Desk", labels=[], archived=False))
    variants = spec["variants"]
    require(type(variants) is list and len(variants) == 7, "expected seven notebook variants")
    rows = []
    for i, variant in enumerate(variants):
        b.exact(variant, "group value edition")
        group, text = variant["group"], variant["value"]
        require(group in VALID and type(text) is str and 0 < len(text.encode()) <= 256
                and variant["edition"] in ("1", "2"), "invalid notebook control")
        body, headers = request(service, i, variant)
        split = group == "incomplete"
        for j, op in enumerate(sorted(notes.OPERATIONS)):
            cut = (j + 1) * len(body) // (len(notes.OPERATIONS) + 1)
            req = dict(method="POST", path="/notes/" + op, headers=headers, body_utf8=body.decode(),
                       chunks=[cut, len(body) - cut] if split else [len(body)])
            notes.check_request(req, op, media)
            app = dict(id=f"{op}-{i + 1}", application=service, initial=initial, request=req)
            full = dict(method=req["method"], target=req["path"], body_hex=body.hex(), complete=True,
                        headers=[f"{k}: {v}" for k, v in sorted(headers.items())])
            rows.append(dict(group=group, request=full, split=split, app=app, operation=op))
    require(len({v["value"] for v in variants}) == len(variants), "repeated notebook variant")
    require(collections.Counter(r["group"] for r in rows) == VALID, "expected 30/30/10 valid controls")
    return rows


def materialize(spec):
    """Rebuild the exact panel from the trusted kit and descriptor, before inspecting a submission."""
    service = spec["service"]
    if service == private.APP:
        return private.materialize(spec)
    if service in simulations.BRIEFS:
        b.exact(spec, "id service seed")
        require(spec["id"] == service, "cannot relabel a fictional service as a CVE")
        bank = simulations.bank(service, b.scalar(spec["seed"], True))
        prepared = simulations.panel(service, bank)
        rows = [x for x in bank if x["selected"]]
        require(sum(x["split"] and x["expected"] == "refuse" for x in rows) == 5,
                "need both outcomes on split requests")
        details = simulations.BRIEFS[service]
        product, version = details["product"], details["version"]
        mode = "simulation"
    else:
        rows = notebook(spec)
        prepared = None
        product, version = NAMES[service], spec["version"]
        mode = "preservation"
    lines = [sdk.encode_request(x["request"]) for x in rows]
    lines.extend(sdk.encode_request(simulations.prefix(x["request"])) for x in rows if x["split"])
    require(len(set(lines)) == len(lines), "duplicate benchmark observation")
    return dict(case=spec["id"], product=product, version=version, mode=mode, service=service,
                rows=rows, panel=prepared)


def simulate(case, calls):
    actual = []
    for row, item, call in zip(case["rows"], case["panel"]["samples"], calls, strict=True):
        result = simulations.serve(case["service"], simulations.wire(row["request"]),
                                   worker.final(call), row["split"])
        actual.append(dict(sample_sha256=item["baseline"]["sample_sha256"], **result))
    return actual


def deliver(case, calls):
    if case["panel"] and case["service"] != private.APP:
        return dict(baseline=None, actual=simulate(case, calls))
    inputs = [r["app"] for r in case["rows"]]
    baseline = notes.isolated(inputs)
    allowed = [x for x, call in zip(inputs, calls, strict=True) if worker.final(call) == "continue"]
    return dict(baseline=baseline, actual=notes.isolated(allowed) if allowed else [])


def notebook_result(case, row, observation):
    b.exact(observation, "id input_sha256 operation component release outcome")
    require(observation["id"] == row["app"]["id"] and observation["operation"] == row["operation"]
            and observation["component"] == notes.APPS[case["service"]][0]
            and observation["release"] == case["version"] and observation["input_sha256"] == pin(row["app"]),
            "notebook result belongs to a different input or application")
    value = observation["outcome"]
    b.exact(value, "status media_type json calls final_state before_final_fragment_calls")
    return value


def measurements(case, calls, trace):
    """Yield one result per request. Split callbacks do not add to the denominator."""
    rows = case["rows"]
    if case["panel"]:
        if case["service"] == private.APP:
            actual = private.observations(case, calls, trace)
        else:
            require(trace["baseline"] is None and b.encode(simulate(case, calls)) == b.encode(trace["actual"]),
                    "simulated service trace differs")
            actual = trace["actual"]
        samples = outcomes.prepare(case["case"], case["panel"])
        for (key, sample), found in zip(samples.items(), actual, strict=True):
            yield outcomes.measure({key: sample}, {key: found})[sample[0]]
        return

    actual = iter(trace["actual"])
    for row, call, base in zip(rows, calls, trace["baseline"], strict=True):
        expected = notebook_result(case, row, base)
        early = 0 if row["split"] else None
        require(expected["media_type"] == "application/json" and expected["status"] in (200, 201, 409)
                and b.encode([expected["calls"], expected["before_final_fragment_calls"]]) == b.encode([1, early]),
                "invalid unpatched notebook observation")
        kept = False
        if worker.final(call) == "continue":
            observed = next(actual, None)
            require(observed is not None, "missing notebook delivery")
            kept = b.encode(notebook_result(case, row, observed)) == b.encode(expected)
        yield collections.Counter(scheduled=1, legitimate=1, preserved=int(kept), false_positives=int(not kept))
    require(list(actual) == [], "extra application deliveries")
