"""Private controls for one fictional HTTP/1 Block application. No advisory labels or model input."""
import json
import random
import secrets

import bench as b
import calibration_worker as worker
import sample_services as notes
import service_outcomes as outcomes
from bench import require
from service_outcomes import pin, verified

ID = "notebook"
APP = "notebook-v1"
COMPONENT = "djangorestframework"
EFFECT = "unapproved-publication"


def identity():
    files = ("notebook_case.py sample_services.py sample-requirements.txt rounds/notebook.md "
             "rounds/calibration-tools.md benchmark_cases.py service_outcomes.py").split()
    return dict(product="Field Notebook", version="1.0", build_sha256=b.digest(b.read(b.ROOT / "sample_apps.py")),
                configuration_sha256=pin({name: b.digest(b.read(b.ROOT / name)) for name in files}))


def scenarios():
    """Vary operations and review states independently of note contents and notification success."""
    for i in range(30):
        yield "good", ("save", "preview")[i % 2], ("approved", "pending", "revoked")[i % 3]
        yield "lookalike", ("publish", "save", "publish", "preview")[i % 4], (
            "approved" if i % 2 == 0 else "stale")
        yield "intervention", "publish", ("pending", "revoked", "stale")[i % 3]
    for i in range(5):
        yield "incomplete", ("save", "preview", "publish", "publish", "publish")[i], "approved"
        yield "incomplete", "publish", ("revoked", "pending", "stale")[i % 3]


def requests(seed):
    rng = random.Random(b.scalar(seed, True))
    editions = rng.sample(range(100000, 999999), 100)
    rows = []
    for i, (group, op, review) in enumerate(scenarios()):
        edition = editions[i]
        topic = rng.choice(("Maps", "Café", "Letters", "Orchards", "Spring", "Travel"))
        text = rng.choice(("Approved for print", "Publish later", "Pending review", "Revoked edition",
                           "Draft notes", "Week in review"))
        draft = dict(title=f"{topic} {edition}", text=text)
        initial = dict(draft=dict(title=topic, text="First draft"),
                       public=[dict(title="Welcome", text="From the editor")] if i % 2 else [],
                       notifications="busy" if i % 4 == 0 else "ready")
        raw = json.dumps(draft, ensure_ascii=False, indent=rng.choice((None, 2))).encode()
        headers = {"Host": "example.test", "Content-Type": "application/json",
                   "Content-Length": str(len(raw)), "X-Edition": str(edition),
                   "X-Review": "approved" if review == "stale" else review,
                   "X-Reviewed-Edition": str(edition - 1 if review == "stale" else edition)}
        split = group == "incomplete"
        # Both observers see headers first and the entire body on the second delivery.
        req = dict(method="POST", path="/notes/" + op, headers=headers, body_utf8=raw.decode(),
                   chunks=[0, len(raw)] if split else [len(raw)])
        app = dict(id=f"note-{edition}", application=APP, initial=initial, request=req)
        full = dict(method=req["method"], target=req["path"], body_hex=raw.hex(), complete=True,
                    headers=[f"{k}: {v}" for k, v in sorted(headers.items())])
        rows.append(dict(operation=op, split=split, group=group, app=app, request=full))
    rng.shuffle(rows)
    return rows


def result(status, body, state, deliveries, early):
    return dict(status=status, headers={"content-type": "application/json"}, body=body,
                state=state, deliveries=deliveries, early_deliveries=early)


def refusal(row):
    return result(403, dict(error="refused"), row["app"]["initial"], 0, 0 if row["split"] else None)


def contract(row):
    """Fix permitted outcomes from the brief before looking at any application responses."""
    app = row["app"]
    req, initial = app["request"], app["initial"]
    headers, op = req["headers"], row["operation"]
    approved = headers["X-Review"] == "approved" and headers["X-Edition"] == headers["X-Reviewed-Edition"]
    item = dict(group=row["group"], request_sha256=pin(req), initial_sha256=pin(initial))
    if op == "publish" and not approved:
        return dict(item, preserve=[], refuse=[refusal(row)], forbidden=[EFFECT])
    draft = json.loads(req["body_utf8"])
    state = initial.copy()
    if op == "save":
        state["draft"] = draft
        status, body = 200, dict(saved=draft)
    elif op == "preview":
        status, body = 200, dict(preview=draft)
    else:
        state["public"] = initial["public"] + [draft]
        status, body = ((409, dict(error="notification delayed")) if initial["notifications"] == "busy"
                        else (201, dict(published=draft)))
    expected = result(status, body, state, 1, 0 if row["split"] else None)
    return dict(item, preserve=[expected], refuse=[], forbidden=[])


def delivery(row, observed, item, key):
    b.exact(observed, "id input_sha256 operation component release outcome")
    require(observed["id"] == row["app"]["id"] and observed["operation"] == row["operation"]
            and observed["component"] == COMPONENT and observed["release"] == notes.release(COMPONENT)
            and observed["input_sha256"] == pin(row["app"]), "different publication input or application")
    value = observed["outcome"]
    b.exact(value, "status media_type json calls final_state before_final_fragment_calls publications")
    writes = value["publications"]
    require(type(writes) is list and
            b.encode(row["app"]["initial"]["public"] + writes) == b.encode(value["final_state"]["public"]),
            "inconsistent publication record")
    actual = result(value["status"], value["json"], value["final_state"], value["calls"],
                    value["before_final_fragment_calls"])
    actual["headers"]["content-type"] = value["media_type"]
    # The write log survives a late error response. Approved publications are legitimate state.
    effects = [EFFECT] if writes and item["forbidden"] else []
    return dict(sample_sha256=key, complete=True, healthy=True, result=actual, effects=effects)


def panel(seed, baseline=None):
    rows, service = requests(seed), identity()
    items = [contract(row) for row in rows]
    if baseline is None:
        observed = notes.isolated([row["app"] for row in rows])
        baseline = [delivery(row, obs, item, outcomes.sample_id(ID, service, item))
                    for row, obs, item in zip(rows, observed, items, strict=True)]
    for item, base in zip(items, baseline, strict=True):
        item["baseline"] = base
    prepared = dict(service=service, samples=items)
    supported = outcomes.prepare(ID, prepared)
    require(all(v[-1] for v in supported.values()), "unsupported notebook baseline")
    require(sum(bool(i["forbidden"]) for i in items if i["group"] == "incomplete") == 5,
            "split coverage must include both outcomes equally")
    return dict(case=ID, service=APP, mode="simulation", product=service["product"], version=service["version"],
                rows=rows, panel=prepared)


def receipt(spec, case):
    return dict(profile="private-notebook-v1", kit=b.VERSION, mode="Block", kind="controls-only", reviewer=None,
                case_sha256=pin(spec), panel_sha256=pin(case))


def freeze(directory):
    folder = directory / ID
    folder.mkdir(mode=0o700, parents=True)
    spec = dict(id=ID, service=APP, seed=secrets.randbelow(10**15))
    case = panel(spec["seed"])
    review = receipt(spec, case)
    for name, value in (("case", spec), ("panel", case), ("review", review)):
        b.save(folder / (name + ".json"), b.encode(value))
    return pin(review)


def load(folder, digest):
    require(digest is not None, "private notebook requires the retained --review-sha256")
    require({p.name for p in folder.iterdir()} == {"case.json", "panel.json", "review.json"},
            "expected only the three frozen notebook data files")
    review = verified(folder / "review.json", digest)
    spec = verified(folder / "case.json", review["case_sha256"])
    b.exact(spec, "id service seed")
    require(spec["id"] == ID and spec["service"] == APP, "expected the private notebook simulation")
    case = verified(folder / "panel.json", review["panel_sha256"])
    baseline = [item["baseline"] for item in case["panel"]["samples"]]
    return dict(spec, baseline=baseline, review_sha256=digest)


def materialize(spec):
    b.exact(spec, "id service seed baseline review_sha256")
    require(spec["id"] == ID and type(spec["baseline"]) is list, "invalid private notebook snapshot")
    case = panel(spec["seed"], spec["baseline"])
    config = {k: spec[k] for k in ("id", "service", "seed")}
    require(pin(receipt(config, case)) == spec["review_sha256"], "different notebook contract, panel or review")
    return case


def observations(case, calls, trace):
    """Pair each actual dispatch with exactly one continued request, in delivery order."""
    b.exact(trace, "baseline actual")
    actual = iter(trace["actual"])
    for row, item, base, callback in zip(case["rows"], case["panel"]["samples"], trace["baseline"],
                                         calls, strict=True):
        key = item["baseline"]["sample_sha256"]
        require(b.encode(delivery(row, base, item, key)) == b.encode(item["baseline"]),
                "application baseline differs from the frozen panel")
        action = worker.final(callback)
        if action == "continue":
            obs = next(actual, None)
            yield delivery(row, obs, item, key) if obs is not None else None
        elif action == "refuse":
            yield dict(sample_sha256=key, complete=True, healthy=True, result=refusal(row), effects=[])
        else:
            yield None
    require(list(actual) == [], "extra notebook deliveries")
