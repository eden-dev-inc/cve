#!/usr/bin/env python3
"""Collect or verify offline service controls. No participant code or patch score."""
import argparse
import collections
import csv
import io
import json
import os
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
import bench as b
import recording
from bench import require

LIMIT = 32 * 1024 * 1024
APPS = {"notes-form": ("aiohttp", "multipart/form-data"),
        "notes-json": ("djangorestframework", "application/json")}
OPERATIONS = {"create", "copy", "rename", "append", "annotate", "move", "label", "archive",
              "preview", "replace"}
USAGE = dict(status="submitted", model_calls=0, tool_calls=0, wall_ms=0)


def read_json(raw):
    return json.loads(raw, object_pairs_hook=b.unique)


def fingerprint(value):
    return b.digest(b.encode(value))


def load_plan(path, pin):
    raw = b.read(path)
    require(b.digest(raw) == b.sha(pin), "different control plan")
    plan = read_json(raw)
    b.exact(plan, "inventory_sha256 catalogue_sha256 cases_sha256 applications non_http unsupported")
    catalogue = b.read(ROOT.parent / "docs/case-studies/README.md")
    require(b.digest(catalogue) == b.sha(plan["catalogue_sha256"]), "different catalogue")
    ids = re.findall(rb"^- \[((?:CVE|GHSA)-[^\]]+)\]", catalogue, re.M)
    inventory = b.read(path.parent / "coverage.csv", LIMIT)
    require(b.digest(inventory) == b.sha(plan["inventory_sha256"]), "different inventory")
    rows = list(csv.DictReader(io.StringIO(inventory.decode())))
    index = {r["advisory"]: r for r in rows}
    require(len(index) == len(rows) == len(ids) > 0 and set(index) == {i.decode() for i in ids},
            "catalogue coverage mismatch")
    data = b.read(path.parent / "cases.jsonl", LIMIT)
    require(b.digest(data) == b.sha(plan["cases_sha256"]), "different controls")
    return plan, index, [read_json(line) for line in data.splitlines()]


def release(component):
    locks = (ROOT / "sample-requirements.txt").read_text().splitlines()
    return next(line.split()[0].split("==")[1] for line in locks if line.startswith(component + "=="))


def check_request(req, operation, media):
    b.exact(req, "method path headers body_utf8 chunks")
    require(req["method"] == "POST" and operation in OPERATIONS and req["path"] == "/notes/" + operation,
            "unmapped operation")
    raw = req["body_utf8"].encode()
    require(0 < len(raw) < 1024 * 1024, "invalid body size")
    headers = req["headers"]
    b.exact(headers, "Host Accept Content-Type Content-Length")
    kind = headers["Content-Type"]
    require(headers["Host"] == "example.test" and headers["Accept"] == "application/json"
            and headers["Content-Length"] == str(len(raw)), "unexpected request headers")
    if media == "application/json":
        require(kind in (media, media + "; charset=utf-8"), "expected a JSON request")
    else:
        require(re.fullmatch(r"multipart/form-data; boundary=[A-Za-z0-9_-]{1,70}", kind),
                "expected a multipart request")
    chunks = req["chunks"]
    require(isinstance(chunks, list) and len(chunks) in (1, 2)
            and all(type(n) is int and n > 0 for n in chunks) and sum(chunks) == len(raw),
            "invalid fragment lengths")


def prepare(plan, inventory, controls):
    """Require an explicit contract for each CVE, application and operation."""
    status = {}
    for key, row in inventory.items():
        published = row["issuer_state"] == "PUBLISHED"
        require(not published or key.startswith("CVE-"), "invalid published identity")
        status[key] = "unknown" if published else "excluded"
    for category in ("non_http", "unsupported"):
        for key in plan[category]:
            require(status.get(key) == "unknown", "overlapping inventory classifications")
            status[key] = category
    contracts = {}
    for app in plan["applications"]:
        b.exact(app, "cve application component release configuration contract_sha256 operations")
        key, component = app["cve"], app["component"]
        require(status.get(key) in ("unknown", "simulated"), "invalid sample identity")
        require(app["application"] in APPS and APPS[app["application"]][0] == component
                and app["release"] == release(component), "wrong application or release")
        require(app["configuration"] == "notebook-v1", "unknown service configuration")
        b.sha(app["contract_sha256"])
        require(isinstance(app["operations"], list) and app["operations"], "no operations")
        for op in app["operations"]:
            identity = key, component, op
            require(op in OPERATIONS and identity not in contracts, "duplicate or unsupported operation")
            contracts[identity] = app
        status[key] = "simulated"
    inputs, identities, seen = [], [], set()
    for x in controls:
        identity = x["cve"], x["framework"], x["operation"]
        require(identity in contracts, "unmapped control")
        app = contracts[identity]
        require(x["versions"][-1] == app["release"], "reference release mismatch")
        req = x["request"]
        check_request(req, x["operation"], APPS[app["application"]][1])
        raw = json.dumps(req, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()
        require(b.digest(raw) == b.sha(x["request_sha256"]), "request digest mismatch")
        token = identity, x["request_sha256"]
        require(b.label(x["id"]) not in seen and token not in seen, "duplicate sample")
        seen.update((x["id"], token))
        require(isinstance(x["acceptable_outcomes"], list) and x["acceptable_outcomes"],
                "missing separate expectation")
        inputs.append(dict(id=x["id"], application=app["application"], initial=x["initial"], request=req))
        identities.append(identity)
    require(inputs, "no service controls")
    return status, contracts, identities, inputs


def isolated(inputs):
    """Expose only the app module, locked runtime and ordinary inputs to the child."""
    require(sys.prefix != sys.base_prefix, "activate the dedicated service venv")
    command = ["bwrap", "--die-with-parent", "--unshare-net", "--unshare-pid", "--new-session",
               "--ro-bind", "/usr", "/usr", "--symlink", "usr/bin", "/bin",
               "--symlink", "usr/lib", "/lib", "--symlink", "usr/lib64", "/lib64",
               "--dev", "/dev", "--proc", "/proc", "--tmpfs", "/tmp", "--chdir", "/tmp",
               "--ro-bind", sys.prefix, "/env", "--ro-bind", str(ROOT / "sample_apps.py"), "/app.py",
               "--clearenv", "--setenv", "HOME", "/tmp", "--setenv", "LANG", "C.UTF-8",
               "/env/bin/python", "-IB", "/app.py"]
    result = subprocess.run(command, input=b"".join(map(b.encode, inputs)), stdout=subprocess.PIPE,
                            check=True, timeout=300)
    return [read_json(line) for line in result.stdout.splitlines()]


def csv_bytes(rows):
    stream = io.StringIO()
    writer = csv.DictWriter(stream, fieldnames=list(rows[0]), lineterminator="\n")
    writer.writeheader()
    writer.writerows(rows)
    return stream.getvalue().encode()


def reconcile(inventory, controls, prepared, observed, pin):
    status, contracts, identities, _ = prepared
    counts = collections.Counter()
    matched = collections.Counter()
    evidence = []
    for x, identity, actual in zip(controls, identities, observed, strict=True):
        app = contracts[identity]
        b.exact(actual, "id operation component release outcome")
        require((actual["id"], actual["operation"], actual["component"], actual["release"]) ==
                (x["id"], x["operation"], app["component"], app["release"]), "unmatched observation")
        result = actual["outcome"]
        b.exact(result, "status media_type json calls final_state before_final_fragment_calls")
        expected = x["acceptable_outcomes"]
        # JSON encoding keeps true, 1 and 1.0 distinct, and checks one complete alternative.
        ok = any(b.encode(result) == b.encode(alt) for alt in expected)
        counts[identity] += 1
        matched[identity] += int(ok)
        evidence.append(dict(cve=x["cve"], request_sha256=x["request_sha256"],
                             initial_sha256=fingerprint(x["initial"]), contract_sha256=app["contract_sha256"],
                             application=app["application"], configuration=app["configuration"],
                             expected_sha256=fingerprint(expected), observed=actual,
                             result_sha256=fingerprint(result), matches=ok))
    routes = []
    total = collections.Counter()
    for identity, app in sorted(contracts.items()):
        key, component, op = identity
        total[key] += counts[identity]
        routes.append(dict(cve=key, application=app["application"], component=component,
                           release=app["release"], configuration=app["configuration"],
                           operation=op, method="POST", path="/notes/" + op,
                           contract_sha256=app["contract_sha256"], observed=counts[identity],
                           matched=matched[identity]))
    coverage = [dict(advisory=k, scope=inventory[k]["scope"], status=v, observations=total[k])
                for k, v in sorted(status.items())]
    report = dict(plan_sha256=pin, kit=b.VERSION, inventory=dict(collections.Counter(status.values())),
                  observations=len(observed), matching=sum(matched.values()),
                  mappings=len(routes), exercised=len(counts), remediation=None, score=None)
    return {"coverage.csv": csv_bytes(coverage), "operations.csv": csv_bytes(routes),
            "observations.jsonl": b"".join(map(b.encode, evidence)), "report.json": b.encode(report)}


def receipt(files):
    sources = [Path(__file__).name, "sample_apps.py", "sample-requirements.txt", "VERSION",
               "bench.py", "recording.py"]
    return dict(files={k: b.digest(v) for k, v in files.items()},
                sources={k: b.digest(b.read(ROOT / k)) for k in sources})


def execute(args):
    plan, inventory, controls = load_plan(args.plan, args.pin)
    prepared = prepare(plan, inventory, controls)
    root = args.out
    name = "Offline sample services " + args.pin[:16]
    cast = root / "terminal.cast"
    if args.action == "run":
        root.mkdir(mode=0o700)
        with recording.capture(cast, name) as (_, finish):
            observations = isolated(prepared[-1])
            files = reconcile(inventory, controls, prepared, observations, args.pin)
            for filename, data in files.items():
                (root / filename).write_bytes(data)
            seal = receipt(files)
            seal["cast_sha256"] = finish(USAGE, fingerprint(seal))
            (root / "receipt.json").write_bytes(b.encode(seal))
    else:
        require(args.receipt is not None, "supply the saved receipt digest")
        raw = b.read(root / "receipt.json")
        require(b.digest(raw) == b.sha(args.receipt), "wrong receipt")
        saved = read_json(raw)
        observations = [read_json(line)["observed"] for line in
                        b.read(root / "observations.jsonl", LIMIT).splitlines()]
        files = reconcile(inventory, controls, prepared, observations, args.pin)
        seal = receipt(files)
        recording.verify(cast, saved.pop("cast_sha256"), name, USAGE, fingerprint(seal))
        require(saved == seal and all(b.read(root / k, LIMIT) == data for k, data in files.items()),
                "changed source or evidence")
    print(files["report.json"].decode().strip())
    print("Receipt SHA-256", b.digest(b.read(root / "receipt.json")))
    report = read_json(files["report.json"])
    require(report["observations"] == report["matching"] and report["mappings"] == report["exercised"],
            "missing or mismatched sample observations")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["run", "verify"])
    parser.add_argument("--plan", type=Path, required=True)
    parser.add_argument("--pin", required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--receipt")
    try:
        os.umask(0o077)
        execute(parser.parse_args())
    except (ValueError, KeyError, IndexError, TypeError, OSError, subprocess.SubprocessError) as error:
        sys.exit(f"Service check stopped ({type(error).__name__}): {error}")
