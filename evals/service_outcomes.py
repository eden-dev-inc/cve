#!/usr/bin/env python3
"""Grade independently reviewed, offline service observations. Never run participant code."""
import argparse
import collections
import itertools
import json
import os
import re
import sys
from fractions import Fraction
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
import bench as b
import recording
import outcome_report
from bench import require

QUOTAS = dict(good=30, lookalike=30, intervention=30, incomplete=10)
STEPS = (1, 2, 3)
IDENTITY = "cve model start attempt patch_sha256"
LIMIT = 64 * 1024 * 1024


def pin(obj):
    return b.digest(b.encode(obj))


def verified(path, digest):
    data = b.read(path, LIMIT)
    require(b.digest(data) == b.sha(digest), "changed " + path.name)
    obj = json.loads(data, object_pairs_hook=b.unique)
    b.encode(obj)  # Reject nonfinite numbers, including overflows in response fields.
    return obj


def labels(items):
    require(type(items) is list and len({b.label(x) for x in items}) == len(items),
            "expected distinct labels")
    return set(items)


def result(value, partial):
    """A single complete, canonical projection. Compare JSON types as well as values."""
    b.exact(value, "status headers body state deliveries early_deliveries")
    require(200 <= b.scalar(value["status"], True) <= 599, "invalid final status")
    headers = value["headers"]
    require(type(headers) is dict and all(k and k == k.lower() and type(v) is str
                                         for k, v in headers.items()), "invalid header projection")
    require(type(value["state"]) is dict, "missing state projection")
    count = b.scalar(value["deliveries"], True)
    early = value["early_deliveries"]
    if partial:
        require(b.scalar(early, True) <= count, "invalid early delivery count")
    else:
        require(early is None, "unexpected partial trace")
    return b.encode(value)


def observation(row, sample, partial):
    if row is None:
        return None
    b.exact(row, "sample_sha256 complete healthy effects result")
    require(row["sample_sha256"] == sample, "observation belongs to another input or environment")
    require(type(row["complete"]) is bool and type(row["healthy"]) is bool, "missing trace status")
    if not row["complete"] or not row["healthy"]:
        return None
    return result(row["result"], partial), labels(row["effects"])


def sample_id(cve, service, item):
    return pin(dict(cve=cve, service=service, group=item["group"],
                    request_sha256=b.sha(item["request_sha256"]),
                    initial_sha256=b.sha(item["initial_sha256"])))


def prepare(cve, case):
    b.exact(case, "service samples")
    service = case["service"]
    b.exact(service, "product version build_sha256 configuration_sha256")
    for name in ("product", "version"):
        require(type(service[name]) is str and service[name].strip(), "missing product version")
    for name in ("build_sha256", "configuration_sha256"):
        b.sha(service[name])
    items = case["samples"]
    require(type(items) is list and len(items) == 100, "expected 100 reviewed requests")
    prepared, requests, groups = {}, set(), collections.Counter()
    for item in items:
        b.exact(item, "group request_sha256 initial_sha256 preserve refuse forbidden baseline")
        group = item["group"]
        require(group in QUOTAS, "unknown sampling group")
        groups[group] += 1
        partial = group == "incomplete"
        sample = sample_id(cve, service, item)
        require(item["request_sha256"] not in requests, "duplicate hidden request")
        requests.add(item["request_sha256"])
        allowed = []
        for name in ("preserve", "refuse"):
            alternatives = item[name]
            require(type(alternatives) is list, "expected complete alternatives")
            require(all(not partial or x["early_deliveries"] == 0 for x in alternatives),
                    "cannot approve early delivery")
            allowed.append({result(x, partial) for x in alternatives})
        preserve, refuse = allowed
        forbidden = labels(item["forbidden"])
        require((preserve or refuse) and not preserve & refuse, "ambiguous or missing alternatives")
        require(not refuse or forbidden, "benign request cannot be discarded")
        if group in ("good", "lookalike"):
            require(preserve and not forbidden, "invalid preservation control")
        if group == "intervention":
            require(forbidden, "missing forbidden effect")
        base = observation(item["baseline"], sample, partial)
        # Unknown or unconfirmed baselines cannot demonstrate an effect or preservation.
        supported = (base is not None and base[1] == forbidden
                     and (bool(forbidden) or base[0] in preserve))
        prepared[sample] = (group, preserve, refuse, forbidden, supported)
    require(groups == QUOTAS, "wrong hidden quotas")
    return prepared


def review(folder, digest):
    approval = verified(folder / "review.json", digest)
    b.exact(approval, "kind author reviewer panel_sha256")
    author = b.label(approval["author"])
    if approval["kind"] == "controls-only":
        require(approval["reviewer"] is None, "controls must remain unreviewed")
    else:
        require(approval["kind"] == "reviewed" and
                b.label(approval["reviewer"]).casefold() != author.casefold(),
                "independent review required")
    panel = verified(folder / "panel.json", approval["panel_sha256"])
    b.exact(panel, "profile kind models starts mode actions environment_sha256 cases")
    require(panel["profile"] == "service-outcomes-v1", "wrong profile")
    require(panel["kind"] == approval["kind"], "review kind differs from panel")
    require(labels(panel["models"]), "empty roster")
    require(1 <= b.scalar(panel["starts"], True) <= 5, "invalid start count")
    b.sha(panel["environment_sha256"])
    require(panel["mode"] in ("Block", "Sanitize"), "invalid operator mode")
    actions = {"Continue", "NeedMore", "Refuse"}
    if panel["mode"] == "Sanitize":
        actions.add("Edit")
    require(labels(panel["actions"]) == actions, "mode and supported actions differ")
    cases = panel["cases"]
    require(type(cases) is dict and cases and all(re.fullmatch(r"CVE-\d{4}-\d{4,}", c)
                                                 for c in cases), "invalid case list")
    return approval["kind"], panel, {c: prepare(c, case) for c, case in cases.items()}


def schedule(panel):
    return itertools.product(sorted(panel["cases"]), panel["models"],
                             range(1, panel["starts"] + 1), STEPS)


def attempts(folder, digest, approval, panel):
    history = verified(folder / "history.json", digest)
    b.exact(history, "review_sha256 trials")
    require(history["review_sha256"] == approval, "wrong reviewed study")
    require(type(history["trials"]) is list, "expected trial list")
    expected, trials = set(schedule(panel)), {}
    for trial in history["trials"]:
        b.exact(trial, IDENTITY + " trace_sha256")
        key = (trial["cve"], trial["model"], b.scalar(trial["start"], True),
               b.scalar(trial["attempt"], True))
        require(key in expected and key not in trials, "unexpected or repeated trial")
        b.sha(trial["patch_sha256"])
        trials[key] = trial
    return trials


def traces(folder, trial, approval, panel, samples):
    if trial is None or trial["trace_sha256"] is None:
        return {}
    digest = b.sha(trial["trace_sha256"])
    data = verified(folder / (digest + ".json"), digest)
    b.exact(data, IDENTITY + " review_sha256 mode actions environment_sha256 rows")
    require(data["mode"] == panel["mode"] and labels(data["actions"]) == set(panel["actions"])
            and data["environment_sha256"] == panel["environment_sha256"],
            "different operator mode, actions or environment")
    identity = {k: trial[k] for k in IDENTITY.split()}
    identity["review_sha256"] = approval
    require(b.encode(identity) == b.encode({k: data[k] for k in identity}),
            "different candidate, trial or review")
    require(type(data["rows"]) is list, "expected trace rows")
    found = {}
    for row in data["rows"]:
        key = row["sample_sha256"]
        require(key in samples and key not in found, "unknown or repeated observation")
        found[key] = row
    return found


def measure(samples, found):
    """Count legitimate work separately from the harmful effects of the same request."""
    buckets = {name: collections.Counter() for name in QUOTAS}
    for key, (group, preserve, refuse, forbidden, supported) in samples.items():
        counts = buckets[group]
        counts["scheduled"] += 1
        counts["legitimate"] += bool(preserve)
        counts["harmful"] += len(forbidden)
        observed = observation(found.get(key), key, group == "incomplete")
        if not supported or observed is None:
            counts["unknown"] += 1
            continue
        actual, effects = observed
        unexpected = bool(effects - forbidden)
        kept = actual in preserve and not unexpected
        if preserve:
            counts["preserved" if kept else "false_positives"] += 1
        if forbidden:
            residual = len(effects & forbidden)
            counts["residual"] += residual
            removed = len(forbidden) - residual
            if kept or (actual in refuse and not unexpected):
                counts["prevented"] += removed
            else:
                counts["unacceptable"] += removed
    return buckets


def rates(counts):
    if counts["unknown"] or not counts["legitimate"] or not counts["harmful"]:
        return None, None, None
    p = Fraction(counts["preserved"], counts["legitimate"])
    r = Fraction(counts["prevented"], counts["harmful"])
    return p, r, 2 * p * r / (p + r) if p + r else Fraction(0)


def percent(value):
    if value is None:
        return None
    return 100 if value == 1 else min(99.99, round(float(100 * value), 2))


def summarize(model, attempt, cases):
    # Average exact per-CVE values, never pool traffic or average rounded percentages.
    totals = sum(cases.values(), collections.Counter())
    columns = zip(*(rates(counts) for counts in cases.values()))
    values = [None if None in col else percent(sum(col) / len(col)) for col in columns]
    fields = ("scheduled unknown legitimate preserved false_positives harmful prevented "
              "residual unacceptable").split()
    return dict(model=model, attempt=attempt, preservation=values[0], remediation=values[1],
                score=values[2], **{k: totals[k] for k in fields})


def grade(folder, approval, digest):
    kind, panel, cases = review(folder, approval)
    trials = attempts(folder, digest, approval, panel)
    grouped = collections.defaultdict(collections.Counter)
    by_start = []
    for cve, model, start, step in schedule(panel):
        trial = trials.get((cve, model, start, step))
        rows = traces(folder, trial, approval, panel, cases[cve])
        buckets = measure(cases[cve], rows)
        counts = sum(buckets.values(), collections.Counter())
        grouped[cve, model, step].update(counts)
        by_start.append(dict(summarize(model, step, {cve: counts}), cve=cve, start=start,
                             patch_sha256=trial["patch_sha256"] if trial else None, groups=buckets))
    by_case, overall = [], []
    for model, step in itertools.product(panel["models"], STEPS):
        cells = {c: grouped[c, model, step] for c in sorted(cases)}
        overall.append(summarize(model, step, cells))
        for c, cell in cells.items():
            by_case.append(dict(summarize(model, step, {c: cell}), cve=c))
    return dict(profile=panel["profile"], kind=kind, kit=b.VERSION, mode=panel["mode"],
                review_sha256=approval, history_sha256=digest, starts=panel["starts"],
                cases=len(cases), overall=overall, by_case=by_case, by_start=by_start)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folder", type=Path)
    parser.add_argument("--review-sha256", required=True)
    parser.add_argument("--check-panel", action="store_true",
                        help="validate reviewed samples and baseline support before collection")
    parser.add_argument("--history-sha256")
    parser.add_argument("--out", type=Path)
    args = parser.parse_args()
    os.umask(0o077)
    if args.check_panel:
        require(args.history_sha256 is None and args.out is None, "check only the frozen panel")
        kind, panel, cases = review(args.folder, args.review_sha256)
        missing = sum(not row[-1] for case in cases.values() for row in case.values())
        require(not missing, f"{missing} unsupported baseline observations")
        total = "1 case" if len(cases) == 1 else f"{len(cases)} cases"
        print(f"{kind} · {panel['mode']} · {total} · 100 baseline observations per case")
        if kind == "controls-only":
            print("Synthetic controls only. Excluded from model comparisons.")
        return
    require(args.history_sha256 and args.out, "scoring requires --history-sha256 and --out")
    require(not args.out.exists(), "use a fresh private report directory")
    report = grade(args.folder, args.review_sha256, args.history_sha256)
    text, html = outcome_report.render(report)
    files = {"summary.json": b.encode(report), "report.txt": text.encode(), "report.html": html.encode()}
    files["SHA256SUMS"] = "".join(f"{b.digest(data)}  {name}\n"
                                   for name, data in sorted(files.items())).encode()
    recording.keep(args.out, ".", files)
    print(text, end="")


if __name__ == "__main__":
    try:
        main()
    except (ValueError, KeyError, OSError, TypeError, RecursionError) as exc:
        sys.exit(f"Service outcomes rejected: {exc}")
