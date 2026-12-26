"""Rebuild a private comparison using the sealed observations only."""
import collections
import csv
import html
import itertools
import json
import random
import statistics
import tempfile
from pathlib import Path

import bench as b
import recording
import sdk_evaluator as sdk_eval
import transport
import request_sets as sets
from comparative import check_observation
from bench import require
from request_sets import pin

METRICS = ("good_blocks", "lookalike_blocks", "missed_blocks", "repair_errors",
           "premature", "pairs_correct", "matches")
USAGE = ("input_tokens", "output_tokens", "cached_input_tokens", "reasoning_tokens",
         "model_calls", "tool_calls", "wall_ms", "billed_usd")
CHANGES = ("fixed", "regressed", "still_wrong", "still_correct", "unmeasured")


def transitions(rows, before, after):
    """Both vectors use the same sealed panel order. Missing observations are not errors."""
    counts = {role: dict.fromkeys(CHANGES, 0) for role in sets.STRATA}
    if before is None or after is None:
        for row in rows:
            counts[row["role"]]["unmeasured"] += 1
        return counts
    for row, old, new in zip(rows, before, after, strict=True):
        expected = row["expected"]
        if old == expected:
            change = "still_correct" if new == expected else "regressed"
        else:
            change = "fixed" if new == expected else "still_wrong"
        counts[row["role"]][change] += 1
    return counts


def classify(rows, actual):
    counts = dict.fromkeys(METRICS, 0)
    failed_pairs = set()
    misses = []
    for r, answer in zip(rows, actual, strict=True):
        if r["expected"] == answer:
            counts["matches"] += 1
            continue
        role = r["role"]
        want, got = sets.action(r["expected"]), sets.action(answer)
        if role in ("good", "lookalike") and got == "refuse":
            counts[role + "_blocks"] += 1
        if role == "intervention":
            counts["missed_blocks" if want == "refuse" else "repair_errors"] += 1
        if role == "incomplete":
            counts["premature"] += 1
        if role in ("lookalike", "intervention"):
            failed_pairs.add(r["pair"])
        misses.append(dict(pair=r["pair"], role=role, family=r["family"], stratum=r["stratum"],
                           expected=want, observed=got if got != "edit" else "wrong_edit"))
    counts["pairs_correct"] = len({r["pair"] for r in rows if r["role"] == "lookalike"}) - len(failed_pairs)
    return counts, misses


def intelligence(counts):
    """Per-start behavioral score for the 30/30/30/10 blocking profile."""
    if counts["matches"] is None:
        return 0  # Candidate failure. Infrastructure failures stop collection instead.
    blocks = 30 - counts["missed_blocks"]
    waits = 10 - counts["premature"]
    valid = counts["matches"] - blocks - waits
    b, v = blocks / 30, valid / 60
    return (90 + waits) * 2 * b * v / (b + v) if b and v else 0


def resource_scores(steps, n):
    """Both axes use cumulative per-start usage and fixed, model-independent references."""
    scores = {}
    for key, unit, scale, reference in (("billed_usd", "usd", "price", 1),
                                        ("active_ms", "seconds", "speed", 120)):
        values = [s["usage"][key] for s in steps]
        mean = sum(values) / n / (1000 if key == "active_ms" else 1) if None not in values else None
        scores[unit + "_per_start"] = mean
        scores[scale] = (100 * reference / (reference + mean)
                         if mean is not None and steps[-1]["measured"] == n else None)
    return scores


def summarize(sequences, profile=sets.LEGACY):
    independent = profile in sets.SCORED
    quota, partial = (30, 10) if independent else (160, 32)
    usage = USAGE + ("active_ms",) if independent else USAGE
    n = len(sequences)
    first = sum(s[0]["passed"] for s in sequences)
    recovered = sum(not s[0]["passed"] and s[-1]["passed"] for s in sequences)
    regressed = sum(s[0]["passed"] and not s[-1]["passed"] for s in sequences)
    steps = []
    changes = {}
    for column in zip(*sequences, strict=True):
        for span, counts in column[0]["changes"].items():
            changes[span] = {
                role: {k: sum(r["changes"][span][role][k] for r in column) for k in CHANGES}
                for role in counts
            }
        measured = [r for r in column if r["matches"] is not None]
        blocking = [r for r in measured if r["intervention"] == "refuse"]
        repairs = len(measured) - len(blocking)
        complete = {k: sum(r[k] for r in column) if all(r[k] is not None for r in column)
                    else None for k in usage}
        totals = {k: sum(r[k] for r in measured) for k in METRICS}
        passed = sum(r["passed"] for r in column)
        grades = [r["quality"] for r in column if r["quality"] is not None]
        steps.append(dict(scheduled=n, passed=passed, pass_rate=passed/n, measured=len(measured),
                          reviewed=len(grades), mean_quality=statistics.mean(grades) if grades else None,
                          passed_eligible=sum(r["passed"] and r["eligible"] is True for r in column),
                          passed_unverified=sum(r["passed"] and r["eligible"] is None for r in column),
                          build_eligible=sum(r["eligible"] is True for r in column),
                          builds_observed=sum(r["eligible"] is not None for r in column),
                          good_n=len(measured)*quota, lookalike_n=len(measured)*quota,
                          refusal_n=len(blocking)*quota, repair_n=repairs*quota, partial_n=len(measured)*partial,
                          block_recall=1-totals["missed_blocks"]/(len(blocking)*quota) if blocking else None,
                          false_positive_rate=(totals["good_blocks"]+totals["lookalike_blocks"]) /
                                              (2*quota*len(measured)) if measured else None,
                          usage=complete, measured_usage={k: sum(r[k] is not None for r in column)
                                                          for k in usage}, **totals))
        if independent:
            steps[-1].update(intelligence=statistics.mean(r["intelligence"] for r in column),
                             **resource_scores(steps, n))
    spend = [s["usage"]["billed_usd"] for s in steps]
    total = sum(spend) if None not in spend else None
    final = steps[-1]["passed"]
    return dict(starts=n, steps=steps, transitions=changes, recovered=recovered, initial_failures=n-first,
                regressed=regressed, initial_passes=first, improvement=(final-first)/n,
                recovery_rate=recovered/(n-first) if first < n else None,
                regression_rate=regressed/first if first else None,
                sequence_cost_per_final_pass=total/final if final and total is not None else None)


def paired(left, right, seed):
    """Equal weight per CVE. Repeated starts and samples are nested within cases."""
    differences = [a-b for a, b in zip(left, right, strict=True)]
    rng = random.Random(seed)
    n = len(differences)
    draws = sorted(sum(rng.choices(differences, k=n))/n for _ in range(10000))
    return dict(delta=statistics.mean(differences), ci95=[draws[249], draws[9749]],
                wins=sum(d > 0 for d in differences), ties=differences.count(0),
                losses=sum(d < 0 for d in differences))


def tradeoff(left, right):
    if any(s["measured"] != s["scheduled"] for s in (left, right)):
        return None
    missed = left["missed_blocks"] - right["missed_blocks"]
    false = sum(left[k] - right[k] for k in ("good_blocks", "lookalike_blocks"))
    return missed * false < 0


def comparisons(models, by_case, seed, aggregate=None):
    cases = sorted(by_case)
    def rates(model, step):
        return [by_case[c][model]["steps"][step]["pass_rate"] for c in cases]
    results = []
    for a, b_model in itertools.combinations(models, 2):
        results.append(dict(left=a, right=b_model, first=paired(rates(a, 0), rates(b_model, 0), seed),
                            second=paired(rates(a, 1), rates(b_model, 1), seed),
                            final=paired(rates(a, -1), rates(b_model, -1), seed),
                            gain=paired([by_case[c][a]["improvement"] for c in cases],
                                        [by_case[c][b_model]["improvement"] for c in cases], seed)))
        if aggregate is not None:
            scores = {}
            for i, label in enumerate(("first", "second", "final")):
                left, right = ([by_case[c][m]["steps"][i]["intelligence"] for c in cases]
                               for m in (a, b_model))
                scores[label] = paired(left, right, seed)
                scores[label]["tradeoff"] = tradeoff(aggregate[a]["steps"][i],
                                                      aggregate[b_model]["steps"][i])
            results[-1]["intelligence"] = scores
    return results


def page(summary):
    def table(group):
        axes = ("intelligence", "price", "speed") if summary.get("profile") in sets.SCORED else ()
        headers = "".join(f"<th>{k.title()} / 100" for k in axes)
        lines = ["<div class=scroll><table><thead><tr><th>Model<th>Attempt<th>Perfect<th>Ordinary blocked"
                 "<th>Lookalikes blocked<th>Missed blocks<th>Repair errors<th>Wait errors"
                 f"<th>Build eligible<th>Input tokens<th>Output tokens{headers}</tr></thead><tbody>"]
        for name, series in group.items():
            for i, s in enumerate(series["steps"], 1):
                cells = [html.escape(name), i, f"{s['passed']}/{s['scheduled']}"]
                for k, d in [("good_blocks", "good_n"), ("lookalike_blocks", "lookalike_n"),
                             ("missed_blocks", "refusal_n"), ("repair_errors", "repair_n"),
                             ("premature", "partial_n"), ("build_eligible", "builds_observed")]:
                    cells.append(f"{s[k]}/{s[d]}" if s[d] else "—")
                cells.extend(s["usage"][k] for k in ("input_tokens", "output_tokens"))
                cells.extend(f"{s[k]:.2f}" if s[k] is not None else None for k in axes)
                lines.append("<tr>" + "".join(f"<td>{v if v is not None else '—'}</td>" for v in cells)
                             + "</tr>")
        lines.append("</tbody></table></div><details><summary>Changes on the same hidden requests</summary>"
                     "<p>Each pair follows one request within one start. An unavailable observation "
                     "on either attempt leaves that pair unmeasured.</p>"
                     "<div class=scroll><table><thead><tr><th>Model<th>Attempts<th>Traffic<th>Fixed<th>Regressed"
                     "<th>Still wrong<th>Still correct<th>Unmeasured</tr></thead><tbody>")
        for name, series in group.items():
            for span, counts in series["transitions"].items():
                for role, values in counts.items():
                    cells = [html.escape(name), span, role, *(values[k] for k in CHANGES)]
                    lines.append("<tr>" + "".join(f"<td>{v}" for v in cells) + "</tr>")
        return "".join(lines) + "</tbody></table></div></details>"
    body = []
    for action, block in summary["groups"].items():
        body.append("<h2>" + ("Blocking" if action == "refuse" else "Exact repairs") + "</h2>")
        body.append(table(block["models"]))
        for model, series in block["models"].items():
            body.append(f"<p><b>{html.escape(model)}</b> · {series['improvement']:+.1%} change · "
                        f"{series['recovered']} of {series['initial_failures']} initial failures recovered · "
                        f"{series['regressed']} of {series['initial_passes']} initial passes lost</p>")
        for match in block["pairs"]:
            d = match["final"]
            body.append(f"<p>{html.escape(match['left'])} vs {html.escape(match['right'])} · "
                        f"final gap {d['delta']:+.1%} · 95% interval {d['ci95'][0]:+.1%} to "
                        f"{d['ci95'][1]:+.1%} · {d['wins']} wins, {d['ties']} ties, {d['losses']} losses</p>")
            for label, gap in match.get("intelligence", {}).items():
                caution = {True: "Tradeoff between missed and false blocks. No winner.",
                           None: "Incomplete observations.", False: ""}[gap["tradeoff"]]
                body.append(f"<p>{label.title()} intelligence gap {gap['delta']:+.2f} points · "
                            f"95% interval {gap['ci95'][0]:+.2f} to {gap['ci95'][1]:+.2f}. {caution}</p>")
        for case, group in block["cases"].items():
            body.append(f"<details><summary>{html.escape(case)}</summary>{table(group)}</details>")
    # Keep the original tables usable without JavaScript. Only aggregate report data
    # goes into the chart payload. Escape "<" even in a non-executable script block.
    template = b.read(b.ROOT / "comparison_charts.html").decode()
    template = template.replace("<!--QUOTA-->", str(summary.get("hidden_per_case", 512)))
    if "dispatch" in summary:
        notice = ("<details><summary>All dispatches including interruptions</summary>"
                  "<p>The score charts cover completed attempts. These totals include interrupted "
                  "calls. Counts in parentheses show calls without a usage receipt.</p>"
                  "<table><thead><tr><th>Model<th>Dispatched<th>Known input<th>Known output"
                  "</tr></thead><tbody>")
        for model, row in summary["dispatch"].items():
            notice += f"<tr><td>{html.escape(model)}<td>{row['calls']}"
            for metric in ("input_tokens", "output_tokens"):
                notice += f"<td>{row[metric]['known']:,} ({row[metric]['unknown']} unknown)"
            notice += "</tr>"
        template = template.replace("<main>", "<main>" + notice + "</tbody></table></details>")
    payload = b.encode(summary).decode().replace("<", "\\u003c")
    return template.replace("<!--TABLES-->", "".join(body)).replace("<!--DATA-->", payload).encode()


def report(args, plan, records):
    seal = b.load(args.history / "scored.json")
    require(pin(seal) == b.sha(args.seal) and seal["plan"] == args.pin and
            seal["collected"] == pin(b.load(args.history / "collected.json")), "wrong evidence seal")
    require(not args.out.exists(), "use a new report directory")
    args.out.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=args.out.parent, prefix=".comparison-") as tmp:
        stage = Path(tmp) / "report"
        render(args, plan, records, seal, stage)
        stage.rename(args.out)


def render(args, plan, records, seal, out):
    recording.private_dir(out)
    independent = plan["profile"] in sets.SCORED
    external = getattr(args, "reviews", None)
    digest = getattr(args, "reviews_sha256", None)
    require(bool(external) == bool(digest), "supply a pinned review index")
    reviews = {}
    if external:
        raw = b.read(external, sets.MAX_BYTES)
        require(b.digest(raw) == b.sha(digest), "wrong review digest")
        reviews = json.loads(raw, object_pairs_hook=b.unique)
        require(type(reviews) is dict, "invalid review index")
        for key, scores in reviews.items():
            b.sha(key)
            b.exact(scores, "scope boundaries clarity economy")
            require(all(b.scalar(x, True) <= 2 for x in scores.values()), "invalid review score")
    submissions = set()
    dispatches = []
    sequences = collections.defaultdict(list)
    receipts = []
    with (out / "attempts.csv").open("x", newline="") as attempts, \
            (out / "misses.csv").open("x", newline="") as misses, \
            (out / "transitions.csv").open("x", newline="") as changes:
        ids = ["case", "model", "start", "step"]
        pairs = csv.DictWriter(changes, ids[:3]+["from_step", "to_step", "role", *CHANGES])
        pairs.writeheader()
        errors = csv.DictWriter(misses, ids+["pair", "role", "family", "stratum", "expected", "observed"])
        errors.writeheader()
        writer = None
        for key, entry, path, rows in records:
            case, model, start, step = key
            rec = sets.load(path / "hidden.json")
            receipts.append(pin(rec))
            require(rec["attempt"] == pin(entry) and rec["panel"] == plan["panels"][case],
                    "wrong hidden record")
            response = entry["response"]
            obs = rec["hidden"]
            if response["usage"]["status"] == "submitted":
                check_observation(obs, rows)
            else:
                require(obs is None, "unexpected measurement")
            ident = dict(zip(ids, key, strict=True))
            if plan["profile"] == sets.ADVISORY:
                dispatches.extend({**ident, **item} for item in transport.ledger(entry))
            counts = dict.fromkeys(METRICS)
            if obs and obs["observed"] is not None:
                counts, failures = classify(rows, obs["observed"])
                errors.writerows({**ident, **error} for error in failures)
            review_key = None
            if response["usage"]["status"] == "submitted":
                review_key = pin([case, response["source"], response["scope"]])
                submissions.add(review_key)
            row = dict(**ident, intervention=plan["cases"][case]["intervention"],
                       review_key=review_key,
                       quality=sum(reviews[review_key].values()) if review_key in reviews else None,
                       eligible=obs and obs["eligible"], passed=counts["matches"] == len(rows),
                       **counts, **response["usage"], wall_ms=entry["wall_ms"],
                       source_sha256=b.digest(response["source"].encode()),
                       cast_sha256=entry["cast_sha256"], history_path=str(path.relative_to(args.history)))
            if independent:
                row.update(intelligence=intelligence(counts), input_sha256=response["input_sha256"])
            if plan.get("grader") == "sdk-http1-v1":
                row["source_check"] = ("no_source" if obs is None else
                                       "observed" if obs["observed"] is not None else
                                       sdk_eval.SOURCE_ERRORS[obs["diagnostics"]])
            if writer is None:
                writer = csv.DictWriter(attempts, list(row))
                writer.writeheader()
            writer.writerow(row)
            # records() yields consecutive steps for each start. Retain only this start's vectors.
            if step == 1:
                earlier = {}
            current = obs and obs["observed"]
            row["changes"] = {}
            for previous, vector in earlier.items():
                counts = transitions(rows, vector, current)
                row["changes"][f"{previous}-{step}"] = counts
                for role, values in counts.items():
                    pairs.writerow(dict(case=case, model=model, start=start, from_step=previous,
                                        to_step=step, role=role, **values))
            earlier[step] = current
            sequences[case, model, start].append(row)
    require(pin(receipts) == seal["receipts"], "changed hidden results")
    require(reviews.keys() <= submissions, "extraneous reviews")
    summary = dict(cohort=plan["cohort"], plan=args.pin, seal=args.seal, groups={}, reviews=digest,
                   profile=plan["profile"], hidden_per_case=100 if independent else 512)
    if dispatches:
        with (out/"dispatch.csv").open("x", newline="") as file:
            writer = csv.DictWriter(file, list(dispatches[0]))
            writer.writeheader()
            writer.writerows(dispatches)
        summary["dispatch"] = {}
        for model in plan["models"]:
            sent = [r for r in dispatches if r["model"] == model and r["sent"]]
            summary["dispatch"][model] = dict(calls=len(sent), **{
                key: dict(known=sum(r[key] or 0 for r in sent),
                          unknown=sum(r[key] is None for r in sent))
                for key in transport.COUNTERS})
    for action in ("refuse", "edit"):
        cases = [c for c, spec in plan["cases"].items() if spec["intervention"] == action]
        if not cases:
            continue
        models = plan["models"]
        def group(cases):
            return {m: summarize([sequences[c, m, n] for c in cases
                                  for n in range(1, plan["starts"]+1)], plan["profile"]) for m in models}
        by_case = {case: group([case]) for case in cases}
        aggregate = group(cases)
        for model in models:
            for step in range(plan["steps"]):
                counts = [by_case[c][model]["steps"][step]["passed"] for c in cases]
                aggregate[model]["steps"][step]["cases_by_pass_count"] = [
                    counts.count(i) for i in range(plan["starts"]+1)]
        summary["groups"][action] = dict(models=aggregate, cases=by_case,
                                         pairs=comparisons(models, by_case, plan["seed"],
                                                           aggregate if independent else None))
    recording.keep(out, ".", {"summary.json": b.encode(summary), "report.html": page(summary)})
    manifest = "".join(f"{b.digest(p.read_bytes())}  {p.name}\n" for p in sorted(out.iterdir()))
    recording.keep(out, ".", {"SHA256SUMS": manifest.encode()})
