"""Reproducible private reporting for paired fictional cases. No service or model access."""
from collections import Counter
import csv
from fractions import Fraction
import html
import io
import itertools
import statistics

import bench as b
import comparative
import comparison_report
import sdk_evaluator as sdk
import service_outcomes as outcomes
import synthetic_cases as cases
from service_outcomes import percent, pin


def diagnosis(check):
    build = check["build"]
    detail = build.get("diagnostic", "")
    error = next((line for line in detail.splitlines() if line.startswith("error")), None)
    if error:
        return error[:200]
    if build.get("code"):
        return build["code"] + (" · " + detail[:160] if detail else "")
    if check["observer"] != "observed":
        return check["observer"]
    if build["status"] != "built":
        return build["status"] + (" · " + detail[:160] if detail else "")
    # SDK errors and NeedMore on complete input count against behavior, but
    # neither is a complete decision that the CLI can test for parity.
    calls = check["calls"]
    skipped = Counter(c["full"]["decision"] for c in calls if c["full"]["decision"] in ("error", "need_more"))
    if skipped:
        passed = sum(batch["cases_passed"] for batch in build["batches"])
        return (f"CLI checked {passed}/{len(calls)} complete requests · "
                f"SDK errors {skipped['error']} · NeedMore {skipped['need_more']}")
    return "" if build.get("runtime") == "isolated_compatible" else (build.get("runtime") or "unchecked")


def attempt(index, key, entry, check, grade):
    case, model, start, step = key
    if entry is None:
        entry = dict(outcome="unstarted", usage=None, answer=None, diagnostics=[])
        check = dict(observer="unstarted", build=dict(status="unstarted"), elapsed_ms=None)
        grade = dict(measured=False, strict=False, eligible=False, joint=False, parity=0,
                     preservation=None, remediation=None, counts={}, details=[], score=None)
    build = check["build"]
    reasons = [*entry["diagnostics"], build.get("code"), build.get("diagnostic")]
    errors = {str(i): [result["actual"], *result["errors"]]
              for i, result in enumerate(grade["details"], 1) if not result["success"]}
    # A confirmed invalid answer or source can fail delivery without inventing 100 request outcomes.
    failed = entry["outcome"] == "invalid" or check["observer"] in sdk.SOURCE_ERRORS
    patch = b.digest(entry["answer"]["source"].encode()) if entry["answer"] else None
    # Keep failed repairs separate from errors on inputs that were valid as received.
    counts = grade["counts"].copy()
    if grade["measured"]:
        counts["preservation_failures"] = counts.pop("false_positives", 0)
        counts["false_positives"] = counts.get("valid_failures", 0)
    return dict(index=index, case=case, model=model, start=start, step=step, patch_sha256=patch,
                diagnosis=" · ".join(entry["diagnostics"]) or diagnosis(check), counts=counts,
                intelligence=0 if failed else grade["score"],
                outcome=entry["outcome"], observer=check["observer"], build=build["status"],
                runtime=build.get("runtime"), reasons=[x for x in reasons if x], usage=entry["usage"],
                elapsed_ms=check["elapsed_ms"], errors=errors, source_failure=failed,
                cast=f"attempts/{index:04d}/terminal.cast" if entry["usage"] else None,
                **{k: v for k, v in grade.items() if k not in ("case", "details", "counts")})


def usage(rows):
    replies = [r["usage"] for r in rows if r["usage"]]
    result = dict(sessions=len(replies))
    for key in (*comparative.TOKENS, "model_calls", "tool_calls", "billed_usd", "wall_ms"):
        observed = [r[key] for r in replies if r[key] is not None]
        result[key] = sum(observed) if observed else None
        result[key + "_missing"] = len(replies) - len(observed)
    wall = [r["wall_ms"] for r in replies if r["wall_ms"] is not None]
    result["median_ms"] = statistics.median(wall) if wall else None
    result["tokens"] = (result["input_tokens"] + result["output_tokens"]
                        if replies and not result["input_tokens_missing"] and not result["output_tokens_missing"]
                        else None)
    return result


def mean(values):
    return sum(values) / len(values) if values else None


def rates(row):
    return outcomes.rates(Counter(row["counts"]))


def score(row):
    return Fraction(0) if row["source_failure"] else rates(row)[2]


def aggregate(rows):
    """Average exact per-start fractions. Every case has the same scheduled start count."""
    counts = Counter()
    for r in rows:
        counts.update(r["counts"])
    measured = [rates(r) for r in rows if r["measured"]]
    columns = [percent(mean([triple[i] for triple in measured])) for i in range(3)]
    scores = [v for r in rows if (v := score(r)) is not None]
    n = len(rows)
    missing = n - len(scores)
    return dict(scheduled=n, measured=len(measured), unknown=missing, counts=dict(counts),
                submitted=sum(r["patch_sha256"] is not None for r in rows),
                built=sum(r["build"] in ("built", "unconfirmed") for r in rows),
                strict=sum(r["strict"] for r in rows), eligible=sum(r["eligible"] for r in rows),
                joint=sum(r["joint"] for r in rows), source_failures=sum(r["source_failure"] for r in rows),
                preservation=columns[0], remediation=columns[1], behavior=columns[2],
                score=None if missing else percent(mean(scores)),
                bounds=[percent(sum(scores, Fraction(0)) / n),
                        percent((sum(scores, Fraction(0)) + missing) / n)],
                usage=usage(rows))


def transitions(rows, first, last):
    before = {(r["case"], r["start"]): r for r in rows if r["step"] == first}
    counts = Counter()
    for final in rows:
        if final["step"] != last:
            continue
        old = before[final["case"], final["start"]]
        if not (old["measured"] and final["measured"]):
            counts["unpaired"] += 100
        else:
            left, right = set(old["errors"]), set(final["errors"])
            counts["fixed"] += len(left - right)
            counts["regressed"] += len(right - left)
            counts["still_wrong"] += len(left & right)
            counts["still_right"] += 100 - len(left | right)
        if old["source_failure"] and final["measured"]:
            counts["recovered_sources"] += 1
        if final["source_failure"] and old["measured"]:
            counts["broken_sources"] += 1
    return dict(first=first, last=last, **counts)


def paired(rows, cases_, left, right, seed):
    groups, counts = [], []
    for model in (left, right):
        own = [r for r in rows if r["model"] == model]
        values = {}
        for case in cases_:
            values[case] = [score(r) for r in own if r["case"] == case]
        groups.append(values)
        counts.append(aggregate(own))
    common = [case for case in cases_ if all(None not in group[case] for group in groups)]
    result = dict(left=left, right=right, cases=len(common), scheduled=len(cases_), tradeoff=None)
    if common:
        series = [[float(100 * mean(group[case])) for case in common] for group in groups]
        result.update(comparison_report.paired(*series, seed))
    if all(r["measured"] == r["scheduled"] for r in counts):
        a, b_ = (Counter(r["counts"]) for r in counts)
        result["tradeoff"] = (a["valid_failures"]-b_["valid_failures"]) * (a["misses"]-b_["misses"]) < 0
    return result


def metrics(wave, cumulative):
    resource = usage(cumulative)
    total = resource["wall_ms"]
    # Client latency includes transport. No active generation time or price is inferred.
    duration = (total / 1000 / len(wave) if total is not None and
                resource["sessions"] == len(cumulative) and not resource["wall_ms_missing"] else None)
    return dict(cumulative=resource, seconds_per_start=duration,
                latency_score=percent(120 / (120 + duration)) if duration is not None else None,
                **aggregate(wave))


def summarize(plan, client, attempts, evidence):
    services, overall, changes, pairs = [], [], [], []
    steps = sorted({r["step"] for r in attempts})
    models = plan["models"]
    case_ids = sorted(plan["banks"])
    for model in models:
        own = [r for r in attempts if r["model"] == model]
        for step in steps:
            wave = [r for r in own if r["step"] == step]
            cumulative = [r for r in own if r["step"] <= step]
            overall.append(dict(model=model, step=step, **metrics(wave, cumulative)))
            for case in case_ids:
                cell = [r for r in wave if r["case"] == case]
                history = [r for r in cumulative if r["case"] == case]
                services.append(dict(model=model, case=case, step=step, **metrics(cell, history)))
        for first, last in itertools.combinations(steps, 2):
            changes.append(dict(model=model, **transitions(own, first, last)))
    for step in steps:
        wave = [r for r in attempts if r["step"] == step]
        for left, right in itertools.combinations(models, 2):
            pairs.append(dict(step=step, **paired(wave, case_ids, left, right, plan["seed"])))
    directory = []
    for case in case_ids:
        n, module = cases.APPLICATIONS[case]
        directory.append(dict(case=case, product=module.PRODUCT, mode=cases.mode(n),
                              title=module.BRIEFS[n].split(".")[0]))
    return dict(profile=plan["profile"], kit=plan["kit"], panel=plan["panel"], client=client, directory=directory,
                study=pin(plan), evidence=evidence, models=models, steps=steps, starts=plan["starts"],
                cases=case_ids, totals=aggregate(attempts), overall=overall, by_case=services,
                revisions=changes, pairs=pairs, attempts=attempts)


def num(value):
    return "—" if value is None else f"{value:.2f}"


def tokens(usage_, key):
    value = usage_[key]
    if value is None:
        return "—"
    return f"{value:,}" + ("*" if usage_.get(key + "_missing") else "")


def tty(data):
    n = len(data["cases"])
    lines = [f"EDEN   /   Fictional {data['panel']}   /   Kit {data['kit']}",
             f"{n} case(s) · {100*n:,} distinct scored requests · {data['starts']} start(s)",
             f"Evidence SHA-256 {data['evidence']}"]
    for step in data["steps"]:
        lines += ["", ("FIRST SUBMISSION" if step == 1 else f"REVISION {step-1}"),
                  "Model            Score   Behavior  Keep    Fix     Seen  Pass Build Joint   Miss Valid  Median"]
        for r in data["overall"]:
            if r["step"] != step:
                continue
            wall = r["usage"]["median_ms"]
            sec = f"{wall/1000:.1f}s" if wall is not None else "—"
            seen = f"{r['measured']}/{r['scheduled']}"
            counts = Counter(r["counts"])
            misses = counts["misses"] if r["measured"] else "—"
            valid = counts["valid_failures"] if r["measured"] else "—"
            lines.append(f"{r['model']:<16} {num(r['score']):>6}    {num(r['behavior']):>6}  "
                         f"{num(r['preservation']):>6} {num(r['remediation']):>6} {seen:>7}"
                         f" {r['strict']:>4}  {r['eligible']:>4}  {r['joint']:>4}  "
                         f"{misses:>5} {valid:>5} {sec:>7}")
        for row in data["overall"]:
            if row["step"] == step and row["unknown"]:
                lo, hi = row["bounds"]
                lines.append(f"  {row['model']} · {row['unknown']} unresolved · score bounds {lo:.2f} to {hi:.2f}")
    if data["revisions"]:
        lines.extend(["", "FIRST TO FINAL       Fixed  Regressed  Unpaired  Sources recovered / broken"])
        for r in data["revisions"]:
            if r["first"] == 1 and r["last"] == 3:
                lines.append(f"{r['model']:<17} {r.get('fixed',0):>7} {r.get('regressed',0):>10}"
                             f" {r.get('unpaired',0):>9} {r.get('recovered_sources',0):>10} / {r.get('broken_sources',0)}")
    if data["totals"]["usage"]["sessions"]:
        lines += ["", "ALL SESSIONS         Input        Output        Cached      Reasoning   Client seconds/start"]
        for r in data["overall"]:
            if r["step"] == data["steps"][-1]:
                numbers = " ".join(f"{tokens(r['cumulative'], k):>13}" for k in comparative.TOKENS)
                lines.append(f"{r['model']:<16}{numbers}  {num(r['seconds_per_start']):>12}")
        total = data["totals"]["usage"]
        lines += [f"{total['sessions']:,} sessions · {tokens(total,'input_tokens')} input + "
                  f"{tokens(total,'output_tokens')} output · {tokens(total,'tokens')} total tokens",
                  "Cached and reasoning tokens are subsets. * indicates partial coverage. Price unavailable."]
    lines += ["", "Score averages starts, counting confirmed source or answer failure as zero.",
              "Behavior averages measured patch scores. Keep and Fix show preservation and remediation.",
              "Seen is measured / scheduled. Pass requires all 100. Build counts isolated eligibility.",
              "Joint requires both. Miss counts incorrect interventions. Valid counts errors on valid inputs.",
              "A dash means unavailable. Timing is client wall time. No installed qualification."]
    if data["panel"] == "saved":
        row = data["attempts"][0]
        lines.append(f"Observer {row['observer']} · CLI {row['build']} · {row['runtime'] or 'unchecked'}")
        # Never copy untrusted diagnostics or terminal escapes into the operator cast.
        if row["reasons"]:
            lines.append("See the private report.json for exact diagnostics.")
    return ("\n".join(lines) + "\n").encode()


def table(headers, rows):
    out = io.StringIO()
    writer = csv.writer(out, lineterminator="\n")
    writer.writerow(headers)
    writer.writerows(rows)
    return out.getvalue().encode()


def requests(attempts, banks):
    panels = {case: [r for r in bank["rows"] if r["selected"]] for case, bank in banks.items()}
    for trial in attempts:
        for i, row in enumerate(panels[trial["case"]], 1):
            target = cases.action(row["body"], row["expected"])
            error = trial["errors"].get(str(i))
            actual = error[0] if error else target if trial["measured"] else "unknown"
            yield [trial["index"], trial["case"], i, row["group"], row["family"], target, actual,
                   "|".join(error[1:]) if error else "" if trial["measured"] else "unmeasured"]


def exports(data, banks):
    cols = ("index model case start step outcome observer build runtime measured intelligence score preservation remediation "
            "strict eligible joint parity elapsed_ms patch_sha256 cast").split()
    usage_cols = [*comparative.TOKENS, "model_calls", "tool_calls", "wall_ms", "billed_usd"]
    counts = "correct unchanged false_refusals valid_failures misses repairs exact refusals refused premature".split()
    def line(r):
        return ([r[k] for k in cols] + [(r["usage"] or {}).get(k) for k in usage_cols]
                + [r["counts"].get(k, 0) if r["measured"] else None for k in counts])
    return {"attempts.csv": table(cols + usage_cols + counts, (line(r) for r in data["attempts"])),
            "requests.csv": table(["attempt", "case", "request", "group", "family", "expected", "actual", "errors"],
                                  requests(data["attempts"], banks))}


def html_view(data):
    # A one-line diagnostic is text only. Keep submissions, request bodies and full logs out.
    safe = {k: v for k, v in data.items() if k != "attempts"}
    safe["issues"] = [{k: row[k] for k in ("index", "model", "step", "start", "case", "diagnosis")}
                      for row in data["attempts"] if row["diagnosis"]]
    packed = b.encode(safe).decode().replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026")
    page = b.read(b.ROOT / "synthetic.html").decode()
    return page.replace("@@DATA@@", packed).replace("@@TEXT@@", html.escape(tty(data).decode())).encode()


def render(plan, banks, client, attempts, evidence):
    data = summarize(plan, client, attempts, evidence)
    files = {"report.json": b.encode(data), "REPORT.txt": tty(data), "index.html": html_view(data),
             **exports(data, banks)}
    files["SHA256SUMS"] = "".join(f"{b.digest(raw)}  {name}\n" for name, raw in sorted(files.items())).encode()
    return files
