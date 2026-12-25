"""Recompute fictional calibration scores and paired changes from verified records."""
import collections
import csv
from html import escape
import io
import itertools
import statistics

import bench as b
import calibration_cases as cases
import calibration_worker as worker
import comparative
import outcome_report
import recording
import service_outcomes as outcomes
from bench import require
from service_outcomes import pin

STEPS = outcome_report.STEPS


def usage(attempts):
    called = [a["usage"] for a in attempts if a["usage"]]
    counters = {}
    for token in comparative.TOKENS:
        known = [u[token] for u in called if u[token] is not None]
        counters[token] = sum(known) if known else None
        counters[token + "_missing"] = len(called) - len(known)
    values = [u["wall_ms"] for u in called]
    parts = [counters[k] for k in ("input_tokens", "output_tokens")]
    return dict(**counters, sessions=len(called), scheduled_sessions=len(attempts),
                tokens=sum(parts) if None not in parts else None, billed_usd=None,
                median_ms=statistics.median(values) if values else None,
                submitted=sum(a["outcome"] == "submitted" for a in attempts),
                built=sum(a["build"] in ("built", "unconfirmed") for a in attempts),
                compatible=sum(a["runtime"] == "isolated_compatible" for a in attempts),
                full_passes=sum(a["full_pass"] for a in attempts))


def describe(index, key, record, prepared, bank):
    case, model, start, step = key
    if record:
        entry, check, trace = record
        build = check["build"]
        reasons = [*entry["diagnostics"], build.get("code"), build.get("diagnostic"),
                   (trace.get("parity") or {}).get("diagnostic")]
        examples = worker.examples([x for x in bank["rows"] if x["practice"]], check["calls"])
    else:
        entry = dict(outcome="unstarted", answer=None, usage=None)
        build = dict(status="unstarted")
        trace = dict(observer="unstarted", calls=[], rows=[])
        reasons, examples = [], []
    found = {r["sample_sha256"]: r for r in trace["rows"]}
    groups = outcomes.measure(prepared, found)
    counts = sum(groups.values(), collections.Counter())
    rates = outcomes.summarize(model, step, {case: counts})
    errors = {}
    for pos, (sample, expected) in enumerate(prepared.items(), 1):
        if sample not in found:
            continue
        result = outcomes.measure({sample: expected}, found)[expected[0]]
        for code in ("false_positives", "residual", "unacceptable"):
            if result[code]:
                errors[str(pos)] = code
    premature = sum(x["prefix"] not in (None, "need_more") for x in trace["calls"])
    return dict(**rates, index=index, service=case, start=start, outcome=entry["outcome"],
                patch_sha256=b.digest(entry["answer"]["source"].encode()) if entry["answer"] else None,
                observer=trace["observer"], build=build["status"], runtime=build.get("runtime"),
                reasons=[x for x in reasons if x], practice_examples=len(examples),
                usage=entry["usage"], groups=groups, errors=errors, premature=premature,
                full_pass=rates["score"] == 100 and not premature,
                cast=f"attempts/{index:03d}/terminal.cast" if record else None), counts


def transitions(trials, first, last):
    old = {(x["service"], x["start"]): x for x in trials if x["attempt"] == first}
    counts = dict(fixed=0, regressed=0, still_wrong=0, still_correct=0, unknown=0)
    for row in trials:
        if row["attempt"] != last:
            continue
        prior = old[row["service"], row["start"]]
        if prior["unknown"] or row["unknown"]:
            counts["unknown"] += row["scheduled"]
        else:
            before, after = set(prior["errors"]), set(row["errors"])
            counts["fixed"] += len(before - after)
            counts["regressed"] += len(after - before)
            counts["still_wrong"] += len(before & after)
            counts["still_correct"] += row["scheduled"] - len(before | after)
    return dict(first=first, last=last, **counts)


def summarize(seal, plan, banks, client, records):
    prepared = {k: outcomes.prepare(k, v["panel"]) for k, v in banks.items()}
    grouped = collections.defaultdict(collections.Counter)
    attempts, overall, by_case, pairs = [], [], [], []
    for i, key in enumerate(plan["schedule"], 1):
        case, model, start, step = key
        record = records[i-1] if i <= len(records) else None
        row, counts = describe(i, key, record, prepared[case], banks[case])
        grouped[case, model, step].update(counts)
        attempts.append(row)
    for model in plan["models"]:
        trials = [x for x in attempts if x["model"] == model]
        for step in STEPS:
            wave = [x for x in trials if x["attempt"] == step]
            cells = {c: grouped[c, model, step] for c in banks}
            overall.append(dict(**outcomes.summarize(model, step, cells), **usage(wave)))
            for case, counts in cells.items():
                by_case.append(dict(**outcomes.summarize(model, step, {case: counts}), service=case))
        for first, last in itertools.combinations(STEPS, 2):
            pairs.append(dict(model=model, **transitions(trials, first, last)))
    return dict(profile=plan["profile"], kit=plan["kit"], registered=False, mode=plan["mode"],
                plan_sha256=pin(plan), seal_sha256=seal, client=client, starts=plan["starts"],
                frozen_at=plan["frozen_at"], models=plan["models"], distinct_requests=200,
                totals=usage(attempts), overall=overall, by_service=by_case, pairs=pairs, attempts=attempts)


def display(n):
    return "—" if n is None else f"{n:,}"


def seconds(ms):
    return "—" if ms is None else f"{ms / 1000:.2f}"


def tokens(row, name):
    value = display(row[name])
    return value + ("+" if row[name] is not None and row[name + "_missing"] else "")


def format_row(row):
    kept = f'{row["preserved"]}/{row["legitimate"]}' if not row["unknown"] else "—"
    safe = f'{row["prevented"]}/{row["harmful"]}' if not row["unknown"] else "—"
    any_observed = row["scheduled"] > row["unknown"]
    return (STEPS[row["attempt"]], outcome_report.display(row["score"]), kept, safe,
            row["false_positives"] if any_observed else "—",
            row["residual"] + row["unacceptable"] if any_observed else "—", row["unknown"])


def text_view(report):
    totals = report["totals"]
    lines = ["EDEN   /   SIGNED-IN CALIBRATION                         FICTIONAL SERVICES",
             "Block · 2 services · 100 requests each · client default effort · no CVE grade",
             "Keep = valid work preserved. Stop = incorrect orders safely prevented.",
             "FP = valid work lost. Miss = residual effect or unacceptable outcome.",
             "Missing results withhold scores. A full pass also requires correct deferral.",
             "Rates use repeated observations of 200 distinct inputs. No ranking."]
    for model in report["models"]:
        rows = [r for r in report["overall"] if r["model"] == model]
        lines.extend(["", model, "Submission    /100      Keep      Stop     FP  Miss  Missing   Full passes"])
        for row in rows:
            lines.append("{:<11} {:>6} {:>9} {:>9} {:>6} {:>5} {:>8} {:>7}/{:<3}".format(
                *format_row(row), row["full_passes"], row["scheduled_sessions"]))
        lines.extend(["", "Submission    Calls   Sent  Built  Compatible    Input   Output   Median s"])
        for r in rows:
            lines.append("{:<11} {:>4}/{:<3} {:>5} {:>6} {:>11} {:>9} {:>8} {:>10}".format(
                STEPS[r["attempt"]], r["sessions"], r["scheduled_sessions"], r["submitted"],
                r["built"], r["compatible"], tokens(r, "input_tokens"), tokens(r, "output_tokens"),
                seconds(r["median_ms"])))
        lines.append("Paired service changes              Fixed   Regressed   Still wrong  Unknown")
        for p in report["pairs"]:
            if p["model"] == model:
                label = STEPS[p["first"]] + " to " + STEPS[p["last"]]
                lines.append(f'{label:<32} {p["fixed"]:>8} {p["regressed"]:>11} '
                             f'{p["still_wrong"]:>13} {p["unknown"]:>8}')
    lines.extend(["", f'Sessions {totals["sessions"]}/{totals["scheduled_sessions"]}. '
                  f'Input {tokens(totals, "input_tokens")}. Output {tokens(totals, "output_tokens")}.',
                  "A trailing + marks a lower bound. Cached and reasoning tokens are subsets.",
                  "Price unavailable. Time includes the client. Sent counts source submissions.",
                  "See summary.json for per-service results, failure reasons and replay paths.",
                  "Plan " + report["plan_sha256"], "Seal " + report["seal_sha256"]])
    return "\n".join(lines) + "\n"


def table(headers, rows):
    heads = "".join(f'<th scope="col">{escape(k)}</th>' for k in headers)
    body = "".join("<tr>" + "".join(f"<td>{escape(str(x))}</td>" for x in line) + "</tr>"
                   for line in rows)
    return (f'<div class="scroll" tabindex="0"><table><thead><tr>{heads}</tr></thead>'
            f'<tbody>{body}</tbody></table></div>')


def chart(rows):
    groups = []
    for model, values in itertools.groupby(rows, key=lambda x: x["model"]):
        bars = []
        for row in values:
            score = row["score"]
            width = score if score is not None else 0
            value = outcome_report.display(score)
            bars.append(f'<div class="bar"><span>{STEPS[row["attempt"]]}</span>'
                        f'<i aria-hidden="true"><b style="width:{width}%"></b></i>'
                        f'<strong>{value}</strong></div>')
        groups.append(f'<article><h3>{escape(model)}</h3>{"".join(bars)}</article>')
    return '<div class="chart">' + "".join(groups) + "</div>"


def results(rows):
    return table(["Model", "Submission", "Score", "Kept", "Stopped", "False positives",
                  "Misses", "Unknown", "Preservation", "Remediation"],
                 ([r["model"], *format_row(r), outcome_report.display(r["preservation"]),
                   outcome_report.display(r["remediation"])] for r in rows))


def html_view(data):
    totals = data["totals"]
    overall = data["overall"]
    pairs = table(["Model", "From", "To", "Fixed", "Regressed", "Still wrong", "Still correct", "Unknown"],
                  ([p["model"], STEPS[p["first"]], STEPS[p["last"]], p["fixed"], p["regressed"],
                    p["still_wrong"], p["still_correct"], p["unknown"]] for p in data["pairs"]))
    efficiency = table(["Model", "Submission", "Calls", "Submitted", "Built", "Compatible", "Full pass",
                        "Input", "Output", "Median s", "Price"],
                       ([r["model"], STEPS[r["attempt"]], f'{r["sessions"]}/{r["scheduled_sessions"]}',
                         r["submitted"], r["built"], r["compatible"], r["full_passes"],
                         tokens(r, "input_tokens"), tokens(r, "output_tokens"), seconds(r["median_ms"]),
                         "Unknown"] for r in overall))
    sections = []
    for name, brief in cases.BRIEFS.items():
        rows = [r for r in data["by_service"] if r["service"] == name]
        sections.append(f'<details><summary>{escape(brief["product"])}</summary>'
                        f'{chart(rows)}{results(rows)}</details>')
    attempts = []
    for a in data["attempts"]:
        values = [f'{a["index"]:03}', a["model"], a["service"], str(a["start"]), STEPS[a["attempt"]],
                  a["outcome"], a["build"], a["runtime"] or "—", a["observer"],
                  outcome_report.display(a["score"]), f'{a["premature"]} early']
        issue = " · ".join(a["reasons"]) or "No further diagnostic recorded."
        attempts.append(f'<details><summary>{escape(" · ".join(values))}</summary>'
                        f'<pre>{escape(issue)}</pre><code>{escape(a["cast"] or "No session")}</code></details>')
    template = b.read(b.ROOT / "calibration.html").decode()
    return template.format(kit=escape(data["kit"]), date=escape(data["frozen_at"][:10]),
                           runs=totals["sessions"], planned=totals["scheduled_sessions"],
                           starts=data["starts"], inputs=tokens(totals, "input_tokens"),
                           outputs=tokens(totals, "output_tokens"), charts=chart(overall),
                           score_table=results(overall), pairs=pairs, costs=efficiency,
                           services="".join(sections), attempts="".join(attempts),
                           plan=data["plan_sha256"], seal=data["seal_sha256"])


def publish(out, seal, plan, banks, client, records):
    require(not out.exists(), "choose a new report location")
    data = summarize(seal, plan, banks, client, records)
    text = text_view(data)
    files = {"report.txt": text.encode(), "index.html": html_view(data).encode(),
             "summary.json": b.encode(data)}
    buf = io.StringIO()
    writer = csv.writer(buf)
    columns = "index model service start attempt outcome observer build runtime score false_positives " \
              "residual unacceptable unknown premature full_pass cast"
    fields = [*columns.split(), *comparative.TOKENS, "wall_ms", "billed_usd"]
    writer.writerow(fields)
    for a in data["attempts"]:
        record = dict(a, **(a["usage"] or {}))
        writer.writerow([record.get(k) for k in fields])
    files["attempts.csv"] = buf.getvalue().encode()
    files["SHA256SUMS"] = "".join(f"{b.digest(raw)}  {name}\n" for name, raw in sorted(files.items())).encode()
    recording.keep(out, ".", files)
    print(text, end="")
