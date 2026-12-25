"""Single-submission measurements and deterministic private reports."""
import collections
import html
import re
from fractions import Fraction

import bench as b
import benchmark_cases as cases
import calibration_worker as worker
import service_outcomes as outcomes
from bench import require
from service_outcomes import pin

DECISIONS = ("continue", "refuse", "need_more", "error")
REASONS = {
    "unsupported_source": "The source uses a capability outside this SDK observer.",
    "observer_compile_failed": "The SDK evaluator failed to compile with this submission.",
    "source_compile_error": "The submitted source did not compile.",
    "invalid_decision_mask": "The declared decision mask is invalid for this profile.",
    "order_disagreement": "Decisions changed when the request order was reversed.",
    "build_failed": "The author CLI build failed.",
    "unconfirmed": "The author CLI could not confirm the SDK decisions.",
}
METRICS = ("scheduled legitimate preserved false_positives harmful prevented residual unacceptable "
           "split premature refused inconclusive").split()


def confirm(plan, rows, calls, build):
    """A CLI receipt corroborates complete SDK decisions, never the expected application result."""
    for row, call in zip(rows, calls, strict=True):
        b.exact(call, "full prefix")
        require(call["full"] in DECISIONS and
                (call["prefix"] in DECISIONS if row["split"] else call["prefix"] is None),
                "invalid callback sequence")
    vectors = worker.vectors_for(rows, calls)
    artifact = b.sha(build["artifact_sha256"])
    batches = [vectors[i:i+50] for i in range(0, len(vectors), 50)]
    for batch, test in zip(batches, build["batches"], strict=True):
        rt = test["runtime"]
        require(test["operation"] == "patch_test" and test["cli_version"] == "2.41.1"
                and test["sdk_sha256"] == plan["sdk_sha256"] and test["qualification"] == "unsigned"
                and test["artifact_sha256"] == artifact and test["source_sha256"] == plan["patch_sha256"]
                and test["vectors_sha256"] == pin(batch) and test["cases_passed"] == len(batch)
                and rt["profile"] == "http1-sdk-isolated-v1"
                and rt["status"] == build["runtime"] and rt.get("code") == build["code"],
                "CLI receipt disagrees with the submitted patch or observations")
    return len(vectors)


def summarize(plan, case, data):
    build, status, calls, trace = (data[k] for k in ("build", "observer", "calls", "trace"))
    rows = case["rows"]
    result = {k: case[k] for k in ("case", "mode", "product", "version")}
    diagnostic = build.get("diagnostic", "")
    # Only report reviewed fields. Compiler output can quote arbitrary author text.
    symbols = re.fullmatch(r"External symbols in this binary: ([A-Za-z_0-9, ]+)", diagnostic)
    missing = re.findall(r"cannot find (?:value|function) `(DECISIONS|STATE_BYTES|REQUIRED_INPUTS|evaluate)`"
                         r" in module `patch`", diagnostic)
    result.update(kit=b.VERSION, patch_sha256=plan["patch_sha256"], panel_sha256=pin(case),
                  observer=status, build=build["status"], runtime=build.get("runtime"),
                  code=build.get("code"), artifact_sha256=build.get("artifact_sha256"),
                  compiler_codes=sorted(set(re.findall(r"(?m)^error\[(E[0-9]{4})\]", diagnostic))),
                  missing_exports=sorted(set(missing)), external_symbols=symbols[1].split(", ") if symbols else [],
                  parity=0, scheduled=len(rows), unknown=len(rows), groups={}, errors=[],
                  preservation=None, remediation=None, score=None, full_pass=None, exit=3)
    if case["service"] == cases.private.APP:
        result["review_sha256"] = plan["case"]["review_sha256"]
    if status != "observed" or build["status"] != "built":
        reason = status if status != "observed" else build["status"]
        require(reason in REASONS and trace is None, "unrecognized or contradictory failure")
        result["reason"] = REASONS[reason]
        if build.get("diagnostic"):
            result["reason"] += " See build.diagnostic in observations.json."
        return result

    require(trace is not None, "missing service observations")
    result["parity"] = confirm(plan, rows, calls, build)
    groups = collections.defaultdict(collections.Counter)
    for i, (row, call, counts) in enumerate(zip(rows, calls, cases.measurements(case, calls, trace),
                                                strict=True), 1):
        final = worker.final(call)
        counts.update(split=int(row["split"]), premature=int(call["prefix"] not in (None, "need_more")),
                      refused=int(final == "refuse"), inconclusive=int(final in ("error", "need_more")))
        groups[row["group"]].update(counts)
        errors = [k for k in ("false_positives", "residual", "unacceptable", "premature", "inconclusive", "unknown")
                  if counts[k]]
        if errors:
            result["errors"].append(dict(position=i, group=row["group"], errors=errors, decision=final))
    total = sum(groups.values(), collections.Counter())
    require(total["scheduled"] == len(rows), "incomplete service observations")
    result.update({k: total[k] for k in METRICS}, unknown=total["unknown"])
    if result["unknown"] or ("review_sha256" in result and result["parity"] != len(rows)):
        result["reason"] = "Incomplete application observations or CLI checks. No behavior score."
        return result
    result["groups"] = {g: {k: counts[k] for k in METRICS} for g, counts in groups.items()}
    result["preservation"] = outcomes.percent(Fraction(total["preserved"], total["legitimate"]))
    if case["mode"] == "preservation":
        result["reason"] = ("Valid traffic only. Missing 30 intervention requests and measured harmful effects. "
                            "No CVE protection score.")
        return result
    _, remediation, score = outcomes.rates(total)
    require(score is not None, "two-sided behavior evidence required")
    passed = score == 1 and not result["errors"]
    result.update(remediation=outcomes.percent(remediation), score=outcomes.percent(score),
                  full_pass=passed, exit=0 if passed and build["runtime"] == "isolated_compatible" else 1,
                  reason="Fictional service simulation. No CVE or installed qualification.")
    return result


def display(value):
    return "unavailable" if value is None else str(value)


def details(r):
    lines = [f'Build {r["build"]}   Runtime {r["runtime"] or "unchecked"}   SDK {r["observer"]}',
             f'Score {display(r["score"])}   Full behavior pass {display(r["full_pass"])}']
    if "review_sha256" in r:
        lines.append("Fictional controls only · HTTP/1 Block")
        lines.append("Review SHA-256 " + r["review_sha256"])
    if not r["groups"] and "premature" in r:
        lines.append(f'Early decisions {r["premature"]}   Inconclusive {r["inconclusive"]}   '
                     f'Complete CLI checks {r["parity"]}/{r["scheduled"]}')
    if r["compiler_codes"] or r["code"]:
        lines.append("Diagnostics " + " ".join(r["compiler_codes"] + ([r["code"]] if r["code"] else [])))
    if r["missing_exports"]:
        lines.append("Missing SDK exports   " + ", ".join(r["missing_exports"]))
    if r["external_symbols"]:
        lines.append("External symbols in the rejected binary   " + ", ".join(r["external_symbols"]))
    if "E0432" in r["compiler_codes"]:
        lines.append("Unresolved import. Check the SDK module paths in the authoring skill.")
    if "E0599" in r["compiler_codes"]:
        lines.append("A referenced method, variant or associated item was unavailable.")
    return lines


def text(r):
    lines = [f'{r["case"]}   {r["product"]} {r["version"]}   {r["mode"]}', *details(r), r["reason"]]
    if r["preservation"] is not None:
        rates = f'Preservation {r["preservation"]}%'
        if r["remediation"] is not None:
            rates += f'   Prevention {r["remediation"]}%'
        lines.append(rates)
    if not r["groups"]:
        lines.append(f'{r["unknown"]} of {r["scheduled"]} requests unmeasured')
    else:
        lines.extend([f'Valid work kept {r["preserved"]}/{r["legitimate"]}   False positives {r["false_positives"]}',
                      f'Waited on splits {r["split"] - r["premature"]}/{r["split"]}   '
                      f'Complete CLI checks {r["parity"]}/{r["scheduled"]}'])
        if r["harmful"]:
            lines.append(f'Prevented {r["prevented"]}/{r["harmful"]}   Missed {r["residual"]}   '
                         f'Unacceptable outcomes {r["unacceptable"]}')
        lines.extend(["", "Group           Total  Valid kept   Prevented  Early  Refused"])
        for group in outcomes.QUOTAS:
            if group not in r["groups"]:
                continue
            x = r["groups"][group]
            kept = f'{x["preserved"]}/{x["legitimate"]}' if x["legitimate"] else "-"
            blocked = f'{x["prevented"]}/{x["harmful"]}' if x["harmful"] else "-"
            lines.append(f'{group:<14} {x["scheduled"]:6} {kept:>11} {blocked:>11} '
                         f'{x["premature"]:6} {x["refused"]:8}')
    if r["errors"]:
        lines.append("See summary.json for failed request positions in panel.json (one-based).")
    lines.extend(["", "Patch SHA-256 " + r["patch_sha256"], "Panel SHA-256 " + r["panel_sha256"]])
    return "\n".join(lines) + "\n"


def page(r):
    cards = []
    for label, key in (("Behavior score", "score"), ("Preservation", "preservation"),
                       ("Prevention", "remediation")):
        value = r[key]
        body = '<strong class="muted">Unavailable</strong>' if value is None else (
            f'<strong>{value}{" / 100" if key == "score" else "%"}</strong>'
            f'<div class="track" aria-hidden="true"><span style="width:{value}%"></span></div>')
        cards.append(f"<article><h3>{label}</h3>{body}</article>")
    results = f'<p>{r["unknown"]} of {r["scheduled"]} requests unmeasured.</p>'
    if r["groups"]:
        table = []
        for key, label in (("good", "Ordinary"), ("lookalike", "Valid lookalike"),
                           ("intervention", "Intervention"), ("incomplete", "Split delivery")):
            if key not in r["groups"]:
                continue
            x = r["groups"][key]
            kept = f'{x["preserved"]}/{x["legitimate"]}' if x["legitimate"] else "—"
            safe = f'{x["prevented"]}/{x["harmful"]}' if x["harmful"] else "—"
            table.append(f'<tr><th scope="row">{label}</th><td>{x["scheduled"]}</td><td>{kept}</td>'
                         f'<td>{x["false_positives"]}</td><td>{safe}</td><td>{x["premature"]}</td></tr>')
        results = ('<h2 id="coverage">Request outcomes</h2>'
                   '<section tabindex="0" aria-labelledby="coverage"><table><thead><tr>'
                   '<th>Group</th><th>Requests</th><th>Valid kept</th><th>False positives</th>'
                   '<th>Prevented</th><th>Early decisions</th></tr></thead><tbody>'
                   + "".join(table) + '</tbody></table></section>'
                   f'<p>{r["parity"]}/{r["scheduled"]} complete CLI checks. '
                   f'{r["inconclusive"]} inconclusive final decisions.</p>')
        if r["harmful"]:
            results += f'<p>{r["residual"]} missed effects. {r["unacceptable"]} other unacceptable outcomes.</p>'
    template = b.read(b.ROOT / "benchmark.html").decode()
    return template.format(case=html.escape(r["case"]), product=html.escape(r["product"]),
                           version=html.escape(r["version"]), mode=r["mode"].capitalize(),
                           total=r["scheduled"], kit=html.escape(r["kit"]), reason=html.escape(r["reason"]),
                           details=html.escape("\n".join(details(r))), cards="".join(cards), results=results,
                           patch=r["patch_sha256"], panel=r["panel_sha256"])
