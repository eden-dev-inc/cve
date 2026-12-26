"""Deterministic, script-free local views of the Pi data exports."""
from html import escape


def cell(value):
    return "—" if value is None else escape(str(value))


def table(headings, rows):
    head = "".join(f'<th scope="col">{cell(label)}</th>' for label in headings)
    body = "".join("<tr>" + "".join(f"<td>{cell(v)}</td>" for v in row) + "</tr>" for row in rows)
    return f'<div class="scroll"><table><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table></div>'


def money(value):
    return None if value is None else f"${value:,.6f}"


def interval(pair):
    return None if pair is None else f"{pair[0]:.1%} to {pair[1]:.1%}"


def page(title, state, digest, facts, body):
    cards = "".join(f"<div><dt>{cell(k)}</dt><dd>{cell(v)}</dd></div>" for k, v in facts)
    style = """
    *{box-sizing:border-box}body{margin:0;background:#f4f6f5;color:#162f32;
    font:16px/1.5 system-ui,sans-serif;font-variant-numeric:tabular-nums}
    main{max-width:1180px;padding:clamp(16px,4vw,48px);margin:auto}
    header{border-top:5px solid #08765f;padding-top:20px;color:#006750;letter-spacing:.09em;
    font-size:.78rem;text-transform:uppercase;font-weight:700}
    h1{font-size:clamp(1.7rem,5vw,3.2rem);line-height:1.15;letter-spacing:-.04em;margin:.4em 0}
    h2{margin:32px 0 10px;font-size:1.25rem}p{max-width:82ch;color:#385456}
    dl{display:grid;grid-template-columns:repeat(auto-fit,minmax(155px,1fr));gap:10px;margin:26px 0}
    dl div,.scroll{background:white;border:1px solid #d4dfdc;border-radius:10px}
    dl div{padding:16px}dt{font-size:.82rem;color:#406060}dd{margin:3px 0 0;font-size:1.35rem;font-weight:650}
    .scroll{overflow:auto}table{width:100%;border-collapse:collapse;white-space:nowrap;font-size:.88rem}
    th,td{padding:11px 14px;text-align:right;border-bottom:1px solid #e2eae8}
    tr>:first-child{text-align:left}th{background:#deede7}tbody tr:hover{background:#f2f8f4}
    code,h1{overflow-wrap:anywhere}footer{margin-top:32px;font-size:.85rem;color:#385456}
    @media print{main{padding:0}.scroll{overflow:visible}table{font-size:8pt}td,th{padding:4px}}
    """
    return f"""<!doctype html>
<html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<title>{cell(title)} · Sphinx</title><style>{style}</style>
<main><header>Eden Sphinx &nbsp; / &nbsp; Pi benchmark &nbsp; / &nbsp; {cell(state)}</header>
<h1>{cell(title)}</h1><dl>{cards}</dl>{body}
<footer>Round SHA-256 <code>{cell(digest)}</code><p>Prior exposure can affect results.
A dash marks an unavailable measurement. Tier 2 credit requires independent installed evidence.
Application protection is measured separately.</p></footer></main></html>
""".encode()


def study(summary, rows):
    plan, metrics = summary["plan"], summary["metrics"]
    title = plan["model"]["provider"] + "/" + plan["model"]["snapshot"]
    state = {"dry_run": "Offline rehearsal", "submitted": "Awaiting review", "ranked": "Reviewed"}
    ranked = summary["state"] == "ranked"
    facts = [("Scheduled", len(rows)), ("Pending", metrics["pending"]),
             ("Tier 2 passes", metrics["passes"] if ranked else None),
             ("Median time (ms)", metrics["median_wall_ms"]), ("Total USD", money(metrics["total_usd"]))]
    body = f"""<p>{cell(plan["round"]["cohort"].title())} cohort · Pi {cell(summary['harness_version'])} · Node {cell(plan['runtime']['node'])} ·
Prior exposure {cell(plan['exposure'])} · Study <code>{cell(plan['study_id'])}</code></p>"""
    if "fireworks" in plan["round"]:
        body += "<p>Internal study · Keep this report private pending review. USD values are estimates.</p>"
        quality = metrics["quality"]
        body += (f'<p>Blinded engineering reviews cover {cell(quality["rated"])} of '
                 f'{cell(quality["submitted"])} submitted sources. Ratings do not affect pass counts.</p>')
    if "target" in plan["round"]:
        target = plan["round"]["target"]
        archive = plan["round"]["grading"]["image_archive_sha256"]
        body += (f'<p>Sphinx {cell(target["version"])} · {cell(target["edition"])} · '
                 f'{cell(target["platform"])} · {cell(target["workspace"])}<br>'
                 f'Image archive <code>{cell(archive or "unassigned")}</code><br>'
                 f'SDK <code>{cell(plan["sdk_sha256"])}</code></p>')
    if not ranked:
        body += "<p>Unranked. Generation outcomes alone cannot establish protection.</p>"
    if "scheduled_groups" in metrics:
        labels = {"continue": "Allow ordinary traffic", "refuse": "Refuse a scoped operation",
                  "need_more": "Wait for more input", "edit": "Apply the exact edit"}
        coverage = []
        for action, label in labels.items():
            correct, count = metrics["observation_groups"][action]
            coverage.append((label, metrics["scheduled_groups"].get(action, 0), count,
                             correct if count else None, count - correct if count else None))
        note = ("A confirmed installation failure can settle an attempt before every group is measured."
                if "install_failed" in metrics["outcomes"] else "Unmeasured groups remain pending.")
        body += f"<h2>Behavioral coverage</h2><p>Counts include all three repetitions. {note}</p>"
        body += table(["Expected behavior", "Scheduled", "Measured", "Matched", "Mismatched"], coverage)
    body += "<h2>Measurements</h2>" + table(["Metric", "Measured", "p10", "Median", "p90"],
        ((name.replace("_", " "), d["n"], d["p10"], d["median"], d["p90"])
         for name, d in sorted(metrics["distribution"].items())))
    body += "<p>USD coverage · " + " · ".join(
        f"{value} {cell(name)}" for name, value in sorted(metrics["coverage"]["cost_basis"].items())) + "</p>"
    body += "<h2>Attempts in collection order</h2>" + table(
        ["Case", "Trial", "Outcome", "Time (ms)", "Input", "Output", "USD", "Source (B)", "ELF (B)"],
        ((r["case"], r["trial"], ", ".join(r["failure_reasons"]) or r["stage"],
          None if r["stage"] == "spend_limit" else r["usage"]["wall_ms"],
          r["usage"]["input_tokens"], r["usage"]["output_tokens"], money(r["usd"]), r["source_bytes"],
          r["build"]["artifact_bytes"] if r["build"] else None) for r in rows))
    return page(title, state[summary["state"]], summary["round_sha256"], facts, body)


def comparison(data):
    systems, order = data["systems"], data["by_pass_count"]
    facts = [("Models", len(order)), (data["cohort"].title() + " CVEs", 12), ("Attempts per model", 36),
             ("Required evidence", "Tier 2")]
    body = "<h2>Reviewed results</h2><p>Equal pass counts share a rank. Prior exposure is self-reported.</p>"
    if data.get("visibility") == "internal":
        body += "<p>Internal comparison · Keep these results private pending review. USD values are estimates.</p>"
    scores = [systems[k]["metrics"]["passes"] for k in order]
    results = []
    for name in order:
        m = systems[name]["metrics"]
        results.append((name, 1 + scores.index(m["passes"]), m["passes"], f"{m['pass_rate']:.1%}",
                        interval(m["case_bootstrap_95"]), m["median_wall_ms"], money(m["usd_per_pass"]),
                        m["median_review_on_pass"], systems[name]["exposure"]))
    body += table(["Model", "Rank", "Passes", "Rate", "95% interval", "Median ms", "USD/pass",
                   "Quality / 8", "Exposure"], results)
    if data.get("visibility") == "internal":
        body += "<h2>Blinded engineering reviews</h2><p>Median ratings use a scale of 0 to 8.</p>"
        body += table(["Model", "Submitted", "Rated", "All sources", "Passing sources"],
                      ((name, m["quality"]["submitted"], m["quality"]["rated"],
                        m["distribution"]["engineering_on_submissions"]["median"], m["median_review_on_pass"])
                       for name in order for m in [systems[name]["metrics"]]))
    body += """<h2>Head to head</h2><p>Each CVE awards one win to the model with more passes across
three attempts. Differences use the left model minus the right. The 95% intervals resample whole
CVEs together, keeping all repetitions. Results apply to this public round.</p>"""
    body += table(["Left", "Right", "Left wins", "Right wins", "Ties", "Difference", "95% interval"],
                  ((p["left"], p["right"], p["left_wins"], p["right_wins"], p["ties"],
                    f'{p["difference"]:+.1%}', interval(p["difference_95"])) for p in data["head_to_head"]))
    body += "<h2>Passes out of three</h2>" + table(["Case", *order],
        ([case, *(systems[m]["metrics"]["matched_by_case"][case]["passes"] for m in order)]
         for case in sorted(systems[order[0]]["metrics"]["matched_by_case"])))
    return page("Model comparison", "Independently reviewed", data["round_sha256"], facts, body)
