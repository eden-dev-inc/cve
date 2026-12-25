"""Private text and standalone HTML views of the same offline service results."""
from html import escape

STEPS = {1: "First", 2: "Revision 1", 3: "Revision 2"}
COLUMNS = ("Model", "Submission", "Preservation", "Remediation", "Score", "Preserved",
           "False positives", "Prevented", "Residual", "Other misses", "Unknown")
NOTE = ("Each CVE has equal weight. The score combines preservation and remediation by harmonic "
        "mean within each CVE. Unknown observations withhold scores. Compare both rates when "
        "they disagree. Price, speed and build eligibility are separate.")


def display(value):
    return "—" if value is None else f"{value:.2f}"


def cells(row):
    return (row["model"], STEPS[row["attempt"]], display(row["preservation"]),
            display(row["remediation"]), display(row["score"]),
            f'{row["preserved"]}/{row["legitimate"]}', str(row["false_positives"]),
            f'{row["prevented"]}/{row["harmful"]}', str(row["residual"]),
            str(row["unacceptable"]), f'{row["unknown"]}/{row["scheduled"]}')


def text_table(rows):
    headings = ("Model", "Submission", "P", "R", "Score", "Kept", "FP", "Safe",
                "Residual", "Other", "Unknown")
    lines = [headings, *map(cells, rows)]
    widths = [max(map(len, column)) for column in zip(*lines)]
    return "\n".join("  ".join(value.ljust(width) if i < 2 else value.rjust(width)
                                for i, (value, width) in enumerate(zip(line, widths)))
                     for line in lines)


def html_table(rows):
    head = "".join(f'<th scope="col">{x}</th>' for x in COLUMNS)
    body = []
    for row in rows:
        fields = []
        for i, value in enumerate(cells(row)):
            bar = ""
            if 2 <= i <= 4 and value != "—":
                bar = f'<span aria-hidden="true" style="width:{value}%"></span>'
            fields.append(f'<td>{escape(value)}{bar}</td>')
        body.append("<tr>" + "".join(fields) + "</tr>")
    return ('<div class="scroll" tabindex="0"><table><thead><tr>' + head +
            '</tr></thead><tbody>' + "".join(body) + "</tbody></table></div>")


def render(report):
    kind = ("Synthetic controls only · No model benchmark" if report["kind"] == "controls-only"
            else "Reviewed offline observations")
    cases = "1 CVE" if report["cases"] == 1 else f'{report["cases"]} CVEs'
    starts = "1 start" if report["starts"] == 1 else f'{report["starts"]} starts'
    scope = f'{report["mode"]} · {cases} · {starts} per CVE · 100 requests per start · 0–100'
    legend = ("Counts cover scheduled requests, legitimate operations and documented effects. "
              "Other misses removed an effect without an acceptable result. "
              "A dash means evidence is incomplete or a denominator is empty.")
    pins = (f'Kit {report["kit"]} · {report["profile"]}\n'
            f'Review {report["review_sha256"]}\nHistory {report["history_sha256"]}')
    text = [kind, scope, NOTE, legend, "P = preservation   R = remediation   FP = false positives"]
    sections = []
    by_case = {}
    for row in report["by_case"]:
        by_case.setdefault(row["cve"], []).append(row)
    for name, rows in [("All cases", report["overall"]), *by_case.items()]:
        text.extend([name, text_table(rows)])
        table = html_table(rows)
        if name == "All cases":
            sections.append(f"<h2>{name}</h2>{table}<h2>By CVE</h2>")
        else:
            sections.append(f"<details><summary>{escape(name)}</summary>{table}</details>")
    text.append(pins)
    html = f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'">
<title>Service outcomes · {escape(report["mode"])}</title>
<style>
*{{box-sizing:border-box}}body{{margin:0;color:#142c27;background:#f9faf7;font:16px/1.5 system-ui,sans-serif}}
main{{max-width:1520px;margin:auto;padding:2rem 3vw}}header,footer{{display:flex;flex-wrap:wrap;
gap:12px;justify-content:space-between;border-bottom:1px solid #bacbc4;padding:1rem 0}}
strong{{color:#714912;background:#f8eccf;border-radius:5px;padding:3px 9px;font-size:.9rem}}
h1{{font-size:clamp(2.6rem,5vw,4.8rem);font-weight:500;letter-spacing:-.05em;margin:2rem 0 0;line-height:1.1}}
h2{{font-weight:550;letter-spacing:-.025em;margin:2rem 0 .75rem}}p{{max-width:78ch}}
.scroll{{overflow:auto;border:1px solid #d5ded9;border-radius:9px;background:white}}
table{{width:100%;border-spacing:0;font-size:.875rem;font-variant-numeric:tabular-nums}}
td,th{{text-align:right;padding:12px 10px;white-space:nowrap}}th{{background:#eef3f0;font-size:.8rem}}
:is(th,td):nth-child(-n+2){{text-align:left}}tr:nth-child(3n+1) td{{border-top:1px solid #cad7d0}}
td span{{display:block;height:5px;margin-top:5px;background:#0a7060;border-radius:2px}}
td:nth-child(4) span{{background:#416aa4}}td:nth-child(5){{min-width:92px;font-weight:700}}
td:nth-child(5) span{{background:#253e35}}details{{border-top:1px solid #d5ded9;padding:12px 0}}
summary{{cursor:pointer;font-weight:550}}details[open] summary{{margin-bottom:1rem}}
footer,small,pre{{color:#456058;font-size:.85rem}}pre{{white-space:pre-wrap;overflow-wrap:anywhere}}
a{{color:#00594b}}a:focus-visible,summary:focus-visible,.scroll:focus-visible{{outline:3px solid #467dca}}
</style></head><body><main>
<header><b>Eden / Private research</b><strong>{kind}</strong></header>
<h1>Service outcomes</h1><p>{scope}</p><p>{NOTE}</p><small>{legend}</small>
{''.join(sections)}
<footer><a href="summary.json">All starts and sampling groups</a>
<a href="report.txt">Text report</a><a href="SHA256SUMS">Checksums</a></footer>
<pre>{escape(pins)}</pre></main></body></html>
"""
    return "\n\n".join(text) + "\n", html
