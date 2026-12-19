"""Describe historical catalogue records without transferring claims to a new build."""

import json
import re
from pathlib import Path


def _read(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8")
    except (OSError, UnicodeError):
        return ""


def _latencies(study: str) -> list[str]:
    # Some reports repeat the first table. Never combine different runs or arms.
    section = re.search(r"^#{2,3} Performance[^\n]*\n(.*?)(?=^#|\Z)", study, re.M | re.S)
    if not section:
        return []
    report = section[1]
    if "gateway.request.baseline" in report:
        instrument, default = "gateway telemetry", ""
    elif "client wall-clock" in report and "in milliseconds" in report:
        instrument, default = "client wall clock including the network hop", " ms"
    else:
        return []
    labels = {
        "Tier 2 — module, benign passes (200)": "Benign requests",
        "Tier 2 — native module, benign passes through (200)": "Benign requests",
        "remediated benign (tier-2 module)": "Benign requests",
        "Tier 2 — module, attack refused": "Refused requests",
        "Tier 2 — native module, attack refused (403)": "Refused requests",
        "attack under remediation": "Attack-shaped requests under remediation",
    }
    table = [line.strip("|").split("|") for line in report.splitlines() if line.startswith("|")]
    if not table or [s.strip() for s in table[0][1:5]] != ["n", "mean", "p50", "p95"]:
        return []
    lines = []
    for cells in table[2:]:
        if len(cells) < 5:
            continue
        label, n, *values = (cell.strip() for cell in cells[:5])
        arm = labels.get(label.replace("**", ""))
        if not arm or not re.fullmatch(r"[1-9][0-9]*", n):
            continue
        if not all(re.fullmatch(r"[0-9]+(?:\.[0-9]+)?(?: ms| µs)?", v) for v in values):
            continue
        if not default and any(" " not in v for v in values):
            continue
        mean, p50, p95 = (v if " " in v else v + default for v in values)
        lines.append(f"- {arm} (Tier 2, {instrument}, n={n}) had mean {mean}, p50 {p50} and p95 {p95}.")
    return lines


def _evaluation(receipt: str, row: dict) -> list[str]:
    try:
        data = json.loads(receipt)
        if (data["schema"] != "eden.t3.module-decision-receipt.v1"
                or data["advisory"] != row["advisory"] or data["module"] != row["module"]):
            return []
        times = [record["evaluate_us"] for record in data["records"]]
    except (ValueError, KeyError, TypeError, RecursionError):
        return []
    if not times or any(type(t) is not int or t < 0 for t in times):
        return []
    return [f"- The [decision receipt](evidence/module-decision-receipt.json) records "
            f"{len(times)} module evaluations ranging from {min(times)} to {max(times)} µs."]


def timings(adapter, row, study):
    """Separate reported latency from individual module measurements."""
    reports = {}
    latency = _latencies(study)
    evaluations = _evaluation(_read(adapter / "evidence/module-decision-receipt.json"), row)
    if latency:
        reports["latency"] = latency
    if evaluations:
        reports["module"] = evaluations
    return reports


def evidence(adapter: Path, row: dict) -> list[str]:
    """Render historical evidence links relative to the adapter README."""
    name = adapter.parent.name.replace("-", "_")
    study_path = f"../../../docs/case-studies/{name}.md"
    same = adapter.parent.name == row.get("advisory") and re.fullmatch(r"[A-Za-z0-9_]+", name)
    study = _read(adapter / study_path) if same else ""
    lines = ["These records describe earlier work. They do not qualify or benchmark this candidate.", ""]
    sources = [f"[{p.stem}](proof/{p.name})" for p in sorted((adapter / "proof").glob("*.lean"))
               if p.is_file() and re.fullmatch(r"[A-Za-z0-9_]+", p.stem)]
    model = adapter / "epatch/GuardDecision.lean"
    if model.is_file():
        lines[:0] = ["[SDK decision model](epatch/GuardDecision.lean) for the current guard. "
                     "Replay it separately from native admission.", ""]
    if sources:
        lines.append("- Lean sources include " + " and ".join(sources) + ".")
    elif not model.is_file():
        lines.append("- This adapter has no local Lean proof sources.")
    if study:
        lines.append(f"- The [case study]({study_path}) describes the original test scope and limits.")
    else:
        lines.append("- No matching case study was readable.")
    if (adapter / "evidence/README.md").is_file():
        lines.append("- See the [evidence summary](evidence/README.md) for the recorded runs.")
    reports = timings(adapter, row, study) if same else {}
    if reports:
        for measurements in reports.values():
            lines.extend(measurements)
    else:
        lines.append("- No usable Tier 2 latency table or module evaluation timings were found.")
    return lines
