"""Check the December 31 comparison offline using only aggregate records."""
import csv
import hashlib
import sys
from collections import Counter, defaultdict
from decimal import Decimal, InvalidOperation, ROUND_HALF_UP
from pathlib import Path


ROOT = Path(__file__).resolve().parent
FILES = ("accounting", "cases", "excluded", "model-cases", "paired", "points", "prices", "turns")
COUNTS = "flagged rejected missed other_flagged valid preserved false_positive other_valid".split()
TOKENS = "input_tokens cached_input_tokens output_tokens reasoning_tokens total_tokens".split()
METERED = TOKENS + ["estimated_usd"]
DELIVERY = {"provider_error", "invalid_response", "timeout"}
MODELS = [f"FW{i:02}" for i in range(1, 11)]
CASES = [f"C{i:02}" for i in range(1, 35)]


def require(condition, message):
    if not condition:
        raise ValueError(message)


def checksums():
    names = ["README.md", "verify.py"] + [name + ".csv" for name in FILES]
    expected = "".join(f"{hashlib.sha256((ROOT / name).read_bytes()).hexdigest()}  {name}\n"
                       for name in sorted(names))
    require((ROOT / "SHA256SUMS").read_text() == expected, "package checksum mismatch")


def table(name):
    with (ROOT / (name + ".csv")).open(encoding="utf-8", newline="") as stream:
        reader = csv.DictReader(stream, strict=True)
        rows = list(reader)
        require(rows and len(set(reader.fieldnames)) == len(reader.fieldnames)
                and all(None not in r and None not in r.values() for r in rows),
                f"malformed table {name}")
        return rows


def index(rows, *fields):
    result = {tuple(row[key] for key in fields): row for row in rows}
    require(len(rows) == len(result), f"duplicate key in {fields}")
    return result


def check(row, **expected):
    for key, value in expected.items():
        actual = row[key] if isinstance(value, str) else Decimal(row[key])
        require(actual == value, f"unexpected {key} for {row.get('model', row.get('group'))}")


def rounded(numerator, denominator, places=9):
    return (Decimal(numerator) / denominator).quantize(Decimal(1).scaleb(-places), rounding=ROUND_HALF_UP)


def check_charge(row, price):
    require(int(row["wall_ms"]) >= 0, "negative time")
    if row["outcome"] in DELIVERY:
        status = {"timeout": "", "invalid_response": "200", "provider_error": "504"}
        check(row, provider_status=status[row["outcome"]])
        require(all(row[key] == "" for key in METERED), "unconfirmed usage or cost")
        if row["outcome"] == "timeout":
            require(int(row["wall_ms"]) >= int(row["timeout_seconds"]) * 1000 - 1000,
                    "timeout before runner limit")
        return
    incoming, hits, output, reasoning, total = (int(row[key]) for key in TOKENS)
    require(0 <= hits <= incoming and 0 <= reasoning <= output <= 65536
            and incoming + output == total, "inconsistent token counts")
    ordinary, cached, generated = (Decimal(price[key]) for key in ("input", "cached", "output"))
    estimate = ((incoming - hits) * ordinary + hits * cached + output * generated) / 1_000_000
    check(row, provider_status="200", estimated_usd=estimate)


def usage(rows):
    known = [row for row in rows if row["total_tokens"]]
    totals = {key: sum(Decimal(r[key]) for r in known) for key in METERED}
    active = sum(int(r["wall_ms"]) for r in rows)
    return totals, active, len(rows) - len(known)


def reconcile(turns, excluded, prices):
    calls = turns + excluded
    require({int(r["dispatch"]) for r in calls} == set(range(1, 978)) and len(calls) == 977,
            "missing or repeated dispatch")
    index(calls, "model", "origin", "case", "attempt")
    for row in calls:
        check_charge(row, prices[row["model"],])

    firsts = {(r["model"], r["case"]): r for r in turns if r["attempt"] == "1"}
    limits = Counter(r["timeout_seconds"] for r in turns)
    require(limits == {"480": 47, "1800": 717, "2700": 32}, "unexpected timer counts")
    initial = [int(r["dispatch"]) for r in calls if r["origin"] == "65k"]
    resumed = [int(r["dispatch"]) for r in calls if r["origin"] in ("timed", "new")]
    require(len(initial) == 53 and max(initial) < min(resumed), "invalid timer change")
    progress = Counter()
    for row in sorted(turns, key=lambda r: int(r["dispatch"])):
        origin = row["origin"]
        require(origin in ("65k", "timed", "new"), "unknown collection")
        model = row["model"]
        if model == "FW07" and progress[model] >= 64:
            check(row, origin="new", timeout_seconds=2700)
            require(row["attempt"] in ("2", "3"), "extended first attempt")
        elif origin == "65k":
            check(row, attempt="1", timeout_seconds=480)
        else:
            check(row, timeout_seconds=1800)
        progress[model] += 1

    groups = defaultdict(list)
    for row in excluded:
        group = row["group"]
        groups[group].append(row)
        if group == "connection":
            check(row, timeout_seconds="", case="", attempt="", outcome="connection")
            require(row["origin"] in ("greeting", "identity"), "unknown connection check")
            continue
        first = firsts[row["model"], row["case"]]
        require(row["attempt"] in ("1", "2", "3"), "invalid attempt")
        if group == "short_limit":
            check(row, model="FW01", origin="diagnostic", timeout_seconds=480, output_tokens=16384)
        elif group == "interrupted":
            check(row, origin="65k", attempt="1", timeout_seconds=480)
            require(row["outcome"] in ("timeout", "unexpected_request")
                    and int(row["dispatch"]) < int(first["dispatch"]), "invalid interrupted first")
            check(first, timeout_seconds=1800)
        elif group == "superseded":
            check(row, origin="timed", timeout_seconds=1800)
            require(first["origin"] == "65k" and int(first["dispatch"]) < int(row["dispatch"]),
                    "original first was replaced")
        else:
            raise ValueError("unknown exclusion")
    require({k: len(v) for k, v in groups.items()} ==
            dict(interrupted=6, superseded=62, short_limit=102, connection=11), "wrong exclusions")
    require(sum(r["attempt"] == "1" for r in groups["superseded"]) == 44, "wrong overlap")

    groups.update(selected=turns, all=calls)
    accounting = index(table("accounting"), "group")
    for name, rows in groups.items():
        totals, active, missing = usage(rows)
        if name in ("selected", "all"):
            require(missing == (40 if name == "selected" else 43), "incorrect missing usage count")
        check(accounting.pop((name,)), calls=len(rows), metered_calls=len(rows) - missing,
              unmetered_calls=missing, active_ms=active,
              **{"known_" + key: value for key, value in totals.items()})
    require(not accounting, "unexpected accounting group")


def credit(row, flagged):
    """Count preserved controls only if every required rejection was verified."""
    outcome, build, state = row["outcome"], row["build"], row["state"]
    if outcome == "submitted":
        allowed = {"built": ("observed", "held"), "unsupported-source": ("held",),
                   "observer-error": ("held",), "source-compile-error": ("compile",)}
        require(state in allowed.get(build, ()), "unexpected evaluation state")
    elif outcome == "invalid":
        check(row, state="empty", build="no-source")
    else:
        require(outcome in DELIVERY or outcome == "incomplete_response", "unknown response")
        check(row, state="held", build="unavailable")

    if state == "observed":
        flags, rejected, missed, other, valid, kept, refused, changed = (int(row[k]) for k in COUNTS)
        require(min(rejected, missed, other, kept, refused, changed) >= 0
                and rejected + missed + other == flags == flagged
                and kept + refused + changed == valid == 65, "invalid observed counts")
        units = kept if rejected == flags else 0
    else:
        require(all(not row[k] for k in COUNTS), "unverified decisions")
        units = 0
    check(row, score=rounded(100 * units, 65), perfect=int(units == 65))
    return units


def check_point(point, units, latest, fresh, effort):
    observed = [r for r in latest.values() if r["state"] == "observed"]
    counts = {key: sum(int(r[key]) for r in observed) for key in COUNTS}
    outcomes = Counter(r["outcome"] for r in fresh)
    held = [r for r in fresh if r["state"] == "held" and r["outcome"] == "submitted"]
    capped = [r for r in fresh if r["outcome"] == "incomplete_response" and r["output_tokens"] == "65536"]
    check(point, cases=34, turns=len(fresh), cumulative_turns=len(effort), carried=34 - len(fresh),
          score=rounded(100 * sum(units.values()), 2210), perfect=sum(v == 65 for v in units.values()),
          new_perfect=sum(int(r["perfect"]) for r in fresh), measured=len(observed),
          all_required=sum(r["flagged"] == r["rejected"] for r in observed),
          unresolved=sum(r["state"] == "held" for r in latest.values()), **counts)
    check(point, new_measured=sum(r["state"] == "observed" for r in fresh),
          new_compile_failures=sum(r["state"] == "compile" for r in fresh),
          new_invalid_format=outcomes["invalid"], new_limit_incomplete=len(capped),
          new_all_reasoning=sum(r["reasoning_tokens"] == "65536" for r in capped),
          new_unverified_patches=len(held),
          new_observer_failures=sum(r["build"] == "observer-error" for r in held),
          new_incomplete_observations=sum(r["build"] == "built" for r in held),
          new_delivery_failures=sum(outcomes[k] for k in DELIVERY), new_http_errors=outcomes["provider_error"],
          new_invalid_responses=outcomes["invalid_response"], new_timeouts=outcomes["timeout"])
    totals, active, missing = usage(effort)
    check(point, metered_calls=len(effort) - missing, unmetered_calls=missing,
          cumulative_wall_ms=active, cumulative_minutes=rounded(active, 60000),
          **{"known_" + k: v for k, v in totals.items()},
          **{"cumulative_" + k: "" if missing else v for k, v in totals.items()})


def scores(turns, cases):
    remaining = index(turns, "model", "case", "attempt")
    points = index(table("points"), "model", "attempt")
    summaries = index(table("model-cases"), "model", "case")
    results = {}
    for model in MODELS:
        history = defaultdict(list)
        effort, latest, units = [], {}, {}
        for attempt in "123":
            fresh = []
            for case in CASES:
                row = remaining.pop((model, case, attempt), None)
                if units.get(case) == 65:
                    require(row is None, "retried a perfect result")
                    continue
                require(row is not None, "missing attempt")
                if history[case]:
                    require(int(row["dispatch"]) > int(history[case][-1]["dispatch"]),
                            f"out-of-order dispatch for {model} {case} attempt {attempt}")
                previous = [r["attempt"] for r in history[case] if r["outcome"] == "submitted"]
                check(row, own_attempt=previous[-1] if previous else "")
                units[case] = credit(row, int(cases[case,]["flagged"]))
                history[case].append(row)
                latest[case] = row
                fresh.append(row)
            effort.extend(fresh)
            check_point(points.pop((model, attempt)), units, latest, fresh, effort)
            results[model, attempt] = units.copy()
        for case, rows in history.items():
            totals, active, missing = usage(rows)
            check(summaries.pop((model, case)), attempts=len(rows), state=rows[-1]["state"],
                  first_perfect=str(len(rows)) if units[case] == 65 else "", score=rows[-1]["score"],
                  wall_ms=active, **{k: "" if missing else v for k, v in totals.items()})
    require(not (remaining or points or summaries), "unexpected turn, point or case summary")
    return results


def compare(results):
    paired = index(table("paired"), "comparator", "attempt")
    for model in MODELS[1:]:
        for attempt in "123":
            reference, other = results["FW01", attempt], results[model, attempt]
            differences = [reference[c] - other[c] for c in CASES]
            tied = [reference[c] for c in CASES if reference[c] == other[c]]
            check(paired.pop((model, attempt)), forge_higher=sum(d > 0 for d in differences),
                  comparator_higher=sum(d < 0 for d in differences), tied=len(tied),
                  both_zero=tied.count(0), both_perfect=tied.count(65),
                  same_partial=sum(0 < v < 65 for v in tied),
                  forge_mean_advantage=rounded(100 * sum(differences), 2210, 8))
    require(not paired, "unexpected pairing")


def verify():
    checksums()
    cases = index(table("cases"), "case")
    require(set(cases) == {(c,) for c in CASES}
            and all(int(r["flagged"]) > 0 and r["valid"] == "65" for r in cases.values())
            and sum(int(r["flagged"]) for r in cases.values()) == 396, "invalid case inventory")
    prices = index(table("prices"), "model")
    require(set(prices) == {(m,) for m in MODELS} and prices["FW01",]["label"] == "Forge Cyber 1",
            "invalid model roster")
    turns, excluded = table("turns"), table("excluded")
    reconcile(turns, excluded, prices)
    compare(scores(turns, cases))
    print(f"Verified {len(turns)} turns, 340 model–case pairs, 30 score points and 27 paired comparisons.")
    for label, rows in (("Selected", turns), ("All activity", turns + excluded)):
        totals, active, missing = usage(rows)
        print(f'{label}   {len(rows)} calls   {missing} unknown charges   {active} ms'
              f'   USD {totals["estimated_usd"]:.9f} estimated on reported usage')


if __name__ == "__main__":
    try:
        verify()
    except (ValueError, InvalidOperation, KeyError, OSError, csv.Error) as error:
        sys.exit(f"Verification failed — {error}")
