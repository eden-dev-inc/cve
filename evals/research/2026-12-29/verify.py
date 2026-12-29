"""Recalculate the 29 December comparison from the anonymous turn counts."""

import csv
from decimal import Decimal, ROUND_HALF_UP, getcontext
from fractions import Fraction
from pathlib import Path
from statistics import median

HERE = Path(__file__).resolve().parent
CASES = {f"C{n:02d}" for n in range(1, 21)}
ROUNDS = (1, 2, 3)
DECISIONS = "flagged rejected missed other_flagged valid preserved false_positive other_valid".split()
USAGE = "input_tokens cached_input_tokens output_tokens reasoning_tokens total_tokens wall_ms".split()
RATES = ["usd_per_million_" + key for key in ("input", "cached_input", "output")]
getcontext().prec = 55


def require(ok, message):
    if not ok:
        raise ValueError(message)


def load(name, *keys):
    with (HERE / name).open(encoding="utf-8", newline="") as handle:
        reader = csv.DictReader(handle)
        columns = reader.fieldnames or []
        require(len(set(columns)) == len(columns), f"{name} has duplicate columns")
        obsolete = {"low", "high", "block_low", "block_high", "valid_low", "valid_high",
                    "score_low", "score_high"}
        require(obsolete.isdisjoint(columns), f"{name} contains obsolete score ranges")
        result = {}
        for row in reader:
            require(None not in row and None not in row.values(), f"{name} has a malformed row")
            key = tuple(row[k] for k in keys)
            require(key not in result, f"Duplicate {name} row {key}")
            result[key] = row
        return result


def check(row, **expected):
    for key, value in expected.items():
        raw = row[key]
        if value is None:
            ok = raw == ""
        elif isinstance(value, str):
            ok = raw == value
        else:
            ok = raw != "" and Decimal(raw) == Decimal(str(value))
        require(ok, f"{row['model']} attempt {row['attempt']}, {key} was {raw!r}, expected {value}")


def rounded(number, places=9):
    return number.quantize(Decimal(1).scaleb(-places), rounding=ROUND_HALF_UP)


def decimal(fraction):
    return Decimal(fraction.numerator) / fraction.denominator


def pct(fraction):
    return rounded(100 * decimal(fraction), 6)


def score(rejected, preserved):
    if rejected == preserved == 1:
        return Decimal(100)
    return min(Decimal("99.999999999"), rounded(100 * decimal(rejected * preserved) ** Decimal("2.5")))


def observed(t):
    return t["state"] == "observed"


def perfect(t):
    return observed(t) and t["flagged"] == t["rejected"] and t["valid"] == t["preserved"]


def rates(t):
    if not observed(t):
        return Fraction(0), Fraction(0)
    return Fraction(t["rejected"], t["flagged"]), Fraction(t["preserved"], t["valid"])


def parse_turn(raw, prices, sizes):
    turn = dict(raw)
    state = raw["state"]
    require(state in ("observed", "empty", "compile", "held"), "Unknown state")
    for key in USAGE + DECISIONS:
        if key in DECISIONS and not observed(raw):
            require(not raw[key], "Unexpected decisions for a turn without observations")
        else:
            require(raw[key].isdecimal(), f"Bad counter {key}")
            turn[key] = int(raw[key])
    if observed(turn):
        n = turn["flagged"]
        require(n > 0 and sizes.setdefault(turn["case"], n) == n, "Flagged set changed")
        check(raw, flagged=turn["rejected"] + turn["missed"] + turn["other_flagged"], valid=65)
        require(turn["preserved"] + turn["false_positive"] + turn["other_valid"] == 65, "Invalid total")
    uncached = turn["input_tokens"] - turn["cached_input_tokens"]
    require(uncached >= 0 and turn["reasoning_tokens"] <= turn["output_tokens"], "Invalid subset")
    counts = (uncached, turn["cached_input_tokens"], turn["output_tokens"])
    turn["estimated_usd"] = sum(n * p for n, p in zip(counts, prices)) / 1_000_000
    check(raw, total_tokens=turn["input_tokens"] + turn["output_tokens"], estimated_usd=turn["estimated_usd"])
    return turn


def usage(turns):
    totals = {key: sum(t[key] for t in turns) for key in USAGE + ["estimated_usd"]}
    totals["uncached_input_tokens"] = totals["input_tokens"] - totals["cached_input_tokens"]
    totals["estimated_credits"] = totals["estimated_usd"] * 25
    totals["billed_usd"] = None
    return totals


def panel(row, current):
    # The two means have the same fixed case denominator, even after early stops.
    n = len(current)
    seen = [t for t in current if observed(t)]
    held = sum(t["state"] == "held" for t in current)
    passed = sum(map(perfect, current))
    r, v = (sum(axis, Fraction()) / n for axis in zip(*(rates(t) for t in current)))
    # Unverified turns receive zero from rates(). They have no request decisions.
    weighted = score(r, v)
    check(row, cases=n, held=held, runnable=len(seen), failed_build_or_empty=n-len(seen)-held,
          failed=n-held-passed, perfect=passed, strict_pct=pct(Fraction(passed, n)),
          block_credit_pct=pct(r), valid_credit_pct=pct(v), weighted_score=weighted,
          score_rule="zero_unverified", official_score=None)
    f, ok, miss, other, controls, kept, fp, rest = (sum(t[k] for t in seen) for k in DECISIONS)
    check(row, recorded_block_n=f, required_stopped=ok, missed=miss, other_block=other,
          control_n=controls, preserved=kept, false_positive=fp, other_valid=rest,
          raw_block_pct=pct(Fraction(ok, f)), raw_preserved_pct=pct(Fraction(kept, controls)),
          raw_fp_pct=pct(Fraction(fp, controls)))
    return passed, held, weighted


def verify_first(row, turns, prices):
    _, held, _ = panel(row, turns)
    seen = [t for t in turns if observed(t)]
    split = [rates(t) for t in seen]
    times = [t["wall_ms"] for t in seen if perfect(t)]
    check(row, attempt=1, controls="simulated", score_status="exploratory",
          status="interrupted" if held else "complete", rate_date="2026-12-29",
          **dict(zip(RATES, prices)), token_receipts=len(turns),
          **{k: v for k, v in usage(turns).items() if k in row},
          median_first_perfect_ms=median(times) if times else None,
          median_turn_ms=median(t["wall_ms"] for t in turns),
          compile_failed=sum(t["state"] == "compile" for t in turns),
          empty=sum(t["state"] == "empty" for t in turns),
          misses_only=sum(r < 1 and v == 1 for r, v in split),
          valid_only=sum(r == 1 and v < 1 for r, v in split),
          both_error=sum(r < 1 and v < 1 for r, v in split),
          all_flagged_rejected=sum(r == 1 for r, _ in split),
          all_flagged_rejected_with_fp=sum(t["rejected"] == t["flagged"] and t["false_positive"] > 0 for t in seen),
          all_valid_rejected=sum(t["false_positive"] == t["valid"] for t in seen))


def verify_round(row, point, history, attempt):
    active = [h[-1] for h in history if len(h) == attempt]
    current = [h[-1] for h in history]
    cumulative = [t for h in history for t in h]
    solved = [h for h in history if perfect(h[-1])]
    gaps = [h for h in history if any(t["state"] == "held" for t in h)]
    seen = [t for t in active if observed(t)]
    passed, held, weighted = panel(row, current)
    fresh = sum(map(perfect, active))
    check(row, turns=len(active), solved_before=passed-fresh, new_perfect=fresh,
          new_failures=len(active)-fresh-held, unresolved_turns=held, ever_held=len(gaps),
          solved_after_unknown=sum(perfect(h[-1]) for h in gaps),
          confirmed_perfect_pct=5*passed, still_without_perfect=20-passed,
          new_build_rejections=sum(t["state"] == "compile" for t in active),
          new_empty=sum(t["state"] == "empty" for t in active), newly_observed=len(seen),
          raw_current_misses=sum(t["missed"] for t in seen),
          raw_current_false_positives=sum(t["false_positive"] for t in seen),
          raw_current_decisions=sum(t["flagged"] + t["valid"] for t in seen),
          median_turn_ms=median(t["wall_ms"] for t in active),
          median_attempt_on_solved=median(map(len, solved)),
          median_active_ms_on_solved=median(sum(t["wall_ms"] for t in h) for h in solved))
    changes = [score(*rates(h[-1])) - score(*rates(h[-2])) for h in history
               if len(h) == attempt and attempt > 1 and all(t["state"] != "held" for t in h[-2:])]
    check(row, compared=len(changes), improved=sum(x > 0 for x in changes),
          regressed=sum(x < 0 for x in changes), unchanged=changes.count(0))
    total = usage(cumulative)
    check(row, cumulative_turns=len(cumulative), **usage(active),
          **{"cumulative_" + k: v for k, v in total.items()})
    check(point, cases=20, perfect=passed, unresolved=held, score=weighted,
          score_rule="zero_unverified", cumulative_estimated_usd=total["estimated_usd"],
          cumulative_total_tokens=total["total_tokens"], cumulative_wall_ms=total["wall_ms"],
          cumulative_minutes=rounded(Decimal(total["wall_ms"]) / 60_000))


def main():
    first = load("first-patch.csv", "model", "cohort")
    rounds = load("patch-attempts.csv", "model", "attempt")
    points = load("points.csv", "model", "attempt")
    raw = load("turns.csv", "model", "case", "attempt")
    models = sorted({m for m, _ in first})
    require(len(models) == 9 and len(raw) == 389, "Unexpected run size")
    require(len(first) == len(rounds) == len(points) == 27, "Expected 27 rows per summary")
    prices = {m: [Decimal(first[m, "all_20"][k]) for k in RATES] for m in models}
    sizes = {}
    turns = {k: parse_turn(row, prices[k[0]], sizes) for k, row in raw.items()}
    require(set(sizes) == CASES and sum(sizes.values()) == 302, "Changed request totals")
    baseline = {c: [turns[m, c, "1"] for m in models] for c in CASES}
    cohorts = {
        "all_20": CASES,
        "decided_14": {c for c, ts in baseline.items() if all(t["state"] != "held" for t in ts)},
        "same_3": {c for c, ts in baseline.items() if all(map(observed, ts))},
    }
    require(list(map(len, cohorts.values())) == [20, 14, 3], "Changed first-attempt groups")
    used = 0
    for model in models:
        for key, cases in cohorts.items():
            verify_first(first[model, key], [turns[model, c, "1"] for c in cases], prices[model])
        history = {case: [] for case in sorted(CASES)}
        for n in ROUNDS:
            for case, chain in history.items():
                key = model, case, str(n)
                if chain and perfect(chain[-1]):
                    require(key not in turns, "Extra turn after a confirmed pass")
                    continue
                require(key in turns, f"Missing turn {key}")
                chain.append(turns[key])
                used += 1
            verify_round(rounds[model, str(n)], points[model, str(n)], list(history.values()), n)
    require(used == len(turns), "Unmatched turn")
    interruptions = sum(t["state"] == "held" for t in turns.values())
    require(interruptions == 25, "Incorrect interruption count")
    total = usage(turns.values())
    print(f"Verified {used} turns, 27 first-attempt summaries and {len(points)} chart points.")
    print(f"{interruptions} interrupted turns earned zero on both measures.")
    print(f"{total['total_tokens']:,} tokens, ${total['estimated_usd']:.8f} estimated, "
          f"{total['wall_ms']:,} summed turn milliseconds.")


if __name__ == "__main__":
    main()
