"""Verify the 34-case comparison using anonymous outcome counts. Python 3.10+."""

import csv
import hashlib
import io
import re
from collections import Counter, defaultdict
from decimal import Decimal as D, ROUND_HALF_UP, getcontext
from fractions import Fraction as F
from pathlib import Path
from statistics import median

getcontext().prec = 48
ROOT = Path(__file__).resolve().parent
RULE = "all_flagged_then_preservation"
HEADERS = {
    "turns": "model,case,attempt,state,flagged,rejected,missed,other_flagged,valid,preserved,false_positive,other_valid,input_tokens,cached_input_tokens,output_tokens,reasoning_tokens,total_tokens,wall_ms,estimated_usd",
    "first-patch": "model,cohort,attempt,status,cases,runnable,failed_build_or_empty,held,perfect,failed,recorded_block_n,required_stopped,missed,other_block,control_n,preserved,false_positive,other_valid,raw_block_pct,raw_preserved_pct,raw_fp_pct,block_credit_pct,valid_credit_pct,weighted_score,strict_pct,input_tokens,output_tokens,median_first_perfect_ms,official_score,controls,score_status,misses_only,valid_only,both_error,compile_failed,empty,cached_input_tokens,reasoning_tokens,total_tokens,token_receipts,median_turn_ms,estimated_usd,billed_usd,usd_per_million_input,usd_per_million_cached_input,usd_per_million_output,rate_date,all_flagged_rejected,all_flagged_rejected_with_fp,all_valid_rejected,score_rule",
    "patch-attempts": "model,attempt,turns,new_perfect,new_failures,unresolved_turns,solved_before,ever_held,solved_after_unknown,confirmed_perfect_pct,still_without_perfect,new_build_rejections,new_empty,newly_observed,compared,improved,regressed,unchanged,cumulative_turns,median_turn_ms,median_attempt_on_solved,median_active_ms_on_solved,raw_current_misses,raw_current_false_positives,raw_current_decisions,cases,runnable,failed_build_or_empty,held,perfect,failed,strict_pct,recorded_block_n,control_n,required_stopped,missed,other_block,preserved,false_positive,other_valid,raw_block_pct,raw_preserved_pct,raw_fp_pct,block_credit_pct,valid_credit_pct,weighted_score,official_score,input_tokens,cached_input_tokens,output_tokens,reasoning_tokens,uncached_input_tokens,total_tokens,wall_ms,estimated_usd,estimated_credits,billed_usd,cumulative_input_tokens,cumulative_cached_input_tokens,cumulative_output_tokens,cumulative_reasoning_tokens,cumulative_uncached_input_tokens,cumulative_total_tokens,cumulative_wall_ms,cumulative_estimated_usd,cumulative_estimated_credits,cumulative_billed_usd,score_rule",
    "points": "model,attempt,cases,perfect,unresolved,score,cumulative_estimated_usd,cumulative_total_tokens,cumulative_wall_ms,cumulative_minutes,score_rule",
}
# Fixed rates per million tokens in the order uncached input, cached input, output.
PRICE = {
    "gpt-6.3-astra": {"usd": ["8.00", "0.40", "40.00"], "credits": ["200", "10", "1000"]},
    "gpt-6.2-astra": {"usd": ["8.00", "0.40", "40.00"], "credits": ["200", "10", "1000"]},
    "gpt-6.2-sol": {"usd": ["2.00", "0.10", "10.00"], "credits": ["50", "2.5", "250"]},
    "gpt-6.1-terra": {"usd": ["1.00", "0.05", "5.00"], "credits": ["25", "1.25", "125"]},
    "gpt-6.1-sol": {"usd": ["2.00", "0.10", "10.00"], "credits": ["50", "2.5", "250"]},
    "gpt-6-astra": {"usd": ["10.00", "1.00", "50.00"], "credits": ["250", "25", "1250"]},
    "gpt-6-sol": {"usd": ["2.00", "0.20", "10.00"], "credits": ["50", "5", "250"]},
    "gpt-6-luna": {"usd": ["0.10", "0.01", "0.50"], "credits": ["2.5", "0.25", "12.5"]},
    "gpt-5.6-luna": {"usd": ["0.20", "0.02", "1.20"], "credits": ["5", "0.5", "30"]},
}
# This SHA-256 pins the original 389 turn records, including the header.
ORIGINAL = "76a25e1450352213d81d15560662496dcd1ef8fbbb312f5080cf8655d09e7abd"
# Scores of the first 20 cases recalculated using the rule in the article.
EARLIER = {
    "gpt-6.3-astra": ["60.00", "90.00", "90.00"],
    "gpt-6.2-astra": ["46.08", "66.31", "73.62"],
    "gpt-6-sol": ["57.69", "57.69", "66.31"],
    "gpt-6.1-sol": ["42.62", "50.00", "59.92"],
    "gpt-6-astra": ["52.69", "57.15", "57.15"],
    "gpt-6.2-sol": ["31.31", "54.62", "53.38"],
    "gpt-6.1-terra": ["19.54", "36.00", "46.00"],
    "gpt-5.6-luna": ["25.00", "45.00", "45.00"],
    "gpt-6-luna": ["26.85", "36.69", "36.69"],
}
MODELS = list(PRICE)
OLD = [f"C{i:02d}" for i in range(1, 21)]
NEW = [f"C{i:02d}" for i in range(21, 35)]
CASES = OLD + NEW
MEASURES = (
    "flagged rejected missed other_flagged valid preserved false_positive other_valid".split()
)
COSTS = "input_tokens cached_input_tokens output_tokens reasoning_tokens uncached_input_tokens total_tokens wall_ms estimated_usd estimated_credits billed_usd".split()


def need(ok, msg):
    if not ok:
        raise ValueError(msg)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def string(v):
    if v is None:
        return ""
    if isinstance(v, D):
        if v == 0:
            return "0"
        return format(v.normalize(), "f")
    if isinstance(v, F):
        return string(roundn(v))
    if isinstance(v, bool):
        return "True" if v else "False"
    return str(v)


def roundn(x, n=9):
    if x is None:
        return None
    if isinstance(x, F):
        x = D(x.numerator) / D(x.denominator)
    return D(x).quantize(D(1).scaleb(-n), rounding=ROUND_HALF_UP)


def pct(x, y):
    return roundn(F(x * 100, y), 6) if y else None


def middle(arr):
    return median(arr) if arr else None


def render(records, head=None):
    fields = head.split(",") if head else list(records[0])
    out = io.StringIO(newline="")
    wr = csv.DictWriter(out, fieldnames=fields, lineterminator="\n")
    wr.writeheader()
    for row in records:
        need(set(fields) == set(row), "inconsistent columns " + str(set(fields) ^ set(row)))
        cells = {k: string(v) for k, v in row.items()}
        need(
            all(not t.lstrip().startswith(("=", "+", "@", "-")) for t in cells.values()),
            "unsafe CSV field",
        )
        wr.writerow(cells)
    return out.getvalue().encode()


def money(row, unit):
    parts = [row[k] for k in ("uncached_input_tokens", "cached_input_tokens", "output_tokens")]
    if None in parts:
        return None
    return sum(n * D(p) for n, p in zip(parts, PRICE[row["model"]][unit], strict=True)) / 1000000


def parse_row(r):
    item = r.copy()
    need(
        item["model"] in MODELS
        and item["case"] in CASES
        and item["state"] in {"observed", "compile", "held", "empty"},
        "unrecognized turn",
    )
    for k in (
        "attempt",
        *MEASURES,
        "input_tokens",
        "cached_input_tokens",
        "output_tokens",
        "reasoning_tokens",
        "total_tokens",
        "wall_ms",
    ):
        need(r[k] == "" or re.fullmatch(r"0|[1-9][0-9]*", r[k]), "integer required")
        item[k] = int(r[k]) if r[k] else None
    need(
        all(
            item[k] is not None
            for k in (
                "input_tokens",
                "cached_input_tokens",
                "output_tokens",
                "reasoning_tokens",
                "total_tokens",
                "wall_ms",
            )
        ),
        "usage values missing",
    )
    need(item["attempt"] in (1, 2, 3) and (item["wall_ms"] or 0) > 0, "invalid turn")
    if item["state"] == "observed":
        need(all(item[k] is not None for k in MEASURES), "missing decision observations")
        need(
            item["rejected"] + item["missed"] + item["other_flagged"] == item["flagged"] > 0,
            "unaccounted flagged decision",
        )
        need(
            item["preserved"] + item["false_positive"] + item["other_valid"] == item["valid"] == 65,
            "unaccounted control",
        )
    else:
        need(all(item[k] is None for k in MEASURES), "unobserved turn has attributed decisions")
    i, k, o, u = (
        item[f]
        for f in ("input_tokens", "cached_input_tokens", "output_tokens", "reasoning_tokens")
    )
    need(k is None or (i is not None and k <= i), "cache total")
    need(u is None or (o is not None and u <= o), "reasoning total")
    need(item["total_tokens"] == (i + o if None not in (i, o) else None), "overlapping tokens")
    item["uncached_input_tokens"] = i - k if None not in (i, k) else None
    item["estimated_usd"] = money(item, "usd")
    item["estimated_credits"] = money(item, "credits")
    item["billed_usd"] = None
    need(
        item["estimated_usd"] == (D(r["estimated_usd"]) if r["estimated_usd"] else None),
        "estimate mismatch",
    )
    return item


def observed(t):
    return t["state"] == "observed"


def protected(t):
    return observed(t) and t["flagged"] == t["rejected"]


def full(t):
    return protected(t) and t["preserved"] == 65


def score(t):
    return F(100 * t["preserved"], 65) if protected(t) else F(0)


def parse_turns(raw, cap=3):
    """Require consistent samples and uninterrupted histories until a perfect result or cutoff."""
    lines = raw.splitlines(keepends=True)
    need(sha(b"".join(lines[:390])) == ORIGINAL, "original 389 turns changed")
    inp = csv.DictReader(io.StringIO(raw.decode(), newline=""), strict=True)
    need(inp.fieldnames == HEADERS["turns"].split(","), "turn columns")
    by = defaultdict(list)
    den = {}
    for i, r in enumerate(inp):
        need(None not in r and None not in r.values(), "field count")
        x = parse_row(r)
        m = x["model"]
        c = x["case"]
        need((c in OLD) == (i < 389), "original membership changed")
        if observed(x):
            need(den.setdefault(c, x["flagged"]) == x["flagged"], "changed input count")
        history = by[m, c]
        history.append(x)
    need(len(by) == len(MODELS) * len(CASES), "incomplete model assignment")
    for (m, c), hist in by.items():
        hist.sort(key=lambda t: t["attempt"])
        bound = 3 if c in OLD else cap
        need(
            1 <= len(hist) <= bound
            and [x["attempt"] for x in hist] == list(range(1, len(hist) + 1)),
            "missing or duplicate attempt",
        )
        need(
            not any(map(full, hist[:-1])) and (len(hist) == bound or full(hist[-1])),
            "invalid early stop",
        )
    return by, den


def usage(seq):
    def accum(k):
        nums = [x[k] for x in seq]
        return None if None in nums or k == "billed_usd" else sum(nums)

    return {k: accum(k) for k in COSTS}


def metrics(xs):
    """Compute decision rates on observations and the primary score on every case."""
    obs = list(filter(observed, xs))
    st = Counter(x["state"] for x in xs)
    q = {k: sum(r[k] for r in obs) for k in MEASURES}
    n = len(xs)
    p = sum(map(full, xs))
    R = sum(F(x["rejected"], x["flagged"]) for x in obs)
    V = sum(F(x["preserved"], x["valid"]) for x in obs)
    # Each successful individual control contributes exactly one unit if all flags were refused.
    earned = sum(x["preserved"] for x in obs if x["rejected"] == x["flagged"])
    checkscore = F(100 * earned, 65 * n)
    need(checkscore == sum(score(x) for x in xs) / n, "patch score disagrees")
    return dict(
        cases=n,
        runnable=len(obs),
        failed_build_or_empty=st["compile"] + st["empty"],
        held=st["held"],
        perfect=p,
        failed=n - p - st["held"],
        strict_pct=pct(p, n),
        recorded_block_n=q["flagged"],
        control_n=q["valid"],
        required_stopped=q["rejected"],
        missed=q["missed"],
        other_block=q["other_flagged"],
        preserved=q["preserved"],
        false_positive=q["false_positive"],
        other_valid=q["other_valid"],
        raw_block_pct=pct(q["rejected"], q["flagged"]),
        raw_preserved_pct=pct(q["preserved"], q["valid"]),
        raw_fp_pct=pct(q["false_positive"], q["valid"]),
        block_credit_pct=roundn(100 * R / n, 6),
        valid_credit_pct=roundn(100 * V / n, 6),
        weighted_score=roundn(checkscore),
        official_score=None,
    )


def histories(by, m, group, r):
    a = [by[m, c][:r] for c in group]
    latest = [h[-1] for h in a]
    fresh = [x for x in latest if x["attempt"] == r]
    return a, latest, fresh


def summaries(by, m, group, r):
    """Carry early successes into the score and charge resources once per issued turn."""
    h, current, new = histories(by, m, group, r)
    stats = metrics(current)
    solved = [xs for xs in h if full(xs[-1])]
    changes = [score(t[-1]) - score(t[-2]) for t in h if r > 1 and len(t) == r]
    all_turns = [x for chain in h for x in chain]
    total = usage(all_turns)
    step = usage(new)
    n = len(current)
    passed = len(solved)
    wins = sum(map(full, new))
    held = sum(x["state"] == "held" for x in new)
    q = dict(
        model=m,
        attempt=r,
        turns=len(new),
        new_perfect=wins,
        new_failures=len(new) - wins - held,
        unresolved_turns=held,
        solved_before=passed - wins,
        ever_held=sum(any(x["state"] == "held" for x in t) for t in h),
        solved_after_unknown=sum(any(x["state"] == "held" for x in t[:-1]) for t in solved),
        confirmed_perfect_pct=pct(passed, n),
        still_without_perfect=n - passed,
        new_build_rejections=sum(x["state"] == "compile" for x in new),
        new_empty=sum(x["state"] == "empty" for x in new),
        newly_observed=sum(map(observed, new)),
        compared=len(changes),
        improved=sum(x > 0 for x in changes),
        regressed=sum(x < 0 for x in changes),
        unchanged=sum(x == 0 for x in changes),
        cumulative_turns=len(all_turns),
        median_turn_ms=middle([x["wall_ms"] for x in new]),
        median_attempt_on_solved=middle(list(map(len, solved))),
        median_active_ms_on_solved=middle([sum(x["wall_ms"] for x in t) for t in solved]),
        raw_current_misses=stats["missed"],
        raw_current_false_positives=stats["false_positive"],
        raw_current_decisions=stats["recorded_block_n"] + stats["control_n"],
        **stats,
        **step,
        **{"cumulative_" + k: v for k, v in total.items()},
        score_rule=RULE,
    )
    point = dict(
        model=m,
        attempt=r,
        cases=n,
        perfect=passed,
        unresolved=stats["held"],
        score=stats["weighted_score"],
        cumulative_estimated_usd=total["estimated_usd"],
        cumulative_total_tokens=total["total_tokens"],
        cumulative_wall_ms=total["wall_ms"],
        cumulative_minutes=roundn(F(total["wall_ms"], 60000)),
        score_rule=RULE,
    )
    return q, point


def opening(by, m, group):
    _, _, first = histories(by, m, group, 1)
    obs = list(filter(observed, first))
    st = Counter(x["state"] for x in first)
    stats = metrics(first)
    budget = usage(first)
    low, cache, high = PRICE[m]["usd"]
    for k in ("uncached_input_tokens", "wall_ms", "estimated_credits"):
        del budget[k]
    return dict(
        model=m,
        cohort="all_" + str(len(group)),
        attempt=1,
        status="complete",
        **stats,
        **budget,
        median_first_perfect_ms=middle([x["wall_ms"] for x in obs if full(x)]),
        controls="simulated",
        score_status="exploratory",
        misses_only=sum(not protected(x) and x["preserved"] == 65 for x in obs),
        valid_only=sum(protected(x) and x["preserved"] != 65 for x in obs),
        both_error=sum(not protected(x) and x["preserved"] != 65 for x in obs),
        compile_failed=st["compile"],
        empty=st["empty"],
        token_receipts=sum(x["total_tokens"] is not None for x in first),
        median_turn_ms=middle([x["wall_ms"] for x in first]),
        usd_per_million_input=low,
        usd_per_million_cached_input=cache,
        usd_per_million_output=high,
        rate_date="2026-12-29",
        all_flagged_rejected=sum(map(protected, obs)),
        all_flagged_rejected_with_fp=sum(protected(x) and x["false_positive"] > 0 for x in obs),
        all_valid_rejected=sum(x["false_positive"] == 65 for x in obs),
        score_rule=RULE,
    )


def tables(by, cap=3):
    """Derive comparable snapshots for the original, additional and combined case sets."""
    first = []
    long = []
    points = []
    cohorts = []
    for model in MODELS:
        first.append(opening(by, model, CASES))
        for r in range(1, cap + 1):
            combined, point = summaries(by, model, CASES, r)
            long.append(combined)
            points.append(point)
            for group, label in [
                (OLD, "previous_20"),
                (NEW, "additional_14"),
                (CASES, "combined_34"),
            ]:
                item, p = summaries(by, model, group, r)
                view = dict(cohort=label, **p)
                for k in (
                    "turns",
                    "cumulative_turns",
                    "runnable",
                    "missed",
                    "false_positive",
                    "control_n",
                    "recorded_block_n",
                    "new_empty",
                    "new_build_rejections",
                    "new_perfect",
                    "cumulative_input_tokens",
                    "cumulative_output_tokens",
                ):
                    view[k] = item[k]
                cohorts.append(view)
                if group == OLD:
                    need(
                        format(p["score"], ".2f") == EARLIER[model][r - 1],
                        "December benchmark mismatch",
                    )
    out = {
        f + ".csv": render(v, HEADERS[f])
        for f, v in [("first-patch", first), ("patch-attempts", long), ("points", points)]
    }
    out["cohorts.csv"] = render(cohorts)
    rounds = []
    for k in range(1, cap + 1):
        cur = [x for x in long if x["attempt"] == k]
        budget = [r for hist in by.values() for r in hist if r["attempt"] <= k]
        new = [r for r in budget if r["attempt"] == k]
        note = usage(new)
        total = usage(budget)
        need(len(new) == sum(v["turns"] for v in cur), "turn count mismatch")
        if k == 1:
            need(len(new) == 306, "missing starts")
        else:
            need(len(new) == 306 - rounds[-1]["perfect"], "inconsistent early stop")
        rounds.append(
            dict(
                attempt=k,
                turns=len(new),
                new_perfect=sum(map(full, new)),
                perfect=sum(x["perfect"] for x in cur),
                held_turns=sum(x["state"] == "held" for x in new),
                measured_turns=sum(map(observed, new)),
                compile_turns=sum(x["state"] == "compile" for x in new),
                empty_turns=sum(x["state"] == "empty" for x in new),
                cumulative_turns=len(budget),
                measured_decisions=sum(x["flagged"] + x["valid"] for x in new if observed(x)),
                **note,
                **{"cumulative_" + d: v for d, v in total.items()},
            )
        )
    out["rounds.csv"] = render(rounds)
    return out


def main():
    raw = (ROOT / "turns.csv").read_bytes()
    by, den = parse_turns(raw)
    with (ROOT / "inventory.csv").open(encoding="utf-8", newline="") as fp:
        inv = csv.DictReader(fp, strict=True)
        need(
            inv.fieldnames == ["case", "status", "cohort", "flagged", "controls"],
            "unexpected inventory header",
        )
        sizes = list(inv)
    need(
        all(set(x) == {"case", "status", "cohort", "flagged", "controls"} for x in sizes),
        "inventory columns",
    )
    need(len(sizes) == 35 and [r["case"] for r in sizes] == CASES + ["C35"], "inventory length")
    for x in sizes:
        k = x["case"]
        if k == "C35":
            need(
                x["status"] == "outside_http"
                and x["controls"] == ""
                and x["flagged"] == "5"
                and x["cohort"] == "protocol_hold",
                "unsupported case changed",
            )
        else:
            need(x["status"] == "included" and x["controls"] == "65", "missing simulated controls")
            need(
                int(x["flagged"]) > 0 and (k not in den or den[k] == int(x["flagged"])),
                "flagged total changed",
            )
            need(x["cohort"] == ("additional_14" if k in NEW else "previous_20"), "incorrect group")
    need(
        sum(int(r["flagged"]) for r in sizes[:20]) == 302
        and sum(int(r["flagged"]) for r in sizes[20:34]) == 94,
        "flagged inventory",
    )
    need(
        [int(r["flagged"]) for r in sizes[:34]]
        == [
            13,
            6,
            10,
            16,
            15,
            4,
            16,
            53,
            10,
            7,
            14,
            7,
            10,
            23,
            30,
            15,
            5,
            9,
            31,
            8,
            7,
            12,
            7,
            5,
            7,
            4,
            5,
            8,
            7,
            6,
            7,
            8,
            5,
            6,
        ],
        "case sizes",
    )
    for name, rawout in tables(by).items():
        need((ROOT / name).read_bytes() == rawout, "table mismatch " + name)
    hist = [r for values in by.values() for r in values]
    tot = usage(hist)
    print(
        "Verified 389 original turns, all 27 previous scores, 126 fresh starts, 306 model-case assignments, 34 scored cases and one protocol hold."
    )
    print(
        "Reproduced all five result tables from",
        len(hist),
        "recorded turns. Perfect",
        sum(map(full, hist)),
        "of 306.",
    )
    print(
        "Input",
        tot["input_tokens"],
        "output",
        tot["output_tokens"],
        "total",
        tot["total_tokens"],
        "estimated USD",
        string(tot["estimated_usd"]),
        "summed turn ms",
        tot["wall_ms"],
    )


if __name__ == "__main__":
    main()
