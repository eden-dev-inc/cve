"""Reconstruct a three-round defensive score comparison from anonymous counts."""
import argparse
from collections import Counter
from decimal import Decimal
import json
import sys


SLOTS = range(1, 11)
CASES = range(1, 35)
ROUNDS = range(1, 4)
CONTROLS = 65
METRICS = ("input_tokens", "cached_input_tokens", "output_tokens", "reasoning_tokens",
           "wall_ms", "estimated_nano_usd")
FIELDS = {"id", "slot", "case", "attempt", "previous", "client_s", "runner_s", "status", *METRICS}
OBSERVATIONS = {"rejected", "preserved", "verified"}
STATUSES = ("observed", "service_error", "invalid_format", "compile_error", "observer_error",
            "interrupted")


def require(condition, message):
    if not condition:
        raise ValueError(message)


def count(value):
    return type(value) is int and value >= 0


def credit(row, flagged):
    """Use whole controls as the unit of credit until the final division."""
    if row["status"] != "observed":
        return 0
    require(count(row["rejected"]) and row["rejected"] <= flagged, "invalid rejection count")
    require(count(row["preserved"]) and row["preserved"] <= CONTROLS, "invalid control count")
    require(type(row["verified"]) is bool, "invalid verification flag")
    return row["preserved"] if row["verified"] and row["rejected"] == flagged else 0


def check_usage(row):
    require(all(row[k] is None or count(row[k]) for k in METRICS), "invalid usage or time")
    for part, total in (("cached_input_tokens", "input_tokens"), ("reasoning_tokens", "output_tokens")):
        if row[part] is not None:
            require(row[total] is not None and row[part] <= row[total], "invalid token subset")
    if row["output_tokens"] is not None:
        require(row["output_tokens"] <= 65_536, "output limit exceeded")
    if row["input_tokens"] is None or row["output_tokens"] is None:
        require(row["estimated_nano_usd"] is None, "estimate without token counts")


def select(events, flagged, retention):
    """Follow the earliest completed path for each pair in recorded completion order."""
    require(isinstance(events, list) and all(
        isinstance(row, dict) and count(row.get("id")) and row["id"] for row in events
    ), "expected events with positive integer IDs")
    histories = {(slot, case): [] for slot in SLOTS for case in CASES}
    seen = {}
    original_pairs = set()
    originals, interrupted, excluded = [], [], []
    extended = False
    for row in sorted(events, key=lambda event: event["id"]):
        require(row["id"] not in seen, "duplicate event ID")
        require(row.get("status") in STATUSES, "unknown status")
        fields = FIELDS | OBSERVATIONS if row["status"] == "observed" else FIELDS
        require(row.keys() == fields, "unexpected or missing event fields")
        for key, valid in (("slot", SLOTS), ("case", CASES), ("attempt", ROUNDS)):
            require(count(row[key]) and row[key] in valid, f"invalid {key}")
        pair = row["slot"], row["case"]
        attempt = row["attempt"]
        check_usage(row)
        timers = row["client_s"], row["runner_s"]
        require(all(map(count, timers)) and timers in ((300, 480), (1800, 1800)), "invalid timers")
        original = timers == (300, 480)
        require(not (extended and original), "old timers after extension")
        extended = not original
        if original:
            require(attempt == 1 and pair not in original_pairs, "expected distinct original first attempts")
            original_pairs.add(pair)

        previous = row["previous"]
        if attempt == 1:
            require(previous is None, "unexpected previous attempt")
        else:
            require(count(previous) and previous in seen, "missing previous attempt")
            parent = seen[previous]
            require((parent["slot"], parent["case"]) == pair and parent["attempt"] == attempt - 1
                    and parent["status"] != "interrupted", "incompatible previous attempt")
            require(parent["credit"] != CONTROLS, "attempt after perfect score")

        event = dict(row, credit=credit(row, flagged[row["case"] - 1]))
        seen[row["id"]] = event
        history = histories[pair]
        if row["status"] == "interrupted":
            require(original, "unexpected interruption after extension")
            interrupted.append(event)
            continue
        if original:
            originals.append(event)
        if attempt != len(history) + 1 or (history and previous != history[-1]["id"]):
            excluded.append(event)
        else:
            history.append(event)

    require(isinstance(retention, dict) and retention.keys() == {"completed", "interrupted"},
            "invalid retention manifest")
    for key, rows in (("completed", originals), ("interrupted", interrupted)):
        expected = retention[key]
        require(expected == [[e["id"], e["slot"], e["case"]] for e in rows]
                and all(count(n) for entry in expected for n in entry),
                f"{key} events disagree with retention manifest")
    require({e["slot"] for e in originals} == set(SLOTS), "expected original firsts across ten slots")
    for history in histories.values():
        require(len(history) == 3 or (history and history[-1]["credit"] == CONTROLS),
                "incomplete history")
    return histories, originals, interrupted, excluded


def usage(events):
    totals = {}
    for key in METRICS:
        known = [row[key] for row in events if row[key] is not None]
        missing = len(events) - len(known)
        totals[key] = dict(known=sum(known), missing=missing, total=None if missing else sum(known))
    return totals


def percentage(controls):
    return Decimal(100 * controls) / (len(CASES) * CONTROLS)


def audit(data):
    require(isinstance(data, dict) and data.keys() == {"kind", "flagged", "retention", "events"}
            and data["kind"] in ("invented", "anonymous"), "invalid history format")
    flags = data["flagged"]
    require(isinstance(flags, list) and len(flags) == len(CASES)
            and all(count(n) and n for n in flags) and sum(flags) == 396, "invalid case inventory")
    histories, originals, interrupted, excluded = select(data["events"], flags, data["retention"])

    points, comparisons = [], []
    for attempt in ROUNDS:
        for slot in SLOTS:
            paths = [histories[slot, case] for case in CASES]
            current = [path[:attempt][-1]["credit"] for path in paths]
            cumulative = [event for path in paths for event in path[:attempt]]
            new = [event for event in cumulative if event["attempt"] == attempt]
            points.append(dict(slot=slot, round=attempt, score=float(percentage(sum(current))),
                               credited_controls=sum(current), carried=len(CASES) - len(new),
                               outcomes=Counter(e["status"] for e in new), usage=usage(cumulative)))
            if slot == 1:
                reference = current
                continue
            differences = [a - b for a, b in zip(current, reference)]
            comparisons.append(dict(slot=slot, reference=1, round=attempt,
                                    delta=float(percentage(sum(differences))), control_delta=sum(differences),
                                    wins=sum(d > 0 for d in differences), ties=differences.count(0),
                                    losses=sum(d < 0 for d in differences)))

    def ids(rows):
        return [row["id"] for row in rows]

    return dict(kind=data["kind"], retained_firsts=ids(originals),
                interrupted=dict(ids=ids(interrupted), usage=usage(interrupted)),
                excluded=dict(ids=ids(excluded), usage=usage(excluded)),
                histories=[dict(slot=s, case=c, ids=ids(path), credits=[e["credit"] for e in path])
                           for (s, c), path in histories.items()],
                points=points, comparisons=comparisons)


def display(report):
    print(report["kind"].upper(), "offline score audit")
    print(len(report["histories"]), "histories,", len(report["retained_firsts"]), "retained firsts,",
          len(report["interrupted"]["ids"]), "interruptions,", len(report["excluded"]["ids"]),
          "overlapping events excluded")
    print(len(report["points"]), "score points,", len(report["comparisons"]), "paired comparisons")
    print("Cumulative totals through each round. ?N means unknown with N missing values.")
    print("Round Slot    Score Carry    Input   Cached   Output Reasoning  Wall ms    Est. USD")
    for point in report["points"]:
        cells = []
        for key in METRICS:
            metric = point["usage"][key]
            if metric["missing"]:
                value = f'?{metric["missing"]}'
            elif key == "estimated_nano_usd":
                whole, fraction = divmod(metric["total"], 1_000_000_000)
                value = f"{whole}.{fraction:09}"
            else:
                value = str(metric["total"])
            cells.append(value.rjust({"reasoning_tokens": 9, "estimated_nano_usd": 11}.get(key, 8)))
        score = percentage(point["credited_controls"])
        print(f'{point["round"]:5} {point["slot"]:4} {score:8.4f} {point["carried"]:5}', *cells)
    print("Round Slot  Delta vs slot 1   Wins Ties Losses")
    for pair in report["comparisons"]:
        delta = percentage(pair["control_delta"])
        print(f'{pair["round"]:5} {pair["slot"]:4} {delta:+16.4f}'
              f' {pair["wins"]:6} {pair["ties"]:4} {pair["losses"]:6}')


def unique_fields(items):
    row = dict(items)
    require(len(row) == len(items), "duplicate JSON field")
    return row


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--json", action="store_true", help="show selected events and complete accounting")
    args = parser.parse_args()
    try:
        result = audit(json.load(sys.stdin, object_pairs_hook=unique_fields))
    except (ValueError, RecursionError) as exc:
        parser.error(str(exc))
    if args.json:
        print(json.dumps(result, indent=2))
    else:
        display(result)
