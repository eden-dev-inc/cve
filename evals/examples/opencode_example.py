"""Emit a deterministic invented history. All counts, costs and outcomes are fictional."""
import json


def example(completed=20, interrupted=2):
    flags = [11] * 12 + [12] * 22
    events = []
    retention = dict(completed=[], interrupted=[])

    def add(slot, case, *, previous=None, original=False, status="observed",
            preserved=65, missed=0, verified=True):
        row = dict(id=len(events) + 1, slot=slot, case=case,
                   attempt=1 if previous is None else previous["attempt"] + 1,
                   previous=None if previous is None else previous["id"],
                   client_s=300 if original else 1800, runner_s=480 if original else 1800,
                   status=status, wall_ms=1000 * case, input_tokens=100, cached_input_tokens=20,
                   output_tokens=40, reasoning_tokens=10, estimated_nano_usd=250_001)
        if status == "observed":
            row.update(rejected=flags[case - 1] - missed, preserved=preserved, verified=verified)
        if status in ("interrupted", "service_error"):
            row.update(input_tokens=None, cached_input_tokens=None, output_tokens=None,
                       reasoning_tokens=None, estimated_nano_usd=None)
        if slot == 10:
            row["estimated_nano_usd"] = None
        events.append(row)
        return row

    failures = {3: "service_error", 4: "invalid_format", 5: "compile_error", 6: "observer_error"}
    firsts = {}
    for original, positions in [(True, range(1, completed + interrupted + 1)),
                                (False, range(completed + 1, 341))]:
        for position in positions:
            case, slot = divmod(position - 1, 10)
            case += 1
            slot += 1
            if original and position > completed:
                retention["interrupted"].append([position, slot, case])
                add(slot, case, original=True, status="interrupted")
                continue
            if original:
                retention["completed"].append([position, slot, case])
            firsts[slot, case] = add(
                slot, case, original=original,
                status=failures.get(case, "observed") if slot == 1 else "observed",
                missed=int((slot, case) == (1, 1)), verified=(slot, case) != (2, 1),
                preserved=65 if case <= 6 or case % 2 == 0 else 65 - slot,
            )

    # The later first submission and its perfect revision have a different history.
    other = add(1, 1, preserved=64)
    add(1, 1, previous=other)
    for (slot, case), first in firsts.items():
        if case == 1 and slot == 1:
            second = add(slot, case, previous=first, preserved=52)
            add(slot, case, previous=second)
        elif (slot, case) == (2, 1) or (slot == 1 and case in failures):
            add(slot, case, previous=first)
        elif case > 6 and case % 2:
            second = add(slot, case, previous=first, preserved=60)
            add(slot, case, previous=second, preserved=66 - slot)
    return dict(kind="invented", flagged=flags, retention=retention, events=events)


if __name__ == "__main__":
    print(json.dumps(example(), indent=2))
