"""Ledger application. All state belongs to one fictional transaction."""
from collections import Counter

PRODUCT = "Pollen scheduling office"
BRIEFS = {
    11: """The desk sometimes overbooks one of two rooms. A batch is split by semicolons.
The first record is capacityA,capacityB,staffLimit,resetA,resetB. Later records
are op,id,room,start,end,seats, in execution order. R reserves a fresh ID, M replaces
that ID's current reservation atomically (even across rooms), X cancels its current
reservation and V is a preview. Ignore all fields after id on X. V has no effect.
Every ID reference is valid. Room is A or B. Numbers are unsigned decimal integers
0..999, with leading zeros allowed, positive capacities and seats, start < end.
Each active reservation uses seats in its room from start inclusive through end
exclusive, PLUS that room's reset minutes at the same seat cost. The shared staff
charge is one per occupied seat during the reservation only, excluding reset.
Both room limits and the shared staff limit must hold at every minute AFTER EACH
operation, even if a later action would restore capacity. Equality is allowed.
Refuse the entire batch on any violation. At most 12 operations, 6 distinct IDs.
Times can extend through minute 1997 during reset.""",
}


def bookings(body):
    header, *items = body.split(";")
    a, b, staff, ra, rb = map(int, header.split(","))
    active = {}
    for item in items:
        op, key, room, start, end, seats = item.split(",")
        if op == "V":
            continue
        if op == "X":
            del active[int(key)]
        else:
            active[int(key)] = room, int(start), int(end), int(seats)
        changes = {k: Counter() for k in "ABS"}
        for area, left, right, units in active.values():
            for k, finish in [(area, right + (ra if area == "A" else rb)), ("S", right)]:
                changes[k][left] += units
                changes[k][finish] -= units
        for k, limit in zip("ABS", (a, b, staff)):
            occupied = 0
            for minute in sorted(changes[k]):
                occupied += changes[k][minute]
                if occupied > limit:
                    return None
    return body


def booking_family(rng, slot, combined):
    # Occupancy can only rise on a start. Inspect each such minute directly.
    def peaks(history):
        live, peak = {}, [0, 0, 0]
        for op, key, area, start, end, qty in history:
            if op == "V":
                continue
            if op == "X":
                del live[key]
            else:
                live[key] = (area, start, end, qty)
            if not live:
                continue
            for t in {x[1] for x in live.values()}:
                at = [0, 0, 0]
                for zone, left, right, units in live.values():
                    if left <= t < right + resets[zone]:
                        at[zone == "B"] += units
                    if left <= t < right:
                        at[2] += units
                peak = list(map(max, at, peak))
        return peak

    room = rng.choice("AB")
    other = "B" if room == "A" else "A"
    start = rng.choice([rng.randint(3, 800), rng.randint(940, 969)])
    width = rng.randint(5, 12)
    end = start + width
    resets = {"A": rng.randint(1, 9), "B": rng.randint(1, 9)}
    n = rng.randint(3, 20)
    x, y, z = rng.sample(range(1, 980), 3)
    q = rng.randint(2, 12)
    first = ["R", x, room, start, end, n]
    preview = ["V", z, room, start, end, 980]
    cancel = ["X", x, other, start, end, 999]
    release = end + resets[room]
    kind = slot % 5
    if not combined:
        events = [first, preview, ["R", y, other, start, end, q]]
        limit = 2 if slot % 2 else int(room == "A")
    elif kind == 0:
        # A reset ends precisely at the next allocation in this room.
        events = [first, preview, ["R", y, room, release, release + 3, n + q], cancel]
        limit = int(room == "B")
    elif kind == 1:
        events = [first, ["R", y, other, start + 1, end, q], preview, cancel,
                  ["M", y, room, start, end, n]]
        limit = 2
    elif kind == 2:
        events = [first, ["R", y, room, end, end + 5, q], preview,
                  ["M", y, other, end, end + 5, q], cancel]
        limit = int(room == "B")
    elif kind == 3:
        events = [first, ["M", x, other, start, end, q], preview,
                  ["R", y, room, start, end, n], cancel]
        limit = 2
    else:
        events = [first, cancel, preview, ["R", y, room, start, end, n + q],
                  ["R", z, other, end, end + 5, q]]
        limit = 2
    if combined and slot >= 5:
        ids = rng.sample([k for k in range(1, 999) if k not in (x, y, z)], 3)
        if kind in (1, 3, 4) and slot >= 15:
            resets[other] = rng.randint(900, 999)
        prefix = [["R", ids[i], rng.choice("AB"), start-i, end+i, rng.randint(1, 8)]
                  for i in range(1 + slot % 3)]
        events = prefix + events
        if slot >= 20:
            events.extend([["M", ids[0], other, start, end, 2],
                           ["X", ids[0], room, start, end, 850]])
    cap = [v + rng.randint(2, 12) for v in peaks(events)]
    cap[limit] = peaks(events)[limit]
    # Keep the capacities fixed. Increase just one contributing quantity.
    choices = []
    for pos, event in enumerate(events):
        if event[0] in ("R", "M"):
            trial = [list(row) for row in events]
            trial[pos][-1] += 1
            if peaks(trial)[limit] > cap[limit]:
                choices.append(trial)
    target = rng.choice(choices)
    soft = [[*r[:-1], 1] if r[0] in ("R", "M") else r for r in events]
    padded = rng.randrange(2)
    def line(row, index):
        return ",".join(str(v).zfill(3) if type(v) is int and (padded + index + j) % 2
                        else str(v) for j, v in enumerate(row))
    def render(items):
        return ";".join(line(x, i) for i, x in enumerate([[*cap, *resets.values()], *items]))
    return render(soft), render(events), render(target), None


SERVICES = {11: (bookings, booking_family)}
