"""Ledger application. All state belongs to one fictional transaction."""
from collections import Counter

PRODUCT = "Pollen scheduling office"
BRIEFS = {
    11: """The desk sometimes overbooks one of two rooms. A batch is split by semicolons.
The first record is capacityA,capacityB,staffLimit,resetA,resetB. Later records
are op,id,room,start,end,seats, in execution order. R reserves a fresh ID, M replaces
that ID's current reservation atomically (even across rooms), X cancels its current
reservation and V is an inert preview excluded from all capacity checks. Ignore
all fields after id on X. IDs compare numerically. Every ID reference is valid.
Room is A or B. Numbers are unsigned decimal integers 0..999, with leading zeros
allowed, positive capacities and seats, start < end.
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
    kind = slot % 5
    # Cross the five scheduling rules with both ID spellings and all three
    # preview conditions. A single ignored field must not dominate the sample.
    vary_id = combined and (slot // 5 + 2 * kind) % 3 == 1
    if vary_id:
        x = rng.choice([k for k in range(1, 100) if k not in (y, z)])
    q = rng.randint(2, 12)
    first = ["R", x, room, start, end, n]
    preview = ["V", z, room, start, end, 980]
    cancel = ["X", x, other, start, end, 999]
    release = end + resets[room]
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
    if combined:
        preview_kind = (slot // 5 + kind) % 3
        if preview_kind == 0:
            events.remove(preview)
        elif preview_kind == 1:
            # Keep this preview clear of bookings and resets in its room.
            when = 0 if start >= 12 else 200
            preview[3:] = [when, when + 1, 1]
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
        fields = []
        for j, v in enumerate(row):
            pad = (padded + index + j) % 2
            if index and j == 1:
                pad = padded ^ (vary_id and v == x and row[0] != "R")
            fields.append(str(v).zfill(3) if type(v) is int and pad else str(v))
        return ",".join(fields)

    def render(items):
        return ";".join(line(x, i) for i, x in enumerate([[*cap, *resets.values()], *items]))
    return render(soft), render(events), render(target), None


SERVICES = {11: (bookings, booking_family)}


BRIEFS[12] = """A two-desk office can print stale balances after reallocating a place.
The first semicolon-separated record gives capacityA,capacityB,maxWaiting. Each
later record is op,id,choice,size,freeA,freeB,waiting. R adds a new request at the
back of one global queue. M removes an existing request from its desk or queue,
then adds its replacement at the back. X removes one existing request. Ignore
choice and size on X. V is an inert preview including its stored balances.
After each real operation repeatedly assign the head if it fits, without skipping
anyone. Choice A or B requires that desk. Choice * picks the desk with more free
space, ties to A. Assignments use size places together. Existing assignments stay
at their desk until removed. If the queue exceeds maxWaiting after ANY operation's
assignments refuse the entire job. Otherwise correct every stale post-operation
freeA, freeB and waiting. These three fields have three digits, maxWaiting has
two digits (00..10), other numbers are 1..99. IDs compare numerically with optional
zero padding. All operations refer to valid IDs. At most ten operations."""


def desks(body):
    rows = body.split(";")
    a, b, limit = map(int, rows[0].split(","))
    free = {"A": a, "B": b}
    assigned, pending = {}, []
    for i in range(1, len(rows)):
        op, ident, choice, size, *_ = rows[i].split(",")
        if op == "V":
            continue
        key = int(ident)
        if op in "XM":
            if key in assigned:
                area, debit = assigned.pop(key)
                free[area] += debit
            else:
                pending = [item for item in pending if item[0] != key]
        if op in "RM":
            pending.append((key, choice, int(size)))
        while pending:
            head, area, charge = pending[0]
            if area == "*":
                area = "A" if free["A"] >= free["B"] else "B"
            if charge > free[area]:
                break
            pending.pop(0)
            assigned[head] = (area, charge)
            free[area] -= charge
        if len(pending) > limit:
            return None
        rows[i] = f"{op},{ident},{choice},{size},{free['A']:03},{free['B']:03},{len(pending):03}"
    return ";".join(rows)


def desk_family(rng, slot, combined):
    size = rng.randint(12, 39)
    extra = rng.randint(1, 6)
    x = rng.randint(3, size-3)
    alpha, beta = rng.sample("AB", 2)
    keys = rng.sample(range(1, 90), 6)
    ops = [("R", 0, alpha, size), ("R", 1, beta, size), ("R", 2, alpha, x),
           ("R", 3, beta, extra)]
    if combined:
        if slot // 3 % 3 == 1:
            ops[0] = ("R", 0, alpha, size-x)
        if slot // 3 % 3 == 2:
            ops.extend([("R", 5, "*", extra), ("X", 1, alpha, 99)])
        else:
            ops.extend([("X", 1, alpha, 99), ("V", 5, "*", 99)])
        if slot % 3 == 0:
            ops.extend([("M", 0, beta, size), ("X", 3, alpha, 99), ("M", 2, "*", size)])
        elif slot % 3 == 1:
            ops.extend([("M", 2, "*", size-extra), ("X", 0, beta, 99), ("R", 4, "*", x)])
        else:
            ops.extend([("X", 2, beta, size), ("X", 0, "*", x), ("X", 3, "*", 99), ("R", 4, "*", x)])
    # Recompute capacity from the current reservation table after every change.
    active, order = {}, []
    values, real = [], []
    for i, (op, key, dest, units) in enumerate(ops):
        if op == "V":
            values.append([88, 80, 77])
            continue
        real.append(i)
        if op in ("X", "M"):
            if key in order:
                order.remove(key)
            del active[key]
        if op in ("R", "M"):
            order.append(key)
            active[key] = (dest, units)

        def capacity(area):
            return size - sum(n for k, (desk, n) in active.items() if k not in order and desk == area)

        for k in order.copy():
            choice, n = active[k]
            candidates = "AB" if choice == "*" else choice
            space = max(capacity(desk) for desk in candidates)
            if space < n:
                break
            active[k] = (next(desk for desk in candidates if capacity(desk) == space), n)
            order.remove(k)
        values.append([capacity("A"), capacity("B"), len(order)])
    limit = max(v[2] for i, v in enumerate(values) if i in real)
    def render(maximum, changes):
        rows = [f"{size},{size},{maximum:02}"]
        for i, ((op, key, desk, n), balances) in enumerate(zip(ops, values, strict=True)):
            stored = balances.copy()
            if i in changes:
                stored[(slot+i) % 3] += 1
            ident = str(keys[key]).zfill(2 if i % 2 else 1)
            rows.append(f"{op},{ident},{desk},{n}," + ",".join(f"{v:03}" for v in stored))
        return ";".join(rows)
    fault = rng.sample(real, 1 + slot % 3) if slot % 4 != 1 else []
    near = render(limit, [])
    return render(limit+2, []), near, render(limit-slot % 2, fault), None if slot % 2 else near


BRIEFS[13] = """A print-credit ledger can distribute fractional points incorrectly.
The header is rebate,rate,net. Following semicolon-separated records are
kind,id,units,tenths,gross,share,bonus. T lines earn bonuses, F lines do not, and
V previews are ignored entirely. First compute gross per line as units times
tenths divided by 10, rounding to nearest integer, ties to even. Allocate the
fixed integer rebate proportionally to those rounded gross values. Give each
line the floor, then give the remaining points, one per line, in descending
fractional remainder order. Break ties by LOWER numeric ID. For each T line the
exact bonus is (gross minus share) times rate divided by 1000. Round their
COMBINED exact bonus to nearest, halves upward. Start from the line floors
and distribute the extra points by descending fractional remainder, ties to
HIGHER numeric ID. F lines have zero bonus. Net is the sum of gross minus share
plus bonus. Correct net (six digits) and all stale gross, share and bonus fields
(five digits). The rebate is between zero and total gross inclusive. Total gross
is positive. Rate is 0..500. IDs are distinct integers 1..999, units and tenths
are 1..99. At most eight lines. All fields are decimal."""


def reconcile(body):
    header, *items = body.split(";")
    rebate, rate, _ = map(int, header.split(","))
    gross, taxable = {}, set()
    for item in items:
        kind, code, units, price, *_ = item.split(",")
        if kind == "V":
            continue
        key = int(code)
        whole, rem = divmod(int(units) * int(price), 10)
        gross[key] = whole + int(rem > 5 or (rem == 5 and whole % 2 == 1))
        if kind == "T":
            taxable.add(key)

    def distribute(numerators, denominator, total, direction):
        result = {k: value//denominator for k, value in numerators.items()}
        priority = sorted(result, key=lambda k: (-(numerators[k] % denominator), direction*k))
        for k in priority[:total-sum(result.values())]:
            result[k] += 1
        return result

    shares = distribute({k: rebate*v for k, v in gross.items()}, sum(gross.values()), rebate, 1)
    charges = {k: (gross[k] - shares[k])*rate for k in taxable}
    bonuses = distribute(charges, 1000, (sum(charges.values())+500)//1000, -1)
    net = sum(gross.values()) - rebate + sum(bonuses.values())
    rows = [header.rsplit(",", 1)[0] + f",{net:06}"]
    for item in items:
        if item.startswith("V,"):
            rows.append(item)
        else:
            prefix = item.rsplit(",", 3)[0]
            key = int(prefix.split(",")[1])
            rows.append(f"{prefix},{gross[key]:05},{shares[key]:05},{bonuses.get(key,0):05}")
    return ";".join(rows)


def credit_family(rng, slot, combined):
    # Exact fractions and repeated maxima provide a second calculation with no floats.
    from fractions import Fraction

    keys = rng.sample(range(1, 999), 8)
    rate = [100, 125, 250, 500, 375, 0][slot % 6]
    weights = [("T", 5, 13), ("T", 5, 13), ("F", 5, 15)]
    if combined:
        weights += [("T", 7, 35), ("T", 7, 35), ("F", 1, 1),
                    (rng.choice("FT"), rng.randint(15, 95), rng.randint(1, 70))]
        rng.shuffle(weights)
    if combined and slot in (0, 1, 2):
        # Exact ties at each stage, including banker's rounding vs half-up.
        weights = [("T", 5, 13), ("T", 5, 13), ("F", 1, 1)]
        rate = (0, 250, 500)[slot]
    gross = {key: round(Fraction(q*p, 10)) for key, (_, q, p) in zip(keys, weights)}
    total = sum(gross.values())
    rebate = [1, 3, total//2, total, 0, total-1][slot // 5]

    if combined and slot == 1:
        rebate = 0

    def award(values, amount, tie):
        points = {k: int(v) for k, v in values.items()}
        for _ in range(amount-sum(points.values())):
            winner = max(values, key=lambda k: (values[k]-points[k], k*tie))
            points[winner] += 1
        return points

    share = award({k: Fraction(v*rebate, total) for k, v in gross.items()}, rebate, -1)
    owed = {k: Fraction((gross[k]-share[k])*rate, 1000) for k, record in zip(keys, weights)
            if record[0] == "T"}
    bonus = award(owed, int(sum(owed.values())+Fraction(1, 2)), 1)
    net = sum(gross[k]-share[k]+bonus.get(k, 0) for k in gross)
    correct = [f"{rebate},{rate},{net:06}"]
    for key, (kind, qty, price) in zip(keys, weights):
        correct.append(f"{kind},{key},{qty},{price},{gross[key]:05},{share[key]:05},{bonus.get(key, 0):05}")
    fault = correct.copy()
    if slot % 4 != 1:
        fault[0] = f"{rebate},{rate},{net+1:06}"
    places = rng.sample(range(1, len(correct)), 1 + slot % 3)
    for i in places:
        fields = fault[i].split(",")
        fields[4 + slot % 3] = f"{int(fields[4 + slot % 3])+1:05}"
        fault[i] = ",".join(fields)
    if combined and slot % 5 == 1:
        # Preserve the sum while moving one gross point between equal-weight rows.
        equal = [i+1 for i, w in enumerate(weights) if w == ("T", 5, 13)]
        for i, v in zip(equal[:2], (5, 7), strict=True):
            fields = fault[i].split(",")
            fields[4] = f"{v:05}"
            fault[i] = ",".join(fields)
    preview = f"V,{keys[-1]},1,1,00077,00017,00018"
    pos = rng.randrange(1, len(correct))
    for group in (correct, fault):
        group.insert(pos, preview)
    regular = f"0,0,000003;F,{keys[0]},3,10,00003,00000,00000;{preview}"
    return regular, ";".join(correct), ";".join(fault), ";".join(correct)


BRIEFS[14] = """The studio sometimes paints with a color unavailable at an enclosing level.
A batch is a balanced semicolon-separated sequence of scopes, with a single root.
B/mask/budget opens a scope. E closes it. Masks use bits 1, 2 and 4 for the
three colors. W/add/remove/n replaces the current scope's temporary palette for
the next n real paints. Within that scope take the union of its original mask
and add, then remove every bit in remove. When the window expires revert to
the original mask. P/mask/units paints using ALL specified colors. Each color
must be available at EVERY open scope. Charge units times the number of colors
to each open scope's remaining budget. All budgets must stay nonnegative.
After painting, decrement every active window, including ancestors. Closing a
scope never restores an ancestor's budget or window. V/mask/units is an inert
preview. Refuse on the first violation. All numbers are decimal, masks 0..7,
paint masks nonzero, budgets 1..999, units 1..20 and n 1..9. At most 30 records
and four open scopes."""


def palettes(body):
    stack = []
    for part in body.split(";"):
        op, *values = part.split("/")
        fields = list(map(int, values))
        if op == "B":
            default, budget = fields
            stack.append([default, budget, default, 0])
        elif op == "E":
            stack.pop()
        elif op == "W":
            extra, cut, count = fields
            stack[-1][2:] = [(stack[-1][0] | extra) & ~cut, count]
        elif op == "P":
            ink, units = fields
            for frame in stack:
                frame[1] -= ink.bit_count() * units
                if (frame[2] & ink) != ink or frame[1] < 0:
                    return None
                if frame[3] > 0:
                    frame[3] -= 1
                    if frame[3] == 0:
                        frame[2] = frame[0]
    return body


def palette_family(rng, slot, combined):
    a, b, c = rng.sample([1, 2, 4], 3)
    p, q, r, s, t = [rng.randint(2, 18) for _ in range(5)]
    if combined:
        budget = p + q + r + 2*s + t
        # Three real descendant paints use the outer window. Its last use is a blend.
        rows = [f"B/{a+c}/{budget}", f"P/{a}/{p}", f"W/{b}/0/3",
                f"B/{a+b}/{q+r+2*s}", f"V/7/{t}", f"P/{a}/{q}",
                f"B/{b+c}/{r}", f"W/{a+c}/{c}/1", f"P/{b}/{r}", "E",
                f"P/{a+b}/{s}", "E", f"P/{c}/{t}", "E"]
        edits = [(0, f"B/{a+c}/{budget-1}"), (2, f"W/{b}/0/2"),
                 (3, f"B/{a+b}/{q+r+2*s-1}"), (3, f"B/{a}/{q+r+2*s}"),
                 (6, f"B/{b+c}/{r-1}"), (7, f"W/{a+c}/{b}/1"),
                 (10, f"P/{b+c}/{s}"), (12, f"P/{b}/{t}")]
        # Some valid siblings require replacement of a longer, incompatible window.
        if slot % 3 == 0:
            rows.insert(2, f"W/{b}/{b}/9")
            edits = [(i + int(i >= 2), row) for i, row in edits]
    else:
        rows = [f"B/{a}/{p+q}", f"P/{a}/{p}", f"W/{b}/0/1", f"P/{b}/{q}", "E"]
        edits = [(0, f"B/{a}/{p+q-1}"), (3, f"P/{c}/{q}")]
    i, replacement = edits[slot % len(edits)]
    bad = rows.copy()
    bad[i] = replacement
    regular = f"B/7/{rng.randrange(50, 999)};P/{a+b}/{p};V/{c}/{q};E"
    return regular, ";".join(rows), ";".join(bad), None


BRIEFS[15] = """A mixing console can commit inconsistent transfers between three paint bins.
The header contains a,b,c,maxA,maxB,maxC. All six use four digits and initial
levels fit. Each following round consists of transfer records followed by a close
record. All records use semicolons. Transfers are kind,source,destination,n,moved
between distinct bins A,B,C. F moves exactly n. P moves n tenths of the source's
OPENING level for this round, rounding down per transfer. R ignores n and moves
the remaining opening level after ALL F and P outflows from that source, floored
at zero. At most one R per source per round. V is an ignored preview.
Compute all movements from scratch, then apply simultaneously. Incoming paint
can cover outflows in the SAME round. Do not check intermediate levels. At each
close the computed levels must be within zero and the respective inclusive
capacity. Use those levels to open the next round. Close records D,a,b,c mark
editable rounds. Correct their stale moved fields and closing levels. L,a,b,c
marks a locked round where any stale non-preview value invalidates the entire
job. A capacity violation also invalidates the entire job. Snapshots and moved
use four decimal digits. n is 0..9 for P and 0..999 otherwise. There are at
most four rounds and 16 transfers. Every computed movement fits four digits."""


def transfers(body):
    rows = body.split(";")
    values = list(map(int, rows[0].split(",")))
    current, capacity = values[:3], values[3:]
    queued = []
    for index in range(1, len(rows)):
        op, *fields = rows[index].split(",")
        if op == "V":
            continue
        if op in ("R", "F", "P"):
            src, dst, n, stored = fields
            source, dest = "ABC".index(src), "ABC".index(dst)
            value = int(n) if op == "F" else current[source]*int(n)//10
            queued.append((index, source, dest, None if op == "R" else value, int(stored)))
            continue
        level = current.copy()
        for k, a, b, size, stored in queued:
            if size is None:
                used = sum(v for _, src, _, v, _ in queued if src == a and v is not None)
                size = max(0, current[a]-used)
            level[a] -= size
            level[b] += size
            if op == "L" and stored != size:
                return None
            rows[k] = rows[k].rsplit(",", 1)[0] + f",{size:04}"
        if any(x < 0 or x > maximum for x, maximum in zip(level, capacity, strict=True)):
            return None
        if op == "L" and level != list(map(int, fields)):
            return None
        rows[index] = op + "".join(f",{x:04}" for x in level)
        current = level
        queued = []
    return ";".join(rows)


def transfer_family(rng, slot, combined):
    # Plan a full consolidation, redistribute by a fraction and reverse the balance.
    a, b, c = rng.randint(45, 99), rng.randint(50, 95), rng.randint(10, 35)
    bridge, rate = rng.randint(1, 9), rng.randint(1, 9)
    total = a+b
    x, y, z = rng.sample("ABC", 3)
    def levels(*values):
        by_bin = dict(zip((x, y, z), values, strict=True))
        return ",".join(f"{by_bin[k]:04}" for k in "ABC")
    rows = []
    locked, editable = [], []
    def group(mode, parts, closing):
        if combined:
            rng.shuffle(parts)
        for kind, src, dst, arg, qty in parts:
            if kind != "V":
                (locked if mode == "L" else editable).append(len(rows))
            rows.append(f"{kind},{src},{dst},{arg},{qty:04}")
        (locked if mode == "L" else editable).append(len(rows))
        rows.append(f"{mode},{levels(*closing)}")
    first = [("F", x, y, a+bridge, a+bridge), ("F", y, x, bridge, bridge)]
    if combined:
        first += [("R", x, z, 8, 0), ("V", z, y, 999, 545)]
    group("D", first, (0, total, c))
    share = total*rate//10
    second = [("P", y, x, rate, share), ("R", y, z, 9, total-share), ("F", z, y, c, c)]
    group("L", second, (share, c, total-share))
    if combined:
        gifted = c*rate//10
        group("D", [("P", y, x, rate, gifted), ("R", z, y, 0, total-share),
                    ("F", x, z, share, share), ("F", y, z, c-gifted, c-gifted)],
              (gifted, total-share, share+c-gifted))
    ceiling = total+c
    def render(limit, lines, third=ceiling):
        return ";".join([levels(a, b, c) + "," + levels(ceiling, limit, third), *lines])
    bad = rows.copy()
    fault = slot % 4 == 3
    change = [] if fault else [rng.choice(locked if slot % 2 else editable)]
    if combined and slot % 3:
        change.append(editable[-1])
    for i in set(change):
        values = rows[i].split(",")
        col = rng.randint(1, 3) if values[0] in "DL" else 4
        values[col] = f"{int(values[col])+1:04}"
        bad[i] = ",".join(values)
    near = render(total, rows)
    invalid = render(total-int(fault), bad)
    if combined and slot % 12 == 7:
        # A genuine negative closing level, with room for all incoming paint.
        i = next(i for i, row in enumerate(rows) if row.startswith(f"F,{x},{y},"))
        bad[i] = f"F,{x},{y},{a+bridge+1},{a+bridge+1:04}"
        near, invalid = render(ceiling-1, rows), render(ceiling-1, bad)
    elif combined and slot % 12 == 11:
        # A later round alone exceeds a capacity.
        peak = max(total-share, share+c-gifted)
        near, invalid = render(total, rows, peak), render(total, bad, peak-1)
    return render(ceiling, rows), near, invalid, None if slot % 2 else near


SERVICES.update({12: (desks, desk_family), 13: (reconcile, credit_family),
                 14: (palettes, palette_family), 15: (transfers, transfer_family)})
