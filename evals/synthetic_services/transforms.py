"""An in-memory print layout application and independent order construction."""
import re

PRODUCT = "Sable layout exchange"
BRIEFS = {
    7: """Nested repeat totals get out of sync on export. The body is one group,
serialized as semicolon-separated tokens. A group starts with G/copies/gap/total,
contains one or more contributing children and ends with E. Children are complete
groups or panels P/copies/width/style. A preview V/copies/width/style never contributes,
even to spacing. A panel contributes copies times the styled width. Style r keeps the
width, d doubles it and f adds two. Repeated copies of one panel are a single child
without internal gaps. A group's single layout joins its contributing children with
gap units between neighbors. Repeat that whole layout copies times with the same
gap between layouts. The resulting width is this group's total, and contributes as
one child of its parent. Correct every stale group total, including stale descendants.
All totals fit four digits and use leading zeros. Other numbers use 1–2 decimal
digits without padding. Copies and widths are positive. Gap can be zero.
There are at most 25 tokens and four nested group levels including the root.""",
}


def repeats(body):
    tokens = body.split(";")
    frames = []
    for i, token in enumerate(tokens):
        kind, *args = token.split("/")
        if kind == "V":
            continue
        if kind == "G":
            frames.append((i, int(args[0]), int(args[1]), []))
            continue
        if kind == "P":
            n, w, style = args
            value = int(n) * {"r": int(w), "d": int(w) * 2, "f": int(w) + 2}[style]
        else:
            start, count, gap, children = frames.pop()
            value = count * (sum(children) + gap * len(children)) - gap
            tokens[start] = tokens[start][:-4] + f"{value:04}"
        if frames:
            frames[-1][-1].append(value)
    return ";".join(tokens)


def repeat_family(rng, slot, combined):
    # Expand actual print units, independently of the service's stack formula.
    def panel(preview=False):
        n, width = rng.randint(1, 3), rng.randint(1, 15 if combined else 9)
        style = rng.choice("rdf")
        prefix = "V" if preview else "P"
        token = f"{prefix}/{n}/{width}/{style}"
        ink = "." * width
        if style == "d":
            ink *= 2
        if style == "f":
            ink = "[" + ink + "]"
        return [token], "" if preview else ink * n

    def group(level, simple):
        children = [panel(), panel()]
        if level:
            children.insert(rng.randrange(3), group(level - 1, simple))
            if level == 2 and combined:
                children.append(group(0, simple))
        if combined or level == 0:
            children.insert(rng.randrange(len(children) + 1), panel(True))
        copies = 1 if simple else rng.randint(1, 2)
        gap = 0 if simple else rng.randint(0, 12 if combined else 6)
        glue = "-" * gap
        drawing = glue.join(glue.join(x for _, x in children if x) for _ in range(copies))
        records = [f"G/{copies}/{gap}/{len(drawing):04}"]
        for child, _ in children:
            records.extend(child)
        return records + ["E"], drawing

    depth = (1 + slot % 3) if combined else 0
    good, _ = group(depth, True)
    near, _ = group(depth, False)
    fields = [i for i, x in enumerate(near) if x.startswith("G/")]
    edit = [fields[-1], fields[0], rng.choice(fields)][slot % 3]
    stale = {edit}
    if combined and slot % 2:
        stale |= {fields[0], fields[1]}
    bad = list(near)
    for i in stale:
        n = int(near[i][-4:]) + rng.choice([-1, 1, 2])
        bad[i] = near[i][:-4] + f"{n:04}"
    return ";".join(good), ";".join(near), ";".join(bad), ";".join(near)


SERVICES = {7: (repeats, repeat_family)}


BRIEFS[6] = """Mounted print layouts can exceed a local limit even when the outer layout
fits. The body is a semicolon-separated tree rooted at a group. Each group begins
G/axis/turn/copies/pad/gap/maxWidth/maxHeight/maxInk and ends with E. Children are
groups or panels P/width/height/ink/turn. Ignore preview panels V of the same shape.
For any turn R swap the finished width and height, N leaves both unchanged.
For H arrange contributing children left to right, for V top to bottom. Insert gap
only between neighbors. Use the largest cross-axis extent. Pad all four sides,
then repeat this padded rectangle copies times along the OTHER axis, with gap
between copies. Only panels consume ink. Sum their ink including repetitions.
Apply the group's turn last. Every group, including nested ones, must fit all
three of its own inclusive maxima after turning. All values are decimal, limits
use five digits. Copies are 1..3, pad and gap 0..9, panel values 1..30.
Each group contributes at least one child. At most 32 tokens and depth four."""


def mounts(body):
    frames = []
    for record in body.split(";"):
        kind, *args = record.split("/")
        if kind == "G":
            frames.append((args, []))
            continue
        if kind == "V":
            continue
        if kind == "P":
            w, h, ink = map(int, args[:3])
            if args[3] == "R":
                w, h = h, w
        else:
            (axis, turn, *numbers), children = frames.pop()
            copies, pad, gap, width, height, budget = map(int, numbers)
            horizontal = axis == "H"
            x = sum(c[not horizontal] for c in children) + (len(children)-1)*gap + 2*pad
            y = copies * (max(c[horizontal] for c in children) + 2*pad + gap) - gap
            w, h = (x, y) if horizontal != (turn == "R") else (y, x)
            ink = copies * sum(c[2] for c in children)
            if w > width or h > height or ink > budget:
                return None
        if frames:
            frames[-1][1].append((w, h, ink))
    return body


def mount_family(rng, slot, combined):
    # Place rectangle corners in a frame and count material for each placed copy.
    groups = []
    def group(depth):
        axis, turn = rng.choice("HV"), rng.choice("NR")
        copies, pad, gap = rng.randint(1, 3), rng.randrange(6), rng.randrange(9)
        index = len(groups)
        groups.append(None)
        tokens = [index]
        children = []
        for i in range(3):
            if depth and i == 1:
                nested, rect = group(depth - 1)
                tokens.extend(nested)
                children.append(rect)
            else:
                w, h, ink = (rng.randint(1, 30) for _ in range(3))
                side = rng.choice("NR")
                tokens.append(f"P/{w}/{h}/{ink}/{side}")
                children.append((w, h, ink) if side == "N" else (h, w, ink))
            if i == 0:
                tokens.append("V/30/30/30/R")
        x = y = pad
        right = bottom = ink = 0
        for w, h, charge in children:
            right = max(right, x+w)
            bottom = max(bottom, y+h)
            if axis == "H":
                x += w + gap
            else:
                y += h + gap
            ink += charge
        w, h = right+pad, bottom+pad
        width = height = total = 0
        for _ in range(copies):
            if axis == "H":
                width, height = w, height + (gap if height else 0) + h
            else:
                width, height = width + (gap if width else 0) + w, h
            total += ink
        if turn == "R":
            width, height = height, width
        groups[index] = (f"G/{axis}/{turn}/{copies}/{pad}/{gap}", (width, height, total))
        return tokens + ["E"], (width, height, total)

    tokens, _ = group(1 + slot % 3 if combined else 0)
    focus = (0, len(groups)-1, rng.randrange(len(groups)))[slot // 3 % 3]
    def render(delta):
        headers = []
        for i, (prefix, sizes) in enumerate(groups):
            limits = [n + (delta if (i, j) == (focus, slot % 3) else (i+j) % 4)
                      for j, n in enumerate(sizes)]
            headers.append(prefix + "".join(f"/{n:05}" for n in limits))
        return ";".join(headers[t] if type(t) is int else t for t in tokens)
    return render(50), render(0), render(-1), None


BRIEFS[8] = """Two releases of a framing tool serialize operations in different orders.
The semicolon-separated header is H,width,height,limit. Start in version 1.
V,1 or V,2 changes the current version. B saves both dimensions AND the version,
E restores all three. All nested operations still have to be validated and corrected.
D,turn,x,y,pad,width,height and L lines of the same shape transform the current
rectangle. Turn counts clockwise quarter turns. In version 1 add pad on all four
sides, scale horizontally by x and vertically by y, then turn. In version 2 turn
first, scale on the new axes, then pad. The last two fields are snapshots of
the resulting width and height. Always use computed dimensions for later operations.
Refuse if a computed output dimension exceeds limit after any transformation,
or if any L snapshot is stale. Otherwise correct all stale D snapshots.
Snapshots and the limit are five digits. Initial dimensions 1..99, scale factors
1..2, pad 0..5, turn 0..3. At most 24 records and 3 nested saves. Saves match
restores and all computed dimensions fit five digits."""


def frames(body):
    rows = body.split(";")
    _, w, h, limit = rows[0].split(",")
    w, h, limit = int(w), int(h), int(limit)
    version = 1
    stack = []
    for i in range(1, len(rows)):
        op, *args = rows[i].split(",")
        if op == "B":
            stack.append((w, h, version))
        elif op == "E":
            w, h, version = stack.pop()
        elif op == "V":
            version = int(args[0])
        else:
            turn, x, y, pad, old_w, old_h = map(int, args)
            if version == 1:
                w, h = (w+2*pad)*x, (h+2*pad)*y
            if turn % 2:
                w, h = h, w
            if version == 2:
                w, h = w*x+2*pad, h*y+2*pad
            if max(w, h) > limit or (op == "L" and (old_w, old_h) != (w, h)):
                return None
            rows[i] = f"{op},{turn},{x},{y},{pad},{w:05},{h:05}"
    return ";".join(rows)


def frame_family(rng, slot, combined):
    # Traverse the save tree with corner coordinates. Rotations can cross the origin.
    w, h = rng.randint(7, 47), rng.randint(13, 87)
    rows, editable, locked, dimensions = [], [], [], []

    def emit(version, rect, op):
        turns = rng.randrange(4)
        x, y = rng.choice(((1, 2), (2, 1), (1, 1)))
        pad = rng.randint(1, 5)
        a, b = rect
        corners = [(0, 0), (a, b)]
        for stage in ("pst" if version == 1 else "tsp"):
            if stage == "p":
                corners = [(-pad, -pad), (a+pad, b+pad)]
            elif stage == "s":
                corners = [(left*x, top*y) for left, top in corners]
            else:
                for _ in range(turns):
                    corners = [(-top, left) for left, top in corners]
            a = abs(corners[0][0] - corners[1][0])
            b = abs(corners[0][1] - corners[1][1])
        (locked if op == "L" else editable).append(len(rows))
        rows.append(f"{op},{turns},{x},{y},{pad},{a:05},{b:05}")
        dimensions.extend((a, b))
        return a, b

    version = 1 + (slot // 2 % 2)
    rows.append(f"V,{version}")
    base = emit(version, (w, h), "D")
    if combined:
        rows.extend(["B", f"V,{3-version}"])
        nested = emit(3-version, base, "L")
        rows.extend(["B", f"V,{version}"])
        deeper = emit(version, nested, "D")
        emit(version, deeper, "D")
        rows.append("E")
        emit(3-version, nested, "D")
        rows.append("E")
    restored = emit(version, base, "L")
    emit(version, restored, "D")
    limit = max(dimensions)
    bad = rows.copy()
    over = slot % 4 == 3
    change = [] if over else [rng.choice(locked if slot % 2 else editable)]
    if combined and slot % 3:
        change.append(editable[0])
    for i in set(change):
        prefix, width, height = rows[i].rsplit(",", 2)
        bad[i] = f"{prefix},{int(width)+(slot%3!=0):05},{int(height)+(slot%3!=1):05}"
    def render(cap, items):
        return ";".join([f"H,{w},{h},{cap:05}", *items])
    near = render(limit, rows)
    return render(limit+100, rows), near, render(limit-over, bad), None if slot % 2 else near


BRIEFS[9] = """The spool index can point at the wrong byte after a compressed caption is
reused. The first LF-separated line is the initial decimal cursor (1..999). Each later
line is mode|alignment|offset|length|program. A program has 1..16 consecutive runs, each
a repeat count (1..20 decimal) and a letter. Map a to a, b to b, x to ab, e to é,
d to e followed by U+0301, u to 🍇 and y to 界. Expand exactly, in UTF-8.
V is an ignored preview. Alignment is 1, 4, 8 or = for the previous non-preview
line's resolved alignment, initially 1. N always stores a new caption. R reuses
the most recently STORED identical expanded byte sequence whose payload offset
is divisible by the required alignment. Reuse moves no cursor and creates no new
storage. If no match exists, store afresh. To store, write a decimal byte length
without padding plus a single # at the cursor, then pad to the next aligned position
(zero padding bytes when already aligned). That position is the payload offset.
Write the payload and leave the cursor one byte past its end. Correct every stale
five-digit offset and four-digit payload byte length. A program expands to at most
1,280 bytes and a job has at most 12 captions."""


def spool(body):
    base, *rows = body.split("\n")
    cursor = int(base)
    align = 1
    storage = []
    glyphs = {"a": "a", "b": "b", "x": "ab", "e": "é", "d": "e\u0301", "u": "🍇", "y": "界"}
    for i, line in enumerate(rows):
        mode, choice, _, _, program = line.split("|")
        if mode == "V":
            continue
        if choice != "=":
            align = int(choice)
        value = "".join(glyphs[c]*int(n) for n, c in re.findall("([0-9]{1,2})([abxeduy])", program)).encode()
        size = len(value)
        offset = None
        if mode == "R":
            offset = next((k for k, text in reversed(storage) if k % align == 0 and text == value), None)
        if offset is None:
            start = cursor + len(str(size)) + 1
            offset = (start + align-1)//align * align
            storage.append((offset, value))
            cursor = offset + size
        rows[i] = f"{mode}|{choice}|{offset:05}|{size:04}|{program}"
    return "\n".join([base, *rows])


def spool_family(rng, slot, combined):
    base = rng.randint(1, 999)
    buf = bytearray(base)
    size = rng.randint(2, 18)
    n = rng.randint(1, 9)
    first = f"{size}u{n}e"
    payload = "🍇"*size + "é"*n
    alternative = f"1u{size-1}u{n}e"
    letters = "ab"*n
    parts = [("N", "1", first, payload), ("R", "8", alternative, payload)]
    if combined:
        parts.extend([
            ("V", "1", "1a", "a"),
            ("R", "=", f"{size}u{n}d", "🍇"*size + "e\u0301"*n),
            ("N", "4", f"{n}x", letters), ("N", "1", first, payload),
            ("R", "8", alternative, payload), ("R", "1", first, payload),
            ("R", "4", "1a1b"*min(n, 8), letters[:16]),
            ("N", "=", "20y19u17b", "界"*20+"🍇"*19+"b"*17),
            ("R", "8", f"{n}x", letters)])
    rows, stored = [str(base)], []
    align = 1
    for mode, alignment, code, text in parts:
        if mode == "V":
            rows.append("V|1|01401|0099|1a")
            continue
        if alignment != "=":
            align = int(alignment)
        raw = text.encode()
        possible = [p for p, length in stored if p % align == 0 and buf[p:p+length] == raw]
        if mode == "R" and possible:
            pos = possible[-1]
        else:
            buf.extend(f"{len(raw)}#".encode())
            while len(buf) % align:
                buf.append(0)
            pos = len(buf)
            stored.append((pos, len(raw)))
            buf.extend(raw)
        rows.append(f"{mode}|{alignment}|{pos:05}|{len(raw):04}|{code}")
    bad = rows.copy()
    candidates = [i for i in range(1, len(rows)) if not rows[i].startswith("V")]
    for pos in rng.sample(candidates, 1 + (slot % 5 if combined else 0)):
        op, a, offset, length, text = rows[pos].split("|")
        x = int(offset) - (slot % 3 != 0)
        y = int(length) + (slot % 3 != 1)
        bad[pos] = f"{op}|{a}|{x:05}|{y:04}|{text}"
    regular = f"{base}\nN|1|{base+2:05}|{n:04}|{n}b"
    return regular, "\n".join(rows), "\n".join(bad), "\n".join(rows)


BRIEFS[10] = """Folded card jobs can overprint an incompatible ink. The first record is
width,position,face. Records use semicolons. Faces are F and B, each with local
columns 0..width-1. M,n moves by the signed delta n in local coordinates. T flips
faces while keeping the same LOCAL position. F column i lies opposite B column
width-1-i. All executed positions are in range. P,c paints the current face
at this position with ink R, G or K. V,c is an ignored preview. X clears this
position on the current face. Each side starts blank. A paint must match existing
ink on the same side if any. Opposite sides may differ only when neither ink is K.
Refuse on any conflict even if it is later erased. I,f starts a conditional. If
the face at entry equals f run the first branch, otherwise the second. O separates
branches and E ends the conditional. Only the chosen branch has effects, they
persist, and flips never change an earlier branch choice. Conditional blocks nest
up to depth four. Width is 12..999 and there are at most 40 operations."""


def cards(body):
    header, *rows = body.split(";")
    width, start, face = header.split(",")
    pos = int(start)
    marks = {"F": {}, "B": {}}
    active, stack = True, []
    for row in rows:
        op, _, value = row.partition(",")
        if op == "I":
            stack.append((active, face == value))
            active = active and face == value
        elif op == "O":
            parent, then = stack[-1]
            active = parent and not then
        elif op == "E":
            active, _ = stack.pop()
        elif active:
            other = "B" if face == "F" else "F"
            if op == "M":
                pos += int(value)
            elif op == "T":
                face = other
            elif op == "X":
                marks[face].pop(pos, None)
            elif op == "P":
                back = marks[other].get(int(width)-1-pos)
                if marks[face].get(pos, value) != value:
                    return None
                if back and back != value and "K" in (value, back):
                    return None
                marks[face][pos] = value
    return body


def card_family(rng, slot, combined):
    width = rng.randint(12, 999)
    left = rng.randrange(1, width//2 - 1)
    delta = width-1-2*left
    face = rng.choice("FB")
    flip = "B" if face == "F" else "F"
    start = f"{width},{left},{face}"
    ink, alt = rng.sample("RG", 2)
    # Generate an executed path first. Then wrap it in nested, latched conditions.
    kind = slot % (5 if combined else 2)
    if kind == 0:
        before, safe, faulty = [f"P,{ink}"], ink, alt
    elif kind == 1:
        before, safe, faulty = [f"P,{ink}", "T", f"M,{delta}"], alt, "K"
    elif kind == 2:
        before, safe, faulty = ["P,K", "T", f"M,{delta}"], "K", ink
    elif kind == 3:
        before, safe, faulty = [f"P,{ink}", "X", "P,K"], "K", ink
    else:
        before, safe, faulty = ["P,K", "T", f"M,{delta}", "P,K", "X"], "K", alt
    active = [*before, "V,K", "PAINT", "X"]
    if combined:
        last = flip if "T" in before else face
        branch = active[1:]
        for i in range(1 + slot % 3):
            dead = ["P,G", "P,K", "T"]
            if (i + slot) % 2:
                branch = [f"I,{flip}", *dead, "O", *branch, "E"]
            else:
                branch = [f"I,{face}", *branch, "O", *dead, "E"]
        active = [f"I,{face}", active[0], *branch, "O", "P,G", "P,K", "E",
                  f"I,{last}", "P,K" if kind in (0, 2, 3, 4) else f"P,{ink}", "O", "P,R", "P,G", "E"]
    def render(color):
        return ";".join([start, *active]).replace("PAINT", "P," + color)
    regular = f"{start};V,K;M,1;P,{ink};X;M,-1;P,{alt}"
    return regular, render(safe), render(faulty), None


SERVICES.update({6: (mounts, mount_family), 8: (frames, frame_family),
                 9: (spool, spool_family), 10: (cards, card_family)})
