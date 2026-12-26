"""An in-memory print layout application and independent order construction."""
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
