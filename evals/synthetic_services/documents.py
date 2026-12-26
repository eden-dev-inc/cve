"""A fictional document production desk. No external I/O."""
import re

PRODUCT = "Mica publishing desk"
BRIEFS = {
    1: """Caption counters are sometimes stale after an import. Each LF-separated record is
mode:unit:count:text. Text is 1 to 256 UTF-8 bytes without literal LF. It can include colons.
There are 2 to 12 records. Counts are four decimal digits. Every ~ escape is one of ~~
(literal tilde), ~n (one line break), ~a (🍎) or ~e (é). Decode exactly once for counting.
Unit B counts UTF-8 bytes, U counts Unicode scalar values, W counts UTF-16 code units.
No Unicode normalization takes place. Unit = uses the previous non-preview record's
resolved unit, initially B. A preview (mode P) is entirely ignored, including its count
and unit. A locked record (L) with an incorrect count invalidates the entire transaction.
For editable records (D), correct every stale count in place. Keep the encoded text intact.""",
}


def captions(body):
    unit = "B"
    saved = []
    for row in body.split("\n"):
        mode, chosen, width, text = row.split(":", 3)
        if mode == "P":
            saved.append(row)
            continue
        if chosen != "=":
            unit = chosen
        decoded = re.sub(r"~(.)", lambda m: {"~": "~", "n": "\n", "a": "🍎", "e": "é"}[m[1]], text)
        count = {"B": len(decoded.encode()), "U": len(decoded), "W": len(decoded.encode("utf-16-le")) // 2}[unit]
        if mode == "L" and int(width) != count:
            return None
        saved.append(f"{mode}:{chosen}:{count:04}:{text}")
    return "\n".join(saved)


def caption_family(rng, slot, combined):
    # Build the answer from source glyphs before deciding how they will be serialized.
    atoms = [("~~", "~"), ("~a", "🍎"), ("~e", "é"), ("~n", "\n"), ("🍎", "🍎"),
             ("e\u0301", "e\u0301"), ("漢", "漢"), (":", ":"), ("A", "A")]
    base = "WBU"[slot % 3]
    alternate = "UWB"[slot % 3]
    pattern = [("L", base), ("P", alternate), ("D", "="), ("L", "="),
               ("D", alternate), ("P", base), ("D", "="), ("D", "W"), ("L", "=")]
    if not combined:
        pattern = [("P", "U"), ("D", base), ("L", alternate)]
    elif slot % 3 == 1:
        pattern[0] = ("D", "=")
    if combined and slot % 5 == 0:
        pattern[3] = ("D", "B")
    if combined:
        for _ in range(slot % 4):
            # Vary the location of inheritance boundaries and ignored records.
            pattern.insert(rng.randrange(len(pattern)), (rng.choice("DPL"), rng.choice("=BUW")))
    editable = [i for i, (mode, _) in enumerate(pattern) if mode == "D"]
    locked = [i for i, (mode, _) in enumerate(pattern) if mode == "L"]
    focus = rng.choice(editable) if slot % 2 == 0 else locked[-1]
    stale = {focus}
    if combined and slot % 4 in (0, 1):
        stale.add(editable[0])
        if slot % 4 == 0:
            stale.add(editable[-1])
    regular, near, fault = [], [], []
    units = ["B"]
    for i, (mode, chosen) in enumerate(pattern):
        if mode != "P" and chosen != "=":
            units.append(chosen)
        prefix = rng.choice(("ink", "map", "page", "leaf")) + str(rng.randrange(10, 999)) + ":"
        parts = rng.choices(atoms, k=rng.randint(2, 9))
        if combined:
            parts += [("~~a", "~a"), ("~a", "🍎"), ("é", "é")]
            if slot % 4 == 2:
                parts *= 3
        text = prefix + "".join(raw for raw, _ in parts)
        letters = prefix + "".join(plain for _, plain in parts)
        size = sum({"W": 1 + (ord(c) > 65535), "U": 1, "B": len(c.encode())}[units[-1]]
                   for c in letters)
        valid = size if mode != "P" else rng.randint(0, 80)
        wrong = rng.choice([n for n in (size + 1, size - 1, len(text.encode()), len(letters))
                            if n != size])
        regular.append(f"{mode}:{chosen}:{len(prefix):04}:{prefix}")
        near.append(f"{mode}:{chosen}:{valid:04}:{text}")
        fault.append(f"{mode}:{chosen}:{wrong if i in stale else valid:04}:{text}")
    good, twin, bad = map("\n".join, (regular, near, fault))
    return good, twin, bad, None if slot % 2 else twin


SERVICES = {1: (captions, caption_family)}


BRIEFS[2] = """Proofing software can lose track of column widths after nested style changes.
Lines are separated by LF. Each is stop|max|last|text with two four-digit counters.
Text may itself include pipes. It contains 1 to 256 UTF-8 bytes of printable ASCII,
界, 🍎 or the combining acute accent U+0301. Stop 4 or 6 selects the tab interval.
Stop = inherits the previous line's interval, initially 4. Each line starts at column
zero with ordinary styling. Unescaped paired braces { } toggle between ordinary and
double width on entry, restoring the previous style on exit. Nesting is at most four.
Decode tilde escapes once. ~{ ~} ~~ produce literal glyphs, ~t advances to the strictly
next tab multiple, ~n resets the column to zero and keeps the current style. Tabs and
resets ignore style. At ordinary width, 界 and 🍎 advance two, U+0301 advances zero
and every other glyph advances one. Recompute max (highest column reached anywhere
in this line) and last (column at the end). Preserve the markup. At most eight lines."""


def columns(body):
    stop = 4
    rows = []
    for record in body.split("\n"):
        chosen, _, _, text = record.split("|", 3)
        if chosen != "=":
            stop = int(chosen)
        it = iter(text)
        double = False
        column = peak = 0
        for ch in it:
            if ch in "{}":
                double = not double
                continue
            if ch == "~":
                ch = next(it, "")
                if ch == "t":
                    column += stop - column % stop
                elif ch == "n":
                    column = 0
                else:
                    column += 1 + double
            else:
                size = 0 if ch == "\u0301" else 1 + (ch in "界🍎")
                column += size * (1 + double)
            peak = max(peak, column)
        rows.append(f"{chosen}|{peak:04}|{column:04}|{text}")
    return "\n".join(rows)


def column_family(rng, slot, combined):
    def prepare(simple):
        out = []
        interval = 4
        for i in range(2 if not combined else 4 + slot % 5):
            mode = rng.choice("46") if i % 3 == 1 or not combined else "="
            if mode != "=":
                interval = int(mode)
            prefix = f"v{rng.randrange(10000)}|"
            if simple:
                out.append([mode, len(prefix), len(prefix), prefix])
                continue

            def content(level, depth):
                scale = 2 if level % 2 else 1
                leaves = [("~{", 1), ("~}", 1), ("~~n", 2), ("界", 2), ("🍎", 2),
                          ("e\u0301", 1), ("|", 1), ("x", 1), ("~t", "tab")]
                pieces = rng.choices(leaves, k=4)
                if level == depth:
                    pieces += [("~t", "tab"), ("~n", "reset"), ("~{", 1)]
                for index, (raw, width) in enumerate(pieces):
                    if index == 2 and level < depth:
                        yield "{", 0
                        yield from content(level + 1, depth)
                        yield "}", 0
                    yield raw, width * scale if type(width) is int else width

            # Draw each displayed line into a separate buffer. Serialization stays independent.
            raw, canvas = prefix, [prefix]
            for token, cells in content(0, 1 + (slot + i) % 4 if combined else 0):
                raw += token
                if cells == "reset":
                    canvas.append("")
                elif cells == "tab":
                    canvas[-1] += " "
                    while len(canvas[-1]) % interval:
                        canvas[-1] += " "
                else:
                    canvas[-1] += "x" * cells
            out.append([mode, max(map(len, canvas)), len(canvas[-1]), raw])
        return out

    def render(rows):
        return "\n".join(f"{stop}|{peak:04}|{last:04}|{text}" for stop, peak, last, text in rows)

    near = prepare(False)
    bad = [row.copy() for row in near]
    positions = rng.sample(range(len(near)), 1 + (slot % 4 if combined else 0))
    for k, pos in enumerate(positions):
        for col in ((1,), (2,), (1, 2))[(k + slot) % 3]:
            bad[pos][col] += rng.choice((1, 2, 4))
    return render(prepare(True)), render(near), render(bad), render(near)


BRIEFS[3] = """Importing names into the index can assign one label to different owners.
Every LF-separated line is mode|locale|page|owner|name. Mode A is active. V is a
preview with no effect. Owners are numeric (1..999), sometimes zero padded. An owner
may have multiple labels and keeps all of them. Pages A and B are disjoint. Page *
overlaps both and itself. Compare names only within the same locale (N or T).
Refuse if any two active lines of different owners have overlapping pages and equal
names after the following steps. Decode ~S to ß, ~I to İ, ~. to space and ~~ to a
literal tilde exactly once. In N, I, i and İ become i while ı stays ı. In T, I and
ı become ı while İ and i become i. Lowercase other ASCII letters, map Σ, ς and σ
to σ and expand ß to ss. Collapse runs of spaces, hyphens and underscores to one
space and trim those spaces. Names consist of ASCII letters, digits, those separators,
the specified Unicode letters and escapes. At most 100 raw UTF-8 bytes per name and
16 records per batch."""


def index_names(body):
    seen = {}
    for record in body.split("\n"):
        mode, loc, page, key, text = record.split("|")
        if mode == "V":
            continue
        plain = re.sub(r"~(.)", lambda m: {"S": "ß", "I": "İ", ".": " ", "~": "~"}[m[1]], text)
        # Map dotted letters before ordinary lowercasing, which can expand U+0130.
        plain = plain.translate(str.maketrans({"I": "ı" if loc == "T" else "i", "İ": "i"}))
        name = re.sub("[-_ ]+", " ", plain.casefold()).strip()
        for section in ("AB" if page == "*" else page):
            if seen.setdefault((loc, section, name), int(key)) != int(key):
                return None
    return body


def name_family(rng, slot, combined):
    seq = str(rng.randrange(100000))
    a, b, c = rng.sample(range(1, 99), 3)
    loc = "NT"[slot // 6 % 2]
    first, second = (("I", "~I") if loc == "N" else ("I", "ı"))
    if combined:
        left = f" _{first}ce__Σ~.Stra~Se~~S{seq}-"
        right = f"{second}CE  -ς__STRASSE~~s{seq}"
    else:
        left, right = "Red" + seq, "red" + seq
    origin = ["A", loc, "A", str(a), left]
    twin = ["A", loc, "*", f"{b:03}", right]
    bad = twin.copy()
    # Construct the collision, then remove exactly one condition for the valid twin.
    kind = slot % (6 if combined else 4)
    if kind == 0:
        twin[0] = "V"
    elif kind == 1:
        twin[1] = "T" if loc == "N" else "N"
    elif kind == 2:
        twin[2] = "B"
    elif kind == 3:
        twin[3] = f"{a:03}"
    elif kind == 4:
        twin[4] = right.replace("STRASSE", "STRASSe").replace("~~s", "~.s")
    else:
        twin[4] = right.replace(second, "İ" if loc == "T" else "ı", 1)
    extras = [["V", loc, "*", str(c), left], ["A", loc, "A", f"{a:03}", left]]
    if combined:
        extras += [["A", loc, "B", str(b), left + "x"], ["A", loc, "*", str(c), "leaf" + seq],
                   ["A", loc, "A", str(a), "other" + seq]]
    pos = rng.randrange(0, len(extras) + 2) if combined else 1
    records = [origin, *extras]
    def render(last):
        return "\n".join("|".join(x) for x in records[:pos] + [last] + records[pos:])
    easy = [*twin[:4], "fern" + seq]
    return render(easy), render(twin), render(bad), None


BRIEFS[4] = """Section layout metadata can be stale in a book export. Tokens use semicolons.
B/side/factor/mode opens a section. E ends it. Each property = inherits from the
enclosing section, with defaults A, 1, D. Explicit properties override independently
even in a locked parent. Leaving a section restores its properties only. Side A
allows either parity, O requires odd, E requires even. The next physical page starts
at 1 and never rewinds. A leaf T/pages/side/first/last has its own side override
(or = for the section). Place it at the earliest permitted page at or after the next
page. It consumes pages times the section factor and ends inclusively. Advance to
the following page, using the recomputed placement, ignoring both stored positions.
V leaves have the same fields but are inert previews. In mode D correct stale first
and last positions. In mode L any stale position invalidates the whole export.
Positions have four digits. Factor is 1..3 and pages 1..30. At most 12 leaves
and 8 sections with nesting depth up to four. Leaves can occur outside sections."""


def folios(body):
    records = body.split(";")
    frames = [("A", "1", "D")]
    cursor = 1
    for i, record in enumerate(records):
        kind, *args = record.split("/")
        if kind == "B":
            frames.append(tuple(old if value == "=" else value for old, value in zip(frames[-1], args, strict=True)))
        elif kind == "E":
            frames.pop()
        elif kind == "T":
            side, factor, mode = frames[-1]
            pages, choice, old_start, old_end = args
            parity = side if choice == "=" else choice
            if parity != "A" and cursor % 2 != int(parity == "O"):
                cursor += 1
            stop = cursor + int(pages) * int(factor)
            if mode == "L" and (int(old_start) != cursor or int(old_end) != stop-1):
                return None
            records[i] = f"T/{pages}/{choice}/{cursor:04}/{stop-1:04}"
            cursor = stop
    return ";".join(records)


def folio_family(rng, slot, combined):
    # Lay out sheets physically while constructing a book, before serializing sections.
    book, locked, open_ = [], [], []
    sheets = []

    def leaf(mode, factor, parity, side="="):
        pages = rng.randint(1, 30)
        needed = parity if side == "=" else side
        if needed in "OE" and needed != "OE"[len(sheets) % 2]:
            sheets.append("blank")
        first = len(sheets) + 1
        sheets.extend(["ink"] * (pages * factor))
        (locked if mode == "L" else open_).append(len(book))
        book.append(f"T/{pages}/{side}/{first:04}/{len(sheets):04}")

    factor = rng.choice([2, 3])
    side = rng.choice("OE")
    leaf("D", 1, "A")
    book.extend([f"B/{side}/{factor}/L", "V/3/=/0311/0001"])
    leaf("L", factor, side)
    if combined:
        book.extend(["B/=/1/D", "B/=/=/="])
        leaf("D", 1, side)
        book.append("B/E/2/L")
        leaf("L", 2, "E", "O")
        leaf("L", 2, "E")
        book.extend(["E", "E"])
        leaf("D", 1, side, rng.choice("=OA"))
        book.append("E")
        leaf("L", factor, side)
    book.append("E")
    leaf("D", 1, "A", rng.choice("=EA"))
    bad = book.copy()
    fault = [rng.choice(locked if slot % 2 else open_)]
    if combined and slot % 3:
        fault.extend([open_[0], open_[-1]])
    for i in set(fault):
        head, first, last = book[i].rsplit("/", 2)
        x = int(first) + (slot % 3 != 1)
        y = int(last) + (slot % 3 != 0)
        bad[i] = f"{head}/{x:04}/{y:04}"
    size = rng.randint(1, 20)
    regular = f"T/{size}/A/0001/{size:04};V/1/=/0001/{rng.randrange(10000):04}"
    return regular, ";".join(book), ";".join(bad), None if slot % 2 else ";".join(book)


BRIEFS[5] = """Cross-references sometimes retain obsolete page positions. Each semicolon-
separated record ends with three four-digit fields giving volume number, first page
and last page. R/id/rank/size/volume/first/last is a root. Order roots by ascending
numeric rank, keeping input order for ties. Number roots from 1 in this order and
allocate consecutive page ranges of the given sizes, starting at 1 across all roots.
A/id/target/i/j/volume/first/last is an alias. Copy the target's volume. Its pages
are the target's i-th through j-th pages in order from i toward j, using one-based
positions. A descending slice reverses direction. Another alias can slice that result.
Targets may follow the referencing record. Ignore stored values during calculation.
Correct only stale fields of the final triple on roots and aliases. Ignore preview
records V (root-shaped) entirely. IDs are unique numeric values 1..999 with optional
leading zeros in IDs and references. Other inputs are decimal 1..99. All references
and slices are valid, with no cycles. At most ten records."""


def cross_references(body):
    rows = [record.split("/") for record in body.split(";")]
    index = {int(row[1]): row for row in rows}
    locations = {}
    cursor = 1
    for volume, row in enumerate(sorted([r for r in rows if r[0] == "R"], key=lambda r: int(r[2])), 1):
        end = cursor + int(row[3]) - 1
        locations[int(row[1])] = volume, cursor, end
        cursor = end + 1

    def lookup(key, remaining):
        if key not in locations:
            if remaining <= 0:
                raise ValueError("cyclic layout")
            row = index[key]
            volume, a, b = lookup(int(row[2]), remaining-1)
            step = 1 if b >= a else -1
            locations[key] = (volume, a + (int(row[3])-1)*step, a + (int(row[4])-1)*step)
        return locations[key]

    for row in rows:
        if row[0] != "V":
            row[-3:] = [f"{value:04}" for value in lookup(int(row[1]), 10)]
    return ";".join("/".join(row) for row in rows)


def reference_family(rng, slot, combined):
    ids = rng.sample(range(1, 999), 10)
    ranks = [rng.randint(10, 22), 2, 2] if combined else [1, 2]
    if combined and slot % 3 == 1:
        ranks.reverse()
    sizes = [rng.randint(32, 90) for _ in ranks]
    root = [f"R/{ids[i]}/{rank}/{sizes[i]}" for i, rank in enumerate(ranks)]
    values, catalog = {}, []
    for i, rank in enumerate(ranks):
        earlier = [j for j, other in enumerate(ranks) if (other, j) < (rank, i)]
        first = 1 + sum(sizes[j] for j in earlier)
        values[root[i]] = (len(earlier)+1, list(range(first, first + sizes[i])))
        catalog.append(root[i])
    parent = root[slot % len(ranks)]
    for i in range(5 if combined else 1):
        volume, pages = values[parent]
        left, right = rng.randint(0, 2), len(pages)-rng.randint(1, 3)
        if combined and (i + slot) % 3:
            left, right = right, left
        target = int(parent.split("/")[1])
        name = f"A/{ids[3+i]:03}/{target:03}/{left+1}/{right+1}"
        selected = pages[left:right+1] if left <= right else pages[right:left+1][::-1]
        values[name] = (volume, selected)
        catalog.insert(rng.randint(0, len(catalog)), name)
        parent = name
    correct = []
    for name in catalog:
        volume, pages = values[name]
        correct.append(f"{name}/{volume:04}/{pages[0]:04}/{pages[-1]:04}")
    bad = correct.copy()
    for pos in rng.sample(range(len(catalog)), 1 + (slot % 4 if combined else 0)):
        triple = bad[pos].rsplit("/", 3)
        for k in ((1,), (2,), (3,), (2, 3), (1, 2, 3))[(slot+pos) % 5]:
            triple[k] = f"{int(triple[k])+rng.randint(1, 5):04}"
        bad[pos] = "/".join(triple)
    preview = f"V/{ids[8]}/1/83/0042/0001/0002"
    spot = rng.randrange(len(correct))
    for group in (correct, bad):
        group.insert(spot, preview)
    regular = f"R/{ids[9]}/1/{sizes[0]}/0001/0001/{sizes[0]:04};{preview}"
    return regular, ";".join(correct), ";".join(bad), ";".join(correct)


SERVICES.update({2: (columns, column_family), 3: (index_names, name_family),
                 4: (folios, folio_family), 5: (cross_references, reference_family)})
