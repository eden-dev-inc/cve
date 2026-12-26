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
