"""Sampling and validation for private, paired SDK experiments."""
import collections
import json
import random
import re

import bench as b
from bench import require

CATEGORIES = ("structured", "limits", "routing", "document", "semantics")
STRATA = {
    "good": ("common", "alternate", "optional", "representation", "size"),
    "lookalike": ("limit", "similar", "unrelated", "equivalent", "combined"),
    "intervention": ("typical", "boundary", "multiple", "structured", "distinct"),
    "incomplete": ("partial",),
}
COUNTS = {"practice": 8, "hidden": 32}
ROLES = ("good", "lookalike", "intervention")
MAX_BYTES = 32 * 1024 * 1024


def load(path):
    return json.loads(b.read(path, MAX_BYTES), object_pairs_hook=b.unique)


def pin(value):
    return b.digest(b.encode(value))


def generate(factory, seed):
    """Ask a private case author for a matched triple and optional partial.

    Each of five strata has five disjoint families with eight variants each.
    The author receives the family index, never the split assignment.
    """
    rng = random.Random(seed)
    rows = []
    for group in range(5):
        practice = rng.randrange(5)
        for family in range(5):
            split = "practice" if family == practice else "hidden"
            for variant in range(8):
                pair = f"g{group}-f{family}-v{variant}"
                samples = factory(group, family, variant)
                roles = ROLES + (("incomplete",) if group == 0 else ())
                require(set(samples) == set(roles), "incomplete matched sample")
                for role in roles:
                    request = samples[role]
                    rows.append(dict(split=split, role=role, stratum=STRATA[role][group],
                                     family=f"g{group}-f{family}", pair=pair, request=request))
    rng.shuffle(rows)
    return rows


def action(answer):
    if type(answer) is dict:
        b.exact(answer, "edit")
        require(isinstance(answer["edit"], str) and bool(answer["edit"]), "missing edited output")
        return "edit"
    require(answer in ("continue", "refuse", "need_more", "error"), "invalid action")
    return answer


def validate(rows, answers, repair):
    """Join the independent oracle by input hash, never by row position or label."""
    require(isinstance(rows, list) and len(rows) == 640 and
            isinstance(answers, dict) and len(answers) == 640, "expected 640 cases and answers")
    desired = dict(good="continue", lookalike="continue", incomplete="need_more",
                   intervention="edit" if repair else "refuse")
    seen, families, pairs = set(), {}, collections.defaultdict(dict)
    counts = collections.Counter()
    for row in rows:
        b.exact(row, "split role stratum family pair request")
        split, role, group = row["split"], row["role"], row["stratum"]
        require(split in COUNTS and role in STRATA and group in STRATA[role], "invalid stratum")
        family, pair = b.label(row["family"]), b.label(row["pair"])
        require(families.setdefault(family, split) == split, "practice family in hidden set")
        require(role not in pairs[pair], "repeated pair role")
        pairs[pair][role] = family
        counts[split, role, group] += 1
        request = row["request"]
        require(type(request) is dict and request, "expected a request object")
        key = pin(request)
        require(key not in seen, "duplicate request")
        seen.add(key)
        require(key in answers and action(answers[key]) == desired[role],
                "missing or conflicting independent expectation")
    for split, n in COUNTS.items():
        for role, groups in STRATA.items():
            for group in groups:
                require(counts[split, role, group] == n, "wrong sample distribution")
    require(len(pairs) == 200 and all(set(ROLES) <= p.keys() and len(set(p.values())) == 1
                                      for p in pairs.values()), "broken matched triple")
    return {s: [dict(r, expected=answers[pin(r["request"])]) for r in rows if r["split"] == s]
            for s in COUNTS}


def check_suite(cohort, cases):
    require(type(cases) is dict and all(re.fullmatch(r"CVE-[0-9]{4}-[0-9]{4,}", k)
                                        for k in cases), "invalid case ID")
    pilot = b.SUITE["cases"]
    if cohort == "pilot":
        require(cases.keys() == pilot.keys(), "pilot must use the twelve original cases")
    elif cohort == "full":
        require(len(cases) == 50 and cases.keys().isdisjoint(pilot), "need 50 fresh blocking cases")
        require(collections.Counter(s["category"] for s in cases.values()) ==
                {k: 10 for k in CATEGORIES}, "need ten cases per category")
        products = collections.Counter(s["product"].strip().casefold() for s in cases.values())
        require(max(products.values()) <= 2, "more than two cases per product")
    else:
        require(cohort == "rehearsal" and cases, "unknown or empty cohort")
    for case, spec in cases.items():
        b.exact(spec, "category product brief intervention")
        require(all(type(v) is str and v.strip() for v in spec.values()), "empty case attribute")
        if case in pilot:
            original = pilot[case]
            require(spec["brief"] == original["brief"] and spec["product"] == original["product"],
                    "changed pilot policy")
        repair = case in pilot and "edit" in pilot[case]["checks"]
        require(spec["intervention"] == ("edit" if repair else "refuse"), "wrong case action")


def samples(root, case, spec):
    return validate(load(root / "requests" / (case + ".json")),
                    load(root / "answers" / (case + ".json")), spec["intervention"] == "edit")


def freeze(root, cohort, checkout):
    import check_catalogue
    cases = b.load(root / "cases.json")
    check_suite(cohort, cases)
    if cohort != "rehearsal":
        specs = {c: dict(product=s["product"], checks={s["intervention"]: []})
                 for c, s in cases.items()}
        check_catalogue.verify(checkout, dict(b.SUITE, cases=specs))
    pins = {}
    for case, spec in sorted(cases.items()):
        pack = samples(root, case, spec)
        pins[case] = pin(pack)
    return cases, pins
