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
INDEPENDENT = "independent-100"
ADVISORY = "advisory-100"
SCORED = (INDEPENDENT, ADVISORY)
LEGACY = "legacy-512"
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


def check_partition(plan):
    """Bind pilot and full registrations to the same disjoint inventory."""
    groups = plan["cohorts"]
    b.exact(groups, "advisory-pilot full")
    for name, size in (("advisory-pilot", 12), ("full", 50)):
        ids = groups[name]
        require(type(ids) is list and len(ids) == size and
                all(isinstance(c, str) and re.fullmatch(r"CVE-[0-9]{4}-[0-9]{4,}", c) for c in ids)
                and len(set(ids)) == size, f"expected {size} distinct {name} case IDs")
        require(set(ids).isdisjoint(b.SUITE["cases"]), "reserved legacy pilot case")
    require(set(groups["advisory-pilot"]).isdisjoint(groups["full"]), "pilot overlaps full study")
    require(set(groups[plan["cohort"]]) == plan["cases"].keys(), "wrong registered cohort")
    require(type(plan["controls_only"]) is bool, "missing control designation")
    require(pin(groups) == plan["cohorts_sha256"], "changed cohort inventory")


def register_partition(args, plan):
    path = getattr(args, "cohorts", None)
    controls = getattr(args, "controls_only", False)
    if plan["profile"] != ADVISORY or plan["cohort"] == "rehearsal":
        require(not path and not controls, "cohort inventory requires a paired advisory study")
        return
    require(path, "supply the joint pilot and full inventory with --cohorts")
    groups = load(path)
    plan.update(cohorts=groups, cohorts_sha256=pin(groups), controls_only=controls)
    check_partition(plan)


def check_suite(cohort, cases, profile=LEGACY):
    require(type(cases) is dict and all(re.fullmatch(r"CVE-[0-9]{4}-[0-9]{4,}", k)
                                        for k in cases), "invalid case ID")
    pilot = b.SUITE["cases"]
    require((profile == ADVISORY and cohort == "advisory-pilot") or
            profile == LEGACY or (profile in SCORED and cohort in ("full", "rehearsal")),
            "invalid profile for cohort")
    for spec in cases.values():
        b.exact(spec, "category product versions context intervention" if profile == ADVISORY
                else "category product brief intervention")
        require(all(type(v) is str and v.strip() for v in spec.values()), "empty case attribute")
    if cohort == "pilot":
        require(cases.keys() == pilot.keys(), "pilot must use the twelve original cases")
    elif cohort == "advisory-pilot":
        require(profile == ADVISORY and len(cases) == 12 and cases.keys().isdisjoint(pilot),
                "need twelve fresh advisory blocking cases")
        require(all(s["category"] in CATEGORIES for s in cases.values()), "unknown pilot category")
    elif cohort == "full":
        require(len(cases) == 50 and cases.keys().isdisjoint(pilot), "need 50 fresh blocking cases")
        require(collections.Counter(s["category"] for s in cases.values()) ==
                {k: 10 for k in CATEGORIES}, "need ten cases per category")
        products = collections.Counter(s["product"].strip().casefold() for s in cases.values())
        require(max(products.values()) <= 2, "more than two cases per product")
    else:
        require(cohort == "rehearsal" and cases, "unknown or empty cohort")
    for case, spec in cases.items():
        if profile == ADVISORY:
            require(case not in pilot and spec["intervention"] == "refuse",
                    "advisory profile requires fresh blocking cases")
            continue
        if case in pilot:
            original = pilot[case]
            require(spec["brief"] == original["brief"] and spec["product"] == original["product"],
                    "changed pilot policy")
        repair = case in pilot and "edit" in pilot[case]["checks"]
        require(spec["intervention"] == ("edit" if repair else "refuse"), "wrong case action")


def select_hidden(rows, case, seed):
    """Keep whole triples, all 20 families and the ten associated partial observations."""
    groups = collections.defaultdict(lambda: collections.defaultdict(dict))
    pairs = collections.defaultdict(list)
    for row in rows:
        pairs[row["pair"]].append(row)
    for key, group in pairs.items():
        strata = {STRATA[r["role"]].index(r["stratum"]) for r in group}
        require(len(strata) == 1, "mismatched strata in triple")
        g = strata.pop()
        require(len(group) == (4 if g == 0 else 3), "unmatched partial observation")
        groups[g][group[0]["family"]][key] = group
    require(len({r["family"] for r in rows}) == 20, "expected 20 distinct hidden families")

    def order(label):
        return pin([f"eden-50-100-v1/{seed}", case, label])

    selected = set()
    for g in range(5):
        families = groups[g]
        require(len(families) == 4 and all(len(v) == 8 for v in families.values()),
                "expected four hidden families of eight variants per stratum")
        # Only stratum zero contains partials. Allocate extra variants by seeded family order.
        base, extra = divmod(10 if g == 0 else 5, 4)
        for i, family in enumerate(sorted(families, key=order)):
            selected.update(sorted(families[family], key=order)[:base + (i < extra)])
    result = [r for r in rows if r["pair"] in selected]
    require(collections.Counter(r["role"] for r in result) ==
            dict(good=30, lookalike=30, intervention=30, incomplete=10), "wrong hidden quotas")
    return result


def samples(root, case, spec, profile=LEGACY, seed=4839):
    pack = validate(load(root / "requests" / (case + ".json")),
                    load(root / "answers" / (case + ".json")), spec["intervention"] == "edit")
    if profile in SCORED:
        require(spec["intervention"] == "refuse", "independent profile requires blocking cases")
        pack["hidden"] = select_hidden(pack["hidden"], case, seed)
    if profile == ADVISORY:
        return {"hidden": pack["hidden"]}
    return pack


def freeze(root, cohort, checkout, profile=LEGACY, seed=4839):
    import check_catalogue
    cases = load(root / "cases.json")
    check_suite(cohort, cases, profile)
    if cohort != "rehearsal":
        specs = {c: dict(product=s["product"], checks={s["intervention"]: []})
                 for c, s in cases.items()}
        check_catalogue.verify(checkout, dict(b.SUITE, cases=specs))
    pins = {}
    seen = set()
    for case, spec in sorted(cases.items()):
        pack = samples(root, case, spec, profile, seed)
        if profile in SCORED:
            for split in pack.values():
                for row in split:
                    digest = pin(row["request"])
                    require(digest not in seen, "duplicate request across cases")
                    seen.add(digest)
        pins[case] = pin(pack)
    return cases, pins
