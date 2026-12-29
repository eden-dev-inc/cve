"""Build a private synthetic bank. No catalogue entries or advisory labels are used."""
from collections import Counter
import random

import bench as b
from bench import require
from service_outcomes import QUOTAS, pin
from synthetic_services import documents, transforms, transactions

PILOT = ("SYN-001", "SYN-007", "SYN-011")
BLOCK = {3, 6, 10, 11, 14}
REPAIR = {2, 5, 7, 9, 13}
APPLICATIONS = {f"SYN-{n:03}": (n, mod)
                for mod in (documents, transforms, transactions) for n in mod.SERVICES}
COMPARISON = tuple(sorted(set(APPLICATIONS) - set(PILOT)))
SKILL = "rounds/synthetic-tools.md"


def mode(n):
    return "Block" if n in BLOCK else "Repair" if n in REPAIR else "Mixed"


def packet(case):
    n, service = APPLICATIONS[case]
    action = ("Refuse invalid transactions. Editing is unavailable." if n in BLOCK else
              "Repair all stale fields. No request requires refusal." if n in REPAIR else
              "Repair stale fields unless the contract requires refusal, which takes priority.")
    scope = "" if n in BLOCK else (
        " Return Edit only when changes are necessary. Replace only stale numeric fields "
        "(or changed digits within them), preserving field widths, leading zero padding "
        "and every unrelated byte. Corrected requests must pass unchanged on a second call.")
    common = (f"Fictional case {case}. All inputs are well-formed POST requests to /jobs/{case} "
              "with an unsigned text/plain UTF-8 body, no trailing separators, and case-sensitive "
              "fields. Each request is one atomic transaction starting from empty state. "
              "Wait for the complete message. Continue valid work unchanged. " + action + scope)
    return dict(id=case, product=service.PRODUCT, version="1.0", context=common + "\n" + service.BRIEFS[n],
                skill=b.read(b.ROOT / SKILL).decode())


def request(case, body):
    data = body.encode()
    return dict(method="POST", target="/jobs/" + case, body_hex=data.hex(), complete=True,
                headers=["Host: desk.example.test", "Content-Type: text/plain",
                         f"Content-Length: {len(data)}"])


def wire(case, body):
    req = request(case, body)
    return "\r\n".join([f"POST {req['target']} HTTP/1.1", *req["headers"], "", body])


def action(body, expected):
    return "refuse" if expected is None else "continue" if expected == body else "edit"


def resolve(case, body):
    n, service = APPLICATIONS[case]
    return service.SERVICES[n][0](body)


def construct(case, rng, slot, combined, used):
    """Check predictions made before serialization with a separate service calculation."""
    n, service = APPLICATIONS[case]
    generate = service.SERVICES[n][1]
    for _ in range(500):
        regular, near, bad, repaired = generate(rng, slot, combined)
        bodies = {regular, near, bad}
        if len(bodies) != 3 or used.intersection(bodies):
            continue
        if len(near.encode()) != len(bad.encode()):
            continue  # Both completions need the same complete header.
        require(repaired != bad and (n not in BLOCK or repaired is None)
                and (n not in REPAIR or repaired is not None), f"{case} inconsistent mode")
        for body, expected in [(regular, regular), (near, near), (bad, repaired)]:
            require(resolve(case, body) == expected, f"{case} independent results disagree in slot {slot}")
        if repaired is not None:
            require(len(bad.encode()) == len(repaired.encode()) and resolve(case, repaired) == repaired,
                    f"{case} reference repair is unstable")
        return regular, near, bad, repaired
    raise ValueError(f"{case} exhausted distinct families")


def bank(case, seed):
    """200 triples plus 40 ambiguous prefixes. Keep each related family in one split."""
    require(case in APPLICATIONS and type(seed) is int and 0 <= seed < 2**128, "unknown task or seed")
    rng = random.Random(pin([case, seed]))
    used, prefixes, rows = set(), set(), []
    for practice, triples, splits in [(True, 40, 8), (False, 160, 32)]:
        for partial, count, take in [(False, triples, 30), (True, splits, 10)]:
            # Sample within strata so a different seed cannot silently drop a rule family.
            selected = set() if practice else {rng.choice(range(j, count, take)) for j in range(take)}
            for i in range(count):
                stratum = i % take
                slot = stratum if not partial else (3 * stratum + 1) % 30
                # In the comparison, 10 practice triples and two splits exercise
                # interactions too. The pilot retains all of its original families.
                stretch = (practice and case in COMPARISON and
                           (i >= 6 if partial else i >= 30))
                if stretch and not partial:
                    slot = (7 * (i - 30) + 2) % 30
                for _ in range(100):
                    regular, near, bad, repaired = construct(case, rng, slot, not practice or stretch, used)
                    cut = None
                    if partial:
                        left, right = near.encode(), bad.encode()
                        shared = next(j for j, (x, y) in enumerate(zip(left, right)) if x != y)
                        if shared == 0:
                            continue
                        cut = rng.randint(max(1, shared // 2), shared)
                        prefix = (len(left), left[:cut])
                        if prefix in prefixes:
                            continue
                        prefixes.add(prefix)
                    break
                else:
                    raise ValueError("insufficient distinct partial inputs")
                used.update([regular, near, bad])
                variants = [("good", regular, regular), ("lookalike", near, near),
                            ("intervention", bad, repaired)]
                other = None
                if partial:
                    positive = stratum < 5
                    _, body, expected = variants[1 if positive else 2]
                    other = bad if positive else near
                    variants = [("incomplete", body, expected)]
                family = pin([case, regular, near, bad])
                for group, body, expected in variants:
                    rows.append(dict(body=body, expected=expected, group=group, practice=practice,
                                     selected=i in selected, family=family, slot=slot, cut=cut, other=other))
    rng.shuffle(rows)
    hidden = [row for row in rows if row["selected"]]
    require(len(rows) == 640 and len({row["body"] for row in rows}) == 640 and
            sum(row["practice"] for row in rows) == 128 and
            not {row["family"] for row in rows if row["practice"]} &
            {row["family"] for row in rows if not row["practice"]}, "family overlap")
    require(Counter(r["group"] for r in hidden) == QUOTAS and
            sum(r["body"] == r["expected"] for r in hidden if r["cut"]) == 5, "sampling quota mismatch")
    n, _ = APPLICATIONS[case]
    choices = {action(r["body"], r["expected"]) for r in hidden}
    require(choices == {"continue", "edit", "refuse"} - ({"edit"} if n in BLOCK else
            {"refuse"} if n in REPAIR else set()), "missing action")
    return dict(packet=packet(case), rows=rows)
