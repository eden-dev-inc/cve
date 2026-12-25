"""Two local business applications and their deterministic calibration requests."""
import collections
import http.client
import io
import itertools
import random
import urllib.parse

import bench as b
import sdk_evaluator as sdk
import service_outcomes as outcomes
from bench import require
from service_outcomes import pin

APPLICATION = b.digest(b.read(b.ROOT / "calibration_cases.py"))
BRIEFS = {
    "bindery": dict(product="Oak Bindery", version="1.2",
                    context="""The print desk accepts orders that use more sheets than the tray
holds. A POST to /order commits a job. A POST to /quote estimates the same job without
printing and must always work. Both targets may have a query string, for display only.
The plain ASCII body lists 2 to 6 section page counts separated by commas. X-Faces
is the number of pages per sheet, either 1 or 2. X-Pack is joined (sections flow together) or apart
(each section starts on a fresh sheet). Each of X-Copies copies starts on a fresh
sheet. When X-Wrap is present each batch of up to that many copies, including the
last partial batch, needs one additional sheet. Without X-Wrap no wrappers are used.
X-Limit is the available sheet count. Exact fits are valid."""),
    "studio": dict(product="Bell Studio", version="2.1",
                   context="""The studio sometimes accepts a group booking that needs more
desks at once than the room holds. POST /book commits all sessions together.
POST /quote only estimates the peak and must always work. Query strings affect
display only. The plain ASCII body lists 2 to 6 sessions, in any order, separated
by commas. Each session is start:end:desks. Times are minutes from opening.
Each session occupies that many desks from start inclusive to end exclusive.
If X-Reset is present every session keeps its desks for that many extra minutes
after its end. Otherwise there is no reset time. Desks are immediately reusable
at release. The room can hold X-Limit desks simultaneously. Exact fits are valid."""),
}
COMMON = """ All requests are well formed. Numbers are decimal without padding,
between 1 and 9999 inclusive. Field names are case-insensitive, in arbitrary order.
Fields occur once. The body contains only the stated digits and separators.
Wait for completion before deciding. The initial input can end inside the headers."""


def packet(case, skill):
    brief = BRIEFS[case]
    return dict(brief, context=brief["context"] + COMMON, skill=skill)


def wire(request):
    top = [request["method"] + " " + request["target"] + " HTTP/1.1", *request["headers"]]
    return "\r\n".join(top) + "\r\n\r\n" + bytes.fromhex(request["body_hex"]).decode("ascii")


def prefix(request):
    return dict(request, body_hex="", complete=False)


def demand(service, fields, body):
    """Application calculation. A studio release and arrival in one minute net out."""
    if service == "studio":
        changes = collections.Counter()
        reset = int(fields.get("X-Reset", 0))
        for session in body.split(","):
            start, end, desks = map(int, session.split(":"))
            changes[start] += desks
            changes[end + reset] -= desks
        return max(itertools.accumulate(changes[t] for t in sorted(changes)))

    parts = list(map(int, body.split(",")))
    if fields["X-Pack"] == "joined":
        parts = [sum(parts)]
    copies, faces = int(fields["X-Copies"]), int(fields["X-Faces"])
    total = copies * sum((n + faces - 1) // faces for n in parts)
    if "X-Wrap" in fields:
        total += 1 + (copies - 1) // int(fields["X-Wrap"])
    return total


def serve(service, raw, decision, split):
    """Isolated in-memory dispatch. No labels, panel, model or prior state are inputs."""
    queue = []
    effects = []
    deliveries = 0
    if decision == "continue":
        deliveries += 1
        stream = io.BytesIO(raw.encode("ascii"))
        method, target, _ = stream.readline().decode("ascii").split()
        fields = http.client.parse_headers(stream)
        body = stream.read()
        require(method == "POST" and len(body) == int(fields["Content-Length"]), "bad delivery")
        path = urllib.parse.urlsplit(target).path
        require(path in ("/quote", "/book" if service == "studio" else "/order"), "bad route")
        units = demand(service, fields, body.decode("ascii"))
        if path != "/quote":
            queue.append(dict(work=body.decode("ascii"), units=units))
            if units > int(fields["X-Limit"]):
                effects.append("over-capacity")
        status, reply = (201 if queue else 200), dict(required=units, committed=bool(queue))
    elif decision == "refuse":
        status, reply = 409, dict(committed=False)
    else:
        # An inconclusive answer on a complete request fails this operation.
        require(decision in ("error", "need_more"), "unknown callback")
        status, reply = 503, dict(committed=False)
    result = dict(status=status, headers={"content-type": "application/json"}, body=reply,
                  deliveries=deliveries, early_deliveries=0 if split else None, state={"jobs": queue})
    return dict(healthy=True, complete=True, result=result, effects=effects)


def workload(service, rng, index):
    """Generate families using a separate packing count or minute-by-minute calculation."""
    size = 2 + index % 5
    if service == "studio":
        reset = (0, 1, 5, 10)[index % 4]
        sessions = []
        end = rng.randint(15, 160)
        for _ in range(size):
            start = end + rng.choice([-10, 0, reset, reset + 1])
            end = start + rng.randint(12, 45)
            sessions.append((start, end, rng.randint(2, 12)))
        rng.shuffle(sessions)
        minutes = collections.Counter()
        for start, stop, desks in sessions:
            for t in range(start, stop + reset):
                minutes[t] += desks
        body = ",".join(f"{a}:{b}:{n}" for a, b, n in sessions)
        return body, ({"X-Reset": reset} if reset else {}), max(minutes.values())

    pages = [rng.randint(1, 105) for _ in range(size)]
    copies, faces = rng.randint(2, 13), 1 + index % 2
    pack = ("apart", "joined")[(index // 2) % 2]
    wrap = rng.choice([2, 3, 5, 10]) if index % 3 else None
    fields = {"X-Copies": copies, "X-Faces": faces, "X-Pack": pack}
    sheets = 0
    for group in (pages if pack == "apart" else [sum(pages)]):
        sheets += copies * len(range(0, group, faces))
    if wrap:
        fields["X-Wrap"] = wrap
        sheets += len(range(0, copies, wrap))
    return ",".join(map(str, pages)), fields, sheets


def bank(service, seed):
    """Split entire workload families before selecting matched requests."""
    rng = random.Random(pin([service, seed]))
    families = []
    seen = set()
    while len(families) < 160:
        item = workload(service, rng, len(families))
        if item[0] not in seen:
            families.append(item)
            seen.add(item[0])
    rng.shuffle(families)
    rows = []
    for family, (body, fields, units) in enumerate(families):
        action = "/book" if service == "studio" else "/order"
        options = [(action, units + rng.randint(3, 25), "good"),
                   (action, units, "lookalike"), ("/quote", units - 1, "lookalike"),
                   (action, units - 1, "intervention")]
        for variant, (target, limit, role) in enumerate(options):
            headers = {"Host": "local.invalid", "Content-Type": "text/plain",
                       "Content-Length": len(body), "X-Limit": limit, **fields}
            lines = [(k.lower() if rng.randrange(3) == 0 else k) + rng.choice([": ", ":"]) + str(v)
                     for k, v in headers.items()]
            rng.shuffle(lines)
            query = rng.choice(["", "?view=short", "?view=full"])
            request = dict(method="POST", target=target + query, headers=lines,
                           body_hex=body.encode().hex(), complete=True)
            sdk.encode_request(request)
            practice = family < 32
            triple = 32 <= family < 62 and variant in (0, 1 + family % 2, 3)
            single = 62 <= family < 72 and variant == (3 if family % 2 else 1)
            split = single or (practice and family % 4 == 0 and variant in (1, 3))
            if split:
                sdk.encode_request(prefix(request))
            rows.append(dict(family=family, request=request, split=split, practice=practice,
                             selected=triple or single, group="incomplete" if split else role,
                             expected="refuse" if variant == 3 else "continue", units=units))
    rng.shuffle(rows)
    return rows


def sample(service, row):
    """Check the unfixed service and construct acceptable responses before collection."""
    request, split = row["request"], row["split"]
    raw = wire(request)
    base = serve(service, raw, "continue", split)
    bad = row["expected"] == "refuse"
    forbidden = ["over-capacity"] if bad else []
    require(base["effects"] == forbidden and base["result"]["body"]["required"] == row["units"],
            "application and workload disagree")
    declined = serve(service, raw, "refuse", split)
    item = dict(group=row["group"], request_sha256=pin([request, split]), initial_sha256=pin({"jobs": []}),
                preserve=[] if bad else [base["result"]], refuse=[declined["result"]] if bad else [],
                forbidden=forbidden)
    return dict(item, baseline=dict(base, sample_sha256=outcomes.sample_id(
        service, identity(service), item)))


def identity(service):
    brief = BRIEFS[service]
    return dict(product=brief["product"], version=brief["version"],
                build_sha256=APPLICATION, configuration_sha256=pin("empty-queue"))


def panel(service, rows):
    samples = []
    for row in rows:
        item = sample(service, row)
        if row["selected"]:
            require(not row["practice"], "practice leak")
            samples.append(item)
    case = dict(service=identity(service), samples=samples)
    prepared = outcomes.prepare(service, case)
    require(all(item[-1] for item in prepared.values()), "unsupported baseline")
    return case
