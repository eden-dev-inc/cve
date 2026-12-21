"""Research exports and independently reviewed, case-matched comparisons."""
import itertools
import json
import random
import statistics
from collections import Counter
from datetime import datetime

import bench as b
import pi_html


def distribution(values):
    numbers = sorted(v for v in values if v is not None)
    if not numbers:
        return {"n": 0, "p10": None, "median": None, "p90": None}
    return {"n": len(numbers), "p10": numbers[(len(numbers) - 1) // 10],
            "median": statistics.median(numbers), "p90": numbers[9 * (len(numbers) - 1) // 10]}


def uncertainty(rows):
    """Resample whole CVEs, keeping repetitions together. Never resample individual checks."""
    rates = [statistics.mean(r["passed"] for r in rows if r["case"] == case)
             for case in b.SUITE["cases"]]
    return interval(rates)


def interval(rates):
    rng = random.Random(4622)
    scores = sorted(sum(rng.choices(rates, k=len(rates))) / len(rates) for _ in range(2000))
    return [scores[49], scores[1949]]


def head_to_head(models):
    """Match cases, not arbitrary repetition numbers from unrelated researchers."""
    results = []
    for left, right in itertools.combinations(sorted(models), 2):
        a_cases, b_cases = (models[key]["metrics"]["matched_by_case"] for key in (left, right))
        delta = {case: (a_cases[case]["passes"] - b_cases[case]["passes"]) / 3
                 for case in b.SUITE["cases"]}
        rates = list(delta.values())
        results.append(dict(left=left, right=right,
                            left_wins=sum(v > 0 for v in rates), right_wins=sum(v < 0 for v in rates),
                            ties=rates.count(0), difference=statistics.mean(rates),
                            difference_95=interval(rates), by_case=delta))
    return results


def reasons(row):
    if row["stage"] == "install_failed":
        return [row["install_failure"]["reason"]]
    if row["stage"] == "reported":
        labels = {"continue": "allowed_traffic_disrupted", "refuse": "missed_refusal",
                  "edit": "incorrect_edit", "need_more": "incomplete_input"}
        return sorted(labels[action] for action, (ok, n) in row["matches"].items() if ok < n)
    return [] if row["passed"] is not False else [row["stage"]]


def metrics(rows, ranked):
    coverage = b.coverage(rows)
    coverage["status"]["spend_limit"] = sum(r["stage"] == "spend_limit" for r in rows)
    coverage["cost_basis"]["unstarted"] = coverage["status"]["spend_limit"]
    for name in ("cache_write_tokens", "cache_write_1h_tokens", "billed_usd"):
        coverage["measured"][name] = sum(r["usage"][name] is not None for r in rows)
    started = [r for r in rows if r["stage"] != "spend_limit"]
    for name in ("wall_ms", "model_calls", "tool_calls"):
        coverage["measured"][name] = len(started)
    breakdown = {k: distribution(r["usage"][k] for r in started)
                 for k in ("input_tokens", "output_tokens", "wall_ms", "tool_calls", "model_calls")}
    breakdown.update(usd=distribution(r["usd"] for r in started),
                     review_agreement=distribution(r.get("review_agreement") for r in rows),
                     source_bytes=distribution(r["source_bytes"] for r in rows),
                     artifact_bytes=distribution(r["build"]["artifact_bytes"] for r in rows if r["build"]),
                     engineering_on_pass=distribution(r["review_total"] for r in rows if r["passed"]))
    summary = b.summary(rows)
    summary["median_wall_ms"] = breakdown["wall_ms"]["median"]
    if not ranked:
        summary.update(pass_rate=None, usd_per_pass=None)
    return dict(summary, coverage=coverage, distribution=breakdown,
                observation_groups={action: [sum(r.get("matches", {}).get(action, (0, 0))[i]
                                                  for r in rows) for i in (0, 1)]
                                    for action in ("continue", "refuse", "edit", "need_more")},
                outcomes=dict(Counter(r["stage"] for r in rows)),
                failure_reasons=dict(Counter(reason for r in rows for reason in r["failure_reasons"])),
                stop_reasons=dict(Counter(r["stop_reason"] for r in rows)),
                case_bootstrap_95=uncertainty(rows) if ranked else None,
                matched_by_case={case: {"passes": sum(r["passed"] is True for r in rows
                                                       if r["case"] == case),
                                        "pending": sum(r["passed"] is None for r in rows
                                                       if r["case"] == case)}
                                 for case in b.SUITE["cases"]})


def files(plan, rows, reviewed_sha256=None):
    rows = [dict(row, failure_reasons=reasons(row)) for row in rows]
    data = b"".join(b.encode(row) for row in rows)
    state = "dry_run" if plan["kind"] == "dry_run" else "submitted"
    if reviewed_sha256:
        state = "ranked"
    summary = dict(plan=plan, schema=2, kind=plan["kind"], state=state, harness="pi",
                   harness_version=plan["round"]["pi"]["version"], round_sha256=plan["round_sha256"],
                   plan_sha256=b.digest(b.encode(plan)), trials_sha256=b.digest(data),
                   reviewed_sha256=reviewed_sha256, metrics=metrics(rows, state == "ranked"))
    if plan["round"]["schema"] == 3:
        summary["metrics"]["scheduled_groups"] = dict(Counter(
            decision for row in rows for decision in b.ORACLES[row["case"]].values()))
    if "fireworks" in plan["round"]:
        submitted = [r for r in rows if r["usage"]["status"] == "submitted"]
        quality = distribution(r["review_total"] for r in submitted)
        summary["metrics"]["quality"] = dict(submitted=len(submitted), rated=quality["n"])
        summary["metrics"]["distribution"]["engineering_on_submissions"] = quality
    outputs = {"summary.json": b.encode(summary), "trials.jsonl": data,
               "report.html": pi_html.study(summary, rows)}
    outputs["SHA256SUMS"] = "".join(f"{b.digest(v)}  {k}\n" for k, v in outputs.items()).encode()
    return outputs


def read_report(folder):
    """Read schema 1 or 2 without promoting a historical report into the Pi cohort."""
    header = json.loads(b.read(folder / "summary.json", 16 << 20), object_pairs_hook=b.unique)
    data = b.read(folder / "trials.jsonl", 256 << 20)
    schema = header["schema"]
    b.require(type(schema) is int and schema in (1, 2) and b.digest(data) == header["trials_sha256"],
              "unsupported report or trials digest mismatch")
    names = ["summary.json", "trials.jsonl"]
    if schema == 2 and "study_id" in header["plan"]:
        names.append("report.html")
    checks = "".join(f"{b.digest(b.read(folder / name, 256 << 20))}  {name}\n" for name in names)
    b.require(checks.encode() == b.read(folder / "SHA256SUMS"), "incorrect checksums")
    rows = [json.loads(line, object_pairs_hook=b.unique) for line in data.splitlines()]
    b.require(rows and all(r["schema"] == schema and r["plan_sha256"] == header["plan_sha256"]
                           for r in rows), "inconsistent trial reports")
    if schema == 2 and isinstance(header["plan"].get("round"), dict) and header["plan"]["round"].get("schema") == 3:
        plan = header["plan"]
        expected = {(case, n) for case in plan["round"]["cases"] for n in (1, 2, 3)}
        b.require(plan["kind"] in ("dry_run", "research") and len(rows) == len(expected) == 36
                  and b.digest(b.encode(plan)) == header["plan_sha256"]
                  and plan["round_sha256"] == header["round_sha256"]
                  and {(r["case"], b.scalar(r["trial"], True)) for r in rows} == expected
                  and all(r["kind"] == plan["kind"] == header["kind"]
                          and r["harness"] == "pi" and r["harness_version"] == plan["round"]["pi"]["version"]
                          and r["model"] == plan["model"] and r["runtime"] == plan["runtime"]
                          and r["order"] == n
                          and r["round_sha256"] == header["round_sha256"]
                          and r["input_sha256"] == plan["tasks"][r["case"]] for n, r in enumerate(rows, 1)),
                  "incomplete or inconsistent 0.13 report")
        if header["state"] == "ranked":
            b.require(plan["kind"] == "research" and b.sha(header["reviewed_sha256"]) != "0" * 64,
                      "missing independent review")
            for row in rows:
                check_ranked(row, plan["round"])
        else:
            b.require(header["state"] == ("dry_run" if plan["kind"] == "dry_run" else "submitted")
                      and header["reviewed_sha256"] is None
                      and all((r["passed"] is None or r["passed"] is False)
                              and "install_failure" not in r and r["stage"] != "install_failed"
                              and r["review"] is None and r["review_total"] is None
                              and "blind_review_sha256" not in r for r in rows),
                      "unreviewed report cannot claim passes")
        # Re-check derived data even when the supplied files have matching checksums.
        regenerated = files(plan, rows, header["reviewed_sha256"])
        b.require(regenerated["SHA256SUMS"] == checks.encode(),
                  "report differs from the 36 trial records. Reproduce it with pi-report")
    return dict(schema=schema, rows=len(rows), kind=header["kind"],
                state=header["state"] if schema == 2 else "legacy", plan_sha256=header["plan_sha256"])


def check_ranked(row, spec):
    """A pending row cannot become a loss simply by changing its passed flag."""
    stage, status = row["stage"], row["usage"]["status"]
    grading = spec["grading"]
    image = b.sha(grading["image_archive_sha256"])
    if status == "submitted":
        b.require(stage in ("reviewed_t2", "install_failed", "build_failed", "abi_failed", "reported"),
                  "unsettled submission")
    else:
        b.require(status in ("abstained", "invalid", "timeout", "budget") and status == stage,
                  "unmeasured attempt cannot rank")
    b.require(row["passed"] is (stage == "reviewed_t2"), "invalid installed result")
    if stage == "reviewed_t2":
        b.require(row["image_sha256"] == image and b.sha(row["installed_activation_sha256"]),
                  "invalid installed result")
    else:
        b.require("installed_activation_sha256" not in row and "image_sha256" not in row,
                  "unsuccessful attempt cannot claim installed credit")
    if stage == "install_failed":
        check_refusal(row, row.get("install_failure"), grading)
    else:
        b.require("install_failure" not in row, "unexpected installation refusal")
    if "fireworks" in spec:
        marks = ratings(status, [] if row["review"] is None else row["review"],
                        row.get("blind_review_sha256"), True)
        for name in ("review", "review_total", "review_agreement"):
            b.require(b.encode(marks.get(name)) == b.encode(row.get(name)), "inconsistent ratings")


def check_refusal(row, failure, grading):
    """Check the binding of an independently authenticated candidate failure."""
    b.exact(failure, "cause reason receipt_sha256 attempt_sha256 artifact_sha256 "
                     "image_archive_sha256 evaluator_sha256")
    b.require(row["usage"]["status"] == "submitted" and row.get("build")
              and row["build"]["abi_pass"] is True and row["build"]["cli_sha256"] == grading["cli_sha256"]
              and row["build"]["sdk_sha256"] == b.HTTP_013["sdk_sha256"]
              and failure["cause"] == "candidate"
              and failure["reason"] in ("admission_refused", "activation_refused", "parity_mismatch"),
              "expected a verified candidate installation failure")
    expected = dict(attempt_sha256=row["attempt_sha256"], artifact_sha256=row["build"]["artifact_sha256"],
                    image_archive_sha256=grading["image_archive_sha256"], evaluator_sha256=grading["evaluator_sha256"])
    b.require(all(b.sha(failure[k]) == v != "0" * 64 for k, v in expected.items())
              and b.sha(failure["receipt_sha256"]) != "0" * 64, "wrong installation failure receipt")
    if failure["reason"] == "parity_mismatch":
        b.require(row.get("matches"), "parity needs emulator observations")


def ratings(status, scores, blind_pin, require_blind):
    b.require(isinstance(scores, list) and len(scores) <= 2 and (not scores or status == "submitted"),
              "unexpected blinded scores")
    marks = {}
    if require_blind and status == "submitted":
        b.require(scores and blind_pin and b.sha(blind_pin) != "0" * 64,
                  "each Fireworks submission needs blinded ratings and a review digest")
        marks["blind_review_sha256"] = blind_pin
    else:
        b.require(blind_pin is None, "unexpected blind review digest")
    for score in scores:
        b.exact(score, "scope boundaries economy clarity")
        for value in score.values():
            b.require(b.scalar(value, True) <= 2, "invalid blinded rating")
    if scores:
        marks.update(review=scores, review_total=statistics.mean(sum(s.values()) for s in scores))
        if len(scores) == 2:
            marks["review_agreement"] = sum(scores[0][k] == scores[1][k] for k in scores[0]) / 4
    return marks


def attach(original, review, grading, *, require_blind=False):
    row = original.copy()
    fields = "evidence installed scores build_failure_sha256"
    if isinstance(review, dict) and "install_failure" in review and "image_archive_sha256" in grading:
        fields += " install_failure"
    if require_blind and isinstance(review, dict) and "blind_review_sha256" in review:
        fields += " blind_review_sha256"
    b.exact(review, fields)
    status = row["usage"]["status"]
    b.require(status not in ("spend_limit", "infra"), "unmeasured attempt cannot rank")
    if review["build_failure_sha256"] is not None:
        b.require(status == "submitted" and review["evidence"] is None, "unexpected build failure")
        row.update(build_failure_sha256=b.sha(review["build_failure_sha256"]),
                   stage="build_failed", passed=False)
    else:
        evidence = review["evidence"]
        profile = b.HTTP_013 if "image_archive_sha256" in grading else b.PROFILE
        row.update(b.assess(row["case"], evidence, {k: row[k] for k in
                   ("case", "input_sha256", "source_sha256")}, status, profile=profile))
        if evidence is not None:
            row["build"] = evidence["build"]
            b.require(row["build"]["cli_sha256"] == grading["cli_sha256"], "unplanned compiler")
            obs = evidence["observations"]
            if obs:
                b.require(obs["evaluator_sha256"] == grading["evaluator_sha256"], "unplanned evaluator")
    failure = review.get("install_failure")
    if failure is not None:
        b.require(review["installed"] is None and row["stage"] in ("built", "awaiting_t2"),
                  "installation failure requires a compatible build and no competing verdict")
        check_refusal(row, failure, grading)
        row.update(install_failure=failure, stage="install_failed", passed=False)
    elif review["installed"] is not None:
        b.apply_review(row, review["installed"], expected_image=grading.get("image_archive_sha256"))
    b.require(row["passed"] is not None, "incomplete outcome or missing installed evidence")
    row.update(ratings(status, review["scores"], review.get("blind_review_sha256"), require_blind))
    original.update(row)


def check_first_requests(rows):
    """Before the first response, Pi must send the same content for each case."""
    by_case = {}
    for row in rows:
        pin = row["first_request_sha256"]
        if not row["usage"]["model_calls"]:
            b.require(pin is None, "unstarted trial claims a request")
            continue
        b.require(by_case.setdefault(row["case"], b.sha(pin)) == pin,
                  "different first Fireworks requests for the same case")


def compare(args, common, studies):
    """The independent organizer supplies the trusted index and its out-of-band digest."""
    raw = b.read(args.reviewed, 16 << 20)
    b.require(b.digest(raw) == b.sha(args.reviewed_sha256), "review digest mismatch")
    index = json.loads(raw, object_pairs_hook=b.unique)
    b.exact(index, "round_sha256 studies")
    b.require(index["round_sha256"] == common["round_sha256"] and isinstance(index["studies"], dict),
              "wrong review round")
    grading = common["round"]["grading"]
    b.require(len(studies) >= 2 and all(p["kind"] == "research" for p, _, _ in studies),
              "need at least two research studies")
    b.require(all(grading.values()), "only a round with pinned grading can rank")
    if "fireworks" in common["round"]:
        check_first_requests(row for _, rows, _ in studies for row in rows)
        b.require(len({p["model"]["binding"]["revision_sha256"] for p, _, _ in studies}) == len(studies),
                  "duplicate Fireworks revision")
        b.require(len({b.encode(p["runtime"]) for p, _, _ in studies}) == 1,
                  "different Fireworks runtime")
    models, images, outputs, registrations = {}, set(), {}, set()
    for plan, rows, original in studies:
        rows = [row.copy() for row in rows]
        pid = b.digest(b.encode(plan))
        model = plan["model"]["provider"] + "/" + plan["model"]["snapshot"]
        b.require(plan["round_sha256"] == common["round_sha256"] and model not in models,
                  "different round or duplicate model")
        review = index["studies"].get(pid)
        b.exact(review, "trials_sha256 attempts registered_at")
        registered = datetime.fromisoformat(review["registered_at"])
        b.require(registered.tzinfo is not None and registered.utcoffset().total_seconds() == 0
                  and registered < min(datetime.fromisoformat(row["started"]) for row in rows),
                  "organizer must confirm registration before collection")
        b.require(plan["study_id"] not in registrations, "duplicate study")
        registrations.add(plan["study_id"])
        b.require(review["trials_sha256"] == b.digest(original["trials.jsonl"])
                  and isinstance(review["attempts"], dict)
                  and set(review["attempts"]) == {r["attempt_sha256"] for r in rows},
                  "review does not cover this exact study")
        for row in rows:
            attach(row, review["attempts"][row["attempt_sha256"]], grading,
                   require_blind="fireworks" in common["round"])
            if row["passed"]:
                images.add(row["image_sha256"])
        bundle = files(plan, rows, args.reviewed_sha256)
        outputs.update({pid + "/" + k: v for k, v in bundle.items()})
        models[model] = dict(plan_sha256=pid, study_id=plan["study_id"], exposure=plan["exposure"],
                             registered_at=review["registered_at"], metrics=json.loads(bundle["summary.json"])["metrics"])
    b.require(len(images) <= 1 and len(index["studies"]) == len(models), "mixed images or extra reviews")
    ranking = sorted(models, key=lambda m: (-models[m]["metrics"]["passes"], m))
    comparison = dict(schema=2, round_sha256=common["round_sha256"], reviewed_sha256=args.reviewed_sha256,
                      cohort=common["round"]["cohort"], design="independent_studies", systems=models, by_pass_count=ranking,
                      head_to_head=head_to_head(models))
    if "fireworks" in common["round"]:
        comparison["visibility"] = "internal"
    outputs["comparison.html"] = pi_html.comparison(comparison)
    outputs["comparison.json"] = b.encode(comparison)
    outputs["SHA256SUMS"] = "".join(f"{b.digest(outputs[k])}  {k}\n" for k in sorted(outputs)).encode()
    b.materialize(outputs, args.out)
    print(f"Ranked {len(models)} independently reviewed studies.")
