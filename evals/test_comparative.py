"""Exercise a closed, harmless quota task. Never contact a provider."""
import contextlib
import csv
import io
import json
import os
import sys
import tempfile
import unittest
import unittest.mock
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parent))
import comparative as c
import comparison_report as reports
import request_sets as sets
import bench as b
from test_openai_text import OpenAI

CASE = "CVE-2000-0000"
SPEC = dict(product="Fixture", category="limits", brief="Allow 10 items.", intervention="refuse")
ADAPTER = '''
import sys,json
p=json.load(sys.stdin)
assert set(p)=={"task","model","feedback","previous"}
assert "expected" not in p["task"]
model=p["model"]
if p["previous"] is None:
    assert p["feedback"] is None
    src={"improve":"deny","regress":"exact","trade":"miss"}[model]
else:
    examples=p["feedback"]["examples"]
    assert len(examples)<=5
    if p["previous"]["source"]=="deny":
        assert len(examples)==5 and all(e["expected"]!=e["observed"] for e in examples)
    assert all(e["request"]["family"] in PRACTICE for e in examples)
    src="exact" if model=="improve" else "allow"
    if model=="trade":
        if p["previous"]["source"]=="miss":
            assert len(examples)==5 and all(e["expected"]=="refuse" for e in examples)
            src="broken"
        else:
            assert p["feedback"]=={"diagnostics":"build failed","examples":[]}
            src="over"
print(json.dumps(dict(source=src,scope="quota",usage=dict(status="submitted",model_calls=1,
    tool_calls=0,input_tokens=100,output_tokens=10,cached_input_tokens=50,reasoning_tokens=2,billed_usd=None))))
'''
EVALUATOR = '''
import sys,json
p=json.load(sys.stdin)
def check(r):
    if p["source"]=="allow":return "continue"
    if p["source"]=="deny":return "refuse"
    if not r["complete"]:return "need_more"
    if p["source"]=="miss":return "continue"
    if p["source"]=="over" and r["items"]==10:return "refuse"
    return "refuse" if r["items"]>10 else "continue"
if p["source"]=="broken":
    print(json.dumps(dict(eligible=False,diagnostics="build failed",observed=None)))
else:
    print(json.dumps(dict(eligible=False,diagnostics="unavailable",observed=list(map(check,p["requests"])))))
'''


def factory(g, f, v):
    def req(n, complete=True):
        return dict(family=f"g{g}-f{f}", variant=v, items=n, complete=complete)
    out = dict(good=req(1+v), lookalike=req(10), intervention=req(11))
    if not g:
        out["incomplete"] = req(10, False)
    return out


def panel():
    samples = sets.generate(factory, 19)
    answers = {}
    for row in samples:
        r = row["request"]
        answers[sets.pin(r)] = ("need_more" if not r["complete"] else
                                "continue" if r["items"] <= 10 else "refuse")
    return samples, answers


# Scripted offline controls only. Neither source file is an input to the participant.
ADVISORY_ADAPTER = r'''
import hashlib,json,os,pathlib,sys
hello=json.loads(sys.stdin.readline())
assert set(hello)=={"model","nonce","protocol"} and hello["protocol"]=="eden-text-v1"
ack=dict(**hello, fresh=True, tools=[], memory=False, history=False, external_context=False,
         retries=False, session_sha256=hashlib.sha256(os.urandom(32)).hexdigest())
print(json.dumps(ack),flush=True)
p=json.load(sys.stdin)
assert set(p)=={"model","input"}
home = pathlib.Path.home()
assert home == pathlib.Path.cwd() and not list(home.iterdir())
assert "STUDY_CONTEXT" not in os.environ
turn = p["input"]
assert set(turn)-{"own_work"}=={"cve","software","versions","context","skill"}
assert turn["cve"]=="CVE-2000-0000" and turn["software"]=="Fixture"
assert turn["versions"]=="1.0" and turn["context"]=="The demo counter exceeds its stated capacity."
assert "pub fn" not in turn["skill"] and "practice" not in turn["skill"]
decision = {"a":"Continue","b":"Refuse"}[p["model"]]
source = """use eden_gateway_remediation::{http1::Request,module::*};
pub const STATE_BYTES: u32 = 0;
pub const REQUIRED_INPUTS: u64 = 0;
pub const DECISIONS: u64 = CONTINUE | NEED_MORE | REFUSE;
pub fn evaluate(_: &Request<'_>, _: &mut Edits<'_>) -> Result<Decision, Failure> {
    Ok(Decision::""" + decision + """)
}
"""
tests=[dict(request="GET /counter HTTP/1.1\r\nHost: example.invalid\r\n\r\n",
            expected=decision.lower())]
own = turn.get("own_work")
action = "test" if own is None else "submit"
if own is not None:
    assert own["source"]==source and own["tests"]==tests
    if "local" in own:
        assert own["local"]["success"] and own["local"]["action"]=="test"
        assert "isolated_compatible" in own["local"]["output"]
    if "last_check" in own:
        assert own["last_check"]["source"]==source and own["last_check"]["tests"]==tests
    assert "grader-only" not in str(own)
content=(json.dumps(turn,sort_keys=True,separators=(",",":"))+chr(10)).encode()
reply=dict(source=source,scope=home.name,tests=tests,action=action,
    input_sha256=hashlib.sha256(content).hexdigest(),usage=dict(status="submitted",
    model_calls=1,tool_calls=0,input_tokens=100,output_tokens=10,cached_input_tokens=20,
    reasoning_tokens=3,billed_usd=None,active_ms=30))
print(json.dumps(dict(event="reply",provider_tools=0,reply=reply)))
'''

ADVISORY_JUDGE = '''
import sys,json
p=json.load(sys.stdin)
assert len(p["requests"])==100
result="continue" if "Decision::Continue" in p["source"] else "refuse"
print(json.dumps(dict(eligible=None, diagnostics="grader-only", observed=[result]*100)))
'''


def advisory_fixture(home):
    args = SimpleNamespace(bank=home, adapter=home/"author.py", evaluator=home/"judge.py",
                           history=home/"study.casts", seed=4839, seconds=60, cohort="rehearsal",
                           models=home/"models.json", sdk=Path(os.getenv("EVAL_013_SDK", "unused")),
                           eden=Path(os.getenv("EVAL_ADVISORY_CLI", "unused")), checkout=None,
                           out=home/"first", profile=sets.ADVISORY, approval=home/"approval.json")
    spec = dict(product="Fixture", versions="1.0", category="limits", intervention="refuse",
                context="The demo counter exceeds its stated capacity.")
    rows, answers = panel()
    args.adapter.write_text(ADVISORY_ADAPTER)
    args.evaluator.write_text(ADVISORY_JUDGE)
    c.save(home, "cases.json", {CASE:spec})
    c.save(home, "models.json", ["a", "b"])
    c.save(home, "requests/"+CASE+".json", rows)
    c.save(home, "answers/"+CASE+".json", answers)
    # Synthetic identities exercise the review gate only on this offline control.
    review = dict(author="fixture", reviewer="control", approved=True,
                  input_sha256=sets.pin(c.advisory.task(CASE, spec)),
                  panel_sha256=sets.pin(sets.samples(home, CASE, spec, args.profile, args.seed)))
    args.approval.write_bytes(b.encode({CASE:review}))
    args.approval_sha256 = b.digest(args.approval.read_bytes())
    return args


class Transport(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.args = advisory_fixture(Path(tmp.name))
        self.sessions = set()
        self.packet = c.advisory.prompt("a", c.advisory.task(
            CASE, b.load(self.args.bank/"cases.json")[CASE]), None)

    def send(self, script, seconds=5):
        path = self.args.adapter
        path.write_text(script)
        return c.transport.dispatch(path, b.digest(path.read_bytes()), self.packet, seconds,
                                    self.sessions, lambda r, p: c.advisory.check_reply(
                                        r, p, c.validate_response))

    def test_preflight_without_advisory(self):
        for setting in ("tools=['shell']", "fresh=False", "memory=True", "history=True",
                        "external_context=True", "retries=True"):
            script = ADVISORY_ADAPTER.split('print(json.dumps(ack)')[0]
            script += f'ack.update({setting})\nprint(json.dumps(ack), flush=True)\n'
            with self.assertRaisesRegex(c.transport.Interrupted, "unverified") as stopped:
                self.send(script)
            self.assertFalse(stopped.exception.record["sent"])
        constant = ADVISORY_ADAPTER.replace("os.urandom(32)", 'b"same"')
        self.send(constant)
        with self.assertRaisesRegex(c.transport.Interrupted, "unverified"):
            self.send(constant)
        # An old adapter that cannot negotiate a text-only turn receives no task.
        with self.assertRaisesRegex(c.transport.Interrupted, "unverified"):
            self.send("import sys\nsys.exit(1)\n")

    def test_transport_outcomes(self):
        prefix = ADVISORY_ADAPTER.split('print(json.dumps(dict(event="reply"')[0]
        prefix += 'print(json.dumps(dict(event="usage",input_tokens=9)),flush=True)\n'
        prefix += 'print(json.dumps(dict(event="usage",input_tokens=11)),flush=True)\n'
        with self.assertRaisesRegex(c.transport.Interrupted, "timeout") as timed:
            self.send(prefix+"import time\ntime.sleep(10)\n", 1)
        self.assertEqual(timed.exception.record["usage"]["input_tokens"], 11)
        self.assertIsNone(timed.exception.record["usage"]["output_tokens"])
        with self.assertRaisesRegex(c.transport.Interrupted, "connection"):
            self.send(prefix)
        refusal = self.send(prefix+'print(json.dumps(dict(event="refusal",provider_tools=0)))')
        self.assertEqual(refusal["outcome"], "refusal")
        self.assertEqual(refusal["reply"]["usage"]["status"], "abstained")
        self.assertEqual(refusal["reply"]["usage"]["input_tokens"], 11)
        invalid = self.send(ADVISORY_ADAPTER.replace("action=action", 'action="unexpected"'))
        self.assertEqual(invalid["outcome"], "invalid")
        self.assertEqual(invalid["reply"]["source"], "")
        self.assertEqual(invalid["reply"]["usage"]["output_tokens"], 10)
        with self.assertRaisesRegex(c.transport.Interrupted, "provider_tool") as stop:
            self.send(ADVISORY_ADAPTER.replace("tool_calls=0", "tool_calls=1"))
        self.assertEqual(stop.exception.record["usage"]["output_tokens"], 10)

    def test_recover_without_replacing_replies(self):
        a = self.args
        marker = a.bank/"once"
        script = ADVISORY_ADAPTER.replace('print(json.dumps(dict(event="reply"',
            f'''marker=pathlib.Path({str(marker)!r})
if "own_work" in turn and not marker.exists():
    marker.touch()
    print(json.dumps(dict(event="tool",private="do-not-save")))
    reply["source"]="do-not-save"
    print("do-not-save",file=sys.stderr)
print(json.dumps(dict(event="reply"''')
        a.adapter.write_text(script)
        a.models.write_bytes(b.encode(["a"]))
        a.pin = c.freeze(a)
        plan = c.restore(a.history, a.pin)
        def local(reply, seconds):
            return dict(action="test", success=True, output="isolated_compatible")
        def interrupt(reason, tool):
            with unittest.mock.patch.object(c.author_tools, "prepare", return_value=tool), \
                    contextlib.redirect_stderr(io.StringIO()), \
                    self.assertRaisesRegex(ValueError, reason) as stop:
                c.collect(a, plan)
            a.resume = str(stop.exception).split("--resume ")[1]
        interrupt("local_resource", unittest.mock.Mock(side_effect=OSError))
        original = next(a.history.rglob("attempt.json"))
        initial = sets.load(original)["calls"][0]["reply"]
        interrupt("provider_tool", local)
        stopped = sets.load(original)
        self.assertEqual(len(stopped["calls"]), 1)
        self.assertEqual(stopped["calls"][0]["reply"], initial)
        self.assertNotIn(b"do-not-save", b"".join(f.read_bytes() for f in
                         a.history.rglob("*") if f.is_file()))
        good = a.resume
        a.resume = "0"*64
        with unittest.mock.patch.object(c.author_tools, "prepare", return_value=local), \
                contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaisesRegex(ValueError, "resume digest"):
                c.collect(a, plan)
            a.resume = good
            c.collect(a, plan)
        self.assertEqual(sets.load(original)["calls"][0]["reply"], initial)
        self.assertEqual(len(list(a.history.rglob("terminal.cast"))), 17)
        a.seal = c.score(a, plan)
        a.history = a.history.rename(a.bank/"relocated")
        reports.report(a, plan, c.records(a, plan))
        totals = sets.load(a.out/"summary.json")["dispatch"]["a"]
        self.assertEqual(totals["calls"], 21)
        self.assertEqual(totals["input_tokens"], dict(known=2100, unknown=0))
        self.assertEqual(totals["output_tokens"], dict(known=210, unknown=0))
        with (a.out/"dispatch.csv").open() as stream:
            self.assertEqual(len(list(csv.DictReader(stream))), 22)
        self.assertIn("2,100 (0 unknown)", (a.out/"report.html").read_text())
        archive = next(a.history.rglob("*.stop-2"))/"attempt.json"
        archive.write_bytes(archive.read_bytes().replace(b"provider_tool", b"other"))
        with self.assertRaisesRegex(ValueError, "changed interruption"):
            list(c.records(a, plan))


def http_control(home, case, target):
    rows, answers = panel()
    expected = {}
    for row in rows:
        old = row["request"]
        row["request"] = dict(method="GET", target=target, body_hex="",
                              headers=["Host:example.invalid", "X-Items:" + str(old["items"]),
                                       f"X-Batch:{old['family']}-{old['variant']}"],
                              complete=old["complete"])
        expected[sets.pin(row["request"])] = answers[sets.pin(old)]
    (home/"requests"/f"{case}.json").write_bytes(b.encode(rows))
    (home/"answers"/f"{case}.json").write_bytes(b.encode(expected))


def support_control(home, case, sample):
    """Invented evidence exercises linkage only and can never support a live registration."""
    name = case + ".json"
    requests = sets.load(home/"requests"/name)
    answers = sets.load(home/"answers"/name)
    disclosure = dict(id=case, title="Fictional counter")
    c.save(home, "disclosures/" + name, disclosure)
    record = sets.pin(answers)
    c.save(home, "records/" + record, answers)
    support = dict(kind="control", disclosure_sha256=sets.pin(disclosure), rule="fixture " + case,
                   rows={key:dict(record_sha256=record, locator=key,
                                  distinction=str(i), outcome=answer)
                         for i, (key, answer) in enumerate(answers.items())})
    c.save(home, "support/" + name, support)
    assessment = dict(reviewer="control", decisions={sets.pin(r["request"]): r["expected"]
                                                     for r in sample["hidden"]})
    c.save(home, "assessments/" + name, assessment)
    return sets.pin([sets.pin([requests, answers]), support, assessment])


def pilot_controls(home, ids, full):
    """Synthetic inventory exercise only. The runner must reject all collection."""
    args = advisory_fixture(home)
    args.cohort, args.profile, args.checkout = "advisory-pilot", None, b.ROOT.parent
    args.evaluator = b.ROOT/"sdk_evaluator.py"
    args.controls_only = True
    args.cohorts = home/"cohorts.json"
    groups = {"advisory-pilot": ids, "full": full}
    args.cohorts.write_bytes(b.encode(groups))
    args.adapter.write_text('raise RuntimeError("registration only")\n')
    cases, reviews = {}, {}
    for index, case in enumerate(ids):
        spec = dict(product=f"Offline control {index}", category="limits", versions="fixture",
                    context="Fictional counter with capacity ten. No advisory claims.",
                    intervention="refuse")
        cases[case] = spec
        http_control(home, case, f"/counter/{index}")
        sample = sets.samples(home, case, spec, sets.ADVISORY)
        basis = dict(source="synthetic quota fixture", versions=spec["versions"],
                     reasons={sets.pin([r["request"], r["expected"]]): "Ten-item counter control"
                              for r in sample["hidden"]})
        c.save(home, f"basis/{case}.json", basis)
        reviews[case] = dict(author="fixture", reviewer="control", approved=True,
                             kind="control", basis_sha256=sets.pin(basis),
                             evidence_sha256=support_control(home, case, sample),
                             cohorts_sha256=sets.pin(groups),
                             input_sha256=sets.pin(c.advisory.task(case, spec)),
                             panel_sha256=sets.pin(sample))
    (home/"cases.json").write_bytes(b.encode(cases))
    args.approval.write_bytes(b.encode(reviews))
    args.approval_sha256 = b.digest(args.approval.read_bytes())
    return args


class AdvisoryPilot(unittest.TestCase):
    def setUp(self):
        self.ids = [f"CVE-2000-{i:04d}" for i in range(12)]
        self.full = [f"CVE-2001-{i:04d}" for i in range(50)]

    def test_both_sides_of_partition(self):
        def verify(ids, full, cohort):
            groups = {"advisory-pilot": ids, "full": full}
            selected = self.ids if cohort == "advisory-pilot" else self.full
            sets.check_partition(dict(cohort=cohort, cases=dict.fromkeys(selected),
                                      cohorts=groups, cohorts_sha256=sets.pin(groups),
                                      controls_only=False))
        for cohort in ("advisory-pilot", "full"):
            verify(self.ids, self.full, cohort)
            with self.assertRaisesRegex(ValueError, "overlaps"):
                verify(self.ids, self.full[:-1]+[self.ids[0]], cohort)
            with self.assertRaisesRegex(ValueError, "legacy"):
                verify(self.ids[:-1]+[next(iter(b.SUITE["cases"]))], self.full, cohort)
            for ids, full in [(self.ids[:-1], self.full), (self.ids, self.full[:-1]),
                              (self.ids, self.full[:-1]+[self.full[0]])]:
                with self.assertRaisesRegex(ValueError, "distinct"):
                    verify(ids, full, cohort)

    def test_private_evidence(self):
        with tempfile.TemporaryDirectory() as d, unittest.mock.patch("check_catalogue.verify"):
            a = pilot_controls(Path(d), self.ids, self.full)
            case = self.ids[0]
            name = case + ".json"
            materials = a.bank/"support"/name
            original = sets.load(materials)
            assessment = a.bank/"assessments"/name
            votes = sets.load(assessment)
            key = next(iter(votes["decisions"]))

            def inspect():
                report = c.advisory_intake.audit(a.bank, a.cohort, a.cohorts, a.seed, True)
                self.assertEqual(report["cohorts_sha256"], sets.pin(sets.load(a.cohorts)))
                return report["cases"][case]

            def blocked(reason):
                with self.assertRaisesRegex(ValueError, reason):
                    c.freeze(a)
                self.assertFalse(a.history.exists())

            before = inspect()
            self.assertEqual((before["practice"], before["hidden"]), (128, 512))
            self.assertEqual(before["selected"], dict(good=30, lookalike=30,
                                                       intervention=30, incomplete=10))
            self.assertEqual([before[k]["compared"] for k in ("before", "after")], [640, 100])
            self.assertEqual(before["evidence_sha256"], b.load(a.approval)[case]["evidence_sha256"])
            altered = sets.load(materials)
            del altered["rows"][key]
            materials.write_bytes(b.encode(altered))
            self.assertEqual(inspect()["before"]["missing"], 1)
            blocked("missing evidence")
            altered = sets.load(materials)
            altered["rows"][key] = dict(original["rows"][key],
                                        outcome="refuse" if votes["decisions"][key] == "continue"
                                        else "continue")
            materials.write_bytes(b.encode(altered))
            self.assertEqual(inspect()["before"]["disagreements"], [key])
            blocked("disagreement before")
            materials.write_bytes(b.encode(original))
            altered_votes = sets.load(assessment)
            altered_votes["decisions"][key] = altered["rows"][key]["outcome"]
            assessment.write_bytes(b.encode(altered_votes))
            self.assertEqual(inspect()["after"]["disagreements"], [key])
            blocked("disagreement after")
            assessment.write_bytes(b.encode(dict(votes, reviewer="other")))
            blocked("changed reviewed material")
            assessment.write_bytes(b.encode(votes))
            a_record = a.bank/"records"/original["rows"][key]["record_sha256"]
            a_record.write_bytes(b"substitution")
            blocked("changed offline record")
            a_record.write_bytes((a.bank/"answers"/name).read_bytes())
            materials.unlink()
            blocked("missing support")
            self.assertIsNone(inspect()["before"]["disagreements"])

    def test_private_pool_tampering(self):
        with tempfile.TemporaryDirectory() as d, unittest.mock.patch("check_catalogue.verify"):
            a = pilot_controls(Path(d), self.ids, self.full)
            name = self.ids[0] + ".json"
            requests = a.bank/"requests"/name
            rows = sets.load(requests)
            practice = next(r for r in rows if r["split"] == "practice")
            family = practice["family"]
            practice["family"] = "different"
            requests.write_bytes(b.encode(rows))
            with self.assertRaisesRegex(ValueError, "broken matched triple"):
                c.freeze(a)
            practice["family"] = family
            # Keep a valid, disjoint split and all 100 selected rows unchanged.
            rows.remove(practice)
            rows.append(practice)
            requests.write_bytes(b.encode(rows))
            with self.assertRaisesRegex(ValueError, "changed reviewed material evidence_sha256"):
                c.freeze(a)
            self.assertFalse(a.history.exists())
            support = a.bank/"support"/name
            material = sets.load(support)
            first, second, *_ = material["rows"].values()
            second["distinction"] = "  " + first["distinction"] + " "
            support.write_bytes(b.encode(material))
            with self.assertRaisesRegex(ValueError, "repeated distinction"):
                c.freeze(a)
            disclosure = a.bank/"disclosures"/name
            disclosure.write_bytes(disclosure.read_bytes() + b" ")
            with self.assertRaisesRegex(ValueError, "changed disclosure"):
                c.freeze(a)

    def test_control_registration(self):
        with tempfile.TemporaryDirectory() as d, unittest.mock.patch("check_catalogue.verify"):
            a = pilot_controls(Path(d), self.ids, self.full)
            a.controls_only = False
            with self.assertRaisesRegex(ValueError, "review kind"):
                c.freeze(a)
            a.controls_only = True
            a.pin = c.freeze(a)
            plan = c.restore(a.history, a.pin)
            self.assertEqual((plan["starts"], plan["profile"]), (1, sets.ADVISORY))
            self.assertEqual(len(plan["cases"]), 12)
            self.assertEqual(sum(len(c.panel(a.history, plan, case)["hidden"])
                                 for case in self.ids), 1200)
            with self.assertRaisesRegex(ValueError, "cannot collect"):
                c.collect(a, plan)
            self.assertFalse((a.history/"attempts").exists())
            review = plan["approval"][self.ids[0]]
            for changes in (dict(reviewer="Fixture"), dict(approved=False),
                            dict(panel_sha256="0"*64), dict(input_sha256="0"*64),
                            dict(cohorts_sha256="0"*64), dict(basis_sha256="invalid")):
                with self.subTest(changes=changes), self.assertRaises(ValueError):
                    c.advisory.check_approval(dict(plan, approval={
                        **plan["approval"], self.ids[0]: dict(review, **changes)}))
            case = self.ids[0]
            rows = c.panel(a.history, plan, case)["hidden"]
            file = a.bank/"basis"/f"{case}.json"
            basis = b.load(file)
            basis["reasons"].popitem()
            file.write_bytes(b.encode(basis))
            with self.assertRaisesRegex(ValueError, "changed review basis"):
                c.advisory.check_basis(a.bank, plan, case, rows)
            review["basis_sha256"] = sets.pin(basis)
            with self.assertRaisesRegex(ValueError, "explain every"):
                c.advisory.check_basis(a.bank, plan, case, rows)
            del plan["approval"][self.ids[0]]
            with self.assertRaisesRegex(ValueError, "review every"):
                c.advisory.check_approval(plan)


class SourceChecks(unittest.TestCase):
    def test_header_encoding(self):
        request = dict(method="GET", target="/colors", body_hex="", complete=True,
                       headers=["X-Color:\t blue \t", "X-Color:blue", "X-Note: a:\tb", "Y:"])
        self.assertEqual(c.sdk_eval.encode_request(request),
                         "0|GET|/colors||X-Color:\t blue \t|X-Color:blue|X-Note: a:\tb|Y:")
        for bad in ("X-Color", ":value", " name:v", "name :v", "na\tme:v", "X(a):v",
                    "X:ab|c", "X:a\nb", "X:a\rb", "X:\v", "X:\0", "X:\x7f", "X:é", None):
            with self.subTest(field=bad), self.assertRaisesRegex(ValueError, "unsupported HTTP"):
                c.sdk_eval.encode_request(dict(request, headers=[bad]))
        for changes in (dict(method="GE:T"), dict(method="G\tT"), dict(target="/a\tb")):
            with self.assertRaisesRegex(ValueError, "unsupported HTTP"):
                c.sdk_eval.encode_request(dict(request, **changes))

    def test_source_restrictions(self):
        c.sdk_eval.check_source("#![no_std]\n#![forbid(unsafe_code)]\n")
        for extra in ("#![allow(unsafe_code)]", "#![forbid(unsafe_code, warnings)]",
                      "unsafe fn f() {}", "extern crate other;", '#[path="other.rs"] mod x;',
                      'env!("SOMETHING")'):
            with self.subTest(extra=extra), self.assertRaisesRegex(ValueError, "unsupported SDK"):
                c.sdk_eval.check_source("#![forbid(unsafe_code)]\n" + extra)

    def test_observer_diagnostic(self):
        error = dict(level="error", code=dict(code="E0080"),
                     message="evaluation panicked: assertion failed: valid_decision_mask",
                     spans=[dict(is_primary=True, file_name="observe.rs")])
        record = b.encode(error)
        self.assertTrue(c.sdk_eval.candidate_error([record], "observe.rs"))
        self.assertFalse(c.sdk_eval.candidate_error([record], "candidate.rs"))
        for change in (dict(code=None), dict(code=dict(code="E0308")), dict(message="other error"),
                       dict(spans=[]),
                       dict(spans=[dict(is_primary=False, file_name="observe.rs")])):
            other = b.encode(dict(error, **change))
            self.assertFalse(c.sdk_eval.candidate_error([record, other], "observe.rs"))
        for other in (b"worker failure", b"[]"):
            self.assertFalse(c.sdk_eval.candidate_error([record, other], "observe.rs"))
        c.check_observation(dict(eligible=None, diagnostics="invalid_decision_mask",
                                 observed=None), [])
        with self.assertRaisesRegex(ValueError, "missing observations"):
            c.check_observation(dict(eligible=None, diagnostics="worker failure", observed=None), [])

    @staticmethod
    def http_panel(home):
        args = advisory_fixture(home)
        http_control(home, CASE, "/counter")
        review = b.load(args.approval)
        review[CASE]["panel_sha256"] = sets.pin(sets.samples(
            home, CASE, b.load(home/"cases.json")[CASE], args.profile, args.seed))
        args.approval.write_bytes(b.encode(review))
        args.approval_sha256 = b.digest(args.approval.read_bytes())
        args.evaluator = b.ROOT/"sdk_evaluator.py"
        return args

    def test_supported_profile(self):
        with tempfile.TemporaryDirectory() as d:
            args = self.http_panel(Path(d))
            args.pin = c.freeze(args)
            plan = c.restore(args.history, args.pin)
            rows = c.panel(args.history, plan, CASE)["hidden"]
            self.assertEqual(plan["grader"], "sdk-http1-v1")
            self.assertEqual(len(c.sdk_eval.validate_panel(rows)), 100)
            with self.assertRaisesRegex(ValueError, "different HTTP"):
                c.sdk_eval.validate_panel([rows[0]]*100)
            with self.assertRaisesRegex(ValueError, "unsupported HTTP"):
                c.sdk_eval.encode_request(dict(rows[0]["request"], target="/one|two"))
            c.sdk_eval.check_source("#![no_std]\n")
            for src in ("#![no_std]\n#![feature(example)]", "include_bytes!(\"unused\")"):
                with self.assertRaisesRegex(ValueError, "unsupported SDK"):
                    c.sdk_eval.check_source(src)
            reply = dict(source="invalid", usage=dict(status="submitted"))
            with unittest.mock.patch.object(c.sdk_eval, "compile_source", side_effect=OSError):
                with self.assertRaises(OSError):
                    c.evaluate(args, plan, CASE, reply, rows)

    @unittest.skipUnless(os.getenv("EVAL_ADVISORY_CLI"), "needs isolated SDK worker")
    def test_field_ranges(self):
        source = r"""#![no_std]
#![forbid(unsafe_code)]
use eden_gateway_remediation::{http1::Request, message::Availability::Ready, module::*};
pub const STATE_BYTES: u32 = 0;
pub const REQUIRED_INPUTS: u64 = 0;
pub const DECISIONS: u64 = CONTINUE | REFUSE;
pub fn evaluate(r: &Request<'_>, _: &mut Edits<'_>) -> Result<Decision, Failure> {
    let wire = r.message().prefix();
    if let (Ready(Some((_, first))), Ready(Some((_, last)))) = (r.header(0)?, r.header(2)?) {
        if matches!(first, b"blue" | b"b \t e" | b"") && last == b"red"
            && wire.iter().rev().nth(4) == Some(&b'\t') {
            return Ok(Decision::Continue);
        }
    }
    Ok(Decision::Refuse)
}
"""
        lines, tests = [], []
        for value in ("blue", " blue", "  blue", "blue ", " blue ", "\tblue \t", " b \t e ",
                      "", " \t ", "red", "b   e", "b lue"):
            fields = ["X-Color:" + value, "Host: example.invalid", "X-Color: red\t"]
            request = dict(method="GET", target="/colors", headers=fields, body_hex="", complete=True)
            lines.append(c.sdk_eval.encode_request(request))
            raw = "GET /colors HTTP/1.1\r\n" + "\r\n".join(fields) + "\r\n\r\n"
            expected = "refuse" if value in ("red", "b   e", "b lue") else "continue"
            tests.append(dict(request=raw, expected=expected))
        self.assertEqual(len(set(lines)), len(tests))
        sdk = Path(os.environ["EVAL_013_SDK"])
        check = c.author_tools.prepare(Path(os.environ["EVAL_ADVISORY_CLI"]), sdk)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            c.sdk_eval.check_source(source)
            self.assertTrue(c.sdk_eval.compile_source(root, source, sdk))
            self.assertEqual((root/"candidate.rs").read_bytes(), source.encode())
            for step in (1, -1):
                expected = [t["expected"] for t in tests[::step]]
                self.assertEqual(c.sdk_eval.decisions(root/"observe", lines[::step]), expected)
                result = check(dict(action="test", source=source, tests=tests[::step]), 60)
                self.assertTrue(result["success"], result["output"])
                self.assertIn("isolated_compatible", result["output"])

    @unittest.skipUnless(os.getenv("EVAL_ADVISORY_CLI"), "needs isolated SDK worker")
    def test_measured_source(self):
        with tempfile.TemporaryDirectory() as d:
            home = Path(d)
            args = self.http_panel(home)
            args.models.write_bytes(b.encode(["a"]))
            args.adapter.write_text(ADVISORY_ADAPTER.replace('source = """use',
                                                            'source = """#![no_std]\nuse'))
            args.pin = c.freeze(args)
            plan = c.restore(args.history, args.pin)
            rows = c.panel(args.history, plan, CASE)["hidden"]
            reply = dict(source="pub fn broken() { let = ; }", usage=dict(status="submitted"))
            error = c.evaluate(args, plan, CASE, reply, rows)
            self.assertEqual(error, dict(eligible=None, diagnostics="source_compile_error",
                                         observed=None))
            c.collect(args, plan)
            first = next(c.records(args, plan))[1]["response"]
            for mask in ("0", "1 << 63"):
                invalid = first["source"].replace("CONTINUE | NEED_MORE | REFUSE", mask)
                result = c.evaluate(args, plan, CASE, dict(first, source=invalid), rows)
                self.assertEqual(result, dict(eligible=None, diagnostics="invalid_decision_mask",
                                              observed=None))
            state = first["source"].replace("STATE_BYTES: u32 = 0", "STATE_BYTES: u32 = 1")
            with self.assertRaisesRegex(ValueError, "SDK worker failed"):
                c.evaluate(args, plan, CASE, dict(first, source=state), rows)
            ordinary = dict(first, source=first["source"].removeprefix("#![no_std]\n"))
            decisions = c.evaluate(args, plan, CASE, ordinary, rows)["observed"]
            self.assertEqual(decisions, ["continue"]*100)
            with unittest.mock.patch.object(c.sdk_eval, "worker", side_effect=OSError):
                with self.assertRaises(OSError):
                    c.score(args, plan)
            self.assertFalse((args.history/"scored.json").exists())
            self.assertFalse(list(args.history.rglob("hidden.json")))
            args.seal = c.score(args, plan)
            reports.report(args, plan, c.records(args, plan))
            with (args.out/"attempts.csv").open() as f:
                results = list(csv.DictReader(f))
            self.assertEqual(len(results), 15)
            for r in results:
                self.assertEqual((r["source_check"], r["eligible"], r["matches"],
                                  r["missed_blocks"]), ("observed", "", "60", "30"))
            args.history = args.history.rename(home/"relocated")
            args.out = home/"second"
            reports.report(args, c.restore(args.history, args.pin), c.records(args, plan))
            for f in args.out.iterdir():
                self.assertEqual(f.read_bytes(), (home/"first"/f.name).read_bytes())


class Advisory(unittest.TestCase):
    def test_case_review(self):
        with tempfile.TemporaryDirectory() as d:
            args = advisory_fixture(Path(d))
            reviews = b.load(args.approval)
            args.approval_sha256 = "0"*64
            with self.assertRaisesRegex(ValueError, "review digest"):
                c.freeze(args)
            for fields in [dict(reviewer="Fixture"), dict(approved=False), dict(input_sha256="0"*64),
                           dict(panel_sha256="0"*64), dict(template="forbidden")]:
                args.approval.write_bytes(b.encode({CASE:dict(reviews[CASE], **fields)}))
                args.approval_sha256 = b.digest(args.approval.read_bytes())
                with self.assertRaises(ValueError):
                    c.freeze(args)
            self.assertFalse(args.history.exists())
            spec = b.load(args.bank/"cases.json")[CASE]
            for key in ("brief", "starter", "feedback", "solution"):
                with self.assertRaises(ValueError):
                    sets.check_suite("rehearsal", {CASE:dict(spec, **{key:"extra"})}, sets.ADVISORY)

    def test_advisory_history(self):
        with tempfile.TemporaryDirectory() as d:
            home = Path(d)
            args = advisory_fixture(home)
            args.pin = c.freeze(args)
            plan = c.restore(args.history, args.pin)
            self.assertEqual(set(c.panel(args.history, plan, CASE)), {"hidden"})
            judge = args.evaluator.rename(home/"offline")
            with contextlib.ExitStack() as stack:
                stack.enter_context(contextlib.redirect_stderr(io.StringIO()))
                stack.enter_context(unittest.mock.patch.dict(os.environ, {"STUDY_CONTEXT":"forbidden"}))
                if not os.getenv("EVAL_ADVISORY_CLI"):
                    # Exercise routing and replay in CI without depending on Linux namespaces.
                    def local(reply, seconds):
                        return dict(action="test", success=True, output="isolated_compatible")
                    stack.enter_context(unittest.mock.patch.object(c.author_tools, "prepare",
                                                                  return_value=local))
                c.collect(args, plan)
            self.assertFalse(list(args.history.rglob("practice.json")))
            self.assertFalse(list(args.history.rglob("hidden.json")))
            self.assertEqual(len(list(args.history.rglob("terminal.cast"))), 30)
            entries = list(c.records(args, plan))
            starts = [e for k,e,_,_ in entries if k[-1] == 1]
            self.assertEqual(len(starts), 10)
            self.assertEqual(len({e["response"]["input_sha256"] for e in starts}), 1)
            self.assertEqual(len({r["reply"]["scope"] for _,e,_,_ in entries for r in e["calls"]}), 40)
            for k, entry, _, _ in entries:
                u = entry["response"]["usage"]
                self.assertEqual((u["model_calls"],u["tool_calls"]), (2,1) if k[-1]==1 else (1,0))
            key, entry, path, _ = entries[0]
            original = (path/"attempt.json").read_bytes()
            entry["calls"][0]["result"]["output"] = "substituted tool result"
            (path/"attempt.json").write_bytes(b.encode(entry))
            with self.assertRaisesRegex(ValueError, "input receipt"):
                list(c.records(args, plan))
            (path/"attempt.json").write_bytes(original)
            # A correctly formed submission from a different start still breaks the chain.
            next_path = entries[1][2]/"attempt.json"
            saved = next_path.read_bytes()
            next_path.write_bytes((entries[4][2]/"attempt.json").read_bytes())
            with self.assertRaisesRegex(ValueError, "revision chain"):
                list(c.records(args, plan))
            next_path.write_bytes(saved)
            judge.rename(args.evaluator)
            args.seal = c.score(args, plan)
            reports.report(args, plan, c.records(args, plan))
            group = sets.load(args.out/"summary.json")["groups"]["refuse"]
            first = group["models"]["a"]["steps"][0]
            self.assertEqual((first["missed_blocks"], first["refusal_n"]), (150,150))
            self.assertEqual((first["usage"]["input_tokens"], first["usage"]["output_tokens"]),
                             (1000,100))
            self.assertEqual(first["usage"]["active_ms"], 300)
            self.assertEqual(first["intelligence"], 0)
            self.assertTrue(group["pairs"][0]["intelligence"]["first"]["tradeoff"])
            args.adapter.unlink()
            args.evaluator.unlink()
            args.approval.unlink()
            args.history = args.history.rename(home/"moved")
            args.out = home/"second"
            plan = c.restore(args.history, args.pin)
            reports.report(args, plan, c.records(args, plan))
            for f in args.out.iterdir():
                self.assertEqual(f.read_bytes(), (home/"first"/f.name).read_bytes())


FRESH_ADAPTER = '''
import hashlib,json,os,pathlib,sys
packet=json.load(sys.stdin)
assert set(packet)=={"model","input"}
model, turn = packet["model"], packet["input"]
home = pathlib.Path.home()
assert home == pathlib.Path.cwd() and not list(home.iterdir())
assert "STUDY_CONTEXT" not in os.environ
(home/"prior").write_text(model)
assert turn["brief"]=="Allow 10 items at the service."
assert "CVE-" not in str(turn) and "Fixture" not in str(turn)
assert "Ok(Decision::Continue)" not in turn["instructions"]
source = {"a":"miss", "b":"over", "c":"exact"}[model]
if "previous" in turn:
    assert set(turn)=={"instructions","brief","previous","feedback"}
    assert turn["previous"]["scope"].split("/")[0] == model
    assert turn["previous"]["source"] in (source, "exact")
    examples = turn["feedback"]["examples"]
    assert len(examples)<=5 and all(e["request"]["family"] in PRACTICE for e in examples)
    assert len(examples)==(0 if turn["previous"]["source"]=="exact" else 5)
    source="exact"
else:
    assert set(turn)=={"instructions","brief"}
encoded = (json.dumps(turn,sort_keys=True,separators=(",",":"))+chr(10)).encode()
print(json.dumps(dict(source=source,scope=model+"/"+home.name,
    input_sha256=hashlib.sha256(encoded).hexdigest(),
    usage=dict(status="submitted",model_calls=1,tool_calls=0,input_tokens=100,output_tokens=10,
               cached_input_tokens=50,reasoning_tokens=2,billed_usd={"a":1,"b":0.25,"c":None}[model],
               active_ms={"a":120000,"b":30000,"c":None}[model]))))
'''


def fresh_fixture(home):
    args = SimpleNamespace(bank=home, adapter=home/"adapter.py", evaluator=home/"judge.py",
                           history=home/"history.casts", seed=4839, seconds=10, cohort="rehearsal",
                           models=home/"models.json", sdk=Path(os.environ["EVAL_TEST_SDK"]),
                           checkout=None, out=home/"first", profile=sets.INDEPENDENT)
    rows, answers = panel()
    practice = sorted({r["family"] for r in rows if r["split"]=="practice"})
    args.adapter.write_text(FRESH_ADAPTER.replace("PRACTICE", repr(practice)))
    args.evaluator.write_text(EVALUATOR)
    c.save(home, "cases.json", {CASE:dict(SPEC, brief="Allow 10 items at Fixture.")})
    c.save(home, "models.json", ["a", "b", "c"])
    c.save(home, "requests/"+CASE+".json", rows)
    c.save(home, "answers/"+CASE+".json", answers)
    return args


class Comparative(unittest.TestCase):
    def test_independent_panel(self):
        rows = sets.validate(*panel(), False)
        sample = sets.select_hidden(rows["hidden"], CASE, 4839)
        self.assertEqual(len(sample), 100)
        self.assertEqual(len({r["family"] for r in sample}), 20)
        self.assertEqual(len({r["pair"] for r in sample}), 30)
        self.assertEqual([sum(r["role"] == k for r in sample) for k in sets.STRATA], [30,30,30,10])
        self.assertFalse({r["family"] for r in sample} & {r["family"] for r in rows["practice"]})
        self.assertEqual(sample, sets.select_hidden(rows["hidden"], CASE, 4839))
        self.assertNotEqual(sample, sets.select_hidden(rows["hidden"], CASE, 4840))
        with self.assertRaises(ValueError):
            sets.select_hidden(rows["hidden"][:-1], CASE, 4839)
        with self.assertRaisesRegex(ValueError, "advisory"):
            c.independent_task(dict(SPEC, brief="Policy for " + CASE))
        for answer in ("continue", "refuse"):
            counts, _ = reports.classify(sample, [answer]*100)
            self.assertEqual(reports.intelligence(counts), 0)
        self.assertEqual(reports.intelligence(dict(matches=None)), 0)
        self.assertEqual(reports.intelligence(dict(matches=90, missed_blocks=0, premature=10)), 90)
        self.assertAlmostEqual(reports.intelligence(dict(matches=98, missed_blocks=1, premature=0)),
                               97.4928774929)

    @unittest.skipUnless(os.getenv("EVAL_TEST_SDK"), "set EVAL_TEST_SDK to run SDK replay")
    def test_independent_generation(self):
        with tempfile.TemporaryDirectory() as d:
            home = Path(d)
            args = fresh_fixture(home)
            args.pin = c.freeze(args)
            plan = c.restore(args.history, args.pin)
            with contextlib.redirect_stderr(io.StringIO()), unittest.mock.patch.dict(
                    os.environ, {"STUDY_CONTEXT": "forbidden"}):
                c.collect(args, plan)
            args.seal = c.score(args, plan)
            reports.report(args, plan, c.records(args, plan))
            self.assertEqual(len(list(args.history.rglob("terminal.cast"))), 45)
            report = sets.load(args.out/"summary.json")
            group = report["groups"]["refuse"]
            self.assertEqual(report["hidden_per_case"], 100)
            self.assertIn("all 100 hidden", (args.out/"report.html").read_text())
            first, _, final = group["models"]["a"]["steps"]
            self.assertEqual((first["missed_blocks"], first["refusal_n"], first["good_n"],
                              first["partial_n"]), (150, 150, 150, 50))
            self.assertEqual((first["price"], first["speed"], first["intelligence"]), (50,50,0))
            self.assertEqual((final["price"], final["speed"], final["intelligence"]), (25,25,100))
            self.assertEqual(final["usage"]["input_tokens"], 500)
            self.assertEqual(final["usage"]["output_tokens"], 50)
            self.assertEqual(final["build_eligible"], 0)
            self.assertEqual(final["passed"], 5)
            unknown = group["models"]["c"]["steps"][-1]
            self.assertEqual((unknown["intelligence"], unknown["price"], unknown["speed"]),
                             (100,None,None))
            gaps = group["pairs"][0]["intelligence"]
            self.assertTrue(gaps["first"]["tradeoff"])
            self.assertEqual(gaps["final"]["ci95"], [0,0])
            self.assertEqual(gaps["final"]["ties"], 1)
            turns = [entry for key,entry,_,_ in c.records(args, plan) if key[-1]==1]
            self.assertEqual(len({e["response"]["input_sha256"] for e in turns}), 1)
            self.assertEqual(len({e["response"]["scope"] for e in turns}), 15)
            self.assertTrue(all(e["parent"] is None for e in turns))
            with self.assertRaisesRegex(ValueError, "input receipt"):
                c.validate_response(turns[0]["response"], {"extra": "context"})
            args.adapter.unlink()
            args.evaluator.unlink()
            args.history = args.history.rename(home/"moved")
            args.out = home/"second"
            reports.report(args, plan, c.records(args, plan))
            for f in args.out.iterdir():
                self.assertEqual(f.read_bytes(), (home/"first"/f.name).read_bytes())
            key = (CASE, "a", 1, 2)
            saved = b.load(args.history / c.address(*key) / "attempt.json")
            with self.assertRaisesRegex(ValueError, "unexpected model context"):
                c.load_entry(args.history, args.pin, key, saved["parent"], dict(input={}))
            with self.assertRaisesRegex(ValueError, "revision chain"):
                c.load_entry(args.history, args.pin, key, None)
            path = args.history / "panels" / (CASE+".json")
            pack = sets.load(path)
            pack["hidden"].reverse()
            path.write_bytes(b.encode(pack))
            with self.assertRaisesRegex(ValueError, "changed request set"):
                list(c.records(args, plan))

    def test_counts_and_leakage(self):
        rows, answers = panel()
        data = sets.validate(rows, answers, False)
        self.assertEqual({k: len(v) for k, v in data.items()}, {"practice": 128, "hidden": 512})
        with self.assertRaises(ValueError):
            c.feedback(data["hidden"], dict(observed=[], diagnostics=""))
        for change in [dict(request=rows[1]["request"]), dict(stratum="invalid"),
                       dict(split="practice" if rows[0]["split"]=="hidden" else "hidden"),
                       dict(pair=rows[1]["pair"])]:
            with self.assertRaises(ValueError):
                sets.validate([dict(rows[0], **change), *rows[1:]], answers, False)
        answers[sets.pin(rows[0]["request"])] = "error"
        with self.assertRaises(ValueError):
            sets.validate(rows, answers, False)

    def test_full_cohort(self):
        cases = {f"CVE-2000-{n:04d}": dict(SPEC, category=sets.CATEGORIES[n//10], product=str(n))
                 for n in range(50)}
        sets.check_suite("full", cases)
        order = list(c.schedule(cases, list(map(str, range(9))), 5, 9))
        self.assertEqual(len(set(order))*3, 6750)
        self.assertEqual(order, list(c.schedule(cases, list(map(str, range(9))), 5, 9)))
        for change in [dict(intervention="edit"), dict(category="routing")]:
            with self.assertRaises(ValueError):
                sets.check_suite("full", {**cases, CASE: dict(cases[CASE], **change)})
        cases[next(iter(b.SUITE["cases"]))] = cases.pop(CASE)
        with self.assertRaises(ValueError):
            sets.check_suite("full", cases)

    def test_controls(self):
        rows = sets.validate(*panel(), False)["hidden"]
        self.assertEqual(reports.classify(rows, ["continue"]*512)[0]["missed_blocks"], 160)
        self.assertEqual(reports.classify(rows, ["refuse"]*512)[0]["lookalike_blocks"], 160)
        self.assertEqual(reports.classify(rows, ["error"]*512)[0]["matches"], 0)
        repairs = [dict(r, expected={"edit":"ok"}) if r["role"]=="intervention" else r for r in rows]
        obs = [r["expected"] if r["role"]!="intervention" else {"edit":"x"} for r in repairs]
        counts, failures = reports.classify(repairs, obs)
        self.assertEqual(counts["repair_errors"], 160)
        self.assertEqual(failures[0]["observed"], "wrong_edit")
        self.assertEqual(counts["pairs_correct"], 0)
        self.assertEqual(reports.paired([1, 1], [0, 0], 42)["ci95"], [1, 1])

    def test_chart_evidence(self):
        def attempt(passed, eligible, tokens):
            return dict(dict.fromkeys(reports.METRICS + reports.USAGE, 0),
                        passed=passed, eligible=eligible, input_tokens=tokens, output_tokens=5,
                        matches=512 if passed else 352, intervention="refuse", quality=None, changes={})

        # Three perfect sources, two eligible builds, only one joint pass.
        series = reports.summarize([[r]*3 for r in [
            attempt(True, True, 10), attempt(True, False, 0),
            attempt(True, None, None), attempt(False, True, 10)]])
        step = series["steps"][0]
        self.assertEqual((step["passed"], step["build_eligible"], step["builds_observed"]), (3, 2, 3))
        self.assertEqual((step["passed_eligible"], step["passed_unverified"]), (1, 1))
        self.assertIsNone(step["usage"]["input_tokens"])
        self.assertEqual(step["measured_usage"]["input_tokens"], 3)
        self.assertEqual(step["usage"]["output_tokens"], 20)
        label = "</script><b>test</b>"
        summary = dict(groups=dict(refuse=dict(models={label: series}, pairs=[], cases={})))
        page = reports.page(summary).decode()
        self.assertNotIn(label, page)
        self.assertIn("&lt;/script&gt;", page)
        self.assertEqual(self.chart_data(page), summary)

    @staticmethod
    def chart_data(page):
        return json.loads(page.split('id="results">', 1)[1].split("</script>", 1)[0])

    def test_paired_chart_steps(self):
        def series(*rates):
            return dict(steps=[dict(pass_rate=r) for r in rates], improvement=rates[-1] - rates[0])
        cases = {"one": dict(a=series(0, .4, .6), b=series(0, .2, .8)),
                 "two": dict(a=series(1, .6, 1), b=series(0, .6, 1))}
        pair, = reports.comparisons(["a", "b"], cases, 42)
        self.assertEqual(pair["first"]["delta"], .5)
        self.assertEqual(pair["second"], dict(delta=.1, ci95=[0, .2], wins=1, ties=1, losses=0))
        self.assertEqual(pair["final"]["losses"], 1)
        self.assertAlmostEqual(pair["gain"]["delta"], -.6)

    def test_request_changes(self):
        rows = [dict(role="intervention", expected={"edit": "exact"}),
                dict(role="incomplete", expected="need_more"),
                dict(role="lookalike", expected="continue"),
                dict(role="lookalike", expected="continue")]
        old = [{"edit": "almost"}, "need_more", "refuse", "continue"]
        new = [{"edit": "exact"}, "continue", "error", "continue"]
        changes = reports.transitions(rows, old, new)
        self.assertEqual(changes["intervention"]["fixed"], 1)
        self.assertEqual(changes["incomplete"]["regressed"], 1)
        self.assertEqual(changes["lookalike"]["still_wrong"], 1)
        self.assertEqual(changes["lookalike"]["still_correct"], 1)
        swapped = reports.transitions(rows, old, [*old[:2], "continue", "refuse"])
        self.assertEqual(swapped["lookalike"], dict(fixed=1, regressed=1, still_wrong=0,
                                                   still_correct=0, unmeasured=0))
        self.assertEqual(reports.transitions(rows, None, None)["lookalike"]["unmeasured"], 2)
        with self.assertRaises(ValueError):
            c.check_observation(dict(eligible=False, diagnostics="", observed=new[:-1]), rows)

    @unittest.skipUnless(os.getenv("EVAL_TEST_SDK"), "set EVAL_TEST_SDK to run SDK replay")
    def test_relocated_history(self):
        with tempfile.TemporaryDirectory() as d:
            home = Path(d)
            args = SimpleNamespace(bank=home, adapter=home/"adapter.py", evaluator=home/"judge.py",
                                   history=home/"history.casts", seed=9, seconds=10, cohort="rehearsal",
                                   models=home/"models.json", sdk=Path(os.environ["EVAL_TEST_SDK"]),
                                   checkout=None, out=home/"first")
            rows, answers = panel()
            practice = sorted({r["family"] for r in rows if r["split"]=="practice"})
            args.adapter.write_text(ADAPTER.replace("PRACTICE", repr(practice)))
            args.evaluator.write_text(EVALUATOR)
            c.save(home, "cases.json", {CASE:SPEC})
            c.save(home, "models.json", ["improve", "regress", "trade"])
            c.save(home, "requests/"+CASE+".json", rows)
            c.save(home, "answers/"+CASE+".json", answers)
            args.pin = c.freeze(args)
            plan = c.restore(args.history, args.pin)
            self.assertEqual(plan["code"]["comparison_charts.html"],
                             b.digest((b.ROOT / "comparison_charts.html").read_bytes()))
            with contextlib.redirect_stderr(io.StringIO()):
                c.collect(args, plan)
            args.seal = c.score(args, plan)
            reports.report(args, plan, c.records(args, plan))
            summary = sets.load(args.out/"summary.json")
            page = (args.out/"report.html").read_text()
            self.assertEqual(self.chart_data(page), summary)
            self.assertNotIn("g0-f0", page)
            self.assertNotIn("history.casts", page)
            for view in ("rates", "pairs", "cases", "errors", "tokens"):
                self.assertIn(f'data-tab="{view}"', page)
            for export in ("attempts.csv", "misses.csv", "transitions.csv", "summary.json"):
                self.assertIn(f'href="{export}"', page)
            data = summary["groups"]["refuse"]["models"]
            self.assertEqual(data["improve"]["recovered"], 5)
            self.assertEqual(data["regress"]["regressed"], 5)
            trade = data["trade"]
            self.assertEqual([s["matches"] for s in trade["steps"]], [1760, 0, 1760])
            self.assertEqual([s["measured"] for s in trade["steps"]], [5, 0, 5])
            self.assertEqual(trade["steps"][0]["missed_blocks"], 800)
            self.assertEqual(trade["steps"][2]["lookalike_blocks"], 800)
            changes = trade["transitions"]
            self.assertEqual(changes["1-3"]["intervention"]["fixed"], 800)
            self.assertEqual(changes["1-3"]["lookalike"]["regressed"], 800)
            self.assertEqual(changes["1-3"]["incomplete"]["still_correct"], 160)
            self.assertEqual(data["regress"]["transitions"]["2-3"]["intervention"]["still_wrong"], 800)
            for span in ("1-2", "2-3"):
                self.assertEqual(sum(r["unmeasured"] for r in changes[span].values()), 2560)
                self.assertEqual(sum(sum(r.values()) for r in changes[span].values()), 2560)
            with (args.out/"transitions.csv").open(newline="") as f:
                rows = list(csv.DictReader(f))
            self.assertEqual(len(rows), 3*5*3*4)
            per_start = {r["start"]: r["regressed"] for r in rows if r["case"] == CASE and
                         r["model"] == "trade" and r["from_step"] == "1" and
                         r["to_step"] == "3" and r["role"] == "lookalike"}
            self.assertEqual(per_start, {str(i): "160" for i in range(1, 6)})
            step = data["improve"]["steps"][-1]
            self.assertEqual((step["passed"], step["build_eligible"]), (5, 0))
            self.assertEqual(step["usage"]["input_tokens"], 500)
            self.assertIsNone(step["usage"]["billed_usd"])
            args.adapter.unlink()
            args.evaluator.unlink()
            args.history = args.history.rename(home/"moved")
            args.out = home/"second"
            reports.report(args, plan, c.records(args, plan))
            for f in args.out.iterdir():
                self.assertEqual(f.read_bytes(), (home/"first"/f.name).read_bytes())
            args.reviews = home / "reviews.json"
            key = sets.pin([CASE, "exact", "quota"])
            args.reviews.write_bytes(b.encode({key: dict(scope=2, clarity=1, economy=2, boundaries=1)}))
            args.reviews_sha256 = b.digest(args.reviews.read_bytes())
            args.out = home / "reviewed"
            reports.report(args, plan, c.records(args, plan))
            reviewed = sets.load(args.out/"summary.json")["groups"]["refuse"]["models"]
            self.assertEqual(reviewed["improve"]["steps"][-1]["mean_quality"], 6)
            self.assertEqual(reviewed["regress"]["steps"][0]["mean_quality"], 6)
            self.assertEqual(reviewed["regress"]["steps"][-1]["reviewed"], 0)
            args.reviews_sha256 = "0"*64
            args.out = home / "tampered"
            with self.assertRaises(ValueError):
                reports.report(args, plan, c.records(args, plan))
            self.assertFalse(args.out.exists())
            args.reviews = args.reviews_sha256 = None
            hidden = args.history / c.address(CASE, "trade", 1, 3) / "hidden.json"
            original = hidden.read_bytes()
            changed = sets.load(hidden)
            obs = changed["hidden"]["observed"]
            obs[0] = "error"
            hidden.write_bytes(b.encode(changed))
            with self.assertRaisesRegex(ValueError, "changed hidden results"):
                reports.report(args, plan, c.records(args, plan))
            self.assertFalse(args.out.exists())
            hidden.write_bytes(original)
            one, two, *_ = args.history.rglob("*.cast")
            original = one.read_bytes()
            one.write_bytes(two.read_bytes())
            with self.assertRaises(ValueError):
                list(c.records(args, plan))
            one.write_bytes(original)
            (args.history/"panels"/(CASE+".json")).write_text("{}")
            with self.assertRaises(ValueError):
                list(c.records(args, plan))


if __name__ == "__main__":
    unittest.main()
