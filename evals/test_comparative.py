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
