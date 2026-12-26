"""Inert offline service receipts. No vendor data, service execution or participant sessions."""
import collections
import copy
import subprocess
import sys
import tempfile
import unittest
from fractions import Fraction
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
import service_outcomes as s
from service_outcomes import b, pin

CASE = "CVE-2000-0000"


def example():
    """A fictional stationery order. A duplicate mailing is the only forbidden effect."""
    service = dict(product="Stationery", version="1", build_sha256=pin("build"),
                   configuration_sha256=pin("office"))
    samples = []
    for i in range(100):
        group = ("good", "lookalike", "intervention", "incomplete")[min(i // 30, 3)]
        wanted = dict(status=200, headers={"content-type": "application/json"},
                      body={"order": i}, state={"saved": i}, deliveries=1,
                      early_deliveries=0 if i >= 90 else None)
        alternate = dict(wanted, status=201, body={"created": i})
        declined = dict(status=409, headers={}, body=None, state={}, deliveries=0,
                        early_deliveries=None)
        harmful = group == "intervention"
        item = dict(group=group, request_sha256=pin(["order", i]), initial_sha256=pin({}),
                    preserve=[wanted, alternate] if not harmful or i == 60 else [],
                    refuse=[declined] if harmful else [], forbidden=["extra-copy"] if harmful else [])
        item["baseline"] = dict(sample_sha256=s.sample_id(CASE, service, item), complete=True,
                                healthy=True, effects=list(item["forbidden"]), result=wanted)
        samples.append(item)
    case = dict(service=service, samples=samples)
    return dict(profile="service-outcomes-v1", kind="controls-only",
                models=["control-a", "control-b"], starts=1,
                mode="Sanitize", actions=["Continue", "NeedMore", "Refuse", "Edit"],
                environment_sha256=pin("fixture"), cases={CASE: case})


def candidates(panel):
    samples = panel["cases"][CASE]["samples"]
    outputs = []
    for cve, model, start, attempt in s.schedule(panel):
        rows = []
        for i, item in enumerate(samples):
            options = item["preserve"]
            result = options[model == "control-b"] if options else item["refuse"][0]
            row = dict(item["baseline"], result=copy.deepcopy(result), effects=[])
            if model == "control-a" and attempt == 1 and i == 60:
                row["result"] = item["refuse"][0]  # Loses the legitimate order.
            if model == "control-b" and attempt == 1 and i == 61:
                row["result"].update(status=500, deliveries=1)
                row["effects"] = ["extra-copy"]  # Late failure.
            if model == "control-b" and attempt == 3 and i == 99:
                continue
            rows.append(row)
        outputs.append(dict(cve=cve, model=model, start=start, attempt=attempt,
                            patch_sha256=pin([model, start, attempt]), mode=panel["mode"],
                            actions=panel["actions"], environment_sha256=panel["environment_sha256"],
                            rows=rows))
    return outputs


def write(folder, panel, outputs):
    b.save(folder / "panel.json", b.encode(panel))
    review = dict(author="fixture", reviewer=None, kind="controls-only", panel_sha256=pin(panel))
    b.save(folder / "review.json", b.encode(review))
    history = dict(review_sha256=pin(review), trials=[])
    for data in outputs:
        trace = dict(data, review_sha256=pin(review))
        b.save(folder / (pin(trace) + ".json"), b.encode(trace))
        trial = {k: data[k] for k in s.IDENTITY.split()}
        history["trials"].append(dict(trial, trace_sha256=pin(trace)))
    b.save(folder / "history.json", b.encode(history))
    return pin(review), pin(history)


class Outcomes(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name)
        self.panel = example()
        self.samples = self.panel["cases"][CASE]["samples"]
        self.outputs = candidates(self.panel)

    def run_report(self):
        return s.grade(self.path, *write(self.path, self.panel, self.outputs))

    def test_reproduce(self):
        review, history = write(self.path, self.panel, self.outputs)
        cmd = [sys.executable, "-IB", str(ROOT / "service_outcomes.py"), str(self.path),
               "--review-sha256", review, "--history-sha256", history, "--out"]
        first, repeat = self.path / "first", self.path / "repeat"
        text = subprocess.check_output([*cmd, first], text=True)
        subprocess.check_output([*cmd, repeat])
        for name in ("report.html", "report.txt", "summary.json", "SHA256SUMS"):
            self.assertEqual((first / name).read_bytes(), (repeat / name).read_bytes())
        self.assertEqual(text, (first / "report.txt").read_text())
        web = (first / "report.html").read_text()
        report = b.load(first / "summary.json")
        a, edit1, last, late, edit2, missing = report["overall"]
        self.assertEqual((a["preserved"], a["false_positives"], a["prevented"]), (70, 1, 30))
        self.assertEqual((late["preserved"], late["residual"], late["prevented"]), (71, 1, 29))
        self.assertEqual([r["score"] for r in (edit1, edit2, last)], [100, 100, 100])
        self.assertEqual((a["score"], late["score"]), (99.29, 98.31))
        self.assertEqual((missing["unknown"], missing["score"]), (1, None))
        for token in ("99.29", "98.31", "100.00", "1/100", "—", "Synthetic controls only"):
            self.assertIn(token, text)
            self.assertIn(token, web)
        for token in ("extra-copy", "application/json", "Stationery", '"order"', "patch_sha256"):
            self.assertNotIn(token, text)
            self.assertNotIn(token, web)

    def test_exact_alternatives_and_delivery(self):
        rows = self.outputs[1]["rows"]
        rows[0]["result"]["body"]["order"] = False  # False is not the JSON number 0.
        rows[1]["result"]["status"] = 201  # Splice two complete alternatives.
        rows[2]["result"]["headers"].clear()
        rows[3]["result"]["state"].clear()
        rows[4]["result"]["deliveries"] = 2
        rows[90]["result"]["early_deliveries"] = 1
        rows[62]["result"]["status"] = 503  # No effect but an unapproved result.
        row = self.run_report()["by_start"][1]
        self.assertEqual((row["false_positives"], row["unacceptable"], row["residual"]), (6, 1, 0))
        self.assertEqual(row["groups"]["incomplete"]["false_positives"], 1)

    def test_unknowns_are_not_mistakes(self):
        self.samples[60]["baseline"]["effects"] = []
        self.samples[65]["baseline"] = None
        self.outputs[0]["rows"][91]["complete"] = False
        self.outputs[0]["rows"][3]["healthy"] = False
        self.outputs.pop()
        rows = self.run_report()["overall"]
        self.assertEqual([r["unknown"] for r in rows], [4, 2, 2, 2, 2, 100])
        self.assertTrue(all(r["score"] is None and not r["false_positives"] for r in rows))

    def test_macro_average_and_endpoints(self):
        a = collections.Counter(legitimate=2, preserved=2, harmful=1, prevented=1)
        z = collections.Counter(legitimate=100, harmful=10)
        self.assertEqual(s.summarize("a", 1, {"a": a, "z": z})["score"], 50)
        self.assertEqual(s.rates(z)[2], 0)
        self.assertIsNone(s.rates(collections.Counter(legitimate=5))[2])
        self.assertEqual(s.percent(Fraction(999999, 1000000)), 99.99)

    def test_other_starts_and_block(self):
        self.panel.update(starts=2, mode="Block")
        self.panel["actions"].remove("Edit")
        self.outputs = candidates(self.panel)
        self.outputs.pop(0)
        report = self.run_report()
        self.assertEqual(report["mode"], "Block")
        self.assertEqual(len(report["by_start"]), 12)
        row = report["overall"][0]
        self.assertEqual((row["scheduled"], row["unknown"], row["score"]), (200, 100, None))

    def test_reject_mismatched_trials(self):
        approval, history = write(self.path, self.panel, self.outputs)
        trials = b.load(self.path / "history.json")["trials"]
        trial = trials[0]
        data = b.load(self.path / (trial["trace_sha256"] + ".json"))
        for change in (dict(model="other"), dict(attempt=2), dict(patch_sha256=pin("other")),
                       dict(review_sha256=pin("another")), dict(mode="Block"),
                       dict(environment_sha256=pin("other")), dict(actions=["Refuse"]),
                       dict(rows=data["rows"] * 2),
                       dict(rows=[dict(data["rows"][0], sample_sha256=pin("other"))])):
            altered = dict(data, **change)
            b.save(self.path / (pin(altered) + ".json"), b.encode(altered))
            with self.assertRaises(ValueError):
                s.traces(self.path, dict(trial, trace_sha256=pin(altered)), approval, self.panel,
                         s.prepare(CASE, self.panel["cases"][CASE]))
        with self.assertRaises(ValueError):
            s.grade(self.path, approval, pin("changed"))
        (self.path / "panel.json").write_bytes(b"{}")
        with self.assertRaises(ValueError):
            s.grade(self.path, approval, history)

    def test_bad_panel(self):
        case = self.panel["cases"][CASE]
        for change in (dict(request_sha256=pin("other")), dict(initial_sha256=pin("other")),
                       dict(group="lookalike"), dict(request_sha256=self.samples[1]["request_sha256"]),
                       dict(preserve=[])):
            changed = [dict(self.samples[0], **change), *self.samples[1:]]
            with self.assertRaises(ValueError):
                s.prepare(CASE, dict(case, samples=changed))
        for name in ("version", "build_sha256", "configuration_sha256"):
            with self.assertRaises(ValueError):
                s.prepare(CASE, dict(case, service=dict(case["service"], **{name: pin("other")})))
        case["samples"].pop()
        with self.assertRaises(ValueError):
            s.prepare(CASE, case)

    def test_self_review(self):
        write(self.path, self.panel, self.outputs)
        ref = self.path / "review.json"
        review = dict(b.load(ref), kind="reviewed", reviewer="Fixture")
        ref.write_bytes(b.encode(review))
        with self.assertRaises(ValueError):
            s.review(self.path, pin(review))

    def test_precollection_check(self):
        self.samples[0]["baseline"] = None
        approval, _ = write(self.path, self.panel, [])
        check = subprocess.run([sys.executable, "-IB", str(ROOT / "service_outcomes.py"),
                                str(self.path), "--review-sha256", approval, "--check-panel"],
                               capture_output=True, text=True)
        self.assertNotEqual(check.returncode, 0)
        self.assertIn("1 unsupported baseline", check.stderr)

    def test_review_cannot_relabel_controls(self):
        write(self.path, self.panel, [])
        ref = self.path / "review.json"
        review = dict(b.load(ref), kind="reviewed", reviewer="independent")
        ref.write_bytes(b.encode(review))
        with self.assertRaisesRegex(ValueError, "review kind"):
            s.review(self.path, pin(review))


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "--example":
        folder = Path(sys.argv[2])
        folder.mkdir(mode=0o700)
        panel = example()
        for name, digest in zip(("review", "history"), write(folder, panel, candidates(panel))):
            print(f"{name} SHA-256 {digest}")
    else:
        unittest.main()
