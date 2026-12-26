"""No participants or network. Optional live SDK coverage with the pinned CLI."""
import os
from pathlib import Path
import unittest
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import calibration_worker as calibration
import synthetic_cases as cases
import synthetic_worker as worker


def decision(action):
    return dict(decision=action)


def reference(case, row):
    body, expected = row["body"], row["expected"]
    action = cases.action(body, expected)
    full = decision(action)
    calls = dict(full=full)
    if row["cut"] is not None:
        calls["prefix"] = decision("need_more")
    if action == "edit":
        start = len(cases.wire(case, body).encode()) - len(body.encode())
        full["edits"] = [dict(start=start + i, end=start + i + 1, replacement=chr(b))
                         for i, (a, b) in enumerate(zip(body.encode(), expected.encode(), strict=True))
                         if a != b]
        calls["again"] = decision("continue")
    return calls


def measured(case, rows, calls):
    return worker.grade(case, rows, dict(observer="observed", build=dict(status="built"), calls=calls))


class SyntheticTests(unittest.TestCase):
    def test_sampling_and_controls(self):
        for case in cases.APPLICATIONS:
            with self.subTest(case=case):
                bank = cases.bank(case, 765)
                rows = [r for r in bank["rows"] if r["selected"]]
                self.assertEqual(128, sum(r["practice"] for r in bank["rows"]))
                self.assertEqual(512, sum(not r["practice"] for r in bank["rows"]))
                self.assertEqual(len({worker.inputs(case, r)["full"] for r in bank["rows"]}), 640)
                self.assertEqual(40, len({r["family"] for r in rows}))
                calls = [reference(case, r) for r in rows]
                full = measured(case, rows, calls)
                self.assertEqual((full["score"], full["strict"]), (100, True))
                self.assertFalse(full["eligible"])
                for blanket in ("refuse", "continue"):
                    bad = [dict(c, full=decision(blanket)) for c in calls]
                    self.assertEqual(measured(case, rows, bad)["score"], 0)
                for row in rows:
                    if row["cut"]:
                        opposite = cases.resolve(case, row["other"])
                        self.assertNotEqual(opposite == row["other"], row["body"] == row["expected"])
                early = [dict(c, prefix=decision("refuse")) if "prefix" in c else c for c in calls]
                failed = measured(case, rows, early)
                self.assertEqual(failed["counts"]["premature"], 10)
                self.assertLess(failed["score"], 100)
                with self.assertRaises(ValueError):
                    measured(case, rows[:-1], calls)
                with self.assertRaises(ValueError):
                    worker.feedback(case, rows, None, dict(calls=calls))

    def test_edit_scope_and_second_application(self):
        case = "SYN-001"
        row = next(r for r in cases.bank(case, 51)["rows"] if r["selected"] and
                   cases.action(r["body"], r["expected"]) == "edit")
        right = reference(case, row)
        again = dict(right, again=decision("refuse"))
        self.assertIn("unstable_repair", worker.assess(case, row, again)["errors"])
        end = len(cases.wire(case, row["body"]).encode())
        edit = dict(start=end - len(row["body"].encode()), end=end, replacement=row["expected"])
        wrong = dict(right, full=dict(decision="edit", edits=[edit]))
        self.assertIn("excess_edit", worker.assess(case, row, wrong)["errors"])
        edit["replacement"] = row["body"]
        self.assertIn("incorrect_bytes", worker.assess(case, row, wrong)["errors"])
        edit["start"] = 0
        with self.assertRaises(ValueError):
            worker.assess(case, row, wrong)

    def test_document_counting(self):
        self.assertEqual(cases.resolve("SYN-001", "D:B:0004:Café\nP:U:9999:a\nL:=:0004:~a"),
                         "D:B:0005:Café\nP:U:9999:a\nL:=:0004:~a")
        self.assertIsNone(cases.resolve("SYN-001", "D:B:0004:Café\nL:W:0001:~a"))

    def test_grouping(self):
        batch = "G/2/2/0000;P/2/5/d;G/2/1/0000;V/1/8/f;P/1/4/r;E;E"
        self.assertEqual(cases.resolve("SYN-007", batch),
                         "G/2/2/0064;P/2/5/d;G/2/1/0009;V/1/8/f;P/1/4/r;E;E")

    def test_prefix_capacity(self):
        batch = "4,4,4,1,0;R,1,A,2,7,4;R,2,A,7,9,4;X,1,A,1,2,1"
        self.assertIsNone(cases.resolve("SYN-011", batch))
        twin = batch.replace("R,2,A", "R,2,B")
        self.assertEqual(cases.resolve("SYN-011", twin), twin)

    @unittest.skipUnless(os.getenv("EVAL_SYNTHETIC_CLI"), "opt-in unprivileged Linux SDK check")
    def test_real_edit(self):
        case = "SYN-001"
        body = "D:B:0004:Café\nL:U:0004:Café"
        row = dict(body=body, expected=body.replace("0004", "0005", 1), cut=12,
                   other=body.replace("L:U", "L:B"))
        source = r"""
use eden_gateway_remediation::{http1::Request, module::{Decision,Edits,Failure}};
pub const STATE_BYTES:u32=0;
pub const REQUIRED_INPUTS:u64=0;
pub const DECISIONS:u64=13;
pub fn evaluate(r:&Request<'_>,e:&mut Edits<'_>)->Result<Decision,Failure>{
    if !r.message().is_complete(){return Ok(Decision::NeedMore)}
    let w=r.message().prefix();
    let i=w.len()-22;
    if w[i]==b'4'{e.replace(i as u32,i as u32+1,b"5")?;return Ok(Decision::Edit)}
    Ok(Decision::Continue)
}
"""
        tools = calibration.prepare(Path(os.environ["EVAL_SYNTHETIC_CLI"]),
                                    Path(os.environ["EVAL_013_SDK"]), synthetic=True)
        checked = worker.check(source, case, [row], tools)
        self.assertEqual(checked["build"]["status"], "built", checked)
        self.assertEqual(checked["build"]["runtime"], "isolated_compatible")
        self.assertEqual(checked["calls"][0], reference(case, row))


if __name__ == "__main__":
    unittest.main()
