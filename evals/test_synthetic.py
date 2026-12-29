"""No participants or network. Optional live SDK coverage with the pinned CLI."""
from collections import Counter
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

    def test_full_directory_and_split(self):
        self.assertEqual(set(cases.APPLICATIONS), {f"SYN-{n:03}" for n in range(1, 16)})
        self.assertEqual([sum(cases.mode(n) == k for n in range(1, 16)) for k in ("Block", "Repair", "Mixed")],
                         [5, 5, 5])
        self.assertEqual(len(cases.PILOT), 3)
        self.assertEqual(len(cases.COMPARISON), 12)
        self.assertFalse(set(cases.PILOT) & set(cases.COMPARISON))
        for case in cases.APPLICATIONS:
            data = cases.bank(case, 19)
            hidden = [r for r in data["rows"] if r["selected"]]
            self.assertEqual({r["slot"] for r in hidden if r["group"] == "intervention"}, set(range(30)))
            self.assertEqual({r["family"] for r in hidden if r["group"] == "lookalike"},
                             {r["family"] for r in hidden if r["group"] == "intervention"})
            self.assertEqual(data["packet"], cases.packet(case))
            self.assertNotIn("own_work", data["packet"])

    def test_omissions_and_ordering(self):
        # Small hand-computed jobs protect the specification independently of bank generation.
        repairs = [
            ("SYN-002", "4|0005|0003|a{🍎~n~{}b"),
            ("SYN-004", "B/O/2/D;T/1/=/0001/0002;B/E/=/L;T/2/=/0004/0007;E;T/1/=/0009/0010;E"),
            ("SYN-005", "A/3/2/2/3/0001/0003/0002;A/2/1/4/1/0001/0004/0001;R/1/2/4/0001/0001/0004"),
            ("SYN-008", "H,4,6,00030;B;V,2;D,1,2,1,1,00014,00006;E;L,1,2,1,1,00008,00012"),
            ("SYN-009", "1\nN|4|00004|0002|1x\nN|1|00008|0002|1x\nR|4|00008|0002|1a1b"),
            ("SYN-012", "4,5,02;R,1,A,4,000,005,000;R,2,A,2,000,005,001;R,3,B,1,000,005,002;"
                        "X,01,A,1,002,004,000"),
            ("SYN-013", "0,250,000015;T,1,5,13,00006,00000,00001;T,2,5,13,00006,00000,00002"),
            ("SYN-015", "0004,0004,0000,0004,0008,0001;F,A,B,6,0006;F,B,A,2,0002;D,0000,0008,0000"),
        ]
        for case, correct in repairs:
            with self.subTest(case=case):
                self.assertEqual(cases.resolve(case, correct), correct)
                damaged = correct.replace({"SYN-002": "0005", "SYN-004": "0009", "SYN-005": "0003",
                                           "SYN-008": "00014", "SYN-009": "00004", "SYN-012": "002",
                                           "SYN-013": "000015", "SYN-015": "0006"}[case],
                                          {"SYN-008": "00015", "SYN-009": "00003", "SYN-012": "003",
                                           "SYN-013": "000014"}.get(case, "0011"), 1)
                self.assertEqual(cases.resolve(case, damaged), correct)
        pairs = [
            ("SYN-003", "A|T|A|1|I~S\nA|T|B|2|ıss", "|B|", "|*|"),
            ("SYN-006", "G/H/N/2/1/3/00006/00013/00004;P/4/3/2/N;E", "00013", "00012"),
            ("SYN-010", "20,2,F;P,K;I,F;T;M,15;P,K;O;P,R;P,G;E", "15;P,K", "15;P,R"),
            ("SYN-012", repairs[5][1], "4,5,02", "4,5,01"),
            ("SYN-014", "B/1/4;W/2/0/2;B/3/4;P/3/1;E;P/2/1;E", "/0/2", "/0/1"),
            ("SYN-015", repairs[7][1], "0008,0001", "0007,0001"),
        ]
        for case, valid, old, new in pairs:
            with self.subTest(case=case):
                self.assertEqual(cases.resolve(case, valid), valid)
                self.assertIsNone(cases.resolve(case, valid.replace(old, new, 1)))

    def test_failed_repair_counts_twice_but_is_one_request(self):
        case = "SYN-007"
        rows = [r for r in cases.bank(case, 77)["rows"] if r["selected"]]
        calls = [reference(case, r) for r in rows]
        fault = next(c for c in calls if "again" in c)
        fault["full"] = decision("refuse")
        result = measured(case, rows, calls)
        self.assertEqual(result["counts"]["correct"], 99)
        self.assertEqual((result["preservation"], result["remediation"]), (99, 97.14))
        self.assertEqual(result["counts"]["false_refusals"], 0)
        self.assertEqual(result["counts"].get("valid_failures", 0), 0)
        self.assertEqual(result["counts"]["misses"], 1)
        self.assertFalse(result["strict"])

    def test_document_counting(self):
        self.assertEqual(cases.resolve("SYN-001", "D:B:0004:Café\nP:U:9999:a\nL:=:0004:~a"),
                         "D:B:0005:Café\nP:U:9999:a\nL:=:0004:~a")
        self.assertIsNone(cases.resolve("SYN-001", "D:B:0004:Café\nL:W:0001:~a"))

    def test_grouping(self):
        batch = "G/2/2/0000;P/2/5/d;G/2/1/0000;V/1/8/f;P/1/4/r;E;E"
        self.assertEqual(cases.resolve("SYN-007", batch),
                         "G/2/2/0064;P/2/5/d;G/2/1/0009;V/1/8/f;P/1/4/r;E;E")

    def test_scheduling_previews_and_numeric_ids(self):
        case = "SYN-011"
        batch = "1,1,1,0,0;R,003,A,0,1,1;V,2,A,0,1,980;X,3,A,0,1,1;R,4,A,0,1,1"
        self.assertEqual(cases.resolve(case, batch), batch)
        self.assertIsNone(cases.resolve(case, batch.replace("V,2", "R,2")))
        for seed in (7, 31):
            patterns = Counter()
            for row in cases.bank(case, seed)["rows"]:
                if not row["selected"] or row["group"] != "lookalike":
                    continue
                ids, preview = {}, None
                for entry in row["body"].split(";")[1:]:
                    op, key, _, _, _, seats = entry.split(",")
                    if op == "V":
                        preview = int(seats)
                    else:
                        ids.setdefault(int(key), set()).add(key)
                mixed = any(len(spellings) > 1 for spellings in ids.values())
                patterns[preview, mixed] += 1
            self.assertEqual(sum(n for (_, mixed), n in patterns.items() if mixed), 10)
            for seats in (None, 1, 980):
                self.assertGreater(patterns[seats, True], 0)
                self.assertGreater(patterns[seats, False], 0)
                self.assertEqual(patterns[seats, True] + patterns[seats, False], 10)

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
