"""Regression checks for the OpenCode exercise and the dated offline comparison."""
from contextlib import redirect_stdout
import io
import runpy
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
import opencode_audit
from examples.opencode_example import example


class OpenCodeAudit(unittest.TestCase):
    def setUp(self):
        self.data = example()
        self.events = self.data["events"]

    def test_dated_comparison_and_unknown_charges(self):
        script = ROOT / "research" / "2026-12-31" / "verify.py"
        package = runpy.run_path(str(script))
        output = io.StringIO()
        with redirect_stdout(output):
            package["verify"]()
        self.assertIn("796 turns, 340 model–case pairs", output.getvalue())
        self.assertIn("40 unknown charges", output.getvalue())
        self.assertIn("43 unknown charges", output.getvalue())
        missing = next(r for r in package["table"]("turns") if not r["estimated_usd"])
        with self.assertRaisesRegex(ValueError, "unconfirmed usage or cost"):
            package["check_charge"](dict(missing, estimated_usd="0"), {})

    def test_dated_revision_cannot_precede_its_first_attempt(self):
        package = runpy.run_path(str(ROOT / "research" / "2026-12-31" / "verify.py"))
        turns = package["table"]("turns")
        cases = package["index"](package["table"]("cases"), "case")
        by_id = {row["dispatch"]: row for row in turns}
        by_id["163"]["dispatch"], by_id["321"]["dispatch"] = "321", "163"
        with self.assertRaisesRegex(ValueError, "out-of-order dispatch for FW01 C08 attempt 2"):
            package["scores"](turns, cases)

    def test_earliest_compatible_completion_in_each_round(self):
        self.events.reverse()
        report = opencode_audit.audit(self.data)
        self.assertEqual(report["kind"], "invented")
        self.assertEqual(len(report["histories"]), 340)
        self.assertEqual(len(report["points"]), 30)
        self.assertEqual(len(report["comparisons"]), 27)
        self.assertEqual(report["retained_firsts"], list(range(1, 21)))
        self.assertEqual(report["interrupted"]["ids"], [21, 22])
        self.assertEqual(report["excluded"]["ids"], [343, 344])
        self.assertEqual(report["histories"][0], dict(
            slot=1, case=1, ids=[1, 345, 346], credits=[0, 52, 65]))
        self.assertEqual(report["histories"][1]["credits"], [65])
        self.assertEqual(report["histories"][34]["credits"], [0, 65])
        first, second, third = [p for p in report["points"] if p["slot"] == 1]
        self.assertEqual(first["credited_controls"], 15 * 65 + 14 * 64)
        self.assertEqual(second["credited_controls"], 19 * 65 + 52 + 14 * 60)
        self.assertEqual(third["score"], 100)
        self.assertEqual(first["outcomes"], dict(observed=30, service_error=1, invalid_format=1,
                                                 compile_error=1, observer_error=1))

    def test_carries_never_add_usage_or_charges(self):
        report = opencode_audit.audit(self.data)
        points = [p for p in report["points"] if p["slot"] == 3]
        self.assertEqual([p["carried"] for p in points], [0, 20, 20])
        totals = {k: v["total"] for k, v in points[-1]["usage"].items()}
        self.assertEqual(totals, dict(input_tokens=6200, cached_input_tokens=1240, output_tokens=2480,
                                      reasoning_tokens=620, wall_ms=1_155_000,
                                      estimated_nano_usd=15_500_062))
        self.assertEqual(report["comparisons"][-8], dict(slot=3, reference=1, round=3,
                         delta=-100 * 28 / 2210, control_delta=-28, wins=0, ties=20, losses=14))

    def test_display_rounds_once_from_whole_controls(self):
        report = opencode_audit.audit(self.data)
        report["points"][0]["credited_controls"] = 2033
        report["comparisons"][0]["control_delta"] = -2033
        output = io.StringIO()
        with redirect_stdout(output):
            opencode_audit.display(report)
        self.assertIn(" 91.9910 ", output.getvalue())
        self.assertIn(" -91.9910 ", output.getvalue())

    def test_retention_follows_supplied_manifest(self):
        report = opencode_audit.audit(example(completed=30, interrupted=4))
        self.assertEqual(len(report["retained_firsts"]), 30)
        self.assertEqual(report["interrupted"]["ids"], [31, 32, 33, 34])
        self.data["retention"]["completed"][0] = [343, 1, 1]
        with self.assertRaisesRegex(ValueError, "retention manifest"):
            opencode_audit.audit(self.data)

    def test_some_slots_started_only_after_the_timer_change(self):
        report = opencode_audit.audit(example(completed=3, interrupted=2))
        self.assertEqual(report["retained_firsts"], [1, 2, 3])
        self.assertEqual(report["interrupted"]["ids"], [4, 5])
        self.assertEqual(len(report["histories"]), 340)
        self.assertEqual(report["histories"][34 * 9]["ids"], [12])

    def test_partial_usage_and_unavailable_estimates_stay_unknown(self):
        report = opencode_audit.audit(self.data)
        first = report["points"][0]["usage"]
        self.assertEqual(first["input_tokens"], dict(known=3300, missing=1, total=None))
        self.assertEqual(first["wall_ms"]["total"], 595_000)
        self.assertEqual(report["interrupted"]["usage"]["output_tokens"]["missing"], 2)
        tenth = report["points"][9]["usage"]
        self.assertEqual(tenth["input_tokens"]["total"], 3400)
        self.assertIsNone(tenth["estimated_nano_usd"]["total"])

    def test_reject_extra_charge_after_a_perfect_first(self):
        perfect = self.events[10]
        self.events.append(dict(perfect, id=9999, previous=perfect["id"], attempt=2,
                                client_s=1800, runner_s=1800))
        with self.assertRaisesRegex(ValueError, "after perfect"):
            opencode_audit.audit(self.data)

    def test_reject_incomplete_history(self):
        self.events.pop()
        with self.assertRaisesRegex(ValueError, "incomplete history"):
            opencode_audit.audit(self.data)

    def test_reject_invalid_retention_and_counts(self):
        for change, reason in [
            (lambda rows: rows.pop(19), "completed events disagree"),
            (lambda rows: rows.pop(20), "interrupted events disagree"),
            (lambda rows: rows[20].update(slot=1, case=1), "distinct original"),
            (lambda rows: rows[22].update(client_s=300), "timers"),
            (lambda rows: rows[22].update(id=1), "duplicate event"),
            (lambda rows: rows[0].update(preserved=66), "control count"),
            (lambda rows: rows[0].update(reasoning_tokens=41), "token subset"),
            (lambda rows: rows[0].update(output_tokens=65_537), "output limit"),
            (lambda rows: rows[0].update(note="extra"), "event fields"),
        ]:
            with self.subTest(reason=reason):
                data = example()
                change(data["events"])
                with self.assertRaisesRegex(ValueError, reason):
                    opencode_audit.audit(data)


if __name__ == "__main__":
    unittest.main()
