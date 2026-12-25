"""Offline checks for the fictional signed-in rehearsal. Never start a provider."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import calibration_cases as cases
import service_outcomes as outcomes


class Applications(unittest.TestCase):
    def test_separate_families_and_exact_quotas(self):
        for name in cases.BRIEFS:
            rows = cases.bank(name, 49)
            self.assertEqual(rows, cases.bank(name, 49))
            self.assertEqual(640, len({cases.wire(x["request"]) for x in rows}))
            self.assertEqual(128, sum(x["practice"] for x in rows))
            self.assertFalse({x["family"] for x in rows if x["practice"]} &
                             {x["family"] for x in rows if not x["practice"]})
            prepared = outcomes.prepare(name, cases.panel(name, rows))
            self.assertEqual(100, len(prepared))
            self.assertEqual(35, sum(bool(v[3]) for v in prepared.values()))

    def test_wrap_and_section_boundaries(self):
        fields = {"X-Copies": "3", "X-Faces": "2", "X-Wrap": "2", "X-Pack": "apart"}
        self.assertEqual(17, cases.demand("bindery", fields, "3,5"))
        fields["X-Pack"] = "joined"
        self.assertEqual(14, cases.demand("bindery", fields, "3,5"))

    def test_shared_release_time(self):
        body = "20:40:3,1:15:4,12:20:2"
        self.assertEqual(6, cases.demand("studio", {"X-Reset": "5"}, body))
        self.assertEqual(9, cases.demand("studio", {"X-Reset": "6"}, body))

    def test_quote_order_and_refusal(self):
        raw = ("POST /quote?view=full HTTP/1.1\r\nContent-Length:11\r\n"
               "x-limit:2\r\n\r\n1:4:3,2:3:1")
        quote = cases.serve("studio", raw, "continue", False)
        self.assertEqual(quote["result"]["body"], dict(required=4, committed=False))
        self.assertEqual(quote["result"]["state"], {"jobs": []})
        order = cases.serve("studio", raw.replace("/quote", "/book"), "continue", False)
        self.assertEqual(order["effects"], ["over-capacity"])
        self.assertEqual(len(order["result"]["state"]["jobs"]), 1)
        refusal = cases.serve("studio", raw, "refuse", True)["result"]
        self.assertEqual((refusal["status"], refusal["deliveries"], refusal["early_deliveries"]),
                         (409, 0, 0))


if __name__ == "__main__":
    unittest.main()
