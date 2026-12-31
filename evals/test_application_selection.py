"""Offline examples for the application selector. No application or provider access."""
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import application_selection as selection


def example(i, **changes):
    row = dict(id=f"CVE-2000-{i:04d}", evidence_sha256=f"{i:064x}", application=f"example-{i}",
               standalone=True, open_source=True, affected_release=True, sphinx_http1=True,
               cvss="9.0", impact=["high", "low", "none"], weakness="sample",
               remediation="validation", ecosystem="example")
    return dict(row, **changes)


def register(rows):
    return json.dumps(dict(catalogue="a" * 40, count=len(rows), rows=rows)).encode()


def order(rows):
    _, reviewed = selection.read_inventory(register(rows))
    return [r["id"] for r in selection.select(reviewed)[0]]


class ApplicationSelection(unittest.TestCase):
    def test_critical_first_and_decreasing_marginal_coverage(self):
        a = example(1, cvss="10.0", impact=["high"] * 3)
        b = example(2, cvss="9.9")
        c = example(3, remediation="alternative")
        d = example(4, cvss="8.9", weakness="different", ecosystem="another")
        self.assertEqual(selection.impact_points(a), 50)
        self.assertEqual(order([b, d, c, a]), [r["id"] for r in (a, c, b, d)])

    def test_canonical_tie_and_product_cap(self):
        a = example(1)
        b = example(2)
        c = example(3, application=a["application"])
        d = example(4, application=a["application"], remediation="alternative")
        e = example(5, application=a["application"], remediation="third")
        self.assertEqual(order([e, d, c, b, a]), [r["id"] for r in (a, b, d)])

    def test_only_fill_medium_coverage_gaps(self):
        a = example(1, cvss="7.0")
        b = example(2, cvss="6.9")
        c = example(3, cvss="5.0", weakness="rare")
        self.assertEqual(order([b, c, a]), [a["id"], c["id"]])

    def test_replacements_keep_other_positions(self):
        rows = [example(i) for i in range(1, 132)]
        original = selection.report(register(rows))
        self.assertEqual(original["severity"], {"Critical": 100})
        self.assertEqual(len(original["reserves"]), 30)
        self.assertEqual(original["unranked"], [rows[-1]["id"]])
        rejected = [rows[4]["id"], rows[100]["id"]]
        second = selection.report(register(rows[::-1]), rejected)
        expected = [r["id"] for r in original["primary"]]
        expected[4] = rows[101]["id"]
        self.assertEqual([r["id"] for r in second["primary"]], expected)
        self.assertEqual(len(second["reserves"]), 28)
        self.assertEqual(second["initial_reserve_shortfall"], 0)
        with self.assertRaisesRegex(ValueError, "ranked CVE"):
            selection.report(register(rows), [rows[-1]["id"]])

    def test_holds_and_shortfalls(self):
        held = dict(id="CVE-2000-0002", evidence_sha256="b"*64, excluded="held")
        result = selection.report(register([example(1), held]), [example(1)["id"]])
        self.assertEqual(result["exclusions"], {"held": 1})
        self.assertEqual(result["critical_shortfall"], 80)
        self.assertEqual(result["primary_shortfall"], 100)
        self.assertIsNone(result["replacements"][0]["added"])

    def test_bind_evidence_to_register_including_exclusions(self):
        a = example(1, evidence_sha256=hashlib.sha256(b"first").hexdigest())
        b = dict(id="CVE-2000-0002", evidence_sha256=hashlib.sha256(b"held").hexdigest(), excluded="held")
        raw = register([a, b])
        self.assertFalse(selection.report(raw)["evidence_digests_checked"])
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "evidence"
            path.write_bytes(b"first\nheld\n")
            self.assertTrue(selection.report(raw, evidence=path)["evidence_digests_checked"])
            for invalid in (b"first\n", b"held\nfirst\n", b"first\nother\n", b"first\nheld\nextra\n"):
                path.write_bytes(invalid)
                with self.assertRaisesRegex(ValueError, "evidence"):
                    selection.report(raw, evidence=path)

    def test_reject_malformed_or_unsupported_claims(self):
        for change in (dict(cvss="3.9"), dict(cvss="10.1"), dict(cvss=9),
                       dict(impact=["none"]), dict(standalone=False), dict(open_source="yes"),
                       dict(affected_release=None), dict(sphinx_http1=1), dict(application="Some App"),
                       dict(evidence_sha256=""), dict(excluded="hold")):
            with self.subTest(change=change), self.assertRaises(ValueError):
                selection.report(register([example(1, **change)]))
        for raw in (register([example(1)] * 2), b'{"count":1,"count":2}',
                    register([example(1)]).replace(b'"count": 1', b'"count": 2')):
            with self.assertRaises(ValueError):
                selection.report(raw)


if __name__ == "__main__":
    unittest.main()
