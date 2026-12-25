"""Offline checks for the fictional signed-in rehearsal. Never start a provider."""
import itertools
import json
import os
import sys
import tempfile
from unittest import mock
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import bench as b
import calibrate as cal
import calibration_agent as agent
import calibration_cases as cases
import calibration_report as report
import calibration_worker as worker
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


def events(number, extra=()):
    answer = dict(action="submit", tests=[], scope="scope", source=f"work {number}")
    rows = [{"type": "thread.started", "thread_id": f"session-{number}"},
            {"type": "turn.started"}, *extra,
            {"type": "item.completed", "item": dict(type="agent_message", text=json.dumps(answer))},
            {"type": "turn.completed", "usage": dict(input_tokens=35, cached_input_tokens=10,
                                                     output_tokens=11, reasoning_output_tokens=4)}]
    return b"".join(map(b.encode, rows))


class Client(unittest.TestCase):
    def test_quarantine_and_usage(self):
        tool = {"type": "item.started", "item": dict(type="command_execution", id="private")}
        result = agent.parse(events(1, [tool]), b"private", 0, None, 0)
        self.assertEqual(result["outcome"], "tool")
        self.assertIsNone(result["answer"])
        self.assertNotIn(b"private", b.encode(result))
        self.assertEqual(result["usage"]["reasoning_tokens"], 4)
        missing = agent.parse(b"", b"rate limit", 1, "timeout", 3)
        self.assertEqual(missing["diagnostics"], ["rate limit"])
        self.assertIsNone(missing["usage"]["input_tokens"])
        self.assertEqual(agent.parse(events(1) + events(2), b"", 0, None, 1)["outcome"], "transport")
        self.assertEqual(agent.parse(events(1), b"retrying", 0, None, 1)["outcome"], "transport")
        self.assertIsNone(agent.submission('{"action":"submit","source":"bad"}'))

    def test_final_message_after_progress(self):
        progress = {"type": "item.completed", "item": dict(type="agent_message", text="working")}
        raw = events(1, [progress])
        final = json.loads(raw.splitlines()[-2])["item"]["text"]
        result = agent.parse(raw, b"", 0, None, 0, final + "\n")
        self.assertEqual(result["outcome"], "submitted")
        self.assertEqual(result["answer"]["source"], "work 1")
        self.assertEqual(result["message_sha256"][-1], result["final_sha256"])
        self.assertNotIn(b"working", b.encode(result))
        self.assertEqual(agent.parse(raw, b"", 0, None, 0, "working")["outcome"], "transport")
        self.assertEqual(agent.parse(raw, b"", 0, None, 0)["outcome"], "transport")
        self.assertEqual(agent.parse(raw + raw, b"", 0, None, 0, final)["outcome"], "transport")
        invalid = raw.replace(json.dumps(final).encode(), b'"invalid"')
        self.assertEqual(agent.parse(invalid, b"", 0, None, 0, "invalid")["outcome"], "invalid")

    def test_client_last_message_file(self):
        extra = {"type": "item.completed", "item": dict(type="agent_message", text="progress")}
        raw = events(3, [extra])

        def client(argv, cwd, **kwargs):
            final = Path(cwd) / argv[argv.index("--output-last-message") + 1]
            final.write_text(json.loads(raw.splitlines()[-2])["item"]["text"])
            process = mock.MagicMock(returncode=0)
            process.communicate.return_value = raw, b""
            process.__enter__.return_value = process
            return process

        with mock.patch.object(agent.subprocess, "Popen", side_effect=client) as start:
            response = agent.execute("codex", "gpt-fixture", b"{}", 5)
        start.assert_called_once()
        self.assertEqual(response["answer"]["source"], "work 3")
        self.assertEqual(response["usage"]["model_calls"], 1)

    def test_session_environment(self):
        with mock.patch.dict(os.environ, {"OPENAI_API_KEY": "dummy", "EVAL_013_SDK": "secret"}):
            env = agent.environment("/tmp/empty")
        self.assertNotIn("OPENAI_API_KEY", env)
        self.assertNotIn("EVAL_013_SDK", env)
        self.assertIn("--ephemeral", agent.FLAGS)
        self.assertNotIn("--reasoning-effort", agent.FLAGS)

    def test_worker_interruption_is_distinct(self):
        check = cal.worker_check(mock.Mock(side_effect=ValueError("worker unavailable")))
        self.assertTrue(cal.stopped({"outcome": "submitted"}, check))
        self.assertEqual(check["observer"], "worker_error")
        self.assertFalse(cal.stopped({"outcome": "submitted"}, {"observer": "source_compile_error"}))


def offline_fixture():
    """Test process only. Stand in for the client and compiler at the two process boundaries."""
    counter = itertools.count(1)

    def run(*_):
        n = next(counter)
        if n == 2 and os.environ["FIXTURE"] == "timeout":
            return agent.parse(b"", b"", 1, "timeout", 0)
        raw = events(n)
        return agent.parse(raw, b"", 0, None, 0, json.loads(raw.splitlines()[-2])["item"]["text"])

    def observe(source, rows, _):
        first = source in ("work 1", "work 2")
        # First always continues. Revisions reproduce the organizer control.
        calls = [dict(full="continue" if first else row["expected"],
                      prefix="need_more" if row["split"] else None) for row in rows]
        return "observed", calls

    identity = dict(version="fixture", sha256="c" * 64)
    with (mock.patch.object(agent, "client", return_value=(None, identity)),
          mock.patch.object(agent, "execute", side_effect=run),
          mock.patch.object(worker, "prepare", return_value=(None, None)),
          mock.patch.object(worker, "observe", side_effect=observe),
          mock.patch.object(worker, "binary", return_value=dict(status="built", runtime="blocked"))):
        return cal.main()


class Study(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name) / "study"
        self.plan = cal.freeze(self.root, ["gpt-fixture"], 1, 71)

    def run_fixture(self, kind):
        actual = cal.console.record_command

        def fixture(args, argv, env):
            self.assertTrue(argv[2].endswith("/calibrate.py"))
            argv[2] = str(Path(__file__).resolve())
            return actual(args, argv, dict(env, FIXTURE=kind))

        with (mock.patch.object(cal.console, "record_command", side_effect=fixture),
              mock.patch.dict(os.environ, dict(EVAL_013_SDK="fixture", EVAL_ADVISORY_CLI="fixture"))):
            status = cal.command(self.root, self.plan, 6)
        self.assertEqual(status, 3 if kind == "timeout" else 0)
        self.digest = cal.console.fingerprint(self.root / "seal.json")
        return cal.replay(self.root, self.digest)

    def test_wave_isolation_reproduction_and_tamper(self):
        plan, banks, client, records = self.run_fixture("normal")
        self.assertEqual(len(records), 6)
        seen = {}
        for i, (entry, check, trace) in enumerate(records, 1):
            packet = b.load(cal.attempt_dir(self.root, i) / "input.json")
            self.assertEqual(len(trace["rows"]), 100)
            case, model, start, attempt = entry["key"]
            prior = packet.pop("own_work", None)
            self.assertEqual(set(packet), {"product", "version", "skill", "context"})
            self.assertIn("eden_gateway_remediation::module", packet["skill"])
            if attempt == 1:
                self.assertIsNone(prior)
            else:
                self.assertEqual(prior["source"], seen[case])
                self.assertEqual(len(prior["practice"]), 5 if attempt == 2 else 0)
                held = {cases.wire(r["request"]) for r in banks[case]["rows"] if not r["practice"]}
                self.assertTrue(all(x["request"] not in held for x in prior["practice"]))
            seen[case] = entry["answer"]["source"]

        data = report.summarize(self.digest, plan, banks, client, records)
        self.assertEqual([r["score"] for r in data["overall"]], [0, 100, 100])
        self.assertEqual([r["compatible"] for r in data["overall"]], [0, 0, 0])
        self.assertEqual(data["pairs"][0]["fixed"], 70)
        self.assertEqual(data["totals"]["tokens"], 6 * (35 + 11))
        self.assertIsNone(data["totals"]["billed_usd"])
        first, second = self.root.parent / "one", self.root.parent / "two"
        report.publish(first, self.digest, plan, banks, client, records)
        report.publish(second, self.digest, *cal.replay(self.root, self.digest))
        for path in first.iterdir():
            self.assertEqual(path.read_bytes(), (second / path.name).read_bytes())
        self.assertIn("Fictional services", (first / "index.html").read_text())
        with self.assertRaisesRegex(ValueError, "never retry"):
            cal.command(self.root, self.plan, 6)
        first = cal.attempt_dir(self.root, 1)
        for path in (first / "attempt.json", first / "hidden.json", first / "input.json", first / "terminal.cast",
                     self.root / "consoles/collection/console.cast"):
            data = path.read_bytes()
            path.write_bytes(data + b" ")  # Still valid JSON. Require identical original bytes.
            with self.assertRaises(ValueError):
                cal.replay(self.root, self.digest)
            path.write_bytes(data)

    def test_timeout_preserves_attempt_and_stops(self):
        plan, banks, client, records = self.run_fixture("timeout")
        self.assertEqual([r[0]["outcome"] for r in records], ["submitted", "timeout"])
        self.assertFalse(cal.attempt_dir(self.root, 3).exists())
        data = report.summarize(self.digest, plan, banks, client, records)
        self.assertEqual([r["score"] for r in data["overall"]], [None, None, None])
        self.assertEqual(data["totals"]["sessions"], 2)
        self.assertEqual(data["totals"]["input_tokens_missing"], 1)
        self.assertEqual(data["totals"]["input_tokens"], 35)
        self.assertEqual(data["attempts"][2]["outcome"], "unstarted")
        self.assertIn("35+", report.text_view(data))
        self.assertNotIn("0/130", report.text_view(data))
        self.assertNotIn("0/130", report.html_view(data))

    def test_report_pins(self):
        plan = b.load(self.root / "plan.json")
        for name in ("calibration_report.py", "calibration.html", "outcome_report.py"):
            self.assertEqual(plan["code"][name], b.digest(b.read(b.ROOT / name)))

        read = b.read

        def altered(path, *args):
            return read(path, *args) + (b" " if path.name == "calibration.html" else b"")

        with mock.patch.object(b, "read", side_effect=altered), self.assertRaisesRegex(ValueError, "kit"):
            cal.restore(self.root, self.plan)

    def test_plan_and_quota(self):
        with self.assertRaisesRegex(ValueError, "session count"):
            cal.command(self.root, self.plan, 7)
        self.assertFalse((self.root / "consoles").exists())
        with self.assertRaises(ValueError):
            cal.materials(["gpt-a", "gpt-a"], 1, 1)
        (self.root / "studio.json").write_text("{}")
        with self.assertRaisesRegex(ValueError, "changed studio"):
            cal.command(self.root, self.plan, 6)


if __name__ == "__main__":
    if "FIXTURE" in os.environ and "EDEN_CALIBRATION_PTY" in os.environ:
        sys.exit(offline_fixture())
    unittest.main()
