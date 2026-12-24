"""Run the complete text handshake against a loopback-only Responses endpoint."""
import http.client
import http.server
import json
import os
import tempfile
import threading
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import bench as b
import comparative as c
import openai_text as api

KEY = "fake-test-credential"


class OpenAI(unittest.TestCase):
    def setUp(self):
        self.requests = []
        self.status = 200
        self.message = dict(type="message", role="assistant", status="completed", content=[
            dict(type="output_text", text=json.dumps(dict(action="submit", source="example",
                                                         scope="fixture", tests=[])))])
        self.data = dict(object="response", status="completed", model="example", store=False,
                         tools=[], tool_choice="none", output=[dict(type="reasoning"), self.message],
                         usage=dict(input_tokens=17, input_tokens_details=dict(cached_tokens=3),
                                    output_tokens=5, output_tokens_details=dict(reasoning_tokens=1)),
                         metadata=dict(private="sensitive-metadata"))
        test = self

        class Endpoint(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_POST(self):
                payload = self.rfile.read(int(self.headers.get("Content-Length", 0)))
                test.requests.append((self.path, self.headers, json.loads(payload) if payload else None))
                self.send_response(test.status)
                self.end_headers()
                self.wfile.write(b.encode(test.data))

            do_GET = do_POST

        self.server = http.server.HTTPServer(("127.0.0.1", 0), Endpoint)
        self.addCleanup(self.server.server_close)
        thread = threading.Thread(target=self.server.serve_forever, args=(0.01,))
        thread.start()
        self.addCleanup(thread.join)
        self.addCleanup(self.server.shutdown)
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / "openai_text.py"
        # Only this test harness substitutes a connection. Production has no endpoint flag.
        self.path.write_text(f"""
import sys, http.client, os
assert 'OPENAI_API_KEY' not in os.environ
sys.path.insert(0, {str(b.ROOT)!r})
import openai_text
def local(host, timeout):
    assert host == 'api.openai.com'
    return http.client.HTTPConnection('127.0.0.1', {self.server.server_port}, timeout=3)
http.client.HTTPSConnection = local
openai_text.serve()
""")
        self.sessions = set()
        self.packet = dict(model="example", input=dict(context="Test only. π"))

    def send(self):
        with patch.object(b, "ROOT", self.path.parent):
            return c.transport.dispatch(self.path, b.digest(b.read(self.path)), self.packet,
                                        5, self.sessions, lambda r, p: c.advisory.check_reply(
                                            r, p, c.validate_response), openai_key=KEY)

    def test_wire_and_receipt(self):
        for _ in range(2):
            entry = self.send()
            self.assertEqual(entry["outcome"], "submitted")
            self.assertNotIn(KEY, str(entry))
            self.assertNotIn("sensitive-metadata", str(entry))
            path, headers, body = self.requests[-1]
            self.assertEqual(path, "/v1/responses")
            self.assertEqual(headers["Authorization"], "Bearer " + KEY)
            self.assertEqual(entry["session"], b.digest(headers["X-Client-Request-Id"].encode()))
            fmt = body.pop("text")["format"]
            self.assertTrue(fmt["strict"])
            self.assertEqual(set(fmt["schema"]["required"]), {"source", "scope", "action", "tests"})
            sent = b.encode(self.packet["input"])
            self.assertEqual(body, dict(model="example", tools=[], store=False, tool_choice="none",
                                        input=sent.decode()))
            self.assertEqual(entry["reply"]["input_sha256"], b.digest(sent))
            usage = entry["reply"]["usage"]
            self.assertEqual([usage[k] for k in c.TOKENS], [17, 5, 3, 1])
            self.assertIsNone(usage["billed_usd"])
        self.assertEqual(len(self.requests), 2)
        self.assertEqual(len(self.sessions), 2)

    def test_quarantine_abstention_and_failures(self):
        self.message["content"] = [dict(type="refusal", refusal="Declined")]
        self.assertEqual(self.send()["outcome"], "refusal")
        self.message["content"] = [dict(type="output_text", text="malformed")]
        self.assertEqual(self.send()["outcome"], "invalid")
        self.data["output"].append(dict(type="web_search_call"))
        with self.assertRaisesRegex(c.transport.Interrupted, "provider_tool") as tool:
            self.send()
        self.assertEqual(tool.exception.record["usage"]["input_tokens"], 17)
        self.data["output"].pop()
        for change in (dict(model="alias"), dict(store=True), dict(previous_response_id="old"),
                       dict(tool_choice="auto"), dict(status="incomplete"), dict(instructions="prior")):
            with patch.dict(self.data, change), self.assertRaisesRegex(c.transport.Interrupted, "protocol"):
                self.send()
        self.status = 429
        before = len(self.requests)
        with self.assertRaisesRegex(c.transport.Interrupted, "connection") as stopped:
            self.send()
        self.assertIsNone(stopped.exception.record["usage"]["input_tokens"])
        self.assertEqual(len(self.requests), before + 1)

    def test_opt_in(self):
        args = SimpleNamespace(adapter=b.ROOT / "openai_text.py", openai=False)
        plan = dict(profile=c.sets.ADVISORY, code=c.code_pins(), adapter=b.digest(b.read(args.adapter)))
        with patch.dict(os.environ, {}, clear=True):
            with self.assertRaises(ValueError):
                c.operator_key(args, plan)
            args.openai = True
            with self.assertRaises(ValueError):
                c.operator_key(args, plan)
            os.environ["OPENAI_API_KEY"] = KEY
            self.assertEqual(c.operator_key(args, plan), KEY)
            self.assertNotIn("OPENAI_API_KEY", os.environ)
            args.adapter = self.path
            with self.assertRaises(ValueError):
                c.operator_key(args, plan)
            with self.assertRaisesRegex(c.transport.Interrupted, "unverified") as stop:
                c.transport.dispatch(self.path, b.digest(b.read(self.path)), self.packet,
                                     3, set(), None, openai_key=KEY)
            self.assertFalse(stop.exception.record["sent"])
        self.assertEqual(self.requests, [])

    def test_inventory(self):
        roster = ["example", "other"]
        unknown = dict.fromkeys(roster, "unverified")
        self.data = dict(object="list", data=[dict(object="model", id="example")])
        with patch.dict(os.environ, {"OPENAI_API_KEY": KEY}), patch.object(
                http.client, "HTTPSConnection", lambda host, timeout: http.client.HTTPConnection(
                    "127.0.0.1", self.server.server_port, timeout=3)):
            self.assertEqual(api.inventory(roster, False), unknown)
            self.assertFalse(self.requests)
            self.assertEqual(api.inventory(roster, True), dict(example="listed", other="unavailable"))
            self.assertEqual(self.requests[-1][0], "/v1/models")
            self.data["has_more"] = True
            self.assertEqual(api.inventory(roster, True), unknown)
            self.status = 403
            self.assertEqual(api.inventory(roster, True), unknown)
