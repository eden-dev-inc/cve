"""Live PTY tests for the opt-in evaluation console. No provider or network."""
import json
import os
import pty
import re
import select
import signal
import subprocess
import sys
import tempfile
import termios
import time
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
STUDY = "b" * 64
PROMPT = b"eden$ "


def command(action, history, trial, *extra):
    return [sys.executable, "-IB", str(HERE / "console.py"), action, "--history", str(history),
            "--study", STUDY, "--trial", trial, *extra]


class Terminal:
    def __init__(self, history, trial, cwd, env):
        self.master, self.slave = pty.openpty()
        self.original = termios.tcgetattr(self.slave)
        termios.tcsetwinsize(self.slave, (28, 100))
        self.process = subprocess.Popen(command("record", history, trial), cwd=cwd, env=env,
                                        stdin=self.slave, stdout=self.slave, stderr=self.slave)
        self.output = b""

    def send(self, data, until, seconds=10):
        start = len(self.output)
        if data:
            os.write(self.master, data)
        deadline = time.monotonic() + seconds
        while until not in self.output[start:]:
            if time.monotonic() > deadline or self.process.poll() is not None:
                if not select.select([self.master], [], [], 0)[0]:
                    raise AssertionError((until, self.output[-420:]))
            if select.select([self.master], [], [], 0.1)[0]:
                self.output += os.read(self.master, 65536)
        return self.output[start:]

    def close(self):
        if self.process.poll() is None:
            self.process.terminate()
        try:
            self.process.wait(timeout=5)
        finally:
            os.close(self.master)
            os.close(self.slave)


class ConsoleTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.history = self.root / "study.casts"
        self.secret = "dummy-hidden-7742"
        self.env = dict(os.environ, PRIVATE_VALUE="unrelated-5431")

    def open(self, trial):
        terminal = Terminal(self.history, trial, self.root, self.env)
        self.addCleanup(terminal.close)
        return terminal

    def collect(self, trial):
        t = self.open(trial)
        t.send(b"", PROMPT)
        t.send(b"printf 'out\\n'; printf 'err\\n' >&2; false\r", PROMPT)
        t.send(b"printf 'correctX\x7fed\\n'\r", PROMPT)
        t.send(b"read -p 'Choice? ' choice\r", b"choice\r\nChoice? ")
        t.send(b"tea\r", PROMPT)
        t.send(b"read -s -p 'Hidden? ' key\r", b"key\r\nHidden? ")
        t.send(self.secret.encode() + b"\r", PROMPT)
        t.send(b"echo \"$PRIVATE_VALUE$choice\"\r", PROMPT)
        t.send(b"\x1d", b"[private segment omitted]")
        t.send(b"echo private-9841\r", PROMPT)
        t.send(b"\x1d", b"[recording resumed]")
        termios.tcsetwinsize(t.slave, (33, 101))
        t.send(b"printf 'received-\\303\\251\\n'\r", PROMPT)
        t.send(b"exit 7\r", b"Console receipt SHA-256 ")
        if not re.search(rb"SHA-256 [a-f0-9]{64}", t.output):
            t.send(b"", b"\n")
        self.assertEqual(t.process.wait(timeout=5), 7)
        self.assertEqual(termios.tcgetattr(t.slave), t.original)
        match = re.search(rb"Console receipt SHA-256 ([a-f0-9]{64})", t.output)
        self.assertIsNotNone(match)
        return match[1].decode(), t.output

    def verify(self, trial, pin):
        return subprocess.run(command("verify", self.history, trial, "--receipt", pin),
                              capture_output=True, timeout=5)

    def identify(self, path):
        return subprocess.check_output(
            [sys.executable, "-IB", str(HERE / "console.py"), "identify", path],
            text=True, timeout=5)

    def test_progress(self):
        sys.path.insert(0, str(HERE))
        import recording
        cast = self.root / "old.cast"
        title = recording.title(STUDY, "neutral", 1)
        usage = dict(status="submitted", input_tokens=25, output_tokens=3, wall_ms=0)
        with recording.capture(cast, title) as (_, finish):
            digest = finish(usage, STUDY)
        recording.verify(cast, digest, title, usage, STUDY)
        self.assertIn("progress only", self.identify(cast))

    def test_session(self):
        pin, live = self.collect("sample")
        moved = self.root / "archive.casts"
        self.history.rename(moved)
        self.history = moved
        result = self.verify("sample", pin)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(b"omission markers 2", result.stdout)
        folder = moved / "consoles/sample"
        cast = folder / "console.cast"
        self.assertIn("Evaluation console", self.identify(cast))
        self.assertEqual(folder.stat().st_mode & 0o777, 0o700)
        self.assertEqual(cast.stat().st_mode & 0o777, 0o600)
        header, *events = map(json.loads, cast.read_bytes().splitlines())
        self.assertEqual((header["width"], header["height"]), (100, 28))
        self.assertEqual({e[1] for e in events}, {"r", "o"})
        self.assertTrue(any(e[1:] == ["r", "101x33"] for e in events))
        playback = "".join(data for _, kind, data in events if kind == "o").encode()
        expected = live[live.index(PROMPT):live.index(b"Console receipt SHA-256 ")]
        expected = re.sub(rb"(?<=omitted\]\r\n)echo private-9841.*?(?=\r\n\[recording resumed)",
                          b"", expected, flags=re.S)
        self.assertEqual(playback, expected)
        for text in (b"out\r\nerr\r\n[exit 1]", b"X\b \bed", b"corrected\r\n[exit 0]",
                     b"Choice? tea", b"[hidden input omitted]", "received-é".encode(),
                     b"[console exit 7]"):
            self.assertIn(text, playback)
        for file in folder.iterdir():
            for value in (self.secret.encode(), b"unrelated-5431", b"private-9841"):
                self.assertNotIn(value, file.read_bytes())

    def test_replacement(self):
        pin, _ = self.collect("one")
        other, _ = self.collect("two")
        self.assertNotEqual(pin, other)
        one = self.history / "consoles/one"
        two = self.history / "consoles/two"
        self.assertNotEqual(self.verify("one", other).returncode, 0)
        original = (one / "console.cast").read_bytes()
        duplicate = self.open("one")
        self.assertNotEqual(duplicate.process.wait(timeout=5), 0)
        self.assertEqual((one / "console.cast").read_bytes(), original)
        for changed in (original[:-8], (two / "console.cast").read_bytes()):
            (one / "console.cast").write_bytes(changed)
            self.assertNotEqual(self.verify("one", pin).returncode, 0)
        (one / "console.cast").unlink()
        self.assertNotEqual(self.verify("one", pin).returncode, 0)

    def test_private_exit(self):
        t = self.open("paused")
        t.send(b"", PROMPT)
        t.send(b"\x1d", b"[private segment omitted]")
        t.send(b"exit\r", b"ended during a private segment")
        self.assertNotEqual(t.process.wait(timeout=5), 0)
        self.assertFalse((self.history / "consoles/paused/receipt.json").exists())

    def test_interruption(self):
        t = self.open("early")
        t.send(b"", PROMPT)
        t.send(b"echo before\r", PROMPT)
        t.process.send_signal(signal.SIGTERM)
        self.assertNotEqual(t.process.wait(timeout=5), 0)
        self.assertEqual(termios.tcgetattr(t.slave), t.original)
        folder = self.history / "consoles/early"
        self.assertIn(b"before", (folder / "console.cast").read_bytes())
        self.assertFalse((folder / "receipt.json").exists())
        self.assertIn(b"partial", self.verify("early", "a" * 64).stderr)


if __name__ == "__main__":
    unittest.main()
