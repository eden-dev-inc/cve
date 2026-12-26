"""A private asciinema terminal for one trial. Only fixed, checked output is recordable."""
import json
import os
import sys
import tempfile
import time
from contextlib import contextmanager
from pathlib import Path

import bench as b

ACTIVITY = {"restored": "Restored recorded model reply", "call": "Model call", "usage": "Model response", "tool": "Tool call", "retry": "Retry",
            "author_build": "Local check: eden patch build",
            "author_test": "Local check: eden patch build and test"}
HEADER = dict(version=2, width=96, height=24)


def history(study):
    return study.with_name(study.name + ".casts")


def location(study, case, trial, *, recordings=None):
    return (recordings or history(study)) / f"{case}-{trial}.cast"


def private_dir(path):
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    b.require(not path.is_symlink() and path.stat().st_mode & 0o077 == 0,
              "use a private recording directory (0700)")


def keep(root, relative, files):
    """Save only runner-selected bytes. Never follow links or replace earlier records."""
    private_dir(root)
    for name, data in files.items():
        path = root
        item = Path(relative) / name
        b.require(not item.is_absolute() and ".." not in item.parts, "invalid history path")
        for part in item.parent.parts:
            path /= part
            private_dir(path)
        dest = path / item.name
        try:
            with dest.open("xb") as handle:
                os.fchmod(handle.fileno(), 0o600)
                handle.write(data)
        except FileExistsError:
            b.require(b.read(dest, len(data)) == data and dest.stat().st_nlink == 1,
                      "different history already exists, use a fresh recording directory")


def title(plan_sha256, case, trial, system=None):
    b.require(case in b.CASES, "unknown recording case")
    name = f"Study {b.sha(plan_sha256)[:16]}  {case}  trial {b.scalar(trial, True)}"
    if system is not None:
        name += "  system " + b.digest(b.label(system).encode())[:12]
    return name


def receipt(entry):
    """Bind the exact attempt without disclosing it or introducing a circular digest."""
    return b.digest(b.encode({k: v for k, v in entry.items() if k != "cast_sha256"}))


def outcome(usage, binding):
    status = usage["status"]
    b.require(status in b.OUTCOMES, "invalid recorded status")
    def count(key):
        return "unknown" if usage[key] is None else b.scalar(usage[key], True)
    return (f"Finished: {status}  |  model calls: {count('model_calls')}  |  tool calls: {count('tool_calls')}",
            f"Receipt {b.sha(binding)}")


def writer_for(path):
    try:
        import asciinema
        from asciinema.asciicast import v2
    except ImportError:
        raise ValueError("install the recording dependency from evals/requirements.txt") from None
    b.require(asciinema.__version__ == "2.4.0", "install the pinned asciinema version")
    private_dir(path.parent)
    # Reserve this name once. Never truncate a previous attempt, even after interruption.
    recorder = v2.writer(str(path), width=HEADER["width"], height=HEADER["height"])
    recorder.mode = "x"
    return recorder


def preflight(output):
    """Exercise the writer on the destination filesystem before consuming a registration."""
    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=output.parent) as tmp:
        test = Path(tmp) / "probe.cast"
        with writer_for(test) as writer:
            writer.write_stdout(0, "Recorder ready\r\n")
        b.require(b.read(test).count(b"\n") == 2, "terminal recorder unavailable")


@contextmanager
def capture(path, name):
    """Write the same lines to stderr and asciinema, never copying a process stream."""
    with writer_for(path) as writer:
        os.fchmod(writer.file.fileno(), 0o600)
        start = time.monotonic()
        sealed = False

        def display(line):
            b.require(not sealed, "terminal recording already finished")
            writer.write_stdout(time.monotonic() - start, line + "\r\n")
            print(line, file=sys.stderr, flush=True)

        def activity(kind):
            display(ACTIVITY[kind])

        def finish(usage, pin, *, interrupted=False):
            nonlocal sealed
            if interrupted:
                display("Interrupted")
                sealed = True
                return None
            for line in outcome(usage, pin):
                display(line)
            sealed = True
            return b.digest(b.read(path))

        display(name)
        display("Started")
        try:
            yield activity, finish
        except BaseException:
            # A later export failure must not change a saved trial's digest.
            if not sealed:
                display("Interrupted")
            raise


def verify(path, expected, name, usage, binding, events=()):
    """Check output and chronology without playing untrusted terminal control sequences."""
    b.require(not path.parent.is_symlink() and path.is_file() and path.stat().st_nlink == 1,
              "missing or linked terminal recording")
    raw = b.read(path)
    b.require(b.digest(raw) == b.sha(expected), "changed terminal recording")
    lines = [name, "Started", *(ACTIVITY[e["type"]] for e in events), *outcome(usage, binding)]
    frames = raw.split(b"\n")
    b.require(len(frames) == len(lines) + 2 and not frames[-1]
              and frames[0] == json.dumps(HEADER).encode(), "incomplete or invalid recording")
    last = 0
    started = 0
    for i, (raw_frame, line) in enumerate(zip(frames[1:-1], lines, strict=True)):
        frame = json.loads(raw_frame)
        b.require(type(frame) is list and len(frame) == 3 and b.scalar(frame[0]) >= last
                  and raw_frame == json.dumps([frame[0], "o", line + "\r\n"]).encode(),
                  "unexpected terminal event or trial")
        last = frame[0]
        if i == 1:
            started = last
        if i == len(lines) - 2:
            # wall_ms rounds up to milliseconds and cast timestamps round to microseconds.
            b.require((last - started) * 1000 + 1.001 >= b.scalar(usage["wall_ms"], True),
                      "recording shorter than the measured trial")
