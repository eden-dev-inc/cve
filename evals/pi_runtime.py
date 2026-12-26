"""Isolated Pi process boundary and redacted, replayable accounting."""
import json
import os
import selectors
import shutil
import signal
import subprocess
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path

import bench as b

ADAPTER = b.ROOT / "pi_adapter.mjs"
SDK_NAME = "@earendil-works/pi-coding-agent"
PROVIDERS = {"openai": "OPENAI_API_KEY", "anthropic": "ANTHROPIC_API_KEY",
             "google": "GEMINI_API_KEY", "offline": None, "fireworks": "FIREWORKS_API_KEY"}
NUMBERS = ("input", "hits", "writes", "long_writes", "output", "reasoning", "billed")
STOPS = ("toolUse", "stop", "length", "error", "aborted", "deferred")


def installed_digest():
    """Pin the JavaScript executed by Pi and its agent/AI libraries after npm ci."""
    root = b.ROOT / "node_modules/@earendil-works"
    entries = {}
    for name in ("pi-coding-agent", "pi-ai", "pi-agent-core"):
        package = root / name
        b.require(not package.is_symlink(), "unexpected linked Pi package")
        for path in [package / "package.json", *(package / "dist").rglob("*.js")]:
            entries[path.relative_to(root).as_posix()] = b.digest(b.read(path, 32 << 20))
    return b.digest(b.encode(entries))


def check_runtime(pin):
    lock = b.load(b.ROOT / "package-lock.json")
    record = lock["packages"]["node_modules/" + SDK_NAME]
    manifest = b.load(b.ROOT / "node_modules" / SDK_NAME / "package.json")
    b.require(pin["version"] == record["version"] == manifest["version"]
              and manifest["name"] == SDK_NAME and pin["integrity"] == record["integrity"],
              "Pi version mismatch. Run npm ci --ignore-scripts in evals")
    b.require(pin["lock_sha256"] == b.digest(b.read(b.ROOT / "package-lock.json"))
              and pin["adapter_sha256"] == b.digest(b.read(ADAPTER))
              and pin["installed_sha256"] == installed_digest(), "Pi installation or adapter mismatch")


def reduce_events(events, status, wall_ms, budget):
    """Sum final assistant messages once. Unfinished calls keep partial usage separately."""
    calls = tools = retries = 0
    receipts = []
    inputs = outputs = 0
    exceeded = False
    for event in events:
        kind = event["type"]
        if kind == "usage":
            b.exact(event, "type stop " + " ".join(NUMBERS))
            b.require(len(receipts) < calls and event["stop"] in STOPS, "unmatched completion")
            for key in NUMBERS:
                if event[key] is not None:
                    b.scalar(event[key], key != "billed")
            if event["reasoning"] is not None:
                b.require(event["reasoning"] <= event["output"], "reasoning exceeds output")
            if event["long_writes"] is not None:
                b.require(event["long_writes"] <= event["writes"], "inconsistent cache writes")
            counters = [event[k] for k in ("input", "hits", "writes", "output")]
            if all(v is not None for v in counters):
                inputs += sum(counters[:3])
                outputs += event["output"]
                exceeded |= (sum(counters) > budget["context_tokens"] or
                             inputs > budget["input_tokens"] or outputs > budget["output_tokens"])
            receipts.append(event)
        else:
            b.exact(event, "type")
            b.require(kind in ("call", "tool", "retry"), "unexpected Pi event")
            calls += kind == "call"
            tools += kind == "tool"
            retries += kind == "retry"
    b.require(calls <= budget["model_calls"] and tools <= budget["tool_calls"], "call cap exceeded")
    b.require(not exceeded or status in ("budget", "timeout", "infra"),
              "token cap exceeded")
    b.require(status in ("spend_limit", "budget", "infra", "timeout", "abstained", "invalid", "submitted"),
              "unknown generation status")
    if status == "spend_limit":
        b.require(not events and wall_ms == 0, "stopped attempt dispatched calls")
    elif status not in ("infra", "timeout", "budget"):
        b.require(calls and calls == len(receipts) and receipts[-1]["stop"] in ("stop", "length"),
                  "unsettled response")
    b.scalar(wall_ms, True)
    b.require(wall_ms <= budget["seconds"] * 1000 or status in ("timeout", "infra", "budget"),
              "time cap exceeded")

    def total(key):
        if not calls or len(receipts) != calls or any(r[key] is None for r in receipts):
            return None
        return sum(r[key] for r in receipts)

    parts = [total(k) for k in ("input", "hits", "writes")]
    return dict(status=status, wall_ms=wall_ms, model_calls=calls, tool_calls=tools,
                retries=retries, completed_calls=len(receipts),
                input_tokens=sum(parts) if None not in parts else None,
                cached_input_tokens=total("hits"), cache_write_tokens=total("writes"),
                cache_write_1h_tokens=total("long_writes"), output_tokens=total("output"),
                reasoning_tokens=total("reasoning"), billed_usd=total("billed"),
                observed={k: sum(v) if (v := [r[k] for r in receipts if r[k] is not None])
                          else None for k in NUMBERS})


def charges(usage, pricing):
    if usage["status"] == "spend_limit":
        return 0, "unstarted"
    if usage["billed_usd"] is not None:
        return usage["billed_usd"], "billed"
    if pricing is None:
        return None, "unknown"
    parts = (usage["input_tokens"], usage["cached_input_tokens"], usage["cache_write_tokens"],
             usage["cache_write_1h_tokens"], usage["output_tokens"])
    if None in parts:
        return None, "unknown"
    inputs, hits, writes, long, outputs = parts
    counts = (inputs - hits - writes, hits, writes - long, long, outputs)
    return round(sum(n * rate for n, rate in zip(counts, pricing["rates"])) / 1e6, 12), "estimated"


def now():
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


def send_request(child, request, deadline, cancelled):
    """Finish writing even if startup takes longer than the recording poll interval."""
    pending = memoryview(request)
    with selectors.DefaultSelector() as selector:
        os.set_blocking(child.stdin.fileno(), False)
        selector.register(child.stdin, selectors.EVENT_WRITE)
        while pending:
            if time.monotonic() >= deadline or (cancelled and cancelled.is_set()):
                raise subprocess.TimeoutExpired(child.args, 0)
            if selector.select(0.05):
                try:
                    pending = pending[os.write(child.stdin.fileno(), pending):]
                except BrokenPipeError:
                    break
    child.stdin.close()


def progress(fd, offset, journal, activity):
    """Tail only complete records. pread leaves the child's append position untouched."""
    data = os.pread(fd, 4 << 20, offset)
    for line in data.splitlines(keepends=True):
        if not line.endswith(b"\n"):
            break
        row = json.loads(line, object_pairs_hook=b.unique)
        kind = (row["event"] if journal else row)["type"]
        if kind in ("call", "usage", "tool", "retry"):
            activity(kind)
        offset += len(line)
    return offset


def execute(files, plan, node, *, fire=None, cancelled=None, activity=None):
    """Only the SDK process receives the selected provider configuration."""
    profile = plan["round"]["pi"]
    check_runtime(profile)
    model = plan["model"]
    provider = model["provider"]
    task = json.loads(files["case/task.json"])
    budget = task["budget"]
    prompt = b"\n".join([files["PROMPT.md"]] +
                        [files[f"skills/{name}/SKILL.md"] for name in b.SKILLS])
    b.require((provider == "fireworks") == (fire is not None), "missing private Fireworks handoff")
    if fire:
        b.require(b.digest(b.read(b.ROOT / "fireworks.mjs")) == plan["code"]["fireworks.mjs"],
                  "different Fireworks adapter")
    request = b.encode(dict(**profile, provider=provider, modelId=model["snapshot"],
                            fireworks=fire,
                            thinking=plan["round"]["thinking"], budget=budget,
                            prompt=prompt.decode(), files={k: v.decode() for k, v in files.items()}))
    with tempfile.TemporaryDirectory() as tmp, tempfile.TemporaryFile() as pipe:
        env = {"HOME": tmp, "TMPDIR": tmp, "PI_CODING_AGENT_DIR": tmp, "LANG": "C.UTF-8"}
        key = PROVIDERS[provider]
        if key:
            b.require(bool(os.environ.get(key)), "configure the provider in the researcher environment")
            env[key] = os.environ[key]
        started = now()
        start = time.monotonic_ns()
        with subprocess.Popen([node, str(ADAPTER)], cwd=tmp, stdin=subprocess.PIPE,
                              env=env, stdout=pipe, stderr=subprocess.DEVNULL,
                              pass_fds=(fire["fd"],) if fire else (), start_new_session=True) as child:
            try:
                deadline = time.monotonic() + budget["seconds"]
                offset = 0
                fd = fire["fd"] if fire else pipe.fileno()
                send_request(child, request, deadline, cancelled)
                while True:
                    try:
                        remaining = max(0, deadline - time.monotonic())
                        child.wait(timeout=min(0.05, remaining) if activity or cancelled else remaining)
                    except subprocess.TimeoutExpired:
                        if (cancelled and cancelled.is_set()) or time.monotonic() >= deadline:
                            raise
                        if activity:
                            offset = progress(fd, offset, bool(fire), activity)
                    else:
                        break
                state = "infra" if child.returncode else None
            except BaseException as error:
                try:
                    os.killpg(child.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                child.wait()
                if not isinstance(error, subprocess.TimeoutExpired):
                    raise
                state = "infra" if cancelled and cancelled.is_set() else "timeout"
        elapsed = (time.monotonic_ns() - start + 999999) // 1000000
        finished = now()
        if activity:
            progress(fd, offset, bool(fire), activity)
        pipe.seek(0)
        raw = pipe.read(4 << 20)
    lines = raw.splitlines(keepends=True)
    events = [json.loads(line, object_pairs_hook=b.unique) for line in lines if line.endswith(b"\n")]
    if not events or events[0].get("type") != "ready":
        raise ValueError("Pi preflight failed before generation. Check model ID, Node and provider setup")
    expected = dict(type="ready", version=profile["version"], node=plan["runtime"]["node"],
                    provider=provider, modelId=model["snapshot"])
    b.require(events.pop(0) == expected, "Pi runtime changed")
    end = events.pop() if events and events[-1]["type"] in ("end", "error") else {}
    status = state or end.get("status", "infra")
    if elapsed > budget["seconds"] * 1000:
        status = "timeout"
    source = end.get("source", files[task["source"]].decode()).encode()
    note = end.get("note", "").encode()
    if status == "submitted" and (not source.strip() or not note.strip()
                                  or source == files[task["source"]] or len(note.decode().split()) > 250):
        status = "invalid"
    if fire:
        # The SDK flags actual dispatches only after an fsynced journal entry.
        # A killed process may have left a partial final line on stdout.
        from fireworks import journal_events
        events, transport = journal_events(fire["fd"])
        if (any(e.get("type") == "retry" for e in events)
                or sum(e["type"] == "call" for e in events) != sum(e["type"] == "usage" for e in events)):
            status = "infra"
    usage = reduce_events(events, status, elapsed, budget)
    telemetry = dict(started=started, finished=finished, events=events, usage=usage)
    if fire:
        telemetry["transport"] = transport
    return source, note, telemetry


def node_runtime():
    node = shutil.which("node")
    b.require(node and os.name == "posix", "install Node.js 22.19 or newer on a POSIX host")
    version = subprocess.check_output([node, "-p", "process.versions.node"], env={}, text=True).strip()
    b.require(tuple(map(int, version.split("."))) >= (22, 19, 0), "upgrade Node.js to 22.19 or newer")
    return node, version
