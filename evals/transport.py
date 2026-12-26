"""One trusted, pinned text adapter process per turn. Never retain raw process output."""
import contextlib
import json
import os
import secrets
import select
import signal
import subprocess
import sys
import tempfile
import time

import bench as b
from bench import require
from request_sets import pin

PROTOCOL = "eden-text-v1"
COUNTERS = ("input_tokens", "output_tokens", "cached_input_tokens", "reasoning_tokens",
            "active_ms", "billed_usd")
FAILURES = {"unverified", "provider_tool", "timeout", "connection", "local_resource", "protocol"}
POLICY = dict(fresh=True, tools=[], memory=False, history=False, external_context=False,
              retries=False)


class Interrupted(Exception):
    def __init__(self, reason, session=None, sent=False, usage=None):
        require(reason in FAILURES, "unknown failure")
        self.record = dict(reason=reason, session=session, sent=sent,
                           usage=usage or dict.fromkeys(COUNTERS))
        super().__init__(reason)


def consume(data, totals, deadline=False):
    """Read cumulative snapshots. A timeout may leave the last line incomplete."""
    if deadline and not data.endswith(b"\n"):
        data = data.rpartition(b"\n")[0]
    result, tool = None, False
    for line in data.splitlines():
        event = json.loads(line, object_pairs_hook=b.unique)
        if event["event"] in ("tool", "mcp_tool_call") or event.get("provider_tools", 0) != 0:
            tool = True
        if event["event"] in ("tool", "mcp_tool_call"):
            continue
        if event["event"] == "usage" or isinstance(event.get("reply"), dict):
            use = event if event["event"] == "usage" else event["reply"].get("usage", {})
            if use.get("tool_calls"):
                tool = True
            for k in COUNTERS:
                if use.get(k) is not None:
                    value = b.scalar(use[k], k != "billed_usd")
                    require(totals[k] is None or totals[k] <= value, "decreasing usage")
                    totals[k] = value
            if event["event"] == "usage":
                continue
        require(result is None, "multiple results")
        result = event
    if tool:
        return "provider_tool", None
    if deadline:
        return "timeout", None
    if result is None:
        return "connection", None
    name = result["event"]
    if name in ("timeout", "connection", "local_resource"):
        return name, None
    require(name in ("reply", "refusal") and result["provider_tools"] == 0,
            "unverified provider tools")
    return name, result.get("reply")


def acknowledge(process, deadline):
    data = bytearray()
    while len(data) < 2048:
        remaining = deadline - time.monotonic()
        if remaining <= 0 or not select.select([process.stdout], [], [], remaining)[0]:
            raise TimeoutError
        part = os.read(process.stdout.fileno(), 2048)
        if not part:
            break
        data.extend(part)
        if b"\n" in data:
            return json.loads(data, object_pairs_hook=b.unique)
    raise ValueError("missing session evidence")


def stop(process):
    try:
        os.killpg(process.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    process.wait()


@contextlib.contextmanager
def operator_pipe(program, key, env):
    """Only the kit's operator adapter may consume this one-shot credential pipe."""
    if key is None:
        yield ()
        return
    require(program.resolve() == b.ROOT / "openai_text.py" and
            key.isascii() and key.isprintable() and 1 <= len(key) <= 4096 and
            not any(c.isspace() for c in key), "unverified operator configuration")
    reader, writer = os.pipe()
    with os.fdopen(reader, "rb") as pipe:
        with os.fdopen(writer, "wb") as output:
            output.write(key.encode("ascii"))
        env["EDEN_OPERATOR_FD"] = str(pipe.fileno())
        yield (pipe.fileno(),)


def dispatch(program, expected, packet, seconds, sessions, validate, *, openai_key=None):
    """Obtain a fresh-session acknowledgement before transmitting any user bytes."""
    require(b.digest(b.read(program)) == expected, "changed adapter")
    deadline = time.monotonic() + seconds
    session, sent, expired = None, False, False
    totals = dict.fromkeys(COUNTERS)
    try:
        with tempfile.TemporaryDirectory() as home:
            env = dict(HOME=home, TMPDIR=home, PATH=os.defpath, XDG_CONFIG_HOME=home,
                       XDG_CACHE_HOME=home, XDG_DATA_HOME=home, XDG_STATE_HOME=home)
            with operator_pipe(program, openai_key, env) as fds, subprocess.Popen(
                    [sys.executable, "-IB", str(program.resolve())], cwd=home, pass_fds=fds,
                    env=env, start_new_session=True, stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as proc:
                try:
                    hello = dict(protocol=PROTOCOL, model=packet["model"],
                                 nonce=secrets.token_hex(16))
                    proc.stdin.write(b.encode(hello))
                    proc.stdin.flush()
                    ack = acknowledge(proc, deadline)
                    identity = b.sha(ack.pop("session_sha256"))
                    require(identity not in sessions and
                            b.encode(ack) == b.encode(dict(**hello, **POLICY)), "unverified session")
                    sessions.add(identity)
                    session = identity
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        raise TimeoutError
                    sent = True
                    try:
                        data, _ = proc.communicate(b.encode(packet), timeout=remaining)
                    except subprocess.TimeoutExpired as failure:
                        data, expired = failure.output or b"", True
                finally:
                    if proc.poll() is None or (sent and expired):
                        stop(proc)
                require(len(data) <= 2*b.LIMIT, "oversized adapter output")
                kind, reply = consume(data, totals, expired)
                if kind in FAILURES:
                    raise Interrupted(kind, session, sent, totals)
                if proc.returncode:
                    raise Interrupted("connection", session, sent, totals)
    except TimeoutError:
        raise Interrupted("timeout", session, sent, totals) from None
    except OSError:
        raise Interrupted("local_resource", session, sent, totals) from None
    except (TypeError, KeyError, ValueError, AttributeError):
        raise Interrupted("protocol" if sent else "unverified", session, sent, totals) from None

    for subset, total in (("cached_input_tokens", "input_tokens"),
                          ("reasoning_tokens", "output_tokens")):
        if totals[subset] is not None and (totals[total] is None or totals[subset] > totals[total]):
            raise Interrupted("protocol", session, sent, totals)
    if kind == "refusal":
        reply = empty(packet, "abstained", totals)
    else:
        # The adapter binds the provider result to the exact bytes it sent. A
        # mismatched receipt is a transport failure, never a candidate mistake.
        if not isinstance(reply, dict) or reply.get("input_sha256") != pin(packet["input"]):
            raise Interrupted("protocol", session, sent, totals)
        use = reply.get("usage")
        if not isinstance(use, dict):
            raise Interrupted("protocol", session, sent, totals)
        try:
            require(use.get("model_calls") == 1 and use.get("tool_calls") == 0,
                    "missing provider counters")
            require(use["status"] in ("submitted", "abstained", "invalid"), "bad provider status")
            use.update(totals)
        except (ValueError, TypeError, KeyError):
            raise Interrupted("protocol", session, sent, totals) from None
        try:
            validate(reply, packet)
            if use["status"] != "submitted":
                reply = empty(packet, use["status"], totals)
        except (TypeError, ValueError, KeyError):
            reply = empty(packet, "invalid", totals)
        kind = reply["usage"]["status"]
    return dict(session=session, outcome=kind, reply=reply, result=None)


def empty(packet, status, totals):
    return dict(source="", scope="", tests=[], action="submit", input_sha256=pin(packet["input"]),
                usage=dict(**totals, model_calls=1, tool_calls=0, status=status))


def remember(session, sessions):
    require(b.sha(session) not in sessions, "reused provider session")
    sessions.add(session)


def ledger(entries):
    """Count each provider dispatch once. Interrupted prefixes also occur in the final entry."""
    for i, item in enumerate(entries["interruptions"], 1):
        fault = item["failure"]
        yield dict(sequence="stop-" + str(i), outcome=fault["reason"], sent=fault["sent"],
                   **fault["usage"])
    for i, call in enumerate(entries["calls"], 1):
        yield dict(sequence=str(i), outcome=call["outcome"], sent=True,
                   **{k: call["reply"]["usage"][k] for k in COUNTERS})
