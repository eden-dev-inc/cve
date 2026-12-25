"""Opt-in ChatGPT CLI calibration only. This is deliberately not a registered adapter."""
import hashlib
import json
import math
import os
from pathlib import Path
import re
import shutil
import signal
import subprocess
import tempfile
import time

import bench as b
import comparative
import openai_text
import recording
from bench import require
from service_outcomes import pin, verified

INSTRUCTIONS = ("Return one source submission for the fictional business application in the JSON. "
                "Use only its brief, Eden skill and own_work if present. Do not use tools, files, "
                "network or other agents. Do not include test examples. Leave tests empty.")
FLAGS = ["exec", "--ignore-user-config", "--no-subagents", "--web-search", "disabled",
         "--no-read-memories", "--ephemeral", "--reasoning-summary", "none",
         "--sandbox", "read-only", "--skip-git-repo-check", "--json",
         "-c", "project_doc_max_bytes=0", "-c", "developer_instructions=" + json.dumps(INSTRUCTIONS)]
for feature in ("apps", "plugins", "shell_tool", "unified_exec", "hooks", "memories",
                "multi_agent_v2", "code_mode", "skill_search", "skill_mcp_dependency_install"):
    FLAGS.extend(["--disable", feature])
SCHEMA = openai_text.options("example")["text"]["format"]["schema"]
SCHEMA["properties"]["action"]["enum"] = ["submit"]
SCHEMA["properties"]["tests"]["maxItems"] = 0
STOP = {"transport", "timeout", "tool", "interrupted"}
DIAGNOSTICS = ("rate limit", "usage limit", "quota exceeded", "not logged in", "unauthorized",
               "unsupported model", "invalid schema", "unexpected argument", "connection failed",
               "reconnecting", "retrying", "not supported", "permission denied")


def environment(tmp):
    # Only the signed-in client uses its normal login. No inherited API keys or provider settings.
    home = Path(os.environ.get("CODEX_HOME", Path.home() / ".codex")).resolve()
    return dict(CODEX_HOME=str(home), HOME=tmp, TMPDIR=tmp, PATH=os.defpath, LANG="C.UTF-8",
                XDG_CONFIG_HOME=tmp, XDG_CACHE_HOME=tmp, XDG_STATE_HOME=tmp,
                TOKIO_WORKER_THREADS="1", RAYON_NUM_THREADS="1")


def client():
    program = shutil.which("codex")
    require(program, "install the signed-in Codex CLI")
    binary = Path(program).resolve(strict=True)
    with tempfile.TemporaryDirectory() as tmp:
        def probe(*args):
            result = subprocess.run([binary, *args], cwd=tmp, env=environment(tmp), timeout=15,
                                    stdin=subprocess.DEVNULL, capture_output=True)
            require(result.returncode == 0, "check Codex and ChatGPT sign-in outside the recorder")
            return (result.stdout + result.stderr).decode(errors="replace").strip()

        version = probe("--version")
        require(re.fullmatch(r"codex-cli [0-9.]+", version), "unrecognized Codex client")
        require(probe("login", "status") == "Logged in using ChatGPT", "ChatGPT sign-in required")
    with binary.open("rb") as stream:
        return binary, dict(version=version, sha256=hashlib.file_digest(stream, "sha256").hexdigest())


def submission(text):
    try:
        obj = json.loads(text, object_pairs_hook=b.unique)
        b.exact(obj, "action source scope tests")
        require(obj["action"] == "submit" and obj["tests"] == [], "unexpected author action")
        require(type(obj["scope"]) is str and type(obj["source"]) is str and
                obj["source"].strip() and len(b.encode(obj)) <= b.LIMIT // 2, "invalid answer")
        obj["source"].encode("utf-8")
        return obj
    except (TypeError, ValueError, RecursionError):
        return None


def parse(raw, stderr, code, stopped, elapsed, final=None):
    """Keep only a final submission, hashes and numeric receipts. Never persist client logs."""
    snapshots, threads, answers, tools = [], [], [], set()
    started = 0
    fault = False
    diagnostics = stderr.decode(errors="replace").lower()
    for pos, line in enumerate(raw.splitlines()):
        try:
            event = json.loads(line, object_pairs_hook=b.unique)
            kind = event["type"]
            if kind == "thread.started":
                threads.append(b.label(event["thread_id"]))
            elif kind == "turn.started":
                started += 1
            elif kind == "turn.completed":
                require(isinstance(event["usage"], dict), "missing usage")
                snapshots.append(event["usage"])
            elif kind in ("item.started", "item.completed", "item.updated"):
                item = event["item"]
                if item["type"] not in ("agent_message", "reasoning", "error"):
                    tools.add(str(item.get("id", pos)))
                elif item["type"] == "error":
                    diagnostics += str(item.get("message", "")).lower()
                    fault = True
                elif kind == "item.completed" and item["type"] == "agent_message":
                    require(isinstance(item["text"], str), "invalid agent message")
                    answers.append(item["text"])
            else:
                fault = True
                diagnostics += line.decode(errors="replace").lower()
        except (ValueError, TypeError, KeyError, RecursionError):
            fault = True

    def count(key):
        values = [s.get(key) for s in snapshots]
        if values and all(type(n) is int and 0 <= n <= 10**15 for n in values):
            return sum(values)
        return None

    counters = {key: count(key) for key in comparative.TOKENS}
    if counters["reasoning_tokens"] is None:
        counters["reasoning_tokens"] = count("reasoning_output_tokens")
    labels = [x for x in DIAGNOSTICS if x in diagnostics]
    session = pin(threads[0]) if len(threads) == 1 else None
    status, answer = stopped or "transport", None
    if tools:
        status = "tool"
    elif (not stopped and not fault and not code and session and started == 1
          and len(snapshots) == 1 and not labels):
        # A single turn can include progress messages. Only the client's final
        # output is eligible and it must match the last completed message.
        if final is None or not answers:
            labels.append("missing final message")
        elif final.strip() != answers[-1].strip():
            labels.append("final message mismatch")
        else:
            answer = submission(final)
            status = "submitted" if answer else "invalid"
            if not answer:
                labels.append("final message did not satisfy the submission schema")
    usage = dict(**counters, wall_ms=elapsed, model_calls=1, tool_calls=len(tools),
                 billed_usd=None, status=status if status in ("submitted", "invalid", "timeout") else "infra")
    return dict(outcome=status, session_sha256=session, usage=usage, answer=answer,
                message_sha256=[pin(text.strip()) for text in answers],
                final_sha256=pin(final.strip()) if final is not None else None,
                exit_code=code, diagnostics=labels, snapshots=len(snapshots))


def execute(binary, model, request, timeout):
    with tempfile.TemporaryDirectory() as tmp:
        (Path(tmp) / "answer.json").write_bytes(b.encode(SCHEMA))
        args = [binary, *FLAGS, "--model", model, "--output-schema", "answer.json",
                "--output-last-message", "final.json", "-"]
        started = time.monotonic()
        stopped = None
        with subprocess.Popen(args, cwd=tmp, env=environment(tmp), start_new_session=True,
                              stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as proc:
            try:
                out, err = proc.communicate(request, timeout=timeout)
            except (subprocess.TimeoutExpired, KeyboardInterrupt) as exc:
                stopped = "timeout" if isinstance(exc, subprocess.TimeoutExpired) else "interrupted"
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                out, err = proc.communicate()
        elapsed = math.ceil((time.monotonic() - started) * 1000)
        try:
            final = b.read(Path(tmp) / "final.json").decode()
        except (OSError, ValueError):
            final = None
        return parse(out, err, proc.returncode, stopped, elapsed, final)


def collect(folder, study, key, request, binary, timeout):
    """Reserve once before dispatch. Interrupted directories never authorize retries."""
    folder.mkdir(mode=0o700, parents=True)
    raw = b.encode(request)
    recording.keep(folder, ".", {"input.json": raw})
    title = comparative.title(study, *key)
    with recording.capture(folder / "terminal.cast", title) as (activity, finish):
        events = []

        def mark(kind):
            events.append({"type": kind})
            activity(kind)

        mark("call")
        reply = execute(binary, key[1], raw, timeout)
        if reply["snapshots"]:
            mark("usage")
        if reply["usage"]["tool_calls"]:
            mark("tool")
        entry = dict(**reply, key=list(key), study=study, input_sha256=b.digest(raw), events=events)
        entry["cast_sha256"] = finish(entry["usage"], recording.receipt(entry))
        recording.keep(folder, ".", {"attempt.json": b.encode(entry)})
    return entry


def verify(folder, study, key, request, sessions, entry_sha256):
    record = verified(folder / "attempt.json", entry_sha256)
    raw = b.read(folder / "input.json")
    require(record["study"] == study and record["key"] == list(key) and raw == b.encode(request)
            and b.digest(raw) == record["input_sha256"], "changed participant input or schedule")
    session = record["session_sha256"]
    if session:
        require(b.sha(session) not in sessions, "reused session")
        sessions.add(session)
    if record["outcome"] == "submitted":
        require(session and not record["usage"]["tool_calls"] and record["snapshots"] == 1
                and record["message_sha256"] and b.sha(record["final_sha256"]) == record["message_sha256"][-1]
                and record["answer"] and submission(b.encode(record["answer"])) == record["answer"],
                "invalid submission receipt")
    else:
        require(record["answer"] is None and record["outcome"] in STOP | {"invalid"},
                "invalid interrupted attempt")
    recording.verify(folder / "terminal.cast", record["cast_sha256"], comparative.title(study, *key),
                     record["usage"], recording.receipt(record), record["events"])
    return record
