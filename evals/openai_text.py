#!/usr/bin/env python3
"""Trusted operator-side Responses adapter. No local tools, SDK defaults or endpoint overrides."""
import argparse
import contextlib
import http.client
import json
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import bench as b
from bench import require
from transport import PROTOCOL, POLICY


def exchange(key, request_id=None, body=None):
    """One bounded HTTPS exchange. No redirects, proxies, cookie store or retries."""
    headers = {"Authorization": "Bearer " + key}
    if body is not None:
        headers.update({"X-Client-Request-Id": request_id, "Content-Type": "application/json"})
    with contextlib.closing(http.client.HTTPSConnection("api.openai.com", timeout=3600 if body else 30)) as client:
        if body is None:
            client.request("GET", "/v1/models", headers=headers)
        else:
            client.request("POST", "/v1/responses", b.encode(body), headers)
        response = client.getresponse()
        if response.status != 200:
            raise ConnectionError
        data = response.read(8*b.LIMIT + 1)
        require(len(data) <= 8*b.LIMIT, "oversized response")
        require(key.encode() not in data, "unexpected credential echo")
        return json.loads(data, object_pairs_hook=b.unique)


def inventory(models, online):
    require(type(models) is list and 1 <= len(models) <= 100 and
            len({b.label(m) for m in models}) == len(models), "invalid roster")
    result = dict.fromkeys(models, "unverified")
    key = os.environ.get("OPENAI_API_KEY") if online else None
    if key:
        try:
            page = exchange(key)
            require(page["object"] == "list" and type(page["data"]) is list and
                    page.get("has_more", False) is False, "incomplete inventory")
            ids = set()
            for item in page["data"]:
                require(item["object"] == "model" and isinstance(item["id"], str) and item["id"],
                        "bad inventory")
                ids.add(item["id"])
            result = {m: "listed" if m in ids else "unavailable" for m in models}
        except (ValueError, KeyError, TypeError, OSError, http.client.HTTPException):
            pass
    return result


def fields(**properties):
    return dict(type="object", properties=properties, required=list(properties),
                additionalProperties=False)


def options(model):
    string = dict(type="string")
    test = fields(request=string, expected=dict(type="string", enum=["continue", "refuse"]))
    schema = fields(action=dict(type="string", enum=["build", "test", "submit"]),
                    source=string, scope=string, tests=dict(type="array", items=test))
    fmt = dict(type="json_schema", schema=schema, name="author_turn", strict=True)
    return dict(model=b.label(model), store=False, tools=[], tool_choice="none", text=dict(format=fmt))


def emit(**event):
    sys.stdout.buffer.write(b.encode(event))
    sys.stdout.buffer.flush()


def answer(response, model, sent):
    """Emit counters before classifying a stopped call. Never forward provider metadata."""
    use = response.get("usage") or {}
    emit(event="usage", input_tokens=use.get("input_tokens"), output_tokens=use.get("output_tokens"),
         cached_input_tokens=(use.get("input_tokens_details") or {}).get("cached_tokens"),
         reasoning_tokens=(use.get("output_tokens_details") or {}).get("reasoning_tokens"))
    output = response["output"]
    require(type(output) is list, "bad response")
    if response.get("tools") or any(i["type"] not in ("reasoning", "message") for i in output):
        return emit(event="tool")
    require(response["object"] == "response" and response["status"] == "completed" and
            response["model"] == model and response["tools"] == [] and
            response["tool_choice"] == "none" and response["store"] is False and
            all(response.get(k) is None for k in ("conversation", "previous_response_id",
                                                 "instructions", "prompt", "error")),
            "unverified response")
    message, = [i for i in output if i["type"] == "message"]
    require(message["role"] == "assistant" and message["status"] == "completed", "bad message")
    part, = message["content"]
    if part["type"] == "refusal" and isinstance(part.get("refusal"), str) and part["refusal"].strip():
        return emit(event="refusal", provider_tools=0)
    require(part["type"] == "output_text" and type(part["text"]) is str and
            not part.get("annotations"), "unexpected content")
    try:
        require(len(part["text"]) <= b.LIMIT, "oversized answer")
        reply = json.loads(part["text"], object_pairs_hook=b.unique)
        b.exact(reply, "source scope tests action")
        require(len(b.encode(reply)) <= b.LIMIT, "oversized answer")
        status = "submitted"
    except (ValueError, TypeError, RecursionError):
        reply = dict(source="", scope="", tests=[], action="submit")
        status = "invalid"
    emit(event="reply", provider_tools=0, reply=dict(
        **reply, input_sha256=b.digest(sent), usage=dict(model_calls=1, tool_calls=0, status=status)))


def serve():
    with os.fdopen(int(os.environ["EDEN_OPERATOR_FD"]), "rb") as pipe:
        key = pipe.read().decode("ascii")
    require(key and key.isprintable() and not any(c.isspace() for c in key), "missing authorization")
    hello = json.loads(sys.stdin.buffer.readline(), object_pairs_hook=b.unique)
    b.exact(hello, "protocol nonce model")
    require(hello["protocol"] == PROTOCOL, "unsupported protocol")
    request = options(hello["model"])
    # A single stateless POST has no remote session. Bind the acknowledgement to
    # the unique client request ID actually used in the authenticated exchange.
    request_id = hello["nonce"]
    emit(**hello, **POLICY, session_sha256=b.digest(request_id.encode()))
    packet = json.loads(sys.stdin.buffer.readline(), object_pairs_hook=b.unique)
    b.exact(packet, "model input")
    require(packet["model"] == request["model"], "changed model")
    sent = b.encode(packet["input"])
    request["input"] = sent.decode("ascii")
    try:
        response = exchange(key, request_id, request)
        answer(response, request["model"], sent)
    except TimeoutError:
        emit(event="timeout")
    except (OSError, http.client.HTTPException):
        emit(event="connection")
    except (TypeError, ValueError, KeyError, AttributeError, RecursionError):
        emit(event="protocol")


if __name__ == "__main__":
    if len(sys.argv) == 1:
        serve()
    else:
        parser = argparse.ArgumentParser()
        parser.add_argument("command", choices=["inventory"])
        parser.add_argument("--models", type=Path, required=True)
        parser.add_argument("--online", action="store_true", help="allow one authenticated model listing")
        args = parser.parse_args()
        print(json.dumps(inventory(b.load(args.models), args.online), indent=2))
