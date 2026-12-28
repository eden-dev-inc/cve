#!/usr/bin/env python3
"""Compare ordinary HTTP/1 inputs in a local aiohttp receiver and the Eden emulator."""

import argparse
import asyncio
import hashlib
import json
from pathlib import Path
import platform
import runpy
import shutil
import tempfile


def digest(data):
    return hashlib.sha256(data).hexdigest()


def require(condition, message):
    if not condition:
        raise ValueError(message)


def examples():
    """Keep the application inputs independent of the modules' decisions."""
    cases = {}

    def add(name, path, value, headers="", body="", host="docs.example.invalid"):
        method = "POST" if body else "GET"
        if body:
            headers += f"Content-Length: {len(body.encode('ascii'))}\r\n"
        request = f"{method} {path} HTTP/1.1\r\nHost: {host}\r\n{headers}\r\n{body}"
        require(name not in cases, f"Duplicate case {name}")
        cases[name] = (request, digest(value.encode("ascii")))

    for size in (48, 127, 128, 129):
        left = (size - 29) // 2
        host = "billing.team." + "a" * left + "." + "b" * (size - 30 - left) + ".example.invalid"
        require(len(host) == size and max(map(len, host.split("."))) <= 63, "Invalid example host")
        add(f"hostname-{size}", "/status", host, host=host)
    for size in (16, 1023, 1024, 1025):
        label = ("approved-" * 200)[:size]
        add(f"label-{size}", "/info", label, f"X-Sample-Label: {label}\r\n")
    for size in (256, 4095, 4096, 4097):
        value = "e" * (size - len("note="))
        add(f"form-{size}", "/submit", value,
            "Content-Type: application/x-www-form-urlencoded\r\n", "note=" + value)
        start = '--EdenExample\r\nContent-Disposition: form-data; name="note"\r\n\r\n'
        end = "\r\n--EdenExample--\r\n"
        value = "p" * (size - len(start) - len(end))
        add(f"multipart-{size}", "/upload2", value,
            "Content-Type: multipart/form-data; boundary=EdenExample\r\n", start + value + end)

    text = ("Quarterly report. " * 250)[:4097]
    for name, headers in (
        ("plain", "Content-Type: text/plain"),
        ("parameter", 'Content-Type: text/plain; description="multipart/form-data"'),
        ("report", "Content-Type: text/plain\r\nX-Report-Format: multipart/form-data"),
        ("identity", "Content-Type: text/plain\r\nContent-Encoding: identity"),
    ):
        add(name, "/documents", text, headers + "\r\n", text)
    require(len({request for request, _ in cases.values()}) == len(cases) == 20,
            "Expected 20 distinct HTTP/1 requests")
    return cases


async def send_one(socket, request):
    reader, writer = await asyncio.open_unix_connection(socket)
    try:
        writer.write(request.encode("ascii"))
        await writer.drain()
        head = await reader.readuntil(b"\r\n\r\n")
        require(head.startswith(b"HTTP/1.1 200 "), "Receiver refused an ordinary request")
        fields = head.lower().split(b"\r\n")
        require(b"content-length: 64" in fields, "Unexpected receiver acknowledgement")
        return (await reader.readexactly(64)).decode("ascii")
    finally:
        writer.close()
        await writer.wait_closed()


async def application(cases, root):
    """Use a private Unix socket. No Sphinx listener or network target is involved."""
    import aiohttp
    from aiohttp import http_parser, web, web_protocol

    app = web.Application(client_max_size=16384)
    status = web.Application(client_max_size=16384)
    hits = []

    async def receive(request):
        if request.path == "/status":
            require(request.app is status, "Domain route did not match")
            value = request.host.encode("ascii")
        elif request.path == "/info":
            value = request.headers["X-Sample-Label"].encode("ascii")
        elif request.path == "/documents":
            require(request.content_type == "text/plain", "Unexpected document type")
            value = await request.read()
        else:
            form = await request.post()
            require(list(form.keys()) == ["note"], "Unexpected form fields")
            value = form["note"].encode("ascii")
        hits.append(digest(value))
        return web.Response(body=hits[-1].encode("ascii"))

    status.router.add_get("/status", receive)
    app.add_domain("*.team.*.example.invalid", status)
    app.router.add_get("/info", receive)
    for path in ("/submit", "/upload2", "/documents"):
        app.router.add_post(path, receive)
    runner = web.AppRunner(app, access_log=None, shutdown_timeout=1)
    await runner.setup()
    socket = str(root / "http.sock")
    try:
        await web.UnixSite(runner, socket).start()
        for name, (request, expected) in cases.items():
            actual = await asyncio.wait_for(send_one(socket, request), timeout=5)
            require(actual == expected, f"Parsed value mismatch for {name}")
        require(hits == [value for _, value in cases.values()], "Unexpected delivery order or count")
    finally:
        await runner.cleanup()
    parser = web_protocol.HttpRequestParser
    require(parser is http_parser.HttpRequestParser, "Inconsistent request parser")
    return dict(aiohttp=aiohttp.__version__, python=platform.python_version(),
                parser=parser.__module__, matched=len(hits), parsed_sha256=dict(zip(cases, hits)))


def modules(cases, root):
    """Use the branch's project and SDK checks, then test one module at a time."""
    import local_projects as local

    scripts = Path(__file__).resolve().parent
    driver = runpy.run_path(str(scripts / "measure-projects.py"))
    sdk = runpy.run_path(str(scripts / "prepare-sdk-catalogue.py"))
    catalogue = sdk["catalogue"]()
    sdk["verify_index"](catalogue)
    recorded = local.current_results()
    bindings = local.controls(local.CONTROLS)
    shutil.copytree(local.PROJECTS / "sdk", root / "sdk")
    local.verify_sdk(root / "sdk")
    tool = shutil.which("eden")
    require(tool, "Install the signed Eden CLI and check your PATH")
    executable = Path(tool).resolve()
    cli = driver["identify"](executable, root)
    require(cli == recorded["cli"], "Use the CLI from proof/release-target.json for this checkout")
    # Ordinary requests may exceed a documented rule even when the receiver accepts them.
    refusals = {
        "CVE-2026-128124": ["hostname-129"],
        "CVE-2026-128126": [],
        "CVE-2026-128127": ["multipart-4097"],
        "CVE-2026-128130": [],
        "CVE-2026-128131": [],
    }
    checks = {}
    for name, denied in refusals.items():
        require(set(denied) <= cases.keys(), f"Unknown refusal for {name}")
        vectors = [{"request": request, "expected": "refuse" if label in denied else "continue"}
                   for label, (request, _) in cases.items()]
        sample = dict(vectors=vectors, artifact_sha256=recorded["checks"][name]["artifact_sha256"],
                      decisions_sha256=digest(bytes(label in denied for label in cases)))
        sample["vectors_sha256"] = digest(local.sample_bytes(sample))
        row, source = catalogue[name]
        measured = driver["measure"](executable, cli["version"], root, row, source, bindings[name],
                                     recorded["rustc_sha256"], sample=sample)
        require(measured["expected_refusals"] == len(denied), f"Refusal count changed for {name}")
        checks[name] = dict(measured, refused_examples=denied)
    require(local.digest(local.read(executable)) == cli["binary_sha256"], "CLI changed during test")
    return dict(cli=cli, sdk_sha256=local.ARCHIVE, checks=checks)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=["application", "modules"])
    args = parser.parse_args()
    cases = examples()
    with tempfile.TemporaryDirectory() as scratch:
        root = Path(scratch)
        if args.mode == "application":
            result = asyncio.run(application(cases, root))
        else:
            result = modules(cases, root)
    requests = {key: digest(raw.encode("ascii")) for key, (raw, _) in cases.items()}
    print(json.dumps(dict(mode=args.mode, request_sha256=requests, result=result,
                          installed=False, tier=None), indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
