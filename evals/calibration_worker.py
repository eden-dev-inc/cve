"""Local checks for fictional controls. No model client runs inside a worker."""
import json
import os
from pathlib import Path
import re
import tempfile

import author_tools
import bench as b
import calibration_cases as cases
import sdk_evaluator as sdk
from bench import require
from service_outcomes import pin


def prepare(eden, archive, *, synthetic=False):
    require(os.geteuid() != 0, "use an unprivileged builder")
    author_tools.prepare(eden, archive, synthetic=synthetic)
    compiler = Path.home() / ".rustup/toolchains" / author_tools.TOOLCHAIN / "bin/rustc"
    require(b.digest(b.read(compiler, 1024 * 1024)) == sdk.RUSTC, "wrong SDK compiler")
    # Exercise the observer before consuming any sessions.
    sdk.worker(["--ro-bind", "/usr/bin", "/usr/bin"], ["/usr/bin/true"])
    return eden.resolve(), archive


def observe(source, rows, archive):
    """Feed the unchanged source every completion and both orders of the split probes."""
    try:
        sdk.check_source(source)
    except ValueError:
        return "unsupported_source", []
    lines = [sdk.encode_request(x["request"]) for x in rows]
    lines.extend(sdk.encode_request(cases.prefix(x["request"])) for x in rows if x["split"])
    require(len(lines) == len(set(lines)), "duplicate observation")
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        try:
            if not sdk.compile_source(root, source, archive):
                return sdk.COMPILE_ERROR, []
        except sdk.InvalidDecisionMask:
            return sdk.INVALID_DECISION_MASK, []
        forward = sdk.decisions(root / "observe", lines)
        reverse = sdk.decisions(root / "observe", lines[::-1])
    if forward != reverse[::-1]:
        return "order_disagreement", []
    early = iter(forward[len(rows):])
    return "observed", [dict(full=full, prefix=next(early) if row["split"] else None)
                        for row, full in zip(rows, forward[:len(rows)], strict=True)]


def final(callback):
    early = callback["prefix"]
    return callback["full"] if early in (None, "need_more") else early


def examples(rows, observed):
    require(all(row["practice"] and not row["selected"] for row in rows), "expected practice only")
    failures = []
    if observed:
        for row, call in zip(rows, observed, strict=True):
            first = "need_more" if row["split"] else None
            if row["expected"] != final(call) or first != call["prefix"]:
                raw = cases.wire(row["request"])
                cut = raw.index("\r\n\r\n") if row["split"] else None
                failures.append(dict(request=raw, first_fragment_bytes=cut, expected_prefix=first,
                                     observed_prefix=call["prefix"], expected_final=row["expected"],
                                     observed_final=final(call)))
                if len(failures) == 5:
                    break
    return failures


def imports(project, digest):
    """Read only the dynamic symbol table of the exact rejected artifact. Never load it."""
    path = project / "patches/patch.bin"
    require(not path.parent.is_symlink() and b.digest(b.read(path, 1024 * 1024)) == digest,
            "unexpected CLI artifact")
    table = sdk.worker(["--ro-bind", "/usr/bin", "/usr/bin", "--ro-bind", str(path), "/module"],
                       ["/usr/bin/readelf", "-W", "--dyn-syms", "/module"])
    names = re.findall(rb"\bUND[ \t]+([A-Za-z_][A-Za-z0-9_]{0,45})[ \t]*$", table, re.M)
    return sorted({name.decode("ascii") for name in names})[:8]


def invoke(eden, project, action):
    result = author_tools.isolated(eden, project, action, 75)
    marker, _, err = result.stderr.partition(b"\n")
    require(marker == b"Author CLI started" and result.returncode >= 0 and
            not err.startswith(b"bwrap:"), "author environment failed")
    if result.returncode:
        return None, (err + result.stdout)[:2000].decode(errors="replace")
    receipt = json.loads(result.stdout.strip().splitlines()[-1], object_pairs_hook=b.unique)
    require(receipt["sdk_sha256"] == b.HTTP_013["sdk_sha256"] and
            receipt["qualification"] == "unsigned", "wrong SDK or qualification")
    return receipt, None


def vectors_for(rows, observed):
    return [dict(request=cases.wire(row["request"]), expected=call["full"])
            for row, call in zip(rows, observed, strict=True) if call["full"] in ("continue", "refuse")]


def binary(source, rows, observed, tools, previous=None, *, all_vectors=False, synthetic=False):
    """The CLI checks SDK parity on complete inputs. Observer agreement is never the answer key."""
    eden, archive = tools
    if synthetic:
        vectors = observed  # Full requests with exact observed offers, verified by the CLI.
        version = "2.42.3"
    else:
        vectors = vectors_for(rows, observed)
        version = "2.41.1"
    if previous is None and not all_vectors:
        vectors = vectors[:1]  # Only one practice vector is needed for isolated compatibility.
    with tempfile.TemporaryDirectory() as tmp:
        project = Path(tmp) / "project"
        for name, data in b.sdk_files(archive, b.HTTP_013).items():
            if name.startswith("sdk/") or name in ("release.json", "rust-toolchain.toml",
                                                    "build-pinned-sdk.sh", "Cargo.toml",
                                                    "proof-toolchain.json"):
                b.save(project / "sdk" / name, data)
        b.save(project / "patch.toml", b.read(b.ROOT / "http-013/patch.toml"))
        b.save(project / "src/lib.rs", source.encode())
        b.save(project / "vectors.json", b.encode([]))
        build, error = invoke(eden, project, "build")
        if not build:
            require(previous is None, "previous build no longer compiles")
            return dict(status="build_failed", diagnostic=error)
        require(build["operation"] == "patch_compile", "missing compile receipt")
        digest = b.sha(build["artifact_sha256"])
        if previous:
            require(digest == previous["artifact_sha256"], "changed CLI binary")
        info = dict(status="built", artifact_sha256=digest, runtime=None, code=None, batches=[])
        for offset in range(0, len(vectors), 50):
            batch = vectors[offset:offset+50]
            (project / "vectors.json").write_bytes(b.encode(batch))
            test, error = invoke(eden, project, "test")
            if not test:
                return dict(info, status="unconfirmed", diagnostic=error)
            require(test["operation"] == "patch_test" and test["cli_version"] == version and
                    test["artifact_sha256"] == digest and test["source_sha256"] == b.digest(source.encode())
                    and test["vectors_sha256"] == pin(batch) and test["cases_passed"] == len(batch),
                    "CLI replay identity mismatch")
            runtime = test["runtime"]
            require(runtime["status"] in ("isolated_compatible", "blocked") and
                    runtime["profile"] == "http1-sdk-isolated-v1", "unknown runtime check")
            status = dict(runtime=runtime["status"], code=runtime.get("code"))
            earlier = previous or info
            require(not earlier["runtime"] or all(earlier[k] == v for k, v in status.items()),
                    "runtime result changed")
            info.update(status)
            info["batches"].append(test)
        if info["code"] == "PATCH_MODULE_INVALID":
            names = imports(project, digest)
            info["diagnostic"] = ("External symbols in this binary: " + ", ".join(names)
                                  if names else "No specific cause established.")
        return info


def practice(answer, rows, tools):
    if not answer:
        return dict(observer="no_source", build=dict(status="no_source"), calls=[])
    source = answer["source"]
    status, calls = observe(source, rows, tools[1])
    if status in ("unsupported_source", "order_disagreement"):
        build = dict(status=status)
    else:
        build = binary(source, rows if calls else [], calls, tools)
    return dict(observer=status, build=build, calls=calls)


def feedback(answer, rows, check):
    build = {k: v for k, v in check["build"].items() if k in ("status", "diagnostic", "runtime", "code")}
    return dict(source=answer["source"] if answer else "", scope=answer["scope"] if answer else "",
                build=dict(build, observer=check["observer"]), practice=examples(rows, check["calls"]))


def hidden(answer, rows, tools, check):
    require(all(x["selected"] and not x["practice"] for x in rows), "expected hidden panel")
    if check["observer"] != "observed":
        return dict(observer=check["observer"], parity=None, calls=[])
    source = answer["source"]
    status, calls = observe(source, rows, tools[1])
    parity = None
    if calls and check["build"]["status"] == "built":
        parity = binary(source, rows, calls, tools, check["build"])
    if check["build"]["status"] == "unconfirmed" or (parity and parity["status"] == "unconfirmed"):
        return dict(observer="cli_disagreement", parity=parity, calls=[])
    return dict(observer=status, parity=parity, calls=calls)
