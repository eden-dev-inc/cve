"""Offline advisory grader. Only source errors and actual decisions count against a patch."""
import json
import os
import re
import subprocess
import tempfile
from pathlib import Path

import author_tools
import bench as b
from bench import require

DRIVER = "http-013/observe.rs"
RUSTC = "f6636ed825b134896bdbff0b433a0d064df766971b8b6610db5e18165d166aee"
COMPILE_ERROR = "source_compile_error"
INVALID_DECISION_MASK = "invalid_decision_mask"
SOURCE_ERRORS = {COMPILE_ERROR: "compile_error", INVALID_DECISION_MASK: INVALID_DECISION_MASK}
# HTTP token characters except the observer's delimiter.
TOKEN = re.compile(r"[A-Za-z0-9!#$%&'*+.^_\x60~-]+")


def valid_header(field):
    if not isinstance(field, str) or "|" in field:
        return False
    name, colon, value = field.partition(":")
    return bool(colon and TOKEN.fullmatch(name) and
                value.isascii() and value.replace("\t", " ").isprintable())


def encode_request(request):
    """Unambiguous, bounded HTTP/1 subset shared by registration and measurement."""
    b.exact(request, "method target headers body_hex complete")
    method, target, headers, body, complete = (
        request[k] for k in ("method", "target", "headers", "body_hex", "complete"))
    require(type(complete) is bool and isinstance(headers, list) and
            isinstance(body, str) and re.fullmatch(r"(?:[0-9a-f]{2})*", body) and
            (complete or (headers and not body)), "unsupported HTTP observation")
    require(isinstance(method, str) and TOKEN.fullmatch(method) and
            isinstance(target, str) and target and target.isascii() and target.isprintable() and
            "|" not in target and " " not in target and
            all(map(valid_header, headers)), "unsupported HTTP field")
    line = "|".join(["0" if complete else "-1", method, target, body, *headers])
    require(len(line) <= 65536, "observation too large")
    return line


def validate_panel(rows):
    lines = [encode_request(row["request"]) for row in rows]
    require(all(r["request"]["complete"] == (r["role"] != "incomplete") for r in rows),
            "observation completeness differs from review role")
    require(len(lines) == len(set(lines)) == 100, "expected 100 different HTTP observations")
    return lines


def check_source(source):
    # Compile the original bytes in their own crate. The compiler enforces safe Rust.
    # An unsupported capability is a grader limitation, never a negative observation.
    other = re.sub(r"(?m)^[ \t]*#!\[\s*(?:no_std|forbid\(\s*unsafe_code\s*\))\s*\][ \t]*\r?$",
                   "", source)
    require(not re.search(r'#!\s*\[|#\s*\[\s*path\b|\b(?:unsafe|extern)\b|'
                          r'\b(?:env|option_env|include|include_bytes|include_str)\s*!', other),
            "unsupported SDK input, stop grading")


class InvalidDecisionMask(ValueError):
    """The observer's compile-time assertion rejected the candidate's mask."""


class ObserverCompileError(ValueError):
    """The SDK driver did not compile. Its failure alone cannot classify the submission."""


def candidate_error(stderr, unit):
    """Require a primary rustc error for this compilation. Fail closed on mixed failures."""
    found = False
    for line in stderr:
        try:
            record = json.loads(line)
        except (UnicodeError, ValueError):
            return False
        if not isinstance(record, dict):
            return False
        if record.get("level") != "error":
            continue
        if not record.get("spans") and record.get("message", "").startswith("aborting due to "):
            continue
        if not any(s.get("is_primary") and s.get("file_name") == unit for s in record.get("spans", [])):
            return False
        if unit == "observe.rs" and not (
                (record.get("code") or {}).get("code") == "E0080" and
                record.get("message") == "evaluation panicked: assertion failed: valid_decision_mask"):
            return False
        found = True
    return found


def worker(mounts, command, data=b"", *, compilation=None):
    """No shared home, repository, environment, devices or network. Bound both streams."""
    sandbox = ["bwrap", "--new-session", "--die-with-parent", "--unshare-all",
               "--clearenv", "--cap-drop", "ALL", "--ro-bind", "/usr/lib", "/usr/lib",
               "--ro-bind", "/usr/lib64", "/usr/lib64", "--symlink", "usr/lib", "/lib",
               "--symlink", "usr/lib64", "/lib64"]
    with tempfile.TemporaryFile() as out, tempfile.TemporaryFile() as err:
        result = subprocess.run(["prlimit", "--fsize=16777216", "--", *sandbox,
                                 *mounts, *command], input=data, stdout=out, stderr=err,
                                timeout=40 if compilation else 6, env={"PATH": os.defpath})
        if result.returncode:
            if compilation and result.returncode == 1:
                err.seek(0)
                if candidate_error(err, compilation):
                    if compilation == "observe.rs":
                        raise InvalidDecisionMask(INVALID_DECISION_MASK)
                    return None
                if compilation == "observe.rs":
                    raise ObserverCompileError("SDK worker failed, stop grading")
            raise ValueError("SDK worker failed, stop grading")
        out.seek(0)
        return out.read()


def compile_source(root, source, sdk, *, synthetic=False):
    compiler = Path.home()/".rustup/toolchains"/author_tools.TOOLCHAIN
    require(b.digest(b.read(compiler/"bin/rustc", 1024 * 1024)) == RUSTC, "wrong SDK compiler")
    for name, data in b.sdk_files(sdk, b.HTTP_013).items():
        if name.startswith("sdk/"):
            b.save(root/name, data)
    b.save(root/"candidate.rs", source.encode())
    b.save(root/"observe.rs", b.read(b.ROOT/DRIVER))
    mounts = ["--ro-bind", "/usr/bin", "/usr/bin", "--symlink", "usr/bin", "/bin",
              "--ro-bind", "/usr/libexec/gcc", "/usr/libexec/gcc",
              "--ro-bind", "/etc/alternatives", "/etc/alternatives",
              "--ro-bind", str(compiler), "/rust", "--dev", "/dev", "--tmpfs", "/tmp",
              "--proc", "/proc", "--setenv", "PATH", "/usr/bin:/bin", "--bind", str(root), "/job",
              "--chdir", "/job"]
    flags = ["/rust/bin/rustc", "--edition=2024", "-Cpanic=abort", "-Coverflow-checks=yes",
             "-Ccodegen-units=1", "-Ldependency=.", "--error-format=json"]
    lib = ["--crate-type=rlib"]
    api = ["--extern", "eden_gateway_remediation=libeden_gateway_remediation.rlib"]
    for args in [lib + ["--crate-name", "eden_http_sdk", "sdk/lib.rs"],
                 lib + ["--crate-name", "eden_gateway_remediation", "--extern",
                        "sdk=libeden_http_sdk.rlib", "sdk/authoring.rs"]]:
        worker(mounts, flags + args)
    result = worker(mounts, flags + lib + api + ["-Funsafe_code", "-Zallow-features=",
                    "candidate.rs"], compilation="candidate.rs")
    if result is None:
        return False
    # Only the trusted observer gets this flag. Never change candidate compilation.
    if synthetic:
        flags.extend(["--cfg", "synthetic"])
    worker(mounts, flags + api + ["--extern", "candidate=libcandidate.rlib", "observe.rs"],
           compilation="observe.rs")
    return True


def decisions(executable, lines):
    raw = worker(["--ro-bind", str(executable), "/observe"], ["/observe"],
                 ("\n".join(lines) + "\n").encode())
    rows = raw.splitlines()
    codes = {b"0": "continue", b"1": "refuse", b"3": "need_more", b"99": "error"}
    require(len(rows) == len(lines) and all(r in codes for r in rows),
            "invalid SDK observation stream")
    return [codes[r] for r in rows]


def grade(source, rows, sdk):
    require(os.geteuid() and sdk, "use an unprivileged worker and supply --sdk")
    check_source(source)
    lines = validate_panel(rows)
    with tempfile.TemporaryDirectory() as name:
        root = Path(name)
        try:
            compiled = compile_source(root, source, sdk)
        except InvalidDecisionMask:
            return dict(eligible=None, diagnostics=INVALID_DECISION_MASK, observed=None)
        if not compiled:
            return dict(eligible=None, diagnostics=COMPILE_ERROR, observed=None)
        first = decisions(root/"observe", lines)
        again = decisions(root/"observe", lines[::-1])[::-1]
        answers = [a if a == b2 else "error" for a, b2 in zip(first, again, strict=True)]
        return dict(eligible=None, diagnostics="", observed=answers)
