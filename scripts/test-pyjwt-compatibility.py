#!/usr/bin/env python3
"""Check the current checkout with Eden and ordinary tokens from an offline PyJWT wheel."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import sys
import tempfile
import tomllib

ROOT = Path(__file__).resolve().parents[1]
PROJECT = ROOT / "projects" / "pyjwt-deeply-nested-token-header-guard"
WHEEL_VERSION = "2.15.1"
WHEEL_SHA256 = "42d59d631f7768a1028a64c7ff581a9bf7519804daf91fc5b6c56e30eec5e193"


def require(value, message):
    if not value:
        raise ValueError(message)


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def ordinary_cases(source, scratch):
    """Import only a verified copy. Neither credentials nor requests leave the local check."""
    wheel = scratch / f"pyjwt-{WHEEL_VERSION}-py3-none-any.whl"
    require(source.stat().st_size == 33860, "Unexpected wheel size")
    shutil.copyfile(source, wheel)
    require(digest(wheel) == WHEEL_SHA256, "Unexpected wheel SHA-256")
    sys.path.insert(0, str(wheel))
    import jwt

    require(jwt.__version__ == WHEEL_VERSION and jwt.__file__.startswith(str(wheel) + "/jwt/"),
            "Expected the verified PyJWT wheel")
    cases = []
    for number in range(3):
        key = secrets.token_bytes(32)
        claims = {"sub": "fixture", "iss": "local-fixture", "round": number}
        token = jwt.encode(claims, key, algorithm="HS256")
        result = jwt.decode(token, key, algorithms=["HS256"], issuer="local-fixture",
                            options={"require": ["iss", "sub"]})
        require(result == claims, "Ordinary token failed local verification")
        # These five placements mirror the catalogue's ordinary cases.
        for method, path, header, body in (
            ("GET", "/example?example=" + token, "", ""),
            ("GET", "/example", f"Authorization: Bearer {token}\r\n", ""),
            ("GET", "/example", f"Cookie: example={token}\r\n", ""),
            ("POST", "/example", "Content-Type: application/json\r\n",
             json.dumps({"example": token}, separators=(",", ":"))),
            ("POST", "/example", "Content-Type: application/x-www-form-urlencoded\r\n", "example=" + token),
        ):
            if body:
                header += f"Content-Length: {len(body.encode('ascii'))}\r\n"
            request = f"{method} {path} HTTP/1.1\r\nHost: example.invalid\r\n{header}\r\n{body}"
            cases.append({"request": request, "expected": "continue"})
    return cases


def verify(scratch, cli, wheel):
    """Build a clean copy. Check the bundled SDK and bind both test reports to the same binary."""
    cli_sha256 = digest(cli)
    env = {"HOME": str(scratch), "TMPDIR": str(scratch), "PATH": os.environ["PATH"],
           "CARGO_HOME": os.environ.get("CARGO_HOME", str(Path.home() / ".cargo")),
           "RUSTUP_HOME": os.environ.get("RUSTUP_HOME", str(Path.home() / ".rustup")),
           "RUSTUP_AUTO_INSTALL": "0", "CARGO_NET_OFFLINE": "true", "EDEN_CLI_NO_UPDATE_CHECK": "1"}
    project = scratch / PROJECT.name
    sdk = PROJECT.parent / "sdk"
    require((PROJECT / "sdk").resolve(strict=True) == sdk, "Restore the project's shared SDK link")
    shutil.copytree(sdk, scratch / "sdk", symlinks=True)
    project.mkdir()
    (project / "sdk").symlink_to("../sdk")
    for name in ("Cargo.toml", "rust-toolchain.toml", "patch.toml", "vectors.json"):
        shutil.copyfile(PROJECT / name, project / name)
    shutil.copytree(PROJECT / "src", project / "src", symlinks=True)
    profile = tomllib.loads((project / "patch.toml").read_text())
    manifest = project / "sdk/release.json"
    pins = {"sdk_sha256": profile["sdk_sha256"], "sdk_manifest_sha256": digest(manifest),
            "sdk_version": json.loads(manifest.read_bytes())["version"]}

    def run(command):
        proc = subprocess.run([cli, "patch", command, project.name], cwd=scratch, env=env,
                              capture_output=True, timeout=120, stdin=subprocess.DEVNULL)
        require(proc.returncode == 0, f"eden patch {command} failed. Check the branch SDK and CLI.")
        report = json.loads(proc.stdout)
        require(all(report[k] == v for k, v in pins.items()), "SDK identity mismatch")
        require(report["artifact_sha256"] == digest(project / "patches/patch.bin"),
                "The reported executable differs from the compiled file")
        return report

    def replay(count):
        receipt = run("test")
        require(receipt["operation"] == "patch_test" and receipt["scope"] == "local_author"
                and receipt["qualification"] == "unsigned" and receipt["tier"] is None
                and receipt["runtime"]["status"] == "isolated_compatible"
                and receipt["runtime"]["profile"] == "http1-sdk-isolated-v1"
                and receipt["artifact_sha256"] == build["artifact_sha256"]
                and receipt["source_sha256"] == digest(project / "src/lib.rs")
                and receipt["vectors_sha256"] == digest(vectors)
                and receipt["cases_passed"] == count, "Inconsistent emulator result")
        return receipt

    vectors = project / "vectors.json"
    inputs = json.loads(vectors.read_bytes())
    require(len(inputs) == 20 and sum(c["expected"] == "refuse" for c in inputs) == 5
            and sum(c["expected"] == "continue" for c in inputs) == 15, "Review changed catalogue cases")
    build = run("build")
    require(build["operation"] == "patch_compile", "Expected an Eden local build")
    stock = replay(len(inputs))
    ordinary = ordinary_cases(wheel, scratch)
    vectors.write_text(json.dumps(ordinary))
    extra = replay(len(ordinary))
    require(extra["cli_version"] == stock["cli_version"] and digest(cli) == cli_sha256,
            "CLI changed during replay")
    return {**pins, "cli_version": stock["cli_version"], "cli_sha256": cli_sha256,
            "source_sha256": stock["source_sha256"], "artifact_sha256": build["artifact_sha256"],
            "vectors_sha256": stock["vectors_sha256"], "decisions_sha256": stock["decisions_sha256"],
            "cases_passed": stock["cases_passed"], "pyjwt": WHEEL_VERSION,
            "ordinary_passed": extra["cases_passed"], "scope": "offline emulator and library only",
            "tier": None}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--wheel", type=Path, required=True, help=f"PyJWT {WHEEL_VERSION} wheel")
    args = parser.parse_args()
    require(sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode,
            "Run with python3 -IBS to isolate the pinned wheel")
    executable = shutil.which("eden")
    require(executable, "Put the verified Eden CLI for your branch on PATH")
    with tempfile.TemporaryDirectory(prefix="pyjwt-check-") as scratch:
        result = verify(Path(scratch).resolve(), Path(executable).resolve(), args.wheel)
    print(json.dumps(result, indent=2, sort_keys=True))


if __name__ == "__main__":
    try:
        main()
    except (subprocess.TimeoutExpired, ImportError, OSError, KeyError, TypeError, ValueError, AttributeError) as exc:
        sys.exit(f"Verification stopped. {exc}")
