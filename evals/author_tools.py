"""Local Eden author checks. Never mount a checkout, home, case bank or grader."""
import subprocess
import tempfile
import time
from pathlib import Path

import bench as b
from bench import require

# Linux AMD64 executable from the reviewed proof/cli-2.41.1.json release.
CLI_SHA256 = "14c421ae11adcda9f303f22ee7d3fae44ae436776ab718a5168e14bd2913ab93"
TOOLCHAIN = "nightly-2026-09-17-x86_64-unknown-linux-gnu"


def prepare(eden, sdk):
    require(eden and b.digest(b.read(eden, 48*1024*1024)) == CLI_SHA256,
            "supply the pinned Eden 2.41.1 executable")
    members = b.sdk_files(sdk, b.HTTP_013)
    rustup = Path.home()/".cargo/bin/rustup"
    compiler = Path.home()/".rustup/toolchains"/TOOLCHAIN
    require(rustup.is_file() and (compiler/"bin/rustc").is_file(), "missing local Rust toolchain")
    home = "/home/user"
    cmd = ["/usr/bin/bwrap", "--unshare-all", "--new-session", "--die-with-parent", "--clearenv",
           "--ro-bind", "/usr/bin", "/usr/bin", "--ro-bind", "/usr/lib", "/usr/lib",
           "--ro-bind", "/usr/lib64", "/usr/lib64", "--symlink", "usr/bin", "/bin",
           "--symlink", "usr/lib", "/lib", "--symlink", "usr/lib64", "/lib64",
           "--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp", "--dir", home,
           "--setenv", "HOME", home, "--setenv", "CARGO_NET_OFFLINE", "true",
           "--setenv", "PATH", home+"/.cargo/bin:/usr/bin:/bin",
           "--ro-bind", str(rustup), home+"/.cargo/bin/rustup",
           "--ro-bind", str(compiler), home+"/.rustup/toolchains/"+TOOLCHAIN,
           "--ro-bind", str(eden.resolve()), "/eden"]
    # Fail before dispatch if the builder cannot isolate the CLI.
    subprocess.run(cmd+["--", "/eden", "--version"], check=True, capture_output=True, timeout=15)

    def check(reply, seconds):
        action = reply["action"]
        require(action in ("build", "test"), "unsupported tool")
        deadline = time.monotonic() + seconds
        with tempfile.TemporaryDirectory() as tmp:
            project = Path(tmp)/"project"
            # Only the participant supplies executable source and local test vectors.
            for name, data in members.items():
                b.save(project/"sdk"/name, data)
            cargo = members["examples/authored-http1/Cargo.toml"].decode()
            cargo = cargo.replace('path = "../.."', 'path = "sdk"').replace(
                "[workspace]\n", '[workspace]\nexclude = ["sdk"]\n').replace(
                "eden-authored-http1-example", "local-author")
            b.save(project/"Cargo.toml", cargo.encode())
            b.save(project/"rust-toolchain.toml", members["rust-toolchain.toml"])
            b.save(project/"patch.toml", b.read(b.ROOT/"http-013/patch.toml"))
            b.save(project/"src/lib.rs", reply["source"].encode())
            b.save(project/"vectors.json", b.encode(reply["tests"]))
            command = cmd+["--bind", str(project), "/project", "--chdir", "/project",
                           "--", "/eden", "patch"]
            for op in (["build", "test"] if action == "test" else ["build"]):
                result = subprocess.run(command+[op], stdin=subprocess.DEVNULL, capture_output=True,
                                        timeout=deadline-time.monotonic())
                require(result.returncode >= 0 and not result.stderr.startswith(b"bwrap:"),
                        "author environment failed")
                if result.returncode:
                    break
            # Local diagnostics only. Never pass a build archive or the grader's observations.
            output = (result.stderr + result.stdout)[:4096].decode(errors="replace")
            return dict(action=action, success=result.returncode == 0, output=output)

    return check
