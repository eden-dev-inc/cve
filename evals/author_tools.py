"""Local Eden author checks. Never mount a checkout, home, case bank or grader."""
import os
import subprocess
import tempfile
import time
from pathlib import Path

import bench as b
from bench import require

# Linux AMD64 executable from the reviewed proof/cli-2.41.1.json release.
CLI_SHA256 = "14c421ae11adcda9f303f22ee7d3fae44ae436776ab718a5168e14bd2913ab93"
# Published Linux AMD64 2.42.3. Only the synthetic profile opts in.
EDIT_CLI_SHA256 = "b87556f99885af78d59a978e81fbd38730fdbd69ec632a4325aba96d5a0b79d2"
TOOLCHAIN = "nightly-2026-09-17-x86_64-unknown-linux-gnu"


# Mounts are private to a new, unprivileged user namespace. Use a fixed program
# with positional arguments. Author text is only ever written to files.
_ISOLATE = r"""
root="$1"
cli="$2"
project="$3"
rustup="$4"
toolchain="$5"
op="$6"
cd "$root"
mount -t tmpfs -o size=384M,mode=755 tmpfs .
cd "$root"
readonly_mount() {
    destination=".$2"
    if [ -d "$1" ]; then
        mkdir -p "$destination"
    else
        mkdir -p "$(dirname "$destination")"
        touch "$destination"
    fi
    mount --bind "$1" "$destination"
    mount -o remount,bind,ro "$destination"
}
for dir in /usr/bin /usr/lib /usr/lib64 /usr/libexec/gcc; do
    if [ -d "$dir" ]; then readonly_mount "$dir" "$dir"; fi
done
mkdir -p etc/alternatives proc tmp old project home/user
ln -s usr/bin bin
ln -s usr/lib lib
ln -s usr/lib64 lib64
ln -s /usr/bin/gcc etc/alternatives/cc
for dev in null zero random urandom; do
    mkdir -p dev
    touch "dev/$dev"
    mount --bind "/dev/$dev" "dev/$dev"
done
readonly_mount "$rustup" /home/user/.cargo/bin/rustup
readonly_mount "$toolchain" "/home/user/.rustup/toolchains/$(basename "$toolchain")"
readonly_mount "$cli" /eden
mount --bind "$project" project
mount -t proc proc proc
/usr/sbin/pivot_root . old
cd /
umount -l /old
rmdir old
cd /project
export PATH=/home/user/.cargo/bin:/usr/bin:/bin
exec /usr/bin/unshare --user --map-user=1000 --map-group=1000 -- \
    /usr/bin/setpriv --no-new-privs --inh-caps=-all --ambient-caps=-all \
    /bin/sh -ec '
        test "$(id -u)" = 1000
        test "$(pwd)" = /project
        if [ "$1" = preflight ]; then
            /usr/bin/bwrap --unshare-all --ro-bind /usr /usr --symlink usr/lib /lib \
                --symlink usr/lib64 /lib64 -- /usr/bin/true
            exec /eden --version
        fi
        echo "Author CLI started" >&2
        exec /eden patch "$1"
    ' eden "$op"
"""


def isolated(eden, project, op, timeout):
    require(op in ("preflight", "build", "test"), "unsupported tool")
    root = project.parent/"root"
    root.mkdir(exist_ok=True)
    rustup = Path.home()/".cargo/bin/rustup"
    compiler = Path.home()/".rustup/toolchains"/TOOLCHAIN
    cmd = ["/usr/bin/unshare", "--user", "--map-root-user", "--net", "--mount",
           "--propagation", "private", "--pid", "--ipc", "--fork", "--kill-child",
           "/bin/sh", "-eu", "-c", _ISOLATE, "author", str(root), str(eden),
           str(project), str(rustup), str(compiler), op]
    env = dict(PATH="/usr/bin:/bin", HOME="/home/user", CARGO_NET_OFFLINE="true")
    return subprocess.run(cmd, cwd=project, env=env, stdin=subprocess.DEVNULL,
                          capture_output=True, timeout=timeout)


def prepare(eden, sdk, *, synthetic=False):
    version, expected = ("2.42.3", EDIT_CLI_SHA256) if synthetic else ("2.41.1", CLI_SHA256)
    require(os.geteuid() != 0, "use a dedicated unprivileged builder")
    require(eden and b.digest(b.read(eden, 48*1024*1024)) == expected,
            f"supply the pinned Eden {version} executable")
    eden = eden.resolve()
    members = b.sdk_files(sdk, b.HTTP_013)
    marker = b.read(b.ROOT/"http-013/patch.toml")
    with tempfile.TemporaryDirectory() as tmp:
        project = Path(tmp)/"project"
        project.mkdir()
        probe = isolated(eden, project, "preflight", 15)
        require(probe.returncode == 0 and probe.stdout.strip() == f"eden {version}".encode(),
                "author CLI isolation unavailable")

    def check(reply, seconds):
        action = reply["action"]
        require(action in ("build", "test"), "unsupported tool")
        deadline = time.monotonic() + seconds
        with tempfile.TemporaryDirectory() as tmp:
            project = Path(tmp)/"project"
            for name, data in members.items():
                if name.startswith("sdk/") or name in ("release.json", "rust-toolchain.toml",
                                                        "build-pinned-sdk.sh", "Cargo.toml",
                                                        "proof-toolchain.json"):
                    b.save(project/"sdk"/name, data)
            b.save(project/"patch.toml", marker)
            b.save(project/"src/lib.rs", reply["source"].encode())
            b.save(project/"vectors.json", b.encode(reply["tests"]))
            for op in (["build", "test"] if action == "test" else ["build"]):
                result = isolated(eden, project, op, deadline - time.monotonic())
                started, _, diagnostics = result.stderr.partition(b"\n")
                require(started == b"Author CLI started" and result.returncode >= 0
                        and not diagnostics.startswith(b"bwrap:"), "author environment failed")
                if result.returncode:
                    break
            output = (diagnostics + result.stdout)[:4096].decode(errors="replace")
            return dict(action=action, success=result.returncode == 0, output=output)

    return check
