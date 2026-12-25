#!/usr/bin/env python3
"""Record a private, opt-in Linux evaluation shell alongside trial progress."""
import argparse
import errno
import hashlib
import json
import os
import pty
import select
import signal
import sys
import tempfile
import termios
import time
import tty
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import bench as b
import recording
from bench import require

HIDDEN = b"\r\n[hidden input omitted]\r\n"
PAUSE = b"\r\n[private segment omitted]\r\n"
RESUME = b"\r\n[recording resumed]\r\n"
TOGGLE = b"\x1d"  # Ctrl-] at an idle prompt
KIND = "eden-evaluation-console-v1"


def write_all(fd, data):
    while data:
        data = data[os.write(fd, data):]


def window():
    rows, cols = termios.tcgetwinsize(0)
    return (rows or 24, cols or 80)


def shell(home, size):
    termios.tcsetwinsize(0, size)
    # Use kernel echo for editing and corrections. No startup files, history, shell
    # hooks, provider variables or inherited credential helpers in this console.
    env = dict(HOME=home, HISTFILE="/dev/null", HISTSIZE="0", LANG="C.UTF-8",
               TERM="dumb", PATH=os.environ.get("PATH", os.defpath),
               PS1="eden$ ", PS2="> ",
               PROMPT_COMMAND=('__eden_status=$?; if [[ -v __eden_prompt ]]; then '
                               'printf "[exit %d]\\n" "$__eden_status"; fi; __eden_prompt=1'))
    os.execve("/bin/bash", ["bash", "--noprofile", "--norc", "--noediting", "-i"], env)


def relay(master, writer, size, started):
    """Forward input to the slave only. Persist just the terminal's display stream."""
    hidden = paused = False
    pending = b""

    def display(data):
        if not paused:
            writer.write_stdout(time.monotonic() - started, data)
        write_all(1, data)

    os.set_blocking(master, False)
    while True:
        # Keep draining output during a large paste. A blocked write must not
        # deadlock a child which is itself waiting for space on the terminal.
        ready, writable, _ = select.select([master] if pending else [master, 0],
                                          [master] if pending else [], [], 0.2)
        current = window()
        if current != size:
            termios.tcsetwinsize(master, current)
            writer.write_resize(time.monotonic() - started, current[::-1])
            size = current
        if master in ready:
            try:
                data = os.read(master, 16384)
            except OSError as error:
                if error.errno != errno.EIO:
                    raise
                break  # Linux PTY hangup
            if not data:
                break
            display(data)
        if 0 in ready:
            data = os.read(0, 4096)
            require(data, "console disconnected")
            echo = bool(termios.tcgetattr(master)[3] & termios.ECHO)
            if echo and data == TOGGLE:
                if paused:
                    paused = False
                    display(RESUME)
                else:
                    display(PAUSE)
                    paused = True
                continue
            if not echo and not hidden:
                display(HIDDEN)
            hidden = not echo and b"\n" not in data and b"\r" not in data
            pending = data
        if master in writable:
            pending = pending[os.write(master, pending):]
    return paused


def interrupted(*_):
    raise KeyboardInterrupt


def session(writer, home, size):
    saved = termios.tcgetattr(0)
    pid, master = pty.fork()
    if not pid:
        try:
            shell(home, size)
        finally:
            os._exit(126)
    try:
        tty.setraw(0, termios.TCSANOW)
        started = time.monotonic()
        paused = relay(master, writer, size, started)
        _, status = os.waitpid(pid, 0)
        pid = None
        require(os.WIFEXITED(status), "shell terminated by signal")
        require(not paused, "ended during a private segment")
        code = os.WEXITSTATUS(status)
        end = f"\r\n[console exit {code}]\r\n"
        writer.write_stdout(time.monotonic() - started, end)
        write_all(1, end.encode())
        return code
    finally:
        termios.tcsetattr(0, termios.TCSANOW, saved)
        os.close(master)
        if pid:
            try:
                os.kill(pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            os.waitpid(pid, 0)


def location(args, create=False):
    b.sha(args.study)
    trial = b.label(args.trial)
    root = args.history
    parent = root / "consoles"
    folder = parent / trial
    if create:
        recording.private_dir(root)
        recording.private_dir(parent)
        folder.mkdir(mode=0o700)
    for path in (root, parent, folder):
        require(path.is_dir() and not path.is_symlink() and path.stat().st_mode & 0o077 == 0,
                "missing or non-private console history")
    return folder


def identity(args):
    return dict(kind=KIND, study=args.study, trial=args.trial)


def fingerprint(path):
    require(path.is_file() and not path.is_symlink() and path.stat().st_nlink == 1 and
            path.stat().st_mode & 0o077 == 0, "missing, linked or non-private evidence")
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def record(args):
    require(os.isatty(0) and os.isatty(1) and os.ttyname(0) == os.ttyname(1),
            "start the dedicated console from one interactive terminal")
    size = window()
    folder = location(args, create=True)
    cast = folder / "console.cast"
    writer = recording.writer_for(cast)
    writer.header.update(identity(args), height=size[0], width=size[1])
    print("Recording visible console output. Use Ctrl-] alone to pause or resume. "
          "Never display credentials.", file=sys.stderr, flush=True)
    with tempfile.TemporaryDirectory() as home, writer:
        os.fchmod(writer.file.fileno(), 0o600)
        status = session(writer, home, size)
    return seal(args, folder, cast, status)


def record_command(args, argv, env):
    """Record one fixed, noninteractive command under a PTY. Never log environment values."""
    require(all(arg.isascii() and arg.isprintable() for arg in argv), "invalid console argument")
    folder = location(args, create=True)
    cast = folder / "console.cast"
    writer = recording.writer_for(cast)
    writer.header.update(identity(args))
    with writer:
        os.fchmod(writer.file.fileno(), 0o600)
        started = time.monotonic()
        pid, master = pty.fork()
        if not pid:
            try:
                os.execve("/bin/bash", ["bash", "--noprofile", "--norc", "-xc",
                                        'exec "$@"', "eden", *argv], env)
            finally:
                os._exit(126)
        try:
            while True:
                try:
                    data = os.read(master, 65536)
                except KeyboardInterrupt:
                    os.kill(pid, signal.SIGINT)
                    continue
                except OSError as exc:
                    if exc.errno != errno.EIO:
                        raise
                    break
                if not data:
                    break
                writer.write_stdout(time.monotonic() - started, data.decode(errors="replace"))
                write_all(1, data)
            _, result = os.waitpid(pid, 0)
            pid = None
            require(os.WIFEXITED(result), "collection stopped before console completion")
            status = os.WEXITSTATUS(result)
            for line in (f"[exit {status}]\r\n", f"\r\n[console exit {status}]\r\n"):
                writer.write_stdout(time.monotonic() - started, line)
                write_all(1, line.encode())
        finally:
            os.close(master)
            if pid:
                try:
                    os.kill(pid, signal.SIGINT)
                except ProcessLookupError:
                    pass
                os.waitpid(pid, 0)
    return seal(args, folder, cast, status)


def seal(args, folder, cast, status):
    receipt = dict(identity(args), exit=status, cast_sha256=fingerprint(cast))
    raw = b.encode(receipt)
    recording.keep(folder, ".", {"receipt.json": raw})
    print("Console receipt SHA-256", b.digest(raw), file=sys.stderr)
    return status


def verify(args):
    folder = location(args)
    path = folder / "receipt.json"
    require(path.exists(), "partial or missing console, no completion receipt")
    require(fingerprint(path) == b.sha(args.receipt), "wrong console receipt")
    receipt = b.load(path)
    b.exact(receipt, "kind study trial exit cast_sha256")
    status = b.scalar(receipt["exit"], True)
    require(status <= 255 and all(receipt[k] == v for k, v in identity(args).items()),
            "wrong study or trial")
    cast = folder / "console.cast"
    require(fingerprint(cast) == b.sha(receipt["cast_sha256"]), "changed console cast")
    with cast.open("rb") as stream:
        header = json.loads(stream.readline())
        require(header.get("version") == 2 and
                all(header.get(k) == v for k, v in identity(args).items()), "wrong cast identity")
        last, frame = 0, None
        omissions = 0
        for line in stream:
            stamp, kind, data = json.loads(line)
            require(b.scalar(stamp) >= last and kind in ("o", "r") and isinstance(data, str),
                    "invalid console event")
            if kind == "o" and data in (PAUSE.decode(), HIDDEN.decode()):
                omissions += 1
            last, frame = stamp, (kind, data)
        require(frame == ("o", f"\r\n[console exit {status}]\r\n"), "partial console")
    print(f"Verified console for {args.trial}, exit {status}, omission markers {omissions}")
    return status, omissions


def identify(path):
    """Classify without replaying terminal controls. This never establishes integrity."""
    with path.open("rb") as stream:
        header = json.loads(stream.readline(2048))
        if isinstance(header, dict) and header.get("kind") == KIND:
            print("Evaluation console (unverified)")
            return
        first = json.loads(stream.readline(2048))
        require(header == recording.HEADER and isinstance(first, list) and len(first) == 3
                and first[1] == "o" and isinstance(first[2], str) and first[2].startswith("Study "),
                "unknown recording type")
        print("Runner progress only (unverified)")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="action", required=True)
    commands.add_parser("identify").add_argument("cast", type=Path)
    for action in ("record", "verify"):
        p = commands.add_parser(action)
        p.add_argument("--history", type=Path, required=True)
        p.add_argument("--study", required=True, help="plan or study SHA-256")
        p.add_argument("--trial", required=True, help="unique public trial label")
        if action == "verify":
            p.add_argument("--receipt", required=True, help="independently retained receipt SHA-256")
    args = parser.parse_args()
    os.umask(0o077)
    if args.action == "identify":
        return identify(args.cast)
    if args.action == "verify":
        verify(args)
        return 0
    for sig in (signal.SIGHUP, signal.SIGTERM):
        signal.signal(sig, interrupted)
    return record(args)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit("Interrupted console. Keep any unsealed cast as partial evidence.")
    except (ValueError, OSError, termios.error) as error:
        sys.exit(f"Console error: {error}")
