#!/usr/bin/env python3
"""Inspect study inputs offline. Explicit preparation only pulls or builds control images."""
import argparse
import hashlib
import io
import json
import re
import secrets
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent
PLATFORM = "linux/amd64"
DIGEST = r"sha256:[a-f0-9]{64}"
IMAGE = r"docker\.io/[a-z0-9._/-]+:[A-Za-z0-9._-]+@" + DIGEST


def require(ok, message):
    if not ok:
        raise ValueError(message)


def unique(items):
    require(len(items) == len(dict(items)), "duplicate JSON key")
    return dict(items)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def validate_node(files, version):
    package = json.loads(files["package.json"], object_pairs_hook=unique)
    lock = json.loads(files["package-lock.json"], object_pairs_hook=unique)
    [(name, pin)] = package["dependencies"].items()
    packages = lock["packages"]
    require(pin == version == packages["node_modules/" + name]["version"]
            and packages[""]["dependencies"] == package["dependencies"]
            and lock["lockfileVersion"] == 3, "different Node package version")
    for path, dep in packages.items():
        if path and not dep.get("inBundle"):
            require(dep["resolved"].startswith("https://registry.npmjs.org/")
                    and re.fullmatch(r"sha512-[A-Za-z0-9+/]{86}==", dep["integrity"]),
                    "expected an integrity-pinned public npm package")


def inputs(root=ROOT):
    """Return only the declared, verified bytes. Never upload the surrounding checkout."""
    suite = json.loads((root / "suite.json").read_bytes(), object_pairs_hook=unique)
    base = root / "images"
    raw = (base / "manifest.json").read_bytes()
    manifest = json.loads(raw, object_pairs_hook=unique)
    cases = manifest["cases"]
    require(type(manifest["schema"]) is int and manifest["schema"] == 1
            and manifest["platform"] == PLATFORM and len(cases) == 12
            and cases.keys() == suite["cases"].keys(), "incomplete software inventory")
    contexts = {}
    for case, row in cases.items():
        require(row["product"] == suite["cases"][case]["product"]
                and re.fullmatch(r"[0-9][a-zA-Z0-9.+~-]*", row["version"]), "product mismatch")
        if "image" in row:
            require(set(row) == {"product", "version", "image", "config"}
                    and re.fullmatch(IMAGE, row["image"])
                    and row["image"].split(":")[1].split("@")[0] == row["version"]
                    and re.fullmatch(DIGEST, row["config"]), "unlocked application image")
            continue
        require(set(row) == {"product", "version", "context", "files"}
                and re.fullmatch("[a-z0-9-]+", row["context"]), "invalid recipe")
        directory = base / row["context"]
        names = set(row["files"])
        require(not directory.is_symlink() and names in (
            {"Dockerfile"}, {"Dockerfile", "package.json", "package-lock.json"}),
            "unexpected recipe inputs")
        files = {}
        for name, pin in row["files"].items():
            path = directory / name
            require(path.is_file() and not path.is_symlink() and path.stat().st_size <= 2**20,
                    "invalid build input")
            files[name] = path.read_bytes()
            require(sha(files[name]) == pin, "recipe changed for " + case)
        if "package.json" in files:
            validate_node(files, row["version"])
        lines = files["Dockerfile"].decode().splitlines()
        require(re.fullmatch("FROM " + IMAGE, lines[0])
                and all(not line.startswith("FROM ") for line in lines[1:]), "unlocked base")
        for line in lines:
            if line.startswith("ADD "):
                require(re.fullmatch(r"ADD --checksum=" + DIGEST + r" https://\S+ \S+", line),
                        "unlocked component download")
        contexts[case] = files
    return sha(raw), cases, contexts


def context_tar(files):
    data = io.BytesIO()
    with tarfile.open(fileobj=data, mode="w") as tar:
        for name, content in sorted(files.items()):
            info = tarfile.TarInfo(name)
            info.size = len(content)
            tar.addfile(info, io.BytesIO(content))
    return data.getvalue()


def docker(*args, stdin=b""):
    return subprocess.run(["docker", *args], input=stdin, stdout=subprocess.PIPE,
                          check=True).stdout.decode().strip()


def inspect_image(reference, expected):
    fmt = "{{.Os}}/{{.Architecture}} {{.Id}}"
    platform, identity = docker("image", "inspect", "--format", fmt, reference).split()
    require(platform == PLATFORM and re.fullmatch(DIGEST, identity), "wrong local image profile")
    require(identity in expected, "unexpected image identity")
    return identity


def prepare(case, pin, row, files):
    """Build from reviewed inputs or pull one published platform manifest. Never start a service."""
    if files is None:
        docker("pull", "--platform", PLATFORM, row["image"])
        identity = inspect_image(row["image"], {row["config"], row["image"].split("@")[1]})
    else:
        with tempfile.TemporaryDirectory() as tmp:
            metadata = Path(tmp) / "build.json"
            tag = "eden-eval-" + case.lower() + ":" + secrets.token_hex(8)
            print("Local control tag " + tag, file=sys.stderr)
            docker("buildx", "build", "--load", "--platform", PLATFORM,
                   "--metadata-file", str(metadata), "--tag", tag, "-", stdin=context_tar(files))
            built = json.loads(metadata.read_bytes(), object_pairs_hook=unique)
            identity = inspect_image(tag, {built.get("containerimage.config.digest"),
                                           built.get("containerimage.digest")})
    return {"schema": 1, "case": case, "software_manifest_sha256": pin,
            "product": row["product"], "version": row["version"], "platform": PLATFORM,
            "image_id": identity, "status": "prepared"}


def verify_receipt(raw, expected, pin, cases):
    """Validate the frozen preparation record without consulting a Docker daemon."""
    require(sha(raw) == expected, "different receipt from the approved study")
    row = json.loads(raw, object_pairs_hook=unique)
    case = row["case"]
    spec = cases[case]
    identity = row["image_id"]
    require(re.fullmatch(DIGEST, identity) and type(row["schema"]) is int and
            row == {"schema": 1, "case": case, "software_manifest_sha256": pin,
                    "product": spec["product"], "version": spec["version"], "platform": PLATFORM,
                    "image_id": identity, "status": "prepared"}, "receipt does not match the study")
    if "image" in spec:
        require(identity in {spec["config"], spec["image"].split("@")[1]},
                "different upstream image")
    return row


def verify(raw, expected, pin, cases):
    row = verify_receipt(raw, expected, pin, cases)
    inspect_image(row["image_id"], {row["image_id"]})
    return row


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("check", help="validate all references and local contexts offline")
    build = commands.add_parser("prepare", help="pull or build one image on an isolated Docker host")
    build.add_argument("--case", required=True)
    build.add_argument("--out", type=Path, required=True)
    check = commands.add_parser("verify", help="match a frozen receipt to the Docker cache offline")
    check.add_argument("--receipt", type=Path, required=True)
    check.add_argument("--sha256", required=True)
    args = parser.parse_args()
    pin, cases, contexts = inputs()
    if args.command == "check":
        result = {"software_manifest_sha256": pin, "platform": PLATFORM,
                  "cases": len(cases), "upstream_images": len(cases) - len(contexts),
                  "build_contexts": len(contexts)}
    elif args.command == "prepare":
        require(args.case in cases, "unknown case")
        require(not args.out.exists() and not args.out.is_symlink(), "use a new receipt path")
        receipt = prepare(args.case, pin, cases[args.case], contexts.get(args.case))
        raw = (json.dumps(receipt, indent=2, sort_keys=True) + "\n").encode()
        with args.out.open("xb") as output:
            output.write(raw)
        result = dict(receipt, receipt_sha256=sha(raw))
    else:
        result = verify(args.receipt.read_bytes(), args.sha256, pin, cases)
    print(json.dumps(result, indent=2, sort_keys=True))


if __name__ == "__main__":
    try:
        main()
    except (ValueError, TypeError, KeyError, OSError, subprocess.CalledProcessError) as error:
        sys.exit(f"Stopped. {error}")
