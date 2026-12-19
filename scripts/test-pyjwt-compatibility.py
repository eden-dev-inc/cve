#!/usr/bin/env python3
"""Verify the pinned PyJWT lab record and ordinary 2.15.1 inputs offline."""

import argparse
import base64
import hashlib
import importlib.metadata
import json
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
ADVISORY = "CVE-2026-102265"
GUARD = ROOT / "cve" / ADVISORY / "http-request-filter"
EVIDENCE = GUARD / "evidence"
MODULE = "pyjwt-deeply-nested-token-header-guard"
RUNS = "c4e5e9c5f9189f373667a16fa6c28c885d336c7640e01656fa7e705069eef486"
SOURCE = "a0a23d325fac8132a1ac876a38ed4a5184293e80c0007a1ec438fa944452307e"
SDK = "c0189982773c404f42495eea59b6021227454815171cee808874d2ae01d45d1c"
VERSION = "2.15.1"
WHEEL = "42d59d631f7768a1028a64c7ff581a9bf7519804daf91fc5b6c56e30eec5e193"
CLI = "0ef66b290b075f580b65215614f3e43e42172ef7a58cf038429e78755bdbe529"  # 2.33.0
KEY = "547ebd8ff4e013f97a26bdbaead1a5adea6ceda6b481c8ebe5d4673d1809f2bb"
PACK = "cc77592f69766a4991b3a9d332108fe5ec19938046a8edf03e3f710b65f669c8"
DECISIONS = "cf7605ed1bc735f6c825554154627467e1cac9df54cee8699218ed434603c568"


def require(ok, message):
    if not ok:
        raise ValueError(message)


def checked(path, digest):
    data = path.read_bytes()
    require(hashlib.sha256(data).hexdigest() == digest, f"Unexpected digest for {path.name}")
    return data


def run(cmd, env, cwd, step):
    """Keep CLI output and transient test data out of terminal and build logs."""
    result = subprocess.run(cmd, cwd=cwd, env=env, stdin=subprocess.DEVNULL,
                            capture_output=True, timeout=120)
    require(result.returncode == 0, f"{step} failed (exit {result.returncode})")
    return result.stdout


def check_lab(env):
    run([sys.executable, "-IB", ROOT / "scripts/check-bundles.py", ADVISORY],
        env, ROOT, "Catalogue bundle check")
    checked(EVIDENCE / "public-key.spki.der", KEY)
    pack = json.loads(checked(EVIDENCE / "reproduction-pack.json", PACK))
    run(["node", "-e", """
        const fs = require('node:fs'), crypto = require('node:crypto')
        const read = name => fs.readFileSync(name)
        const key = crypto.createPublicKey({key: read('public-key.spki.der'), type:'spki', format:'der'})
        if (key.asymmetricKeyType !== 'ml-dsa-65' ||
            !crypto.verify(null,read('reproduction-pack.json'),key,read('reproduction-pack.sig'))) {
            process.exit(1)
        }
    """], env, EVIDENCE, "ML-DSA-65 lab signature check (Node.js 24.22.1)")
    boundary = pack["boundary_input"]
    decisions = json.loads(checked(EVIDENCE / "decision-vectors.json", boundary["decision_vectors"]["sha256"]))
    require(decisions["module"] == MODULE and decisions["advisory"] == ADVISORY and
            decisions["module_elf_sha256"] == pack["module_bundle"]["sha256"], "Wrong module")
    expected = {v["request_sha256"]: v["expected_decision"] for v in decisions["vectors"]}
    require(sorted(expected.values()) == [0, 0, 1], "Unexpected lab decisions")
    cases = []
    # Only replay this immutable corpus through the local emulator. Never send it to an origin.
    for row in checked(EVIDENCE / "boundary-corpus.jsonl", boundary["sha256"]).splitlines():
        data = base64.b64decode(json.loads(row)["request_b64"], validate=True)
        decision = expected.pop(hashlib.sha256(data).hexdigest())
        cases.append({"request": data.decode("ascii"), "expected": ("continue", "refuse")[decision]})
    require(not expected, "Incomplete lab corpus")
    return pack, decisions["vectors"], cases


def check_history(pack, vectors):
    """Match the signed captures to their observations for this advisory only."""
    before, after = [
        json.loads(checked(EVIDENCE / filename, pack[section]["capture"]["sha256"]))["runs"]
        for filename, section in (("pre-patch-capture.json", "pre_patch_capture"),
                                  ("post-patch-capture.json", "post_patch_capture"))
    ]
    after_patch = pack["post_patch_capture"]
    admission = json.loads(checked(EVIDENCE / "admission-receipt.json", after_patch["admission_receipt"]["sha256"]))
    require(admission["admitted"] and admission["module_elf_sha256"] == pack["module_bundle"]["sha256"],
            "Lab admission mismatch")
    receipt = json.loads(checked(EVIDENCE / "module-decision-receipt.json",
                                 after_patch["module_decision_receipt"]["sha256"]))
    require(len(receipt["records"]) == 9, "Incomplete decision record")
    runs = json.loads(checked(EVIDENCE / "runs.json", RUNS))["observations_files"]
    require(len(runs) == len({r["run_id"] for r in runs}) == 3, "Expected three distinct runs")
    for item, pre, post in zip(runs, before, after, strict=True):
        digest = item["observations_sha256"]
        require(pre["observations_sha256"] == digest == post["observations_sha256"], "Capture link mismatch")
        observation = json.loads(checked(EVIDENCE / item["observations_file"], digest))
        for field in ("run_id", "runner_id"):
            require(pre[field] == item[field] == post[field] == observation[field], "Run identity mismatch")
        group = observation["advisories"]["pyjwt"]
        require((group["module"], group["cve"], group["version"]) == (MODULE, ADVISORY, "2.13.0"),
                "Unexpected lab origin")
        for a, b, case, vector in zip(pre["fixtures"], post["fixtures"], group["fixtures"], vectors, strict=True):
            decision = vector["expected_decision"]
            request = vector["request_sha256"]
            require(a["request_sha256"] == b["request_sha256"] == case["request_sha256"] == request,
                    "Case mismatch")
            require(vector["negative_control"] == case["negative_control"] == (decision == 0), "Control mismatch")
            require(sum(r["run_id"] == item["run_id"] and r["request_sha256"] == request and
                        r["decision"] == decision for r in receipt["records"]) == 1, "Missing decision")
            require(b["module_decision"] == case["proxy_decision"]["decision"] == decision, "Decision mismatch")
            require(a["upstream_hits"] == case["baseline_upstream_hits"] == {"protected": 1}, "Baseline mismatch")
            require(b["upstream_hits"] == case["guarded_upstream_hits"] == {"protected": 1 - decision},
                    "Guarded upstream mismatch")
            if decision:
                require(a["origin_effect_observed"] and b["no_origin_effect"] and
                        case["baseline_origin_effect_observed"] and case["guarded_no_origin_effect"],
                        "Missing effect comparison")
    return len({r["runner_id"] for r in runs})


def build(work, env, cli, sdk, pack):
    candidate = json.loads((GUARD / "epatch/candidate.json").read_bytes())
    require((candidate["source_sha256"], candidate["sdk_archive_sha256"]) == (SOURCE, SDK),
            "Different candidate inputs. Revalidate before updating pins.")
    source = checked(GUARD / "src/lib.rs", SOURCE)
    sdk_pin = candidate["sdk_archive_sha256"]
    cache = work / "cache" / "eden" / "patch" / "sdk" / sdk_pin
    cache.mkdir(parents=True)
    (cache / "eden-epatch-sdk-1.0.0.tar.gz").write_bytes(checked(sdk, sdk_pin))
    run([cli, "patch", "init", "guard", "--offline"], env, work, "Offline SDK initialization")
    (work / "guard/src/lib.rs").write_bytes(source)
    run([cli, "patch", "build", "guard", "--compile"], env, work, "SDK compilation")
    artifact = pack["module_bundle"]
    elf = checked(work / "guard/patches/patch.bin", artifact["sha256"])
    require(len(elf) == artifact["size_bytes"], "Unexpected ELF length")
    return artifact["sha256"]


def replay(vectors, cli, env, work, elf):
    (work / "guard/vectors.json").write_text(json.dumps(vectors) + "\n")
    result = json.loads(run([cli, "patch", "test", "guard"], env, work, "CLI emulator"))
    require(result["artifact_sha256"] == elf and result["cases_passed"] == len(vectors)
            and result["scope"] == "local_author" and result["tier"] == 1, "Unexpected emulator receipt")
    return result["decisions_sha256"]


def check_current(wheel, cli, env, work, elf):
    """Use ordinary, synthetic inputs. Neither the real application nor a network listener runs."""
    local = work / f"pyjwt-{VERSION}-py3-none-any.whl"
    local.write_bytes(checked(wheel, WHEEL))
    sys.path.insert(0, str(local))
    import jwt
    require(jwt.__version__ == importlib.metadata.version("PyJWT") == VERSION
            and jwt.__file__.startswith(str(local) + "/jwt/"), "Unexpected PyJWT import")
    samples = [("/", {"purpose": "compatibility"}),
               ("/healthz", {"purpose": "health", "state": {"healthy": True}}),
               ("/assets/site.css", {"purpose": "static", "features": ["dark", "small"]})]
    count = 0
    for _ in range(3):
        vectors, checks = [], []
        for path, data in samples:
            key = secrets.token_bytes(32)
            token = jwt.encode(data, key, algorithm="HS256")
            checks.append((token, key, data))
            request = f"GET {path} HTTP/1.1\r\nHost: example.test\r\nAuthorization: Bearer {token}\r\n\r\n"
            vectors.append({"request": request, "expected": "continue"})
        replay(vectors, cli, env, work, elf)
        for token, key, data in checks:
            require(jwt.decode(token, key, algorithms=["HS256"]) == data, "PyJWT round trip failed")
            count += 1
    return count


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sdk", type=Path, required=True, help="approved SDK 1.0.0 archive")
    parser.add_argument("--wheel", type=Path, required=True, help=f"PyJWT {VERSION} wheel")
    args = parser.parse_args()
    require(sys.flags.isolated and sys.flags.no_site, "Run with python3 -IBS to isolate the pinned wheel")
    executable = shutil.which("eden")
    require(executable, "Put Eden CLI 2.33.0 for Linux amd64 on PATH")
    cli = Path(executable).resolve()
    checked(cli, CLI)
    with tempfile.TemporaryDirectory(prefix="pyjwt-check-") as scratch:
        work = Path(scratch).resolve()
        env = {"PATH": os.environ["PATH"], "HOME": str(work), "TMPDIR": str(work),
               "XDG_CACHE_HOME": str(work / "cache"), "CARGO_NET_OFFLINE": "true",
               "RUSTUP_AUTO_INSTALL": "0", "EDEN_CLI_NO_UPDATE_CHECK": "1",
               "CARGO_HOME": os.environ.get("CARGO_HOME", str(Path.home() / ".cargo")),
               "RUSTUP_HOME": os.environ.get("RUSTUP_HOME", str(Path.home() / ".rustup"))}
        pack, vectors, cases = check_lab(env)
        runners = check_history(pack, vectors)
        elf = build(work, env, cli, args.sdk, pack)
        require(replay(cases, cli, env, work, elf) == DECISIONS, "Unexpected lab decision digest")
        count = check_current(args.wheel, cli, env, work, elf)
    print(f"Signed lab record  3 runs on {runners} runner(s), 9 decisions matched")
    print(f"Rebuilt ELF        {elf}")
    print(f"Emulator           3/3 signed cases, decisions {DECISIONS}")
    print(f"PyJWT {VERSION}       {count}/9 ordinary compatibility checks")
    print("Scope              Local replay only. Installed Tier 3 verification is pending.")


if __name__ == "__main__":
    try:
        main()
    except subprocess.TimeoutExpired:
        sys.exit("Verification stopped. A local check timed out.")
    except (KeyError, TypeError, json.JSONDecodeError):
        sys.exit("Verification stopped. Unexpected evidence or CLI response.")
    except (OSError, ValueError) as exc:
        sys.exit(f"Verification stopped. {exc}")
