#!/usr/bin/env python3
"""Validate reviewed protocol SDK proof inputs and replay them only on request."""

import argparse
from contextlib import redirect_stdout
from hashlib import sha256
from io import BytesIO
import json
import os
from pathlib import Path
import re
import runpy
import subprocess
import sys
import tarfile
from tempfile import NamedTemporaryFile, TemporaryDirectory

ROOT = Path(__file__).resolve().parents[1]
SDK = runpy.run_path(str(ROOT / "scripts/prepare-sdk-catalogue.py"))

# A review must pin the entire plan (including source and both SDK identities),
# ordered Lean module digests, and expected axiom reports for each theorem.
# Local builds, control results and generated plans cannot confer this review.
def http_control(namespace, plan, readiness, decision, theorems):
    """Pin the ordered sources and require an axiom-free audit for each named theorem."""
    names = (f"{namespace}.{name}" for name in ("requestReadiness", *theorems))
    return (plan, {"RequestReadiness": readiness, "Decision": decision},
            {name: f"'{name}' does not depend on any axioms" for name in names})


REVIEWED = {
    "CVE-2023-2245": http_control(
        "CVE_2023_2245",
        "de3aefb243144f8be464d0a0f83b12cf71cf37bc0f4b8986b8cbf00225859dab",
        "91788aec02e7f58314bb0601d0b9ecaf0fb9ed1ce5dda6cb2d68cd9d084461b0",
        "42369fc656988b836d81cda0f1fbcd08bcb2c7b3d573ec317725c4d7e4b15502",
        ("consumeAppend", "otherDispatcher", "queryDecision",
         "emptyQuery", "operationRefused", "laterFields"),
    ),
    "CVE-2023-3744": http_control(
        "CVE_2023_3744",
        "db76348d32f330f9cabb004db6edb2d9724577efa1165767c345921e87f6eb68",
        "6ea9ac5b6590ebe50e7bdf9cd4b90bad77407907b2cd186341763a3517e5ba6e",
        "5e6fa0e7e0c991abe87df4ac66689a88b8fa1b2e2f5310cc1e740b50f841d075",
        ("consumeAppend", "otherPath", "boundaryDecision",
         "operationRefused", "queryIndependent"),
    ),
    "CVE-2023-40784": http_control(
        "CVE_2023_40784",
        "36e3baf446773f850b0b0516eba2976b404713b82bf6034cdfec1f90c9d4c890",
        "a62ccdf6774dacb427eb03fdd2507f8cd4221a7aaab1011aee0040ac0697e40f",
        "3b0457675eb84d02da8d0142b735e35581fc1ce4d19a0505ecd9a3a67efe0e62",
        ("consumeAppend", "otherPath", "boundaryDecision",
         "operationRefused", "queryIndependent"),
    ),
    "CVE-2023-4613": http_control(
        "CVE_2023_4613",
        "768b4a5e62c77900424c161d9d8021329f1549ac3a3dabf07d5b357800f50d48",
        "c852416aff4739fe579c902715d65b028e305c836530d61426e5b4abe69c68c1",
        "0132fe1fbeec42c8f3fba9bfd5bff7cd840f61fd6dea1fa4e6b0c9e0adeffe4c",
        ("consumeAppend", "otherPath", "boundaryDecision",
         "operationRefused", "queryIndependent"),
    ),
    "CVE-2023-4614": http_control(
        "CVE_2023_4614",
        "d2984a29f468cb4aaccf344a825913cd20835fdfa0324867975d14916afc9187",
        "0dae1e1bb438b80e2ad985bb439f70b1bc433eacf5c08aa20b75eea92470da5c",
        "81de197e6dfe3547f21e9b171b908a4f59e0de0cab9be692b0df21b7f96a0774",
        ("consumeAppend", "otherPath", "boundaryDecision",
         "operationRefused", "queryIndependent"),
    ),
    "CVE-2026-160556": http_control(
        "CVE_2026_160556",
        "953fb42998328b3ad5b1d6572de22e0202d87ddc3205d5423d97e5ab525fefee",
        "c30f23eea1f849f8e070e64e7b40de6edd5d7c753c3838f3e2d31f0524a06032",
        "e808543956e9e863b173df41145fc263a8631b293dec127aa33daade4f8d20ca",
        ("otherMethod", "otherPath", "operationRefused",
         "queryIndependent"),
    ),
    "CVE-2026-160567": http_control(
        "CVE_2026_160567",
        "1e9a26cf094127b64746ca23f22cc8ce65d0aadde85bbc4c5aaa45ab5794c9c5",
        "793f3c3285a9588f3c9e219b63ffeb17dc42d2c5384161f6e77ab1aac4f21119",
        "cfdaa22fb3746727de47eb3fa7204dbefc22c1f2b0839498f2b8ba52aa2a2304",
        ("otherPath", "operationsRefused", "queryIndependent"),
    ),
    "CVE-2026-160657": http_control(
        "CVE_2026_160657",
        "66609b9e139d05eceb6370270e2773b5a33587cab0c95add02438c2b8298654f",
        "4359d1d7219b5e07f12d05ac1ab226d4579d4d21f6e19d6b06abaa6a7d40fa66",
        "e4c003c8d5fff4ec76e73fceff4b2c5af4cab73d48a9c79c536c49f5ae200a8f",
        ("otherMethod", "otherPath", "operationRefused",
         "queryIndependent"),
    ),
    "CVE-2026-160675": http_control(
        "CVE_2026_160675",
        "58062e3bcc3669a7757a99a1e390f1018dbbe11b27de11a131ac7841309bb3b3",
        "56250d8a6ab9ee36da2021d16a04e4804fb765dd2b0f848d4d259db335b55327",
        "de1833f0daa06c817435836728f303d6d3026e7b7caffc0bcdd8219c35b498e0",
        ("otherMethod", "otherPath", "operationRefused",
         "queryIndependent"),
    ),
    "CVE-2026-160873": http_control(
        "CVE_2026_160873",
        "caf83f20e64116368a0b1562383eb168ed7a69ee4dd97d20d06aa0c73a8cc57b",
        "1eec76cf1abe2291d1ba44ee29b8598689a5f5452df8a96fbf2c4e4a62f2384f",
        "26b2dee21b902578de0a68c670470492350dae597812e0c293a570d50f09ee26",
        ("otherPath", "operationRefused", "queryIndependent"),
    ),
    "CVE-2026-161356": http_control(
        "CVE_2026_161356",
        "3091a946e1f33e2867fb1085817bb656531e8dfbb0c20e7fa72e248f20f1f19d",
        "d98e6f1dd2d665a7bebb7fba4b0289fb8bfcd8d3df6817aee7224e8350792915",
        "0b637de3661e2f149f12f6d9724ca23d4ae2eee201bc82921b9b34eb78de419b",
        ("otherMethod", "otherPath", "operationRefused",
         "queryIndependent"),
    ),
    "CVE-2026-161571": http_control(
        "CVE_2026_161571",
        "04f97681c98ba1674c43ac8556c745145748a7ae3423600b09eeafc5615b5434",
        "f1ca1ba94878352842c53fec78044d3842484159c260ec08432dc206ccd35f2b",
        "1fc9f7058d72ede259fa2878ed01dd2b60458459eef47f733169cbea695ee6b0",
        ("otherPath", "operationRefused", "queryIndependent"),
    ),
    "CVE-2026-162051": http_control(
        "CVE_2026_162051",
        "99e1d0136ebce8d7f9b49a3a91f035772b871f6c9cd2892802cfe0710a6cb05a",
        "a7b968ae265814f8e3cf4db63153a4d66fa9f8e9f32a26a34229999630c9d625",
        "b96c58943d657914eb68e59ddb1fede2e8a73a949f8499b80e3832d7b51f090f",
        ("otherMethod", "otherPath", "operationsRefused",
         "queryIndependent"),
    ),
    "CVE-2026-162058": http_control(
        "CVE_2026_162058",
        "ed65b6b07e1379a9436573421f50718756aa658dbc104cfc690f3197a3e3e40e",
        "3ecc98a4ccd711aa5c9d7e981d947136683c229e3c0318b0b612c11439cf7dc6",
        "c82e98c6bee7a11469348b6afc2c7a90daf0be35674310bd52290ab647ed7612",
        ("otherMethod", "otherPath", "operationRefused",
         "queryIndependent"),
    ),
    "CVE-2026-162065": http_control(
        "CVE_2026_162065",
        "8939cd1e80089b31c29fbc6a3b93a19481822d8e8fd2c7fff6071ea372aba1ae",
        "6c92c1b35bac3e48d57b6c980cf38c2db23fd50d4c6d9888084d8d6fa9db3c0f",
        "9cfdce9a5c7b8c45b4be82434e706a83f865b2b6f272f54965a948147c7b10ab",
        ("consumeAppend", "otherPath", "boundaryDecision",
         "operationRefused", "queryIndependent", "descendantRefused",
         "siblingForwarded"),
    ),
    "CVE-2026-162574": http_control(
        "CVE_2026_162574",
        "697481a81a58a5412458476d22ace4be88e712d337f176ab1f462ec876e707b4",
        "51171936e0f3fb34a1c2db45bb5fe1d8e25b788bc887669f4ba77428da18b641",
        "bee81772fd29cd876a8717c84698665aa321dd2568893b38fa8770f3ffb9549a",
        ("otherMethod", "otherPath", "operationRefused",
         "queryIndependent"),
    ),
    "CVE-2026-82030": http_control(
        "CVE_2026_82030",
        "b357788e7f880f59ffa3d9e50fc0138ab0516c30c5626a155704591b5e46d1d3",
        "30c6145530cba0a54e758e4dfd9fa57aea99e982ea4949d65e1af70b07bde0a7",
        "7291250f0c69d5e4272cea383578ad94cc342212de5738e9ac8e13884908595e",
        ("otherMethod", "otherPath", "operationRefused",
         "queryIndependent"),
    ),
}

# Each fixture digest and input signature belongs to one reviewed request model.
HTTP_CASES = {
    "CVE-2023-2245": ("517790117debee5c30f0ee23721c2389b35a849ca5546513732a0f4766388721", False),
    "CVE-2023-3744": ("26a958f9905299d21dd783fe1fc95da77feae4d6e68c27124cfa80c90425ab8b", False),
    "CVE-2023-40784": ("6cacdaf87ac423c0a06255de9d4310c4de75965710173691cebc6eed14bd89c3", False),
    "CVE-2023-4613": ("2968ebd0609fdf051ac5afd5dce1011107a8c5cb7b2270f793b0e376f323a2a8", False),
    "CVE-2023-4614": ("5f77684095ddacecaafcdbcf96d506e8c2cdbdc62fae8881e22a34de258402e9", False),
    "CVE-2026-160556": ("f544a653fcb5276691992b966c7e8083ab324b8d0d866ba81977836cc78c5e89", True),
    "CVE-2026-160567": ("1e9b4b0b1b43bac6907c05f4fb336a9c827de38ee5003800eecc0cdfd98ca65b", False),
    "CVE-2026-160657": ("d50d54e2b54c6ed67451eb40d7a0d69e9cb1c9e590079976bcc5c3bd0ae4fa10", True),
    "CVE-2026-160675": ("af78f192bd70933dbadb8cc064a1cc9e24f59d09452f8f524a6d60293ef1bf20", True),
    "CVE-2026-160873": ("2d632bd3eb3bb88119664ae51f1ef5e3deeddb0d933e96734d1ce7dff1a5b1b2", False),
    "CVE-2026-161356": ("7e5639a96d0f0e2b6c5d12c1c1c4905f640a43fa20aa25861a0453aa5d5b645c", True),
    "CVE-2026-161571": ("8661a598afea5457b80870eeae274fcf17b4df706ae89b6770ba2b15fc227492", False),
    "CVE-2026-162051": ("7498ef7834d60672eecf33a8850929cbd8ce831cafa320a3bb62e6aafcb4df4b", True),
    "CVE-2026-162058": ("a8341e501e161bb12114f8b06dfbeb468abbbd580af1b0c8dd42c4714c462839", True),
    "CVE-2026-162065": ("50777553fa2f7c751a0f3a4ed9fcccd5ad800fc0b655288468b4c1b18f26bb1b", False),
    "CVE-2026-162574": ("8c5da7d5313e3780c8226b6f502631453f1266dd910f93c753bd4e0834e89053", True),
    "CVE-2026-82030": ("29bb06591494c0b7bb90d3cbbc62f87e88b110b2b88c2e88e5c544637db8f1b8", True),
}


def model_cases(name, row):
    """Translate only the method, target and expected decision of pinned HTTP/1 cases."""
    expected_digest, read_method = HTTP_CASES[name]
    data = SDK["read_file"](ROOT / "projects" / row["module"] / "vectors.json")
    if sha256(data).hexdigest() != expected_digest:
        raise ValueError(f"{name}: changed HTTP/1 cases, review the new inputs")
    cases = json.loads(data, object_pairs_hook=SDK["unique_fields"])
    namespace = name.replace("-", "_")
    lines = ["prelude", "import Decision", f"open {namespace}", ""]
    for case in cases:
        method, target, protocol = case["request"].split("\r\n", 1)[0].split(" ")
        if protocol not in ("HTTP/1.0", "HTTP/1.1"):
            raise ValueError(f"{name}: expected an HTTP/1 request")
        args = []
        for word in ([method, target] if read_method else [target]):
            # Only decimal byte literals reach Lean. Keep each list literal short.
            octets = list(word.encode("ascii"))
            chunks = (str(octets[i:i + 14]) for i in range(0, len(octets), 14))
            args.append("(.ready (" + (" ++\n    ".join(chunks) or "[]") + "))")
        outcome = {"continue": "forward", "refuse": "refuse"}[case["expected"]]
        lines.append(f"example : evaluate {' '.join(args)} = .{outcome} := rfl")
    return ("\n".join(lines) + "\n").encode(), len(cases)


def replay_sources(name, records):
    """Resolve one closed set of reviewed source files before starting Lean."""
    if name not in REVIEWED or name not in records:
        raise ValueError(f"{name}: no reviewed Lean binding for this SDK source")
    plan_sha, modules, reports = REVIEWED[name]
    row, source = records[name]
    plan = SDK["candidate_bytes"](row)
    if sha256(plan).hexdigest() != plan_sha or sha256(source).hexdigest() != row["source_sha256"]:
        raise ValueError(f"{name}: proof does not match the SDK build plan")
    proof = ROOT / "cve" / name / "http-request-filter/proof"
    if (len(modules) < 2 or "RequestReadiness" not in modules or "CatalogueProofs" in modules
            or not reports or {p.name for p in proof.iterdir()} != {f"{m}.lean" for m in modules}):
        raise ValueError(f"{name}: incomplete or unexpected Lean inputs")
    inputs = {}
    for module, digest in modules.items():
        if not re.fullmatch(r"[A-Za-z][A-Za-z0-9_]*", module):
            raise ValueError(f"{name}: invalid Lean module name")
        contents = SDK["read_file"](proof / f"{module}.lean")
        if sha256(contents).hexdigest() != digest or not contents.startswith(b"prelude\n"):
            raise ValueError(f"{name}: changed proof module {module}")
        inputs[module] = contents
    readiness = inputs["RequestReadiness"]
    if (f'"{row["source_sha256"]}"'.encode() not in readiness
            or b"theorem requestReadiness" not in readiness):
        raise ValueError(f"{name}: requestReadiness must bind the current source")
    imports = "".join(f"import {module}\n" for module in inputs)
    audit = "".join(f"#print axioms {theorem}\n" for theorem in reports)
    inputs["CatalogueProofs"] = ("prelude\n" + imports + audit).encode()
    return inputs, reports


def source_proofs(records):
    """Reject a stale, unregistered or missing source binding in the checkout."""
    found = {p.parent.parent.name for p in (ROOT / "cve").glob("*/http-request-filter/proof")}
    if found != REVIEWED.keys():
        raise ValueError(f"Check Lean registrations for {sorted(found ^ REVIEWED.keys())}")
    for advisory in sorted(found):
        replay_sources(advisory, records)
        if advisory in HTTP_CASES:
            model_cases(advisory, records[advisory][0])
    return found


def save_proof_sources(path, inputs, reports, toolchain):
    """Write a deterministic, source-only tar after replay, creating a new archive exclusively."""
    files = {f"{module}.lean": contents for module, contents in inputs.items()}
    files["lean-toolchain"] = toolchain
    files["module-order.txt"] = "".join(f"{module}\n" for module in inputs).encode("utf-8")
    files["theorem-axioms.txt"] = "".join(f"{report}\n" for report in reports.values()).encode("utf-8")
    with NamedTemporaryFile(dir=path.parent) as pending:
        with tarfile.open(fileobj=pending, mode="w", format=tarfile.USTAR_FORMAT) as archive:
            for name, contents in files.items():
                member = tarfile.TarInfo(name)
                member.size = len(contents)
                archive.addfile(member, BytesIO(contents))
        pending.flush()
        os.link(pending.name, path)


def replay(lean_bin, records, advisory, proof_sources, *, diagnostics=None):
    """Fresh-kernel replay of the checked scope, optionally saving its portable Lean inputs."""
    inputs, reports = replay_sources(advisory, records)
    lean = lean_bin / "lean"
    checker = lean_bin / "leanchecker"
    toolchain = (ROOT / "proof/lean-toolchain").read_bytes()
    version = toolchain.decode("ascii").strip().split(":v")[1]
    actual_version = subprocess.check_output([lean, "--version"], text=True)
    if not actual_version.startswith(f"Lean (version {version},"):
        raise ValueError(f"expected Lean {version}")
    with TemporaryDirectory(prefix="eden-catalogue-lean-") as directory:
        work = Path(directory)
        for module, contents in inputs.items():
            (work / f"{module}.lean").write_bytes(contents)
        env = dict(os.environ, LEAN_PATH=directory,
                   PATH=os.pathsep.join((str(lean_bin), os.defpath)))
        for module in inputs:
            if module == "CatalogueProofs":
                break
            subprocess.run(
                [lean, "-DwarningAsError=true", "-o", f"{module}.olean", f"{module}.lean"],
                cwd=work, env=env, check=True, stdout=diagnostics,
            )
        result = subprocess.run(
            [lean, "-DwarningAsError=true", "-o", "CatalogueProofs.olean", "CatalogueProofs.lean"],
            cwd=work, env=env, text=True, stdout=subprocess.PIPE,
        )
        if result.returncode:
            raise ValueError("\n".join(line for line in result.stdout.splitlines()
                                       if line and not line.startswith("'")))
        expected = set(reports.values())
        observed = set(result.stdout.splitlines())
        if observed != expected:
            differences = "\n".join(sorted(observed - expected or expected - observed))
            raise ValueError(f"proof axiom audit differs from expectations:\n{differences}")
        for module in inputs:
            if module != "CatalogueProofs":
                subprocess.run([checker, "--fresh", module], cwd=work, env=env, check=True,
                               stdout=diagnostics)
        subprocess.run([checker, "--fresh", "CatalogueProofs"], cwd=work, env=env, check=True,
                       stdout=diagnostics)
        if advisory in HTTP_CASES:
            examples, count = model_cases(advisory, records[advisory][0])
            (work / "Examples.lean").write_bytes(examples)
            subprocess.run(
                [lean, "-DwarningAsError=true", "-o", "Examples.olean", "Examples.lean"],
                cwd=work, env=env, check=True, stdout=diagnostics,
            )
            subprocess.run([checker, "--fresh", "Examples"], cwd=work, env=env, check=True,
                           stdout=diagnostics)
            print(f"Matched {count} recorded HTTP/1 decisions in the Lean model.")
    if proof_sources is not None:
        save_proof_sources(proof_sources, inputs, reports, toolchain)
    print(f"Replayed {len(reports)} Lean theorems with the expected axiom dependencies.")
    return len(reports)


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--lean-bin", type=Path, help="directory with pinned lean and leanchecker")
    parser.add_argument("--advisory", help="one advisory with a reviewed source binding")
    parser.add_argument("--proof-sources", type=Path, help="create a new tar of replayed Lean sources")
    parser.add_argument("--json", action="store_true", help="report a single verified replay on stdout")
    args = parser.parse_args()
    if args.json and not (args.advisory and args.lean_bin):
        parser.error("--json requires --advisory and --lean-bin")
    if bool(args.advisory) != bool(args.lean_bin) or (args.proof_sources and not args.advisory):
        parser.error("supply --lean-bin and --advisory together to replay a reviewed proof")
    try:
        # Python diagnostics and inherited compiler output must stay out of the report.
        with redirect_stdout(sys.stderr if args.json else sys.stdout):
            records = SDK["catalogue"]()
            SDK["verify_index"](records)
            SDK["layouts"](ROOT, records, SDK["candidate_bytes"], SDK["HTTP3"])
            checked = source_proofs(records)
            print(f"{len(checked)} reviewed Lean source bindings for {len(records)} modules.")
            if not args.advisory:
                return
            count = replay(args.lean_bin.resolve(), records, args.advisory, args.proof_sources,
                           diagnostics=sys.stderr if args.json else None)
        if args.json:
            print(json.dumps({"schema_version": 1, "advisory": args.advisory, "theorem_count": count}))
    except (ValueError, KeyError, OSError, subprocess.CalledProcessError) as error:
        parser.exit(1, f"{error}\n")


if __name__ == "__main__":
    main()
