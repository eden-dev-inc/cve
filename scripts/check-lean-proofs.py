#!/usr/bin/env python3
"""Check source bindings and replay the catalogue's Lean proofs."""

import argparse
from collections import Counter
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import subprocess
import sys
from tempfile import TemporaryDirectory


ROOT = Path(__file__).resolve().parents[1]
SHARED = "EdenRequestReadiness"
IMPORT = f"prelude\nimport {SHARED}\n"
ENTRYPOINT = re.compile(
    r"(?m)^impl RemediationModule<Request<'_>> for (?P<guard>\w+) \{\s*"
    r"(?:///[^\n]*\n\s*)*"
    r"fn evaluate\(&self, request: &Request<'_>, edits: &mut Edits<'_>\)"
    r" -> Result<Decision, Failure> \{"
)
HEADER_GATE = re.compile(
    r"\s*(?:let _ = edits;\s*)?"
    r"let (?P<count>_|header_count) = match request\.header_count\(\) \{\s*"
    r"Availability::Ready\(count\) => count,\s*"
    r"Availability::NeedMore => return Ok\(Decision::NeedMore\),\s*"
    r"Availability::Unavailable => return Err\(Failure\),\s*"
    r"\};\s*"
)
COMPLETE_GATE = re.compile(
    r"let message = request\.message\(\);\s*"
    r"if !message\.is_complete\(\) \{\s*return Ok\(Decision::NeedMore\);\s*\}"
)
TOMCAT = "CVE-2025-24813"
TOMCAT_SOURCE = "c5947c2778a896597117da3dfba39af8e83a1d9557d976d8da8115e6735cea2d"
TOMCAT_THEOREMS = ("refusalExact", "continuationExact", "incompleteWaits", "neverEdits")
TARGET_SCAN = "EdenTargetScan"
TARGET_SCAN_SOURCES = {
    "CVE-2024-5196": "367fd89ea2815dc12094905f16c1a3b7f3a6935b4e4f0fb20515aeb7c07426f0",
    "CVE-2024-5204": "36ee99fa0a5e4c499c4722871e004a95d53d95bb553a2db6138289e907207ef5",
    "CVE-2024-5205": "7661e30bf77a947736319525527f58f82b01b0f01af1debdd4515fb71db2cb21",
}
TARGET_SCAN_THEOREMS = {
    "refusalExact": ("RefusalContract", "Refusal requires the scoped route and a complete signature match."),
    "continuationExact": ("ContinuationContract", "A parsed request outside the refusal condition continues."),
    "neverEdits": ("NoEdits", "The evaluator never chooses the edit decision."),
}

BODY_SCAN = "EdenBodyScan"
BODY_SCAN_SOURCES = {
    "CVE-2023-34468": ("ignoreAsciiCase", "0baa7f916f119e86201f0891e36505f731f532835fc6141f1136aeef271d5fbf"),
    "CVE-2024-5186": ("exact", "dc40146e0af72983363d6c0a1ab201632fc55c6c04a1868cb3236ea84c1a8d13"),
    "CVE-2024-5218": ("exact", "8a8dc1fa33ac94bb9b05a47218fa4b804b173427d2bbcdd06be84ebee62fce5e"),
    "CVE-2024-5220": ("exact", "f2da4d9fc53a91f11d9b42854737b39acc09c52ea02b5686c3d614b71f91c48b"),
    "CVE-2024-5221": ("exact", "2283aea18d7d7016fab039a0f32ad90218c3fcd850b482e6d3db87288f81a141"),
    "CVE-2024-5223": ("exact", "94947c0c20cf7b89d9273af00c250c3480a9bf18d13d633bcf3a68982adf0748"),
    "CVE-2024-5225": ("ignoreAsciiCase", "d8e3aaa0a95f51e5bfc0c9daf950b986d0b69f28b5f471dd34b24b99df382a2a"),
    "CVE-2024-5227": ("exact", "d6bdc9e6259de82c55be4ea7a222d33ed1ebb3c3f32fe8ad4ee38c2da7adc654"),
    "CVE-2024-5229": ("exact", "0cbbb0373d5ee28c54a8c6016573d0f385eb9d744c8592a3b385a5b3693ef1ce"),
    "CVE-2024-5273": ("exact", "a5d8bf6a2ca36ed654331b3bd460d2a0996cc6920899726e84a051c34897041b"),
    "CVE-2026-102764": ("exact", "b2d02aa3308e1c3af3230e4fb8a3948f6a4c60a02e8c7fceef176aff641c14d6"),
    "CVE-2026-105948": ("ignoreAsciiCase", "4029669993b9a42b92dc884a961d43d522962b78903703f5a61594b100ffbbb3"),
    "CVE-2026-111560": ("ignoreAsciiCase", "060ab49f2905e721eea7b91be64ab4c86a77c2bfcc7b9c53fee2995d721c27d9"),
    "CVE-2026-111793": ("ignoreAsciiCase", "aadd62027490ffd4e2563a17fe3c25eb3c9fc3ac49b52646a9b90199ea3c9dce"),
    "CVE-2026-114604": ("ignoreAsciiCase", "6279750e3711b2153c5387e1698dfb0e2f7fa9a204dc852f0bb0328ab2bf869e"),
    "CVE-2026-114625": ("ignoreAsciiCase", "4f3389d181cd0deeb962c795628f6e9cfab387ffbe70f8cd58731d029df35a6c"),
    "CVE-2026-116468": ("ignoreAsciiCase", "d117f31c4550c8dbdc475f83d5eaa357a6da1264bd47d76233db12dab140b5be"),
    "CVE-2026-119171": ("ignoreAsciiCase", "60317f4621934fbfdc72234885a09a849e1866cd9f29f4116eb29128f1a4e0d7"),
    "CVE-2026-119618": ("ignoreAsciiCase", "1f04b0e0481edbf66b3d9c64fb8decbb6aebded99463fceda408e384ccc76642"),
    "CVE-2026-12062": ("ignoreAsciiCase", "0de93f8f6e006984f64616821115ad4e0ca68ec23f74756d4be56223646c853f"),
    "CVE-2026-123218": ("exact", "888a1156641900664167e35f04bb90d8f75f6a5beb9f1ea0d0e7cce74cc32e8a"),
    "CVE-2026-123488": ("ignoreAsciiCase", "4e12fa1b073faa698890bc767dbf474f87e79a9ac1ae6e1799de09cb31f10184"),
    "CVE-2026-123668": ("ignoreAsciiCase", "8a02dec97cf32bd1cd74b58b44d146ae13c3030073c3ac49c88d293ed2fede78"),
    "CVE-2026-125117": ("ignoreAsciiCase", "b07fe1517de3c91178dabd8029e61b3f129fa060429ac154b4ffb3935856ec88"),
    "CVE-2026-126082": ("ignoreAsciiCase", "402d1fc78fa6256e2c1427abd355c4fc1afdc1ed199ed1eb0fdd446606657339"),
    "CVE-2026-19868": ("ignoreAsciiCase", "f5795dd4ad6c0925a77515eeb9c3f5391d0e67bb789481b308f3b43178c93354"),
    "CVE-2026-20320": ("exact", "ba59dfa6af80a7bb70948ff828d0f9316bda1fa5ca685b6f9f0ca4749e58aa29"),
    "CVE-2026-40853": ("ignoreAsciiCase", "4e391940470ed4313c2dbc9fc4c7850799c90f0e39f442672f871d029b8fda46"),
    "CVE-2026-44929": ("ignoreAsciiCase", "f6cf59c91870ad77a6c61f557d532c9e8c018e284829b8c6a91e331c26ef899b"),
    "CVE-2026-48356": ("ignoreAsciiCase", "3dc6f0c166e4aa4181324b49d52f27f1736331bff8a8ce331875caf10712204c"),
    "CVE-2026-49236": ("ignoreAsciiCase", "eb98a082373fccbd2c76d413ab7b33a555ba48c3586e1b84307646513a304786"),
    "CVE-2026-71395": ("ignoreAsciiCase", "0171f27d04a2ef6b77609fabe6c1d2d7f9a4dcdb74a7a84475bd58409152d793"),
    "CVE-2026-75650": ("exact", "e8bdd5ae2f3e39ff39a8a0affa95367f74aa8406ab2c71e24b70da46471d1472"),
    "CVE-2026-76981": ("ignoreAsciiCase", "8e6120d52d46c9e843d6d0ea0fc81c4ac8023b5d350d44726c40474105905bef"),
    "CVE-2026-77690": ("exact", "c4ccc083af30925cb1c58095bfc2939b22563a089ded8321d5037a280160972c"),
    "CVE-2026-95814": ("ignoreAsciiCase", "235d10e67abf7d9b0d51df111b6ac51c33fe9845e7451a9fbc7ef6f1fdbb8936"),
    "CVE-2026-96443": ("ignoreAsciiCase", "8d5643d9b84d46d58c4d1ec3ac1204399ff32134bb44c74fb29fc368552d3cb4"),
    "CVE-2026-96455": ("ignoreAsciiCase", "aad59f5de784568fa3f40beba7ce2a185081e8dc12c7d888de30d0d0f59ad91a"),
    "CVE-2026-96652": ("ignoreAsciiCase", "222dd0a7d11a014c09923c09cdb2e36b275ae83522ceecc0eb25aca25a8ade06"),
    "CVE-2026-9667": ("ignoreAsciiCase", "b88559bb40c1be0897a4477b031eeef538296d0b90b851c0fd2e12ae8e642df3"),
    "CVE-2026-9668": ("ignoreAsciiCase", "dcf78ae1c1a2a3d3b434d3cf6c1a7a09639dcafd80a43f4354b8f811139d1f09"),
    "CVE-2026-96775": ("ignoreAsciiCase", "99aca041e6405810e0be80984e42b474444929f437249760620ba63c0dacc991"),
    "CVE-2026-9852": ("ignoreAsciiCase", "17ec239f8157a85a8858b0a51fe850888df9363ecc3df82117cf639d3bc71436"),
    "CVE-2026-9859": ("ignoreAsciiCase", "b3c93e3f3d77a7dc7bf861e5113b6b4a097d79e673f1449b129be5dc91064a46"),
}
BODY_SCAN_THEOREMS = {
    "refusalExact": ("RefusalContract", "A scoped, available body is refused exactly on a bounded signature match."),
    "continuationExact": ("ContinuationContract", "A scoped, available body continues exactly on a signature miss."),
    "outsideScope": ("OutsideScopeContract", "A parsed request outside the route continues before any body check."),
    "incompleteWaits": ("IncompleteContract", "A scoped request waits until the message is complete."),
    "neverEdits": ("NoEdits", "The evaluator never chooses the edit decision."),
}

COMPLETE_SCAN = "EdenCompleteScan"
COMPLETE_SCAN_SOURCES = {
    "CVE-2025-11201": ("prefix", "ed7d81e88b047e67a9936ae77d26e4283d56b820a33c973d0809fc39861e0c75"),
    "CVE-2025-43867": ("prefix", "dd4f00dcf6773f21331f2debd4cde76f99e71bf26f1e6814a49029962f67f6bc"),
    "CVE-2025-43874": ("prefix", "1fb6b23876eeaab6131c82fe69d6b32ce45ffd45db44062dc039ebb69289c91a"),
    "CVE-2025-61624": ("prefix", "adfc19e0d80958f4d3c82407286eff81f63b364552a04a073fcec094f6fbb238"),
    "CVE-2026-104286": ("prefix", "cef35386609b0db6b5e0b7bdc3db03f267845e91ab1b68828cf6eb51aea29e53"),
    "CVE-2026-120522": ("prefix", "e0b5a7e1a3851ce0ebfcfc44417a585948af810afee4202819215e49c71b2cc3"),
    "CVE-2026-126147": ("prefix", "41a3a01e9bbee874e2702b39e71292e092dd4f377a6c9828540dd7ae2d4fd4ec"),
    "CVE-2026-129165": ("prefix", "ff0daca9ab9d2eb7919360c0cadc3bfd2e1ba9d6f242daa111bbbb6c4c084671"),
    "CVE-2026-129260": ("prefix", "e150efdb753d8e493dda40d4feaa23d1a10202d1169dd4f575a31aac4c20d7e4"),
    "CVE-2026-129433": ("prefixAndBodyMarker", "b1dfee6641fa9d78642c989637366898216aec9cc1e89225360c901fc111ea55"),
    "CVE-2026-15733": ("prefix", "d60a6a54502d4bb34d9f3918e03972272963b556190ac5747c845fb552cb2824"),
    "CVE-2026-20253": ("prefix", "d8957a01d0fb606643570cf39a76884c33d0016352ddbb635c039d825a707f24"),
    "CVE-2026-27175": ("prefix", "225db51c2a340cca7ec795e0c1ae3962c57fb4304cc99ebb9b3b89829ec14622"),
    "CVE-2026-27305": ("prefixOrTargetMarker", "e9c7841f7bad61559694e41ab9291ab419928c85fef9e011f307e3a9d4534a4d"),
    "CVE-2026-39813": ("prefix", "e2de2a35acea05ff3ef1e0efc44e1e9daffb2e780b373e4a5c4dedf6bc6a2274"),
    "CVE-2026-42271": ("targetMarker", "04ec50c000f8f162e774aee43534d1db8e4b3a8cb4fe644fd0fce6c426e95437"),
    "CVE-2026-48282": ("prefixOrTargetMarker", "8323905d7d72693952897ef1e784156f844f83b8d87f86323322a02b2f0bbb64"),
    "CVE-2026-6483": ("pathSuffix", "7e099b4f434d703e25c325a6b774f19f9f23d2123d3c43972ae0512b89525701"),
    "CVE-2026-66066": ("prefixAndBodyMarker", "955f3f65bf7b0701174a3be2eb1d0d97de23e2bdb29b898cf19431892a9f0316"),
    "CVE-2026-6973": ("prefix", "17938d84bf06584475fef17775a86fb5e933a6ad29a970f2f4b8615a4e815085"),
    "CVE-2026-76519": ("prefix", "8ccba39f96f32f323daf20cac7a601cbab74989b47f01852b47df44ea9e23e0a"),
    "CVE-2026-8037": ("prefix", "d89591180d335fd29a71a2b7e0256669229eba5d03140566b08d1aa27bea0161"),
    "CVE-2026-85706": ("targetMarker", "20bb0bb9bbdb6d3596d559486b43d438516e57d603bc3da5b320da259b45adb4"),
    "CVE-2026-93616": ("prefix", "6301449df44a2fcf2a8dc7e79fb6e48e508d84a29af2678477959100b45c2ad7"),
    "CVE-2026-9440": ("prefix", "4cbd42825f2b3faf5919f2fd84eeb44cb97a7ef82d0e348e6f9e13e3d9f0b306"),
    "CVE-2026-9441": ("prefix", "f9b66fa9fe028f949df3de8a23eca6751a415677279499a6dde405a746c6c412"),
    "CVE-2026-9514": ("pathSuffix", "6b658c6da1d6d9b2a665d82eb9ec845f8af78bea3af4b5475d0e6fc8bc8d467c"),
    "CVE-2026-9515": ("pathSuffix", "484282a1934489fac25a0efe3e5ab34e70a725d47a94d7c8f187b6c448424834"),
    "CVE-2026-9531": ("pathSuffix", "fb0cfc025dc62545c6d1aed852489ca12d5b44c42e9baa83d31072407eeb8428"),
    "CVE-2026-9532": ("pathSuffix", "ac353f084480c91fcd0f3d4aa8dd35bcd86014c06c57e141b652dad8b89f8e07"),
    "CVE-2026-9533": ("pathSuffix", "b354dfc1e07c9243a6b853598a19ea64ac7be8a9ee59dbe04afedbe8cc6c2154"),
    "CVE-2026-9534": ("pathSuffix", "85687090adb44716dbc991d93f333b7eb8f9b21407d5358e9cf4a20ea2684a95"),
}
COMPLETE_SCAN_THEOREMS = {
    "refusalExact": ("RefusalContract", "Refusal requires an available body, the selected scope and a whole signature match."),
    "continuationExact": ("ContinuationContract", "An available body continues on a selector miss or a signature miss."),
    "incompleteWaits": ("IncompleteContract", "Incomplete input waits before applying scope."),
    "neverEdits": ("NoEdits", "The evaluator never chooses the edit decision."),
}


def project(source):
    """Recognize the readiness prefix at the SDK's actual evaluator entrypoint."""
    (entrypoint,) = ENTRYPOINT.finditer(source)
    if f"unsafe {{ http::invoke(&{entrypoint['guard']}, input, sink, output) }}" not in source:
        raise ValueError("SDK wrapper does not invoke the recognized guard")
    gate = HEADER_GATE.match(source, entrypoint.end())
    if gate is None:
        raise ValueError("unsupported header readiness check")
    end = gate.end()
    if gate["count"] == "header_count":
        ignored = re.compile(r"let _ = header_count;\s*").match(source, end)
        if ignored is not None:
            end = ignored.end()
    return COMPLETE_GATE.match(source, end) is not None


def check_tomcat_port(adapter, legacy):
    """Require the Proof V1 port to preserve the reviewed evaluator byte for byte."""
    for before, after in (
        (b"Decision, EDIT, EditSink", b"Decision, EditSink"),
        (b"CONTINUE | REFUSE | NEED_MORE | EDIT", b"CONTINUE | REFUSE | NEED_MORE"),
        (b"fn eden_http_remediation_v3()", b"fn eden_http_proof_remediation_v1()"),
    ):
        if legacy.count(before) != 1:
            raise ValueError("Tomcat ABI declaration differs from the reviewed source")
        legacy = legacy.replace(before, after, 1)

    port = (adapter / "epatch/proof/tomcat_guard_v1.rs").read_bytes()
    if port != legacy:
        raise ValueError("Tomcat Proof V1 source differs from the reviewed ABI port")

    sdk_pin = (adapter / "epatch/proof/abi-sdk-v1.sha256").read_bytes()
    if not re.fullmatch(rb"[a-f0-9]{64}\n", sdk_pin):
        raise ValueError("Proof V1 SDK pin must have 64 lowercase hex digits and one line feed")


def write_or_check_proof(path, expected, write, error):
    """Regenerate a source-bound proof or require its exact reviewed declaration."""
    if write:
        path.parent.mkdir(exist_ok=True)
        path.write_text(expected, encoding="utf-8")
    elif path.read_text(encoding="utf-8") != expected:
        raise ValueError(error)


def target_scan_proof(advisory, adapter, digest, write):
    """Bind a reviewed request-target scan model to the advisory's exact Rust bytes."""
    if digest != TARGET_SCAN_SOURCES[advisory]:
        raise ValueError("request-target decision proof needs review for the changed source")
    namespace = advisory.replace("-", "_")
    declarations = "\n\n".join(
        f"/-- {contract} -/\ntheorem {name} : {TARGET_SCAN}.{proposition} :=\n"
        f"  {TARGET_SCAN}.{name}"
        for name, (proposition, contract) in TARGET_SCAN_THEOREMS.items()
    )
    body = (
        f"namespace {namespace}\n\n"
        f'/-- Pinned Rust source used to review the model for {advisory}. -/\n'
        f'def targetScanSourceSha256 : String := "{digest}"\n\n'
        f"{declarations}\n\n"
        f"end {namespace}\n"
    )
    proof = adapter / "proof/TargetScan.lean"
    expected = f"prelude\nimport {TARGET_SCAN}\n\n{body}"
    write_or_check_proof(
        proof, expected, write, "request-target decision proof differs from its source binding",
    )
    return body, namespace


def body_scan_proof(advisory, adapter, digest, write):
    """Bind the evaluator and comparator model to the reviewed Rust source."""
    comparison, expected_digest = BODY_SCAN_SOURCES[advisory]
    if digest != expected_digest:
        raise ValueError("body scan proof needs review for the changed source")
    namespace = advisory.replace("-", "_")
    declarations = "\n\n".join(
        f"/-- {contract} -/\ntheorem {name} : {BODY_SCAN}.{proposition} comparison :=\n"
        f"  {BODY_SCAN}.{name} comparison"
        for name, (proposition, contract) in BODY_SCAN_THEOREMS.items()
    )
    body = (
        f"namespace {namespace}\n\n"
        f'/-- Pinned Rust evaluator and comparison loop for {advisory}. -/\n'
        f'def bodyScanSourceSha256 : String := "{digest}"\n\n'
        f"/-- Byte comparison used by the pinned SDK guard. -/\n"
        f"def comparison : {BODY_SCAN}.Comparison := .{comparison}\n\n"
        f"{declarations}\n\n"
        f"end {namespace}\n"
    )
    proof = adapter / "proof/BodyScan.lean"
    write_or_check_proof(
        proof, f"prelude\nimport {BODY_SCAN}\n\n{body}", write,
        "body scan decision proof differs from its source binding",
    )
    return body, namespace


def complete_scan_proof(advisory, adapter, digest, write):
    """Bind the complete-frame selector and comparator to the reviewed evaluator."""
    selector, expected_digest = COMPLETE_SCAN_SOURCES[advisory]
    if digest != expected_digest:
        raise ValueError("complete body policy proof needs review for changed source")
    namespace = advisory.replace("-", "_")
    declarations = "\n\n".join(
        f"/-- {contract} -/\ntheorem {name} : {COMPLETE_SCAN}.{proposition} selector :=\n"
        f"  {COMPLETE_SCAN}.{name} selector"
        for name, (proposition, contract) in COMPLETE_SCAN_THEOREMS.items()
    )
    body = (
        f"namespace {namespace}\n\n"
        f'/-- Pinned Rust evaluator and comparison loop for {advisory}. -/\n'
        f'def completeScanSourceSha256 : String := "{digest}"\n\n'
        f"/-- Selector used once the guard has an available body. -/\n"
        f"def selector : {COMPLETE_SCAN}.Scope := .{selector}\n\n"
        f"{declarations}\n\n"
        f"end {namespace}\n"
    )
    write_or_check_proof(
        adapter / "proof/CompleteScan.lean", f"prelude\nimport {COMPLETE_SCAN}\n\n{body}", write,
        "complete body decision proof differs from its source binding",
    )
    return body, namespace


def source_proofs(write):
    """Bind each theorem's source identity and gate to its inventoried Rust blob."""
    inventory = json.loads(subprocess.check_output(
        [sys.executable, str(ROOT / "scripts/check-epatch-inventory.py"), "--source-manifest"],
        cwd=ROOT,
    ))
    proofs = []
    target_proofs = []
    body_proofs = []
    complete_proofs = []
    counts = Counter()
    for row in inventory["advisories"]:
        advisory = row["advisory"]
        (source_pin,) = (
            item for item in row["legacy_source_inputs"] if item["path"].endswith("/src/lib.rs")
        )
        source = ROOT / source_pin["path"]
        try:
            original = subprocess.check_output(
                ["git", "--no-replace-objects", "cat-file", "blob", source_pin["git_blob"]],
                cwd=ROOT,
            )
            if source.read_bytes() != original:
                raise ValueError("Rust source differs from the inventoried blob")
            digest = sha256(original).hexdigest()
            complete = project(original.decode("utf-8"))
            if advisory == TOMCAT:
                if digest != TOMCAT_SOURCE:
                    raise ValueError("Tomcat decision model needs review for the changed source")
                check_tomcat_port(source.parent.parent, original)
            if advisory in TARGET_SCAN_SOURCES:
                target_proofs.append(target_scan_proof(advisory, source.parent.parent, digest, write))
            if advisory in BODY_SCAN_SOURCES:
                body_proofs.append(body_scan_proof(advisory, source.parent.parent, digest, write))
            if advisory in COMPLETE_SCAN_SOURCES:
                complete_proofs.append(complete_scan_proof(advisory, source.parent.parent, digest, write))
            namespace = advisory.replace("-", "_")
            body = (
                f"namespace {namespace}\n\n"
                f'/-- Pinned evaluator {advisory} and its observed readiness checks. -/\n'
                f'def source : {SHARED}.Source := ⟨"{digest}", {str(complete).lower()}⟩\n\n'
                f'/-- Readiness contract for this patch\'s evaluator. -/\n'
                f"theorem requestReadiness : {SHARED}.ReadinessHolds source :=\n"
                f"  {SHARED}.readiness source\n\n"
                f"end {namespace}\n"
            )
            proof = source.parent.parent / "proof/RequestReadiness.lean"
            if write:
                proof.parent.mkdir(exist_ok=True)
                proof.write_text(IMPORT + "\n" + body, encoding="utf-8")
            elif proof.read_text(encoding="utf-8") != IMPORT + "\n" + body:
                raise ValueError("Lean proof differs from its source binding")
            proofs.append((body, f"{namespace}.requestReadiness"))
            counts[complete] += 1
        except (ValueError, OSError) as error:
            raise ValueError(f"{advisory}: {error}") from error
    if len(body_proofs) != len(BODY_SCAN_SOURCES):
        raise ValueError("reviewed body scan is missing from the inventory")
    if len(complete_proofs) != len(COMPLETE_SCAN_SOURCES):
        raise ValueError("reviewed complete body policy is missing from the inventory")
    return proofs, counts, target_proofs, body_proofs, complete_proofs


def replay(lean_bin, proofs, target_proofs, body_proofs, complete_proofs):
    """Compile the checked proofs together and replay all declarations in a fresh kernel."""
    lean = lean_bin / "lean"
    checker = lean_bin / "leanchecker"
    version = (ROOT / "proof/lean-toolchain").read_text().strip().split(":v")[1]
    actual_version = subprocess.check_output([lean, "--version"], text=True)
    if not actual_version.startswith(f"Lean (version {version},"):
        raise ValueError(f"expected Lean {version}")
    tomcat = ROOT / "cve" / TOMCAT / "http-request-filter/proof/TomcatGuard.lean"
    tomcat_source = tomcat.read_text(encoding="utf-8")
    if not tomcat_source.startswith(IMPORT):
        raise ValueError("Tomcat proof must import the shared readiness model")

    theorems = [name for _, name in proofs]
    theorems.extend(f"EdenTomcatGuard.{name}" for name in TOMCAT_THEOREMS)
    theorems.append(f"{TARGET_SCAN}.containsExact")
    theorems.extend(
        f"{namespace}.{name}" for _, namespace in target_proofs for name in TARGET_SCAN_THEOREMS
    )
    body_model_theorems = ("normalizedLength", "containsSignatureExact", "matchesExact", "scanInputExact")
    theorems.extend(f"{BODY_SCAN}.{name}" for name in body_model_theorems)
    theorems.extend(
        f"{namespace}.{name}" for _, namespace in body_proofs for name in BODY_SCAN_THEOREMS
    )
    complete_model_theorems = ("scopeExact", "completeBodyExact", "matchExact")
    theorems.extend(f"{COMPLETE_SCAN}.{name}" for name in complete_model_theorems)
    theorems.extend(
        f"{namespace}.{name}" for _, namespace in complete_proofs for name in COMPLETE_SCAN_THEOREMS
    )
    standard_axioms = {f"{TARGET_SCAN}.containsExact"}
    standard_axioms.update(f"{namespace}.refusalExact" for _, namespace in target_proofs)
    standard_axioms.update(f"{BODY_SCAN}.{name}" for name in body_model_theorems[1:])
    standard_axioms.update(
        f"{namespace}.{name}" for _, namespace in body_proofs
        for name in BODY_SCAN_THEOREMS if name != "neverEdits"
    )
    standard_axioms.update(f"{COMPLETE_SCAN}.{name}" for name in complete_model_theorems[1:])
    audit = "".join(f"#print axioms {name}\n" for name in theorems)
    with TemporaryDirectory(prefix="eden-catalogue-lean-") as directory:
        work = Path(directory)
        for module in (SHARED, TARGET_SCAN, BODY_SCAN, COMPLETE_SCAN):
            (work / f"{module}.lean").write_bytes((ROOT / "proof" / f"{module}.lean").read_bytes())
        (work / "CatalogueProofs.lean").write_text(
            IMPORT + f"import {COMPLETE_SCAN}\n\n" + tomcat_source[len(IMPORT):] + "\n" +
            "\n".join(body for body, _ in proofs + target_proofs + body_proofs + complete_proofs) +
            "\n" + audit,
            encoding="utf-8",
        )
        env = dict(os.environ, LEAN_PATH=directory,
                   PATH=os.pathsep.join((str(lean_bin), os.defpath)))
        for module in (SHARED, TARGET_SCAN, BODY_SCAN, COMPLETE_SCAN):
            subprocess.run(
                [lean, "-DwarningAsError=true", "-o", f"{module}.olean", f"{module}.lean"],
                cwd=work, env=env, check=True,
            )
        result = subprocess.run(
            [lean, "-DwarningAsError=true", "-o", "CatalogueProofs.olean", "CatalogueProofs.lean"],
            cwd=work, env=env, text=True, stdout=subprocess.PIPE,
        )
        if result.returncode:
            raise ValueError("\n".join(line for line in result.stdout.splitlines()
                                       if line and not line.startswith("'")))
        axiom_reports = dict.fromkeys(standard_axioms, "[propext, Quot.sound]")
        axiom_reports[f"{BODY_SCAN}.normalizedLength"] = "[propext]"
        axiom_reports[f"{COMPLETE_SCAN}.scopeExact"] = "[propext, Classical.choice, Quot.sound]"
        for _, namespace in complete_proofs:
            axiom_reports[f"{namespace}.refusalExact"] = "[propext, Classical.choice, Quot.sound]"
            axiom_reports[f"{namespace}.continuationExact"] = "[propext, Classical.choice, Quot.sound]"
            axiom_reports[f"{namespace}.incompleteWaits"] = "[propext]"
        expected = {
            f"'{name}' depends on axioms: {axiom_reports[name]}" if name in axiom_reports
            else f"'{name}' does not depend on any axioms"
            for name in theorems
        }
        observed = set(result.stdout.splitlines())
        if observed != expected:
            differences = "\n".join(sorted(observed - expected or expected - observed))
            raise ValueError(f"proof axiom audit differs from expectations:\n{differences}")
        subprocess.run([checker, "--fresh", SHARED], cwd=work, env=env, check=True)
        subprocess.run([checker, "--fresh", "CatalogueProofs"], cwd=work, env=env, check=True)
    print(f"Replayed {len(theorems)} Lean theorems with the expected axiom dependencies.")


def main():
    """Check all pinned advisories and optionally invoke the pinned Lean tools."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true", help="regenerate the individual proofs")
    parser.add_argument("--lean-bin", type=Path, help="directory with pinned lean and leanchecker")
    args = parser.parse_args()
    try:
        proofs, counts, target_proofs, body_proofs, complete_proofs = source_proofs(args.write)
        print(f"Checked {len(proofs)} source bindings ({counts[True]} with immediate completeness checks).")
        print(f"Checked {len(target_proofs)} request-target decision proof bindings.")
        print(f"Checked {len(body_proofs)} scoped body scan decision proof bindings.")
        print(f"Checked {len(complete_proofs)} complete body decision proof bindings.")
        if args.lean_bin is not None:
            replay(args.lean_bin.resolve(), proofs, target_proofs, body_proofs, complete_proofs)
    except (ValueError, OSError, subprocess.CalledProcessError) as error:
        parser.exit(1, f"{error}\n")


if __name__ == "__main__":
    main()
