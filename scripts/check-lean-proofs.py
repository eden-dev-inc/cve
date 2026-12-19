#!/usr/bin/env python3
"""Check source bindings and replay the catalogue's Lean proofs."""

import argparse
from collections import Counter
from hashlib import sha256
from io import BytesIO
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tarfile
from tempfile import NamedTemporaryFile, TemporaryDirectory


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
LOG4J = "CVE-2021-44228"
LOG4J_SOURCE = "c42ff1fb636421a4e89be783753a2c653e0db5e2f1b2d81e573aaddacdeb11f6"
LOG4J_MODEL = "EdenLog4jRedaction"
JENKINS = "CVE-2024-23897"
JENKINS_SOURCE = "7f560187495ce948f64911b40705cdd569419d6d47591dabe6b1725b404ffb0f"
JENKINS_MODEL = "EdenJenkinsCliGuard"
CHECK_POINT = "CVE-2024-24919"
CHECK_POINT_SOURCE = "85d0dc52685bf23f8249dc87aaa2daeb264144f209d4a92b95d1363dd9f1279c"
CHECK_POINT_MODEL = "EdenQueryGuard"
NEXT_JS = "CVE-2025-29927"
NEXT_JS_SOURCE = "537f6229e2c9b7239e2a199a8c8421620f831b2b0177299736c8b5eee55f876f"
HEADER_DELETION = "EdenHeaderDeletion"
DECODED_MULTIPART = "CVE-2026-129015"
DECODED_MULTIPART_PORT = "a1eba150ef40d630b783ff936f67b84a0f0bcbba3c28183a7b2a3dea62c32a50"
PREFERRED_FIELD = "CVE-2026-130159"
PREFERRED_FIELD_PORT = "b68c82078b71476a6b01679ffbaaa01feed54c03286f91606fb09db7c034762f"
DEDICATED_DECISION_PROOFS = {
    TOMCAT: ("TomcatGuard", SHARED, "EdenTomcatGuard"),
    LOG4J: ("Redaction", "EdenBodyScan", LOG4J_MODEL),
    JENKINS: ("JenkinsCliGuard", "EdenCompleteScan", JENKINS_MODEL),
    CHECK_POINT: ("QueryGuard", "EdenBodyScan", CHECK_POINT_MODEL),
    NEXT_JS: ("HeaderDeletion", "EdenHeaderScan", HEADER_DELETION),
    "CVE-2026-102265": ("PyJwtHeaderGuard", SHARED, "EdenPyJwtHeaderGuard"),
    "CVE-2026-53539": ("MultipartQueryGuard", SHARED, "EdenMultipartQueryGuard"),
    "CVE-2026-114605": ("DnspythonPointerGuard", SHARED, "EdenDnspythonPointerGuard"),
    "CVE-2026-48710": ("StarletteHostGuard", SHARED, "EdenStarletteHostGuard"),
}
AUTHORED_SOURCES = {
    "CVE-2026-102265": "a0a23d325fac8132a1ac876a38ed4a5184293e80c0007a1ec438fa944452307e",
    "CVE-2026-53539": "8001238fe54fca738af1ff5184680665c1da73ebf20ed6296249d5e3b6cb9952",
    "CVE-2026-114605": "45db0bf66adf3910b4ce8733b9eb904409d34c87315f11823f350b28125f3e4e",
    "CVE-2026-48710": "f76db8eb261e7a8f022760f1011041934c1ebdd1adcaf4361794c26f5ce80ded",
}
AUTHORED_THEOREM_AXIOMS = {
    "EdenStarletteHostGuard.refusalExact": "",
    "EdenStarletteHostGuard.continuationExact": "[propext]",
    "EdenStarletteHostGuard.incompleteWaits": "",
    "EdenStarletteHostGuard.unavailableFails": "",
    "EdenStarletteHostGuard.neverEdits": "[propext]",
    "EdenStarletteHostGuard.malformedHostRefuses": "[propext]",
    "EdenStarletteHostGuard.duplicateHostRefuses": "[propext]",
    "EdenPyJwtHeaderGuard.refusalExact": "[propext, Quot.sound]",
    "EdenPyJwtHeaderGuard.continuationExact": "[propext, Quot.sound]",
    "EdenPyJwtHeaderGuard.targetRefusesBeforeBody": "[propext]",
    "EdenPyJwtHeaderGuard.bodyPendingWaits": "[propext]",
    "EdenPyJwtHeaderGuard.incompleteWaits": "",
    "EdenPyJwtHeaderGuard.unavailableFails": "",
    "EdenPyJwtHeaderGuard.neverEdits": "[propext]",
    "EdenMultipartQueryGuard.refusalExact": "[propext, Quot.sound]",
    "EdenMultipartQueryGuard.continuationExact": "[propext, Quot.sound]",
    "EdenMultipartQueryGuard.formBodyPendingWaits": "[propext]",
    "EdenMultipartQueryGuard.incompleteWaits": "",
    "EdenMultipartQueryGuard.unavailableFails": "",
    "EdenMultipartQueryGuard.neverEdits": "[propext]",
    "EdenMultipartQueryGuard.advisoryShapeThreshold": "",
    "EdenMultipartQueryGuard.shortSemicolonThreshold": "",
    "EdenDnspythonPointerGuard.refusalExact": "[propext, Quot.sound]",
    "EdenDnspythonPointerGuard.continuationExact": "[propext, Quot.sound]",
    "EdenDnspythonPointerGuard.dohBodyPendingWaits": "[propext]",
    "EdenDnspythonPointerGuard.incompleteWaits": "",
    "EdenDnspythonPointerGuard.unavailableFails": "",
    "EdenDnspythonPointerGuard.neverEdits": "[propext]",
    "EdenDnspythonPointerGuard.sixteenHopsAllowed": "",
    "EdenDnspythonPointerGuard.seventeenHopsRefused": "",
}
TARGET_SCAN = "EdenTargetScan"
TARGET_SCAN_SOURCES = {
    "CVE-2024-5196": "367fd89ea2815dc12094905f16c1a3b7f3a6935b4e4f0fb20515aeb7c07426f0",
    "CVE-2024-5204": "36ee99fa0a5e4c499c4722871e004a95d53d95bb553a2db6138289e907207ef5",
    "CVE-2024-5205": "7661e30bf77a947736319525527f58f82b01b0f01af1debdd4515fb71db2cb21",
}
TARGET_SCAN_THEOREMS = {
    "refusalExact": ("RefusalContract", "Refusal requires the scoped route and a complete signature match."),
    "originalLineRefusalExact": (
        "OriginalLineRefusal", "The signature window lies in the original first line after the method separator.",
    ),
    "continuationExact": ("ContinuationContract", "A parsed request outside the refusal condition continues."),
    "neverEdits": ("NoEdits", "The evaluator never chooses the edit decision."),
}

BODY_SCAN = "EdenBodyScan"
BODY_SCAN_SOURCES = {
    "CVE-2026-100109": ("ignoreAsciiCase", "873b353df6784867055c25ef0bfae58e2cd7fedd432baa36e20441188f6468cc"),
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
    "originalFrameRefusalExact": (
        "OriginalFrameRefusal", "A scoped refusal uses the SDK's valid, fully arrived original body.",
    ),
    "continuationExact": ("ContinuationContract", "A scoped, available body continues exactly on a signature miss."),
    "outsideScope": ("OutsideScopeContract", "A parsed request outside the route continues before any body check."),
    "incompleteWaits": ("IncompleteContract", "A scoped request waits until the message is complete."),
    "neverEdits": ("NoEdits", "The evaluator never chooses the edit decision."),
}

COMPLETE_SCAN = "EdenCompleteScan"
COMPLETE_SCAN_SOURCES = {
    "CVE-2026-61511": ("prefix", "ad33d5aa822130670be2159ca0788c428269db1b3e86d2a31c59370fcc254c89"),
    "CVE-2026-82504": ("prefix", "62e728fbdd9c9ccc96b22fe4eb7ec8cea49f6daa50d5a33184aceeab686add24"),
    "CVE-2026-121653": ("prefix", "1f264f13dbd5a177ac931f715df516838db5b5164b77f257dfbd995a3c41c91e"),
    "CVE-2026-59774": ("pathSuffix", "ad023a5ff8df811b8e879b8b4add7381a2dbd9017eb323b86a5139b09c4b7ba4"),
    "CVE-2026-93674": ("prefix", "9f10e323c257ec9cf0eb1067eddc5f906fe0b1750c7a72f2c808d13062f35c1c"),
    "CVE-2026-106931": ("prefix", "06880c2bc6368c69bd70c8777e107b3afd051d405d26870a10259455544691cf"),
    "CVE-2026-64849": ("prefix", "59e6ec3e600e55cd9fd08d0cc4eff8f4400cfd4562c94e270e90c02458eb0d35"),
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
    "originalFrameRefusalExact": (
        "OriginalFrameRefusal", "Refusal uses the SDK's valid, fully arrived original body.",
    ),
    "continuationExact": ("ContinuationContract", "An available body continues on a selector miss or a signature miss."),
    "incompleteWaits": ("IncompleteContract", "Incomplete input waits before applying scope."),
    "neverEdits": ("NoEdits", "The evaluator never chooses the edit decision."),
}

HEADER_SCAN = "EdenHeaderScan"
HEADER_SCAN_SOURCES = {
    "CVE-2020-13927": ("alternativeRouteMissing", "5057ab6c038ce6890decd4034fcec9c4060d8b3245b0b73e1ac193c219e78da8"),
    "CVE-2021-38540": ("alternativeRouteMissing", "1f4ad0124420f9e8cc35cd770ab96eddc1a5815f870588e7ee5a23336c2dfecf"),
    "CVE-2026-107656": ("prefixMethodMissing", "f06f186db0fae8f90d3ae47c777771558e79214c72e101816223fa51a8f255ae"),
    "CVE-2026-111497": ("oversizedEqualValue", "30fb523ddac5a0184d9f56da83e131595dfc1f5265ae862528d4eac0dd22436a"),
    "CVE-2026-123628": ("prefixMethodMissing", "91f81d425d836b85b4b4383a6fedd26c67b93b31c94463df566a5f6d299dd902"),
    "CVE-2026-124021": ("prefixMethodMissing", "0c4e63b2017a7fb757e1c8ba5d421148227ff3f8d536a99d48ff302de16ae0c4"),
    "CVE-2026-126156": ("prefixQueryMissing", "b4aa1d927a86b98d42e8270c1063d17ad89323a2c8b8879cc9acc3fa5f25a4f3"),
    "CVE-2026-126157": ("prefixQueryMissing", "fe98e5e40aea31bc210148fd10cffedded4241516ef0b5bd2e4b5e20d2e0b21a"),
    "CVE-2026-126229": ("prefixQueryMissing", "df1700de1d9355028baf4b0abaf6829d978e511fdae68d55dbb8609300b21a02"),
    "CVE-2026-126251": ("prefixMethodMissing", "c57e0cfbf5c71c66fd2277885493c75c05aa6c3e53d0f193d11535878d35eeb2"),
    "CVE-2026-128014": ("oversizedEqualValue", "b8b00ffac9e8aade896609ddaf23d013af19f80b10a5c3e8605d3aa3bd551295"),
    "CVE-2026-128120": ("oversizedPrefixValue", "59d1ad150762983d87dab9b9cb0c637bf43a7c6b20fba82d2ba3e664e382d6eb"),
    "CVE-2026-128126": ("oversizedPrefixValue", "9479f37f469945347f8a9856248b0c695b3c35ec05b69770df2698bd2389c992"),
    "CVE-2026-129428": ("targetMarkerMethodMissing", "97198af6291f737f4ac38f5d425ff7f4961f101bab6070d2ac916192bdce05cb"),
    "CVE-2026-18556": ("prefixMethodMissing", "e07dcc86b5c2d69bd906955ca2be75c31a161f24c6f20bb5508b0e29c908d2c0"),
    "CVE-2026-18963": ("prefixMethodMissing", "d34ad01f172e91f122a7a5e0e3db15babdfc427ec72f3c6dd1ce709e78a1ae8b"),
    "CVE-2026-20182": ("prefixMethodMissing", "58c739ba27503db44a698a42238b57ea3bf36c0952aed812e107a8523dd4382f"),
    "CVE-2026-34908": ("prefixSignaturesOrMethodMissing", "c3faafff23e914086183486477405409bf02555693690e68b4fbde17a4558b90"),
    "CVE-2026-34909": ("prefixSignaturesOrMethodMissing", "4c7fc832c6a8530d08871466a83e758b191e777ab61eae3aadce6474698fe5dc"),
    "CVE-2026-34910": ("prefixSignaturesOrMethodMissing", "0adcc771382a523cfbfc9eb9b3e27791e9a8a24a8827eb2405609beb5bf4e2f1"),
    "CVE-2026-35223": ("targetMarkerMethodMissing", "df52231b4f1aa98a5b8c71c908f188d5d67326945db813e04a72df5ad94e2114"),
    "CVE-2026-46817": ("targetMarkerMethodMissing", "85a66b58cd0b838da0dca45e99f7d69e38793283acfb1bea8a96a4ee4992be6f"),
    "CVE-2026-68905": ("prefixMethodMissing", "de39d762fc78d89c5c639156277a13adfdc89f0ed4e8705e03a573062d2f3459"),
    "CVE-2026-75157": ("targetMarkerMethodMissing", "ddda9c4e2055e1983b1ca55ff243def7c473a5eacde35514de52a0cf9d0f4a79"),
    "CVE-2026-76460": ("prefixMethodMissing", "a5054d497937104213d6bb7b2e0ff951b2f7a883e9bd4e7a070c1a7e2833a51f"),
    "CVE-2026-76504": ("prefixMethodMissing", "121b8952a9b6b6ec6189d4bef458f9f37d9362bb2a998ae43dc8f6f12815e9dc"),
    "CVE-2026-8181": ("prefixMethodMissing", "871e12e384454028a80e7cc6be94f6b64a19e2185f86968b12e2094577118699"),
    "CVE-2026-93952": ("prefixMethodMissing", "f1104cdb1149edadbe9833f6bc79eddead43df24c28f7c6d9bd5ec7c86e49d25"),
}
HEADER_SCAN_THEOREMS = {
    "refusalExact": ("RefusalContract", "Refusal requires an available original body and the selected header rule."),
    "originalFrameRefusalExact": (
        "OriginalFrameRefusal", "The header rule uses the SDK's valid, fully arrived original body.",
    ),
    "continuationExact": ("ContinuationContract", "An available body continues exactly on a policy miss."),
    "incompleteWaits": ("IncompleteContract", "An incomplete message waits before header policy."),
    "neverEdits": ("NoEdits", "The evaluator never chooses the edit decision."),
}
REGION_SCAN = "EdenRegionScan"
REGION_SCAN_SOURCES = {
    "CVE-2026-92738": ("shortTargetMethodMissing", "77982b380e6ad5b9250b27d1f2053acf0e0039bda854b3c315b8b29827e7b3ad"),
    "CVE-2026-130159": ("preferredValue", "aa1b370d1c6521ed39fdd21832cd407529c1d76c66452f338b0e4490134c29af"),
    "CVE-2026-82102": ("bodyQualifiedRegions", "7f77a1f9d34dcb0722e4fd2c8fa450db2ef07ce5a8b16a2961480d7d2405ad86"),
    "CVE-2026-127214": ("quotedBodyMarker", "257c7b991a00129c9459e1e40bde1ba18647ff23fc18caebc9bb02c6bbe09e80"),
    "CVE-2026-128125": ("cookieLimits", "3180850542b4e6a1ac8736a86a21bcfcf397c39fcbd70abe6b5f852290adca99"),
    "CVE-2026-128119": ("twoRequiredBodyMarkers", "f252782922e23cc93f6ccd54176817eaba00e4a5ae408a7f88d8b56aa431a976"),
    "CVE-2026-129180": ("suffixQualifiedRegions", "b65568a2c9e7726983a66a93e28f7e7de1bb4cdec1b76e797e632ed90e17ca84"),
    "CVE-2026-110194": ("bodyQualifiedRegions", "51e44189fcd68d638c9c3dfbbe5eb9b1b3f74619546c7e7f0d5bbfc5861a2cda"),
    "CVE-2026-127217": ("qualifiedBodyValue", "80cc3cd23f272e504f7f57ec07f9bbe28ccdc89186fb0b08c17b1efec597b3e7"),
    "CVE-2026-110178": ("methodBodyMissing", "244bcb43f395d3a78c52ef55f338382599f59098402cf43958bbed6fec540746"),
    "CVE-2026-129259": ("bodyOnly", "9efe1e4ccc1b2d998929347c91533815a44140f58c84c03133046e85cb0ee583"),
    "CVE-2026-129015": ("decodedMultipart", "297a9154133031a39bb27e93d2e72547a9d7c9b477b94871a400b36964a50163"),
    "CVE-2026-40383": ("targetMarkerTarget", "d107622de1bba9bd5cca6f3a678dc30da0664d3088bf2e088a4ce46ab377e8a7"),
    "CVE-2026-41084": ("fieldConsistency", "f0fd1c19ac75f024f24e3eadc4668b1f83b969bd3cc9eeb53f2b357883604b6d"),
    "CVE-2026-67260": ("fieldConsistency", "16e86fdea85f70cbaea6383d21c8fc9511ed1a54256de4cff4e8117e4d903a45"),
    "CVE-2026-127216": ("bodyOriginPrefixMismatch", "752e6ec71f8192c90e563ed98175f86a23e70fce7bc1ad29eeb6d418d198b882"),
    "CVE-2026-67444": ("prefixedHeaderValue", "f8017522d05f3c3bba854cc58dd3fc64609a1cdaf5cd5f8c5b98443d2a9605b3"),
    "CVE-2026-89037": ("targetMarkerMissingHeader", "869defdce08352957275da36beb61261b295aad824f6d4cf2a438e4d730bee21"),
    "CVE-2026-127213": ("singleBodyMissingHeader", "46e5f1b857072ea672919e5b1c35711458dd393fb052d40c832e894cd8e3b543"),
    "CVE-2026-104129": ("decodedFieldValues", "9e471ff0f7525d50516df880eab835248f271a89a224b0dd4fb97945df1fe8ce"),
    "CVE-2026-110279": ("unscopedHeaderName", "34696af8ffca123a389144d52dd6bbf01859662f3e3216349812ae9aea64bb11"),
    "CVE-2022-25486": ("exactPathRegionMarkers", "2de4fbafc0e830ec605a0a3f37f3301a791bb4a5a1e0df453159d08385140f69"),
    "CVE-2015-5468": ("exactPathTargetMarkers", "1369bc35e66cfe87bd2198de02ebfbaf5746313b0aacd70fbb9a37b82e3ea016"),
    "CVE-2026-114136": ("labeledHeaderPrefix", "0d8633c349338813521e8ca119bf92c254f31e1475a179332adaea5d67e68296"),
    "CVE-2026-111214": ("pathAndBodyMarker", "e70ec117cb467922bb987c53d97841eae78b2d9be9e1079bb1c56f365d2a5337"),
    "CVE-2026-127215": ("bodyWithMissingHeader", "2f6d928b3320efb53b06f5e942cb1f6bf043c230ba616f085034bfdcf5d9c017"),
    "CVE-2026-129250": ("suffixLocatedLimits", "fc1a6b17bb3076bef5ab7a8563764259a78f306e7c65042e57f22b61733ce165"),
    "CVE-2026-44578": ("prefixTargetAndBody", "17b04d074937e3fbbb60fafcad051a45bb36e09b1e12654f035d4eca03f0c87d"),
    "CVE-2026-71519": ("prefixLocatedMismatch", "9ff201d34eb523bd2e2ce8364ca00a7a6a7dacd2c0df3831836c137421dc7688"),
    "CVE-2026-71531": ("prefixLocatedMismatch", "576fcc8fdea64b378b665af740bbae4e657b0605d0262800daa990d26a544542"),
    "CVE-2026-129258": ("suffixTargetMarker", "a44fafdde83180063d245f926e40da477c2d14fade7499ff700b10bae2a461e3"),
    "CVE-2026-128130": ("overlongHeaderValue", "be51f32c2233033cc5fdb554a10ce2bba9db4a6db0d4a95161ce2cb44028ee6f"),
    "CVE-2026-128124": ("headerByteAndSizeLimits", "e95f99cfe2358983d03671d392d3079c4249b478db98ee55a7e6ef970501a1da"),
    "CVE-2026-103026": ("frameMarkersBody", "d35a0514e33cad0422474c6aa1ff62887ce53a325ce6c7a5a91e32707ff81815"),
    "CVE-2026-130160": ("priorityFields", "7e41d75373933d81ac481ac22dfd834a9002aca7957f6756cb602d069140381f"),
    "CVE-2026-133476": ("operandField", "f5c994bbb683dfabd6276e8783915ca2f70bf58af26472296dd13615dc9c21f3"),
    "CVE-2026-18053": ("bodyMarkersMissingHeader", "1892db8ceba4433910c9020a801fe96eb3f1365857a0ad9334028f092b648faa"),
    "CVE-2026-67587": ("fieldConsistency", "79aa8cc61e3af24667bc6567c348a2d424870776e05652ad14fc75ec61c32245"),
    "CVE-2026-75869": ("prefixAndBodyMarker", "43281432852a58ddb070ff0258574e48cfb09c9c117c70dac5a45fc7ba550132"),
    "CVE-2026-86829": ("fieldConsistency", "6f8b8097547f9a51f3980ca2a8512d963e55f3c5021e08f366e7d3584a60957e"),
    "CVE-2026-128127": ("headerMarkerBodyLimit", "561aa451e98e6928c8374603858806f511317cc9102eccb37357799da34acd8e"),
    "CVE-2026-128131": ("trimmedHeaderPrefixesBodyLimit", "cd75a26089d8aba9379b6929776d855220ef89461c034df614df85ecf391886e"),
    "CVE-2026-126257": ("headerEquals", "dc596eca701bbf336f3e0dc385e93fcb6cd3e66421c1e1311e81feac5dd94421"),
    "CVE-2022-24288": ("methodMarkerBody", "b9a8f2693e90b0ccf434fdf5a1589bfa65d2002030c0996871551c7300d8799e"),
    "CVE-2022-40127": ("methodMarkerBody", "07de8c1bbf9538294fa74dda0462c3d11386d0accc826cf5bb8a6213a42f157d"),
    "CVE-2026-126150": ("singleBodyMissingHeader", "68d26c42e3d4734fdfe7a20d3be6704475c07162e4d28063a27bdd5af7db6fed"),
    "CVE-2026-126155": ("targetMarkerMissingHeader", "836f90d2ecb772e5a24ddbabb36f2761e190e84a88f69d5359c45b219c5d3a34"),
    "CVE-2026-128023": ("twoHeaderNames", "3ca6ba233d5f3632dd57840106e8c0c5a09fd64652dbbbd95525fd96eca5a60e"),
    "CVE-2026-129161": ("bodyMethodMissingHeader", "8b4b97691ed0fd1d8aa3afb6ca5484955060d1c222ae9a5d4869dc6a1ec1b674"),
    "CVE-2026-36356": ("methodTargetAndBody", "57aee8bd78abd7479df09d7a7088b5e29505b4091f2b2405b20567d59b4a5d48"),
    "CVE-2026-42252": ("methodMarkerBody", "25121e69e554b2675f938c4d975087136801a8c9293b84b95dbd01ff91e5a471"),
    "CVE-2026-107415": ("methodFormLimit", "f854e47a87f1ca550fc3e6667b8710a083aa4ff27aedccc27cd7dbf50861183f"),
    "CVE-2026-111334": ("exactQueryLimit", "ad2b9a2546d690a3a7d12e66f1007258448b9b36c9e62223d1acd5d5b7f1e025"),
    "CVE-2026-114509": ("bodyOnly", "377245deec517fc3a90f01414f3298dfab41b307206d752e780f0e2b7b95fdcd"),
    "CVE-2026-115560": ("multipartFields", "1e4cc1ce45d2428656c87875f359fcfd3c66088dc79fc0be1b7340bcc23ddc91"),
    "CVE-2026-120869": ("headerName", "81cd6d2140e7bf76340d82365ccadd157871054ee66d71c911d632de57b04096"),
    "CVE-2026-124020": ("pathHostPrefix", "1b843ad171948058a31a3699f6b8796736e04d339d605e74ccbf22e3282bdd08"),
    "CVE-2026-126714": ("multipartFields", "bbffe8475666f65e51a35b58a49da38bf417c307089ff39a03870faba3e719c7"),
    "CVE-2026-128027": ("unscopedBody", "670c187434fe26cb3d5b2b2b198f9b8613234212a1815a1ad9a2021093af0602"),
    "CVE-2026-129167": ("exactMarkerOrRegion", "7d36a5f2217f6a14cb8917f6d2a113b823d49b59ee72ce47b4701c70cc429735"),
    "CVE-2026-129171": ("prefixTarget", "1e2fbbc6837b5ed4734c80ea3eb99420ba2bc474cf4e853767f1100895f9fb81"),
    "CVE-2026-23734": ("prefixMarkerTarget", "a8dca6fc64ada1324efd24d5a79bebe522c912b934f86c755524364364b8a335"),
    "CVE-2026-25939": ("missingHeaderExceptMethod", "166f37b10bb7992af22f8eff83c086cc0ddde54d162858390fbe5ab8ce510ead"),
    "CVE-2026-27760": ("singleTargetMarker", "17a9738343e2e7ccdb9e9e5d60c2bc14f7ceeeda2f45cbc984ba3c7a40528f05"),
    "CVE-2026-41176": ("suffixMethodMissing", "d6e480255c6d725d11f0479a73458378833b5d90a88fee3e5560917a9e5e8f32"),
    "CVE-2026-62071": ("requiredBodyMarker", "bc970bf33fd517c016bcd5340a0f996a53e425dd10395087f37bab8312e70d4f"),
    "CVE-2026-86863": ("headerName", "80237f28a12079859eddf464dab442305162fcbfde28f98b7ec522008e92dd2a"),
    "CVE-2026-88773": ("headerPair", "9557407080a66a7ff09586751a9dde179b0dc09f60ada686c18b9f077ff35f3c"),
    "CVE-2016-10972": ("singleBodySignature", "0ddbb70e9d26ac8e3f87ac48e587328e6406b83b22caa09b49d6294c74afd5c8"),
    "CVE-2020-11981": ("fieldConsistency", "f8417eb88d8555f2d2dfc8e7f0350c4f8be197e1b919bd10e88c15b639ccc8d9"),
    "CVE-2020-36847": ("bodyAccumulator", "7919c1b64219f5fbef01dffb8ecae15b8b1687c2c772652b3f3e2a357a72b744"),
    "CVE-2023-22884": ("methodMarkerBody", "9a0c0fc5cfb3c70bf56c84e802089fefa426a21e8e14c3de9f8410593012d29f"),
    "CVE-2023-49606": ("headerLimit", "56855dc6d64cab8efbae93be291d36884b355d22abfc0a6619630f6156ae42ab"),
    "CVE-2023-54335": ("pathPrefixOrMarkerBody", "e64accf05196b57e8eaba3b39453e10bab30a1a92e1aa1685a09351a2c893992"),
    "CVE-2025-28137": ("bodyOnly", "0a481617a1502b0380623aedafeb2639f4c22578e80f13a117341f7a8c09aa53"),
    "CVE-2025-60021": ("prefixAndBodyMarker", "839279dae3d3018b4b94a1fb9456f728bfa07f3a6b64f055f6e6a03347b4a91b"),
    "CVE-2025-69985": ("bodyWithMissingHeader", "5441554e949734d40a9456de2750973d00f8f58afd8c5d9c4fd350e5104de55a"),
    "CVE-2026-106042": ("routeRegionMarkers", "172b5b13989a22f2f9c1f21a10104b4b1a5a00646165e0fc7b2e55ce3282e3fe"),
    "CVE-2026-107412": ("queryAndFormLimits", "264f9538225591200bd2294e06ce211ec1d65b6b1dc1b36666dbf05ddd2d807a"),
    "CVE-2026-116241": ("singleBodySignature", "1f72f396c5e785e1c18b13433f146ad86ce00c3fbdaca778e771f7a571fd7047"),
    "CVE-2026-126164": ("bodyOnly", "fedde3a6241c3c6cbf5fb5f6fd8ed0aec20078207cc49eeb0ff97541026a2345"),
    "CVE-2026-126170": ("byteOrBody", "03efe6013b7e4ab4596e336d97a0fcbd9811550222b2c0984f8d8178ee5bd23f"),
    "CVE-2026-126263": ("bodyOnly", "2f58cadd689f0f66380da5d1229e4a052e04c66aa0e203e096e37e0c3fa97f9d"),
    "CVE-2026-19907": ("prefixOrMarkerHeader", "f4045e1603e0e6634e20379ecd49726b67c7dd24f18cebe45ae82ba2ea239522"),
    "CVE-2026-3199": ("bodyOnly", "419e661a8c5266cfae606a6862ee958001a4e4bc3a148a7af16a35529b5a5c57"),
    "CVE-2026-3844": ("bodyOnly", "235e77dfcf010b99d68609e53859dcf6a97b4e5775175d5fb3c81a7dfe1236fd"),
    "CVE-2026-40933": ("targetMarkerBody", "4f245a134be032f46611f0d107faed56cd9c576ac5866598cee8c796ae003d38"),
    "CVE-2026-41268": ("prefixAndBodyMarker", "c0207b1f5657454cae03a446ef50a9bd850ee80162fb6f0554df7c54413e89db"),
    "CVE-2026-45434": ("suffixMethodBodyMissing", "c3dbe984b00f02d301998a0dbcc013fbdb43e3a1150cacb9bd2945d0a8da1a84"),
    "CVE-2026-46442": ("bodyOnly", "97e02ee75c84c0df1fb8d43fb8873a1c68635a51edb0d65ef412232371d0b1bd"),
    "CVE-2026-61447": ("bodyOnly", "24526532e473f76c60779f283f8d4d4995fb60434bdfdb81778df4e88feb2ff4"),
    "CVE-2026-68982": ("fieldConsistency", "e2d699766e8bec0d7fb926e57c51884b64b6b56d422fe7af28ff80e140ebb90d"),
    "CVE-2026-8732": ("suffixRegionMissing", "69445fcb10e19b5666701a510897f15976e0d7411209b8b8a03e3b02074b6912"),
    "CVE-2026-90970": ("bodyMethod", "06bbdc222e84bb393a7142cbcc6f8a69552e21975606df7328f385fc99924e72"),
    "CVE-2020-11978": ("methodMarkerBody", "b59839c4c41fa4ab79a65da54027891a574da000a642340926e4a187f528a29c"),
    "CVE-2021-22204": ("bodyOnly", "7442a55bc93d903c67aa7cb17939454a06cb4ff6036bd238f81b51d195328e65"),
    "CVE-2021-43798": ("prefixTarget", "31001f13bf73ba3778a2c82e243369ea91af69dc3f3e691b6715376b984e9150"),
    "CVE-2023-22894": ("prefixTarget", "5c654e3b9ee5e3bf37c6f23bbf3d9a40b95a2e4b97512d48956731bfb606bc2f"),
    "CVE-2023-39780": ("bodyOnly", "40f4da176fc0313bd2c4d702ab3e2aa94cdc7fc7c0a3b05e64a368f15384afd9"),
    "CVE-2026-0322": ("bodyOnly", "f4d4f6096e93857c0be340273bee318a16e2f124f42da108a5c05942ced4ab51"),
    "CVE-2026-104935": ("headerPresence", "482e0520e805172771efbdc83b2a6b121cf400980fadcc1dfe7099de7add2d97"),
    "CVE-2026-105133": ("missingSingleHeader", "5e6022b68c0c268af4ca12383af6ea57cc9654ac1e4d3772c18e835c53fa92bb"),
    "CVE-2026-110264": ("bodyOnly", "562688b9a7eddd33abe1722262d6a4637b7edf781078cfdf7f74f01371904752"),
    "CVE-2026-110447": ("targetMarkerTarget", "4838e8de5edeb631758241c8cfad4616e2d9524c2b0e8da81bdaa8a7dd484a5d"),
    "CVE-2026-118527": ("prefixAndBodyMarker", "2a674cdd326daeb72488a14800b0f5e40c60fbc09cf54e368f98a73fd8745d4e"),
    "CVE-2026-119977": ("routeOnly", "c48d246c230c6690a7b7ea07a93d0e7bfc3da1dd26993fa7c039643175286d61"),
    "CVE-2026-28318": ("trimmedHeader", "3b523e24e8192a142378c436de70e78eed7da617d12118156ffbf3747d01cf4c"),
    "CVE-2026-41679": ("prefixAndBodyMarker", "a1fde210405a13e83c679f260c3f1dcc30d8106ec240f599305f87eb74e7d3de"),
    "CVE-2026-7273": ("queryAndFormLimits", "9100a007720cc1ed55030beb8c8701a4af584389ad787df331b5e2f2977cccc6"),
    "CVE-2026-76418": ("formLimit", "769165ea99f48167586cf4a7f708a3e40099725bf5dd647bbe77d1111183ffda"),
    "CVE-2026-88779": ("bodyLimit", "9911aa80aaa8ac6e7eda9b1531e166a20ab4d8a017ca4d2ee97c9240f4d67b9e"),
    "CVE-2026-94127": ("queryLimit", "10b934294a9aff1e3b4c9e870dc531b048c0b4a598ffe8eb5ab35b22eac84bfc"),
    "CVE-2026-9586": ("exactPathTargetAndBody", "325fbb6b068a2846827c5570ecba215a8b21e12ac9432da15d6c53accdba5a70"),
    "CVE-2026-96654": ("prefixQueryTarget", "f0069d3fe180311eeaad6e2f6f85df9d00ff18c59a5d3aef19e455bcbe157ab7"),
    "CVE-2026-96655": ("prefixTarget", "aa5830a896d9b2cb926167d32479a4bafbc5e844f13308c916da58a2a6981d62"),
    "CVE-2026-96656": ("bodyOnly", "052db6bbaff3d7f439401a35bd38358fdfa9b11bf5d87db1502e5f582d9a8938"),
    "CVE-2026-0300": ("queryAndBodyLimit", "ac62a806b0855c8c51d1f1982e3335d6ba1b04d38872f8565fcb375995ed5168"),
    "CVE-2026-39987": ("missingHeaderExceptMethod", "359d5c56c8e194649e39970c655ef5d21e0e28997052ac84b977b6a25af404b5"),
    "CVE-2026-42208": ("singleTargetMarker", "7410980155aabeff99080750bd73f401cef7a4f527b38489093879844e685452"),
    "CVE-2026-82078": ("prefixAndBodyMarker", "339e1da1c084331b452536a458100f4470b949a5df234e9ee088a5904e7c89aa"),
    "CVE-2026-82329": ("missingHeaders", "0d3b216f02a0b2c2884c75debd89783cac7077c529eed38ed0270abcd4d87107"),
    "CVE-2026-88771": ("queryLimit", "ec1c3bb66bef5bea692b035d7ff402aece1701c9245ff523dcbc02b5ff6fce47"),
    "CVE-2026-88772": ("queryLimit", "6966479fed72e17fec4d7361c15cecb01fa530481b73923233bd771feba03597"),
    "CVE-2014-8361": ("bodyOnly", "54a4c182ddcd5dcd888eae6f184965fd2a008568971f83933c3b05fbb0b9f569"),
    "CVE-2017-5689": ("headerMissingOrValue", "78e3df4aae44ca42fdc4f46a197d76d5d29500270584e0c70eaa93e40badd9c0"),
    "CVE-2019-7256": ("bodyOnly", "b44654aa37311df65fe98b7a7f2f45facf2f73da2f3fc8015fb82480b3bdaf49"),
    "CVE-2023-27524": ("headerValuePath", "fb87253534417af7b713c182d50676458fb7dafe68eb769a0dfbc8c1aa84ecf2"),
    "CVE-2025-24016": ("bodyMethod", "a39ca78a9700b4906d32062ed6b09de37d8083226086936315cc95cff48ea1e5"),
    "CVE-2025-31161": ("cookieRegions", "6a9bb8e2e7175ab1124fd4473375d678b40bc01d58b3af2b12538185ac50bc41"),
    "CVE-2025-32432": ("pathAndBodyMarker", "cf8055c665452544deb427300f754d1632b452fa92e5d0a2d2eaa15ebd979b61"),
    "CVE-2026-41940": ("methodAndFields", "424b93bea0103e7d2bed77058293260cf0e3bea6fe7eab62d71b68beeaa9b970"),
    "CVE-2026-12569": ("bodyOnly", "316a6e76cc5fe2230370c3bad76e3e91b2069c0395581ab90812469cfa6f336f"),
    "CVE-2026-48907": ("targetMarkers", "04b17a14ee5f74ab79ffc32ac7201041afc0a637018587ba4ed84a2f71cc3914"),
    "CVE-2026-48908": ("prefixedTargetMarkers", "ea79728ac5ebca857c457725324a222c436b2dc07cfc92ecf17e660d7e5ec3c6"),
    "CVE-2026-48939": ("methodAndTargetMarker", "b8ce97c308249e3b9138bb84e92e6c5a08af7a97207bc6f3fd8483cba9a9fa1f"),
    "CVE-2026-5430": ("headerValuePrefix", "ec8421419ed35aa6c78ca30e790dfaab078ee704901d5b47059d08cf2dccbe96"),
    "CVE-2026-56290": ("targetMarkers", "7862e8d2714db7bcdd59f51d331992bf79a42e122a11223936b330ad6515acfd"),
    "CVE-2026-56291": ("targetMarkers", "174b43844249eff40e019ca3bef8d5817af5b9720c2de1be2d71ab7b682d1fa0"),
    "CVE-2026-97229": ("bodyOnly", "76fe30f7cfe1709376754abbc71d9fd728ed9d2f1fff8d665fb0ea26ee61f68e"),
    "CVE-2026-105134": ("bodySuffix", "502f4c420f956cb7a40fb216a0d5b824853fd98f07316351788e96bdefafcb4a"),
}
WINDOW_SCAN_PORTS = {
    "CVE-2025-28137": "bodyOnlyEmpty",
    "CVE-2023-39780": "bodyOnlyEmpty",
    "CVE-2026-110447": "scopedTargetEmpty",
    "CVE-2014-8361": "bodyOnlyEmpty",
    "CVE-2019-7256": "bodyOnlyEmpty",
    "CVE-2026-105134": "bodySuffixEmpty",
}
REGION_SCAN_PARAMETERS = {
    "shortTargetMethodMissing": (
        "(route marker verb name : List Nat)", "route marker verb name",
        ".shortTargetMethodMissing route marker verb name",
    ),
    "preferredValue": ("(rules : EdenFormScan.PreferredPolicy)", "rules", ".preferredValue rules"),
    "bodyQualifiedRegions": (
        "(route : List Nat) (qualifiers signatures : List (List Nat))", "route qualifiers signatures",
        ".bodyQualifiedRegions route qualifiers signatures",
    ),
    "quotedBodyMarker": (
        "(route : List Nat) (labels : List (List Nat)) (marker : Nat)", "route labels marker",
        ".quotedBodyMarker route labels marker",
    ),
    "cookieLimits": (
        "(name : List Nat) (maxAssignments maxBytes : Nat)", "name maxAssignments maxBytes",
        ".cookieLimits name maxAssignments maxBytes",
    ),
    "twoRequiredBodyMarkers": (
        "(route first second : List Nat)", "route first second", ".prefixAndBodyMarker route first [second]",
    ),
    "suffixQualifiedRegions": (
        "(route qualifier : List Nat) (signatures : List (List Nat))", "route qualifier signatures",
        ".suffixQualifiedRegions route qualifier signatures",
    ),
    "qualifiedBodyValue": (
        "(route qualifier label allowed : List Nat) (signatures : List (List Nat))",
        "route qualifier label allowed signatures", ".qualifiedBodyValue route qualifier label allowed signatures",
    ),
    "methodBodyMissing": (
        "(route name : List Nat) (methods signatures : List (List Nat))", "route name methods signatures",
        ".methodBodyMissing route name methods signatures",
    ),
    "decodedMultipart": ("(rules : EdenMultipartDecoded.Policy)", "rules", ".decodedMultipart rules"),
    "bodyOriginPrefixMismatch": (
        "(route marker name prefixBytes : List Nat)", "route marker name prefixBytes",
        ".bodyOriginPrefixMismatch route marker name prefixBytes",
    ),
    "prefixedHeaderValue": (
        "(route name : List Nat) (choices : List (List Nat))", "route name choices",
        ".prefixedHeaderValue route name choices",
    ),
    "decodedFieldValues": (
        "(label : List Nat) (accepts : Nat → Bool)", "label accepts", ".decodedFieldValues label accepts",
    ),
    "unscopedHeaderName": ("(name : List Nat)", "name", ".headerNames [] [name]"),
    "exactPathRegionMarkers": (
        "(route qualifier : List Nat) (markers : List (List Nat))", "route qualifier markers",
        ".exactPathRegionMarkers route qualifier false markers",
    ),
    "exactPathTargetMarkers": (
        "(route qualifier : List Nat) (markers : List (List Nat))", "route qualifier markers",
        ".exactPathRegionMarkers route qualifier true markers",
    ),
    "labeledHeaderPrefix": (
        "(name label : List Nat) (prefixes : List (List Nat))", "name label prefixes",
        ".labeledHeaderPrefix name label prefixes",
    ),
    "suffixLocatedLimits": (
        "(route targetLabel bodyLabel : List Nat) (limit : Nat)", "route targetLabel bodyLabel limit",
        ".suffixLocatedLimits route targetLabel bodyLabel limit",
    ),
    "prefixTargetAndBody": (
        "(route : List Nat) (signatures : List (List Nat))", "route signatures",
        ".scopedTargetAndBody (.prefix route) signatures",
    ),
    "prefixLocatedMismatch": (
        "(route label expected : List Nat)", "route label expected", ".prefixLocatedMismatch route label expected",
    ),
    "suffixTargetMarker": (
        "(route marker : List Nat)", "route marker", ".suffixTargetMarker route marker",
    ),
    "overlongHeaderValue": ("(limit : Nat)", "limit", ".overlongHeaderValue limit"),
    "headerByteAndSizeLimits": (
        "(name : List Nat) (counted byteLimit sizeLimit : Nat)", "name counted byteLimit sizeLimit",
        ".headerByteAndSizeLimits name counted byteLimit sizeLimit",
    ),
    "frameMarkersBody": (
        "(first second signature : List Nat)", "first second signature", ".frameMarkersBody [first, second] signature",
    ),
    "priorityFields": ("(rules : EdenFormScan.PriorityPolicy)", "rules", ".priorityFields rules"),
    "operandField": ("(rules : EdenFormScan.OperandPolicy)", "rules", ".operandField rules"),
    "bodyMarkersMissingHeader": (
        "(route name first second : List Nat)", "route name first second",
        ".bodyMarkersMissingHeader route name [first, second]",
    ),
    "headerMarkerBodyLimit": (
        "(name marker : List Nat) (limit : Nat)", "name marker limit", ".headerMarkerBodyLimit name marker limit",
    ),
    "trimmedHeaderPrefixesBodyLimit": (
        "(name : List Nat) (prefixes : List (List Nat)) (limit : Nat)", "name prefixes limit",
        ".trimmedHeaderPrefixesBodyLimit name prefixes limit",
    ),
    "headerEquals": ("(name expected : List Nat)", "name expected", ".headerEquals name expected"),
    "singleBodyMissingHeader": (
        "(route name marker : List Nat)", "route name marker", ".bodyWithMissingHeader route name [marker]",
    ),
    "targetMarkerMissingHeader": (
        "(route marker name : List Nat)", "route marker name",
        ".scopedMissingHeader (.prefixedMarkers route [marker]) name",
    ),
    "twoHeaderNames": (
        "(route first second : List Nat)", "route first second", ".headerNames route [first, second]",
    ),
    "bodyMethodMissingHeader": (
        "(route verb name marker : List Nat)", "route verb name marker", ".bodyMethodMissingHeader route verb name marker",
    ),
    "methodTargetAndBody": (
        "(route verb : List Nat) (signatures : List (List Nat))", "route verb signatures",
        ".scopedTargetAndBody (.prefixAndMethod route verb) signatures",
    ),
    "methodFormLimit": (
        "(route verb : List Nat) (limit : Nat)", "route verb limit", ".methodFormLimit route verb limit",
    ),
    "exactQueryLimit": (
        "(route : List Nat) (limit : Nat)", "route limit", ".exactQueryLimit route limit",
    ),
    "headerName": ("(route name : List Nat)", "route name", ".headerNames route [name]"),
    "unscopedBody": ("(signatures : List (List Nat))", "signatures", ".bodyOnly [] signatures"),
    "prefixMarkerTarget": (
        "(route qualifier : List Nat) (signatures : List (List Nat))", "route qualifier signatures",
        ".scopedTarget (.prefixedMarkers route [qualifier]) signatures",
    ),
    "requiredBodyMarker": (
        "(route marker : List Nat) (signatures : List (List Nat))", "route marker signatures",
        ".requiredBodyMarker route marker signatures",
    ),
    "headerPair": ("(first second : List Nat)", "first second", ".headerPair first second"),
    "multipartFields": (
        "(rules : EdenMultipart.Policy)", "rules", ".multipartFields rules",
    ),
    "pathHostPrefix": (
        "(route qualifier name allowed : List Nat)", "route qualifier name allowed",
        ".pathHostPrefix route qualifier name allowed",
    ),
    "exactMarkerOrRegion": (
        "(route : List Nat) (first second third fourth : Nat) (signatures : List (List Nat))",
        "route first second third fourth signatures",
        ".exactMarkerOrRegion route [first, second, third, fourth] signatures",
    ),
    "suffixMethodMissing": (
        "(route verb name : List Nat)", "route verb name", ".suffixMethodMissing route verb name",
    ),
    "routeRegionMarkers": (
        "(route : List Nat) (qualifiers signatures : List (List Nat))", "route qualifiers signatures",
        ".routeRegionMarkers route qualifiers signatures",
    ),
    "targetMarkerBody": (
        "(qualifier : List Nat) (signatures : List (List Nat))", "qualifier signatures",
        ".scopedBody (.markers [qualifier]) signatures",
    ),
    "singleBodySignature": ("(route signature : List Nat)", "route signature", ".bodyOnly route [signature]"),
    "headerLimit": ("(name : List Nat) (limit : Nat)", "name limit", ".headerLimit name limit"),
    "bodyWithMissingHeader": (
        "(route name : List Nat) (signatures : List (List Nat))", "route name signatures",
        ".bodyWithMissingHeader route name signatures",
    ),
    "byteOrBody": (
        "(route : List Nat) (byte : Nat) (signatures : List (List Nat))", "route byte signatures",
        ".byteOrBody route byte signatures",
    ),
    "prefixOrMarkerHeader": (
        "(route qualifier name signature : List Nat)", "route qualifier name signature",
        ".scopedHeader (.prefixOrMarker route qualifier) name [signature]",
    ),
    "suffixMethodBodyMissing": (
        "(route verb marker name : List Nat)", "route verb marker name",
        ".suffixMethodBodyMissing route verb marker name",
    ),
    "suffixRegionMissing": (
        "(route marker name : List Nat)", "route marker name", ".suffixRegionMissing route marker name",
    ),
    "bodyAccumulator": (
        "(route : List Nat) (first second third fourth : Nat)", "route first second third fourth",
        ".bodyAccumulator route [first, second, third, fourth]",
    ),
    "fieldConsistency": (
        "(primary alternate firstVerb secondVerb thirdVerb targetLabel bodyLabel header : List Nat) "
        "(signatures : List (List Nat))",
        "primary alternate firstVerb secondVerb thirdVerb targetLabel bodyLabel header signatures",
        ".fieldConsistency ⟨primary, alternate, [firstVerb, secondVerb, thirdVerb], "
        "[secondVerb, thirdVerb], targetLabel, bodyLabel, header, signatures⟩",
    ),
    "pathPrefixOrMarkerBody": (
        "(route marker : List Nat) (signatures : List (List Nat))", "route marker signatures",
        ".scopedBody (.pathPrefixOrMarker route marker) signatures",
    ),
    "exactPathTargetAndBody": (
        "(route : List Nat) (signatures : List (List Nat))", "route signatures",
        ".exactPathTargetAndBody route signatures",
    ),
    "targetMarkerTarget": (
        "(qualifier : List Nat) (signatures : List (List Nat))", "qualifier signatures",
        ".scopedTarget (.markers [qualifier]) signatures",
    ),
    "methodMarkerBody": (
        "(verb marker : List Nat) (signatures : List (List Nat))", "verb marker signatures",
        ".scopedBody (.methodAndMarker verb marker) signatures",
    ),
    "queryAndFormLimits": (
        "(route : List Nat) (limit : Nat)", "route limit", ".queryAndFormLimits route limit",
    ),
    "bodyLimit": ("(route : List Nat) (limit : Nat)", "route limit", ".bodyLimit route limit"),
    "formLimit": ("(route : List Nat) (limit : Nat)", "route limit", ".formLimit route limit"),
    "headerPresence": ("(route absent present : List Nat)", "route absent present", ".headerPresence route absent present"),
    "routeOnly": ("(route : List Nat)", "route", ".routeOnly route"),
    "prefixTarget": (
        "(route : List Nat) (signatures : List (List Nat))", "route signatures",
        ".scopedTarget (.prefix route) signatures",
    ),
    "trimmedHeader": ("(name expected : List Nat)", "name expected", ".trimmedHeader name expected"),
    "missingSingleHeader": ("(route name : List Nat)", "route name", ".missingHeaders route none [name]"),
    "prefixQueryTarget": (
        "(route marker : List Nat) (signatures : List (List Nat))", "route marker signatures",
        ".scopedTarget (.prefixAndQueryMarker route marker) signatures",
    ),
    "singleTargetMarker": (
        "(qualifier : List Nat) (signatures : List (List Nat))", "qualifier signatures",
        ".scopedTargetAndBody (.markers [qualifier]) signatures",
    ),
    "missingHeaders": (
        "(route firstName secondName : List Nat)", "route firstName secondName",
        ".missingHeaders route none [firstName, secondName]",
    ),
    "missingHeaderExceptMethod": (
        "(route verb name : List Nat)", "route verb name", ".missingHeaders route (some verb) [name]",
    ),
    "queryLimit": (
        "(route : List Nat) (maxValue : Nat)", "route maxValue", ".queryLimits route maxValue none",
    ),
    "queryAndBodyLimit": (
        "(route : List Nat) (maxValue maxBody : Nat)", "route maxValue maxBody",
        ".queryLimits route maxValue (some maxBody)",
    ),
    "prefixAndBodyMarker": (
        "(route marker : List Nat) (signatures : List (List Nat))", "route marker signatures",
        ".prefixAndBodyMarker route marker signatures",
    ),
    "cookieRegions": (
        "(routes signatures : List (List Nat)) (name : List Nat)", "routes signatures name",
        ".cookieRegions routes signatures name",
    ),
    "methodAndFields": (
        "(route verb required excluded : List Nat)", "route verb required excluded",
        ".methodAndFields route verb required excluded",
    ),
    "bodyOnly": (
        "(route : List Nat) (signatures : List (List Nat))", "route signatures", ".bodyOnly route signatures",
    ),
    "bodySuffix": (
        "(route : List Nat) (signatures : List (List Nat))", "route signatures", ".bodySuffix route signatures",
    ),
    "bodyMethod": (
        "(route verb : List Nat) (signatures : List (List Nat))", "route verb signatures",
        ".bodyMethod route verb signatures",
    ),
    "pathAndBodyMarker": (
        "(route marker : List Nat) (signatures : List (List Nat))", "route marker signatures",
        ".pathAndBodyMarker route marker signatures",
    ),
    "targetMarkers": (
        "(qualifiers signatures : List (List Nat))", "qualifiers signatures",
        ".scopedTargetAndBody (.markers qualifiers) signatures",
    ),
    "prefixedTargetMarkers": (
        "(route : List Nat) (qualifiers signatures : List (List Nat))", "route qualifiers signatures",
        ".scopedTargetAndBody (.prefixedMarkers route qualifiers) signatures",
    ),
    "methodAndTargetMarker": (
        "(verb marker : List Nat) (signatures : List (List Nat))", "verb marker signatures",
        ".scopedTargetAndBody (.methodAndMarker verb marker) signatures",
    ),
    "headerValuePrefix": (
        "(route name : List Nat) (signatures : List (List Nat))", "route name signatures",
        ".headerValuePrefix route name signatures",
    ),
    "headerValuePath": (
        "(route name : List Nat) (signatures : List (List Nat))", "route name signatures",
        ".headerValuePath route name signatures",
    ),
    "headerMissingOrValue": (
        "(route name expected : List Nat)", "route name expected", ".headerMissingOrValue route name expected",
    ),
}
REGION_SCAN_THEOREMS = {
    "refusalExact": ("RefusalContract", "Refusal requires the complete original body and the declared region match."),
    "originalFrameRefusalExact": (
        "OriginalFrameRefusal", "Refusal uses the SDK's bounded, fully arrived original body slice.",
    ),
    "continuationExact": ("ContinuationContract", "An available body continues exactly on a policy miss."),
    "incompleteWaits": ("IncompleteContract", "The guard waits until the complete original message arrives."),
    "neverEdits": ("NoEdits", "The evaluator never chooses the edit decision."),
}
EARLY_SCAN = "EdenEarlyScan"
EARLY_SCAN_SOURCES = {
    "CVE-2026-119302": ("routedQuery", "98b074e0df2089dffa45a584e3d8aa521cbd4dfc43cd816ed86e80505cc75565"),
    "CVE-2026-9767": ("routedQuery", "b97f05375d20012b0b83175c6ceea7ed2c661f186de0b0014f0e7e45cc97d72a"),
    "CVE-2026-109163": ("frameValueLimit", "46099c56dc1ca42c5ebe33541b3d83732c2c6666866e7e392027715229826607"),
    "CVE-2026-123659": ("routedQuery", "7eb11d7da43b4d70795c20b207bd5d1d2e54db45e4315cde24a15943bd6866bf"),
    "GHSA-34m4-m9fh-gqp5": ("unpairedByteLimit", "d74ff3358cd70a35df8a12b2dbd59cda693428c083203d032082534913c9ec0f"),
    "CVE-2026-63655": ("routedBodyLimit", "4cb04345bb9fb0451dfb19db4fbf97dc47b43fa06f45b1071272ce1cf5b3c0a5"),
    "CVE-2026-77604": ("allRoutedBody", "12259b11f7fa75af023b0e1ed8781f9d02d0084c44e4de14ee181e933a68f081"),
    "CVE-2026-96651": ("routedQuery", "e945eb654e507d93bb46c668547ac37e1a7e1a5399c26a44410e0ac843fb5f9b"),
    "CVE-2026-114938": ("routedRuns", "cdc6982a36740978cc51b74f460beb32fa847ddb05fbae464d3afb24fea892bc"),
    "CVE-2026-102657": ("routedTargetMarkers", "419582f93d804fc2aa83a0465ce1c0f88764173ee537c92b89336860a14a3e7c"),
    "CVE-2026-106023": ("foldedFrameField", "cf6593f83abc93c6a45d8c7a1621945c78f9d9c633e18d1250ece046dd722d81"),
    "CVE-2026-126613": ("routedBodyLimit", "2a674f34e1a899a3e150a1cdc4097fb67057f7f81038cc4628e0e1568e39b58c"),
    "CVE-2026-126623": ("routedNestingLimit", "e6da5724dfe098c128252153f2b90afd124cb81d44e315709e2a136370e54260"),
    "CVE-2026-88711": ("originAgreement", "3ffeef6d0bc8c61a938f31b52cfdca04cdd99059fe060a98b66f699e4ad72cfc"),
    "CVE-2026-107950": ("routedFoldedBody", "056b575a3d68c469a690334383a3e4ea5f295df1708451e742b5ca15644add1f"),
    "CVE-2026-5765": ("encodedField", "107f281f894b9974d48dcb35eb8b77625b51dcf461d84f7c53102f9eb5be216a"),
    "CVE-2026-95643": ("decodedZones", "f9bc2212a1dfe562d93ffa1af5225dd2748d227caaf8e03f35c6af4afddebc9c"),
    "CVE-2026-95645": ("domainStrings", "f10ae0544e0a784e5a49a7e449176f8b92242f69556ed771bc5a9b03841daa2d"),
    "CVE-2026-125838": ("qualifiedFrameAbsence", "e5e0ec8b350de1fd4379ded60d7bcf38a1ef34483b8f129465dcdec2cdd22414"),
    "CVE-2026-125839": ("qualifiedFrameAbsence", "3ada94afb07d879249ba65c919bb3ec4b476cd2a0e8137839a2949642098f0c0"),
    "CVE-2026-125840": ("qualifiedFrameAbsence", "81b030e3db40f0fc756c69d8ef23753d335cb67a5c146534c7fc060a229649a8"),
    "CVE-2026-125841": ("qualifiedFrameAbsence", "f027f8b30809f94b4e6e973c55a783fb9e5ac43866a43436d8d0c4a197432492"),
    "CVE-2026-125842": ("qualifiedFrameAbsence", "66bcb67f7ab57ff26e15b5f1ce7befd49a9f70218d84a39b1dd0be55c8d79716"),
    "CVE-2026-125843": ("qualifiedFrameAbsence", "ffe4a3f86357274755489fdf6735578d68ee5e01b8f041e06b6357c78b0fed6d"),
    "CVE-2026-85632": ("absentFrameAndBody", "f7b25a6a514f8f4e9f6c82e4d54fa35e97dc89f9eab6c983d411a1c168a5959b"),
    "CVE-2026-120209": ("frameAndBody", "9942af5bd944256796d56f04362f1e6a941b600212f5037dc140b2fbefa648e9"),
    "CVE-2026-33439": ("targetValuePrefix", "9f54746a590c9600f3010fd71e4c59f0739ed9501157e29ab9fac77cb0053392"),
    "CVE-2026-121683": ("absentFrameMarkers", "5cae977075ef6e8a902768bddfd304de8005f8b89711d69f1b29d7d6b8aad787"),
    "CVE-2026-123807": ("routedQuery", "fc6771fb09c2eef1cd3184af47a133b2c57b668f2706565a6d0b430423ac81bc"),
    "CVE-2026-126187": ("frameMarkerBody", "49e315270ec378c7032ad399b610ba3d5c83df27fe5f23cae43ca85e3c3c9fec"),
    "CVE-2025-8110": ("lineScopeValue", "f6ee88d7e21c141526efd152c21e110ef79c1ff041572f63862b02eff92933a3"),
    "CVE-2026-116606": ("exactAbsentFrameMarkers", "00900dd6ba6f14b18c2c43025756469b017af252bab9af025a8d16dbad8a0df7"),
    "CVE-2026-21589": ("querySignatures", "fc10be64b571b19f173d36511eb6d662b49ff91cd4c0f492591ed18e5e9201d5"),
    "CVE-2026-21858": ("framePrefixSignatures", "b8cfb5116690efc8ebc937f1cb972ff291bd810db8535097d91038d784115d95"),
    "CVE-2026-42016": ("presentFrameMarkers", "3bca16da8db7eea6e1d3ba64ce153e704c8b56babbb314e1d3cc072c3b2468d4"),
    "CVE-2017-7921": ("absentFrameMarkers", "4c20852e9d7a6738531dfe73bf19dfae129690ea44b7a5c7a3692530ceb0821c"),
    "CVE-2026-102895": ("frameField", "ccbef8bcab59dc3fb4c40a62b43c91e2baf3b1a06a327bcf9ebce9f8f24daf51"),
    "CVE-2026-33017": ("framePrefixAndBody", "44e83b862e69e63cd63b68b2bd0f075fceea5cd9a4f3b2e95f8295f16f85de04"),
    "CVE-2026-60004": ("lineScopeBody", "678a8ad6c42dca8b00a29f915f6ced0f62e6573139d53945d304b3576c3d06a9"),
    "CVE-2026-63030": ("framePrefixBody", "d5259e3e1db591ed129ee8b13442c0de1f9644919cdef6a20d870ed365e6ad30"),
}
EARLY_SCAN_PARAMETERS = {
    "frameValueLimit": (
        "(label decoration : List Nat) (limit : Nat)", "label decoration limit", ".frameValueLimit label decoration limit",
    ),
    "unpairedByteLimit": (
        "(lead : Nat) (continues : Nat → Bool) (limit : Nat)", "lead continues limit",
        ".unpairedByteLimit lead continues limit",
    ),
    "allRoutedBody": (
        "(route : List Nat) (signatures : List (List Nat))", "route signatures",
        ".allRoutedBody route signatures",
    ),
    "routedRuns": (
        "(route : List Nat) (rules : EdenScanLimits.RunPolicy)", "route rules", ".routedRuns route rules",
    ),
    "routedTargetMarkers": (
        "(route : List Nat) (signatures : List (List Nat))", "route signatures",
        ".routedTargetMarkers route signatures",
    ),
    "foldedFrameField": (
        "(route label decoration expected : List Nat)", "route label decoration expected",
        ".foldedFrameField route label decoration expected",
    ),
    "routedBodyLimit": ("(route : List Nat) (limit : Nat)", "route limit", ".routedBodyLimit route limit"),
    "routedNestingLimit": ("(route : List Nat) (limit : Nat)", "route limit", ".routedNestingLimit route limit"),
    "originAgreement": (
        "(requestPrefix originName hostName : List Nat)", "requestPrefix originName hostName",
        ".originAgreement requestPrefix originName hostName",
    ),
    "routedFoldedBody": (
        "(route : List Nat) (signatures : List (List Nat))", "route signatures", ".routedFoldedBody route signatures",
    ),
    "encodedField": ("(rules : EdenFormScan.EncodedPolicy)", "rules", ".encodedField rules"),
    "decodedZones": (
        "(route : List Nat) (rules : EdenDecodedScan.DecodedPolicy)", "route rules", ".decodedZones route rules",
    ),
    "domainStrings": (
        "(route : List Nat) (accepts : Nat → Bool)", "route accepts", ".domainStrings route accepts",
    ),
    "qualifiedFrameAbsence": (
        "(route qualifier marker : List Nat)", "route qualifier marker", ".qualifiedFrameAbsence route qualifier marker",
    ),
    "absentFrameAndBody": (
        "(route marker : List Nat) (signatures : List (List Nat))", "route marker signatures",
        ".absentFrameAndBody route marker signatures",
    ),
    "frameAndBody": (
        "(route : List Nat) (frameSignatures bodySignatures : List (List Nat))",
        "route frameSignatures bodySignatures", ".frameAndBody route frameSignatures bodySignatures",
    ),
    "targetValuePrefix": (
        "(route label signature : List Nat)", "route label signature", ".targetValuePrefix route label signature",
    ),
    "routedQuery": (
        "(route : List Nat) (signatures : List (List Nat))", "route signatures",
        ".routedQuery route signatures",
    ),
    "frameMarkerBody": ("(route marker signature : List Nat)", "route marker signature", ".frameMarkerBody route marker signature"),
    "querySignatures": ("(exact folded : List (List Nat))", "exact folded", ".querySignatures exact folded"),
    "exactAbsentFrameMarkers": (
        "(route : List Nat) (signatures : List (List Nat))", "route signatures",
        ".frameMarkers route .exact false signatures",
    ),
    "presentFrameMarkers": (
        "(route : List Nat) (signatures : List (List Nat))", "route signatures",
        ".frameMarkers route .ignoreAsciiCase true signatures",
    ),
    "lineScopeValue": (
        "(prefixes : List (List Nat)) (route qualifier label : List Nat) (signatures : List (List Nat))",
        "prefixes route qualifier label signatures", ".lineScopeValue prefixes route qualifier label signatures",
    ),
    "framePrefixSignatures": (
        "(route : List Nat) (signatures : List (List Nat))", "route signatures",
        ".framePrefixBody route none signatures",
    ),
    "absentFrameMarkers": (
        "(route : List Nat) (signatures : List (List Nat))", "route signatures",
        ".absentFrameMarkers route signatures",
    ),
    "frameField": (
        "(route label decoration expected : List Nat)", "route label decoration expected",
        ".frameField route label decoration expected",
    ),
    "framePrefixAndBody": (
        "(route required : List Nat) (signatures : List (List Nat))", "route required signatures",
        ".framePrefixBody route (some required) signatures",
    ),
    "lineScopeBody": (
        "(route qualifier : List Nat) (signatures : List (List Nat))", "route qualifier signatures",
        ".lineScopeBody route qualifier signatures",
    ),
    "framePrefixBody": (
        "(route signature : List Nat)", "route signature", ".framePrefixBody route none [signature]",
    ),
}
EARLY_SCAN_THEOREMS = {
    "refusalExact": ("RefusalContract", "Refusal requires the selected original region and its predicate."),
    "originalFrameRefusalExact": (
        "OriginalFrameRefusal", "Refusal uses the exact original bytes supplied by the selected region.",
    ),
    "continuationExact": ("ContinuationContract", "A selected region continues exactly on a policy miss."),
    "outsideScope": ("OutsideScopeContract", "The scope gate bypasses the scanner outside the route."),
    "incompleteWaits": ("IncompleteContract", "A completion-dependent rule waits on incomplete scoped input."),
    "neverEdits": ("NoEdits", "The evaluator never chooses the edit decision."),
}
COMPLETENESS_FIRST_EARLY_RULES = {
    "decodedZones", "domainStrings", "qualifiedFrameAbsence", "encodedField", "originAgreement", "routedFoldedBody",
    "routedRuns", "foldedFrameField", "frameValueLimit", "unpairedByteLimit",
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


def header_scan_proof(advisory, adapter, digest, write):
    """Bind the header lookup and decision rule to the reviewed evaluator."""
    selector, expected_digest = HEADER_SCAN_SOURCES[advisory]
    if digest != expected_digest:
        raise ValueError("header policy proof needs review for changed source")
    namespace = advisory.replace("-", "_")
    declarations = "\n\n".join(
        f"/-- {contract} -/\ntheorem {name} : {HEADER_SCAN}.{proposition} rule :=\n"
        f"  {HEADER_SCAN}.{name} rule"
        for name, (proposition, contract) in HEADER_SCAN_THEOREMS.items()
    )
    body = (
        f"namespace {namespace}\n\n"
        f'/-- Pinned evaluator and header lookup for {advisory}. -/\n'
        f'def headerScanSourceSha256 : String := "{digest}"\n\n'
        f"/-- Header rule used after the SDK provides the original body. -/\n"
        f"def rule : {HEADER_SCAN}.Rule := .{selector}\n\n"
        f"{declarations}\n\n"
        f"end {namespace}\n"
    )
    write_or_check_proof(
        adapter / "proof/HeaderScan.lean", f"prelude\nimport {HEADER_SCAN}\n\n{body}", write,
        "header decision proof differs from its source binding",
    )
    return body, namespace


def region_scan_proof(advisory, adapter, digest, write):
    """Bind the region match and its parameter shapes to the reviewed evaluator."""
    rule, expected_digest = REGION_SCAN_SOURCES[advisory]
    if digest != expected_digest:
        raise ValueError("region policy proof needs review for changed source")
    specification = REGION_SCAN_PARAMETERS[rule]
    extra = ""
    if advisory == DECODED_MULTIPART:
        extra = (
            "\n\n/-- SHA-256 of the generated Proof V1 source with the bounded decoded matcher. -/\n"
            f'def portSourceSha256 : String := "{DECODED_MULTIPART_PORT}"'
        )
    elif advisory == PREFERRED_FIELD:
        extra = (
            "\n\n/-- SHA-256 of the generated Proof V1 source using original field coordinates. -/\n"
            f'def portSourceSha256 : String := "{PREFERRED_FIELD_PORT}"'
        )
    empty_rule = WINDOW_SCAN_PORTS.get(advisory)
    if empty_rule == "scopedTargetEmpty":
        parameters, arguments, _ = specification
        extra = (
            f"\n\n/-- The Proof V1 port continues when the borrowed target is empty. -/\n"
            f"theorem emptyTargetContinues {parameters} (input : {BODY_SCAN}.Input) (body : List Nat)\n"
            f"    (ready : {COMPLETE_SCAN}.Available input body)"
            f" (empty : {COMPLETE_SCAN}.target input.head = []) :\n"
            f"    {REGION_SCAN}.evaluate (policy {arguments}) input = .continue :=\n"
            f"  {REGION_SCAN}.scopedTargetEmpty (.markers [qualifier]) signatures input body ready empty"
        )
    elif empty_rule is not None:
        parameters, arguments, _ = specification
        extra = (
            f"\n\n/-- The Proof V1 port continues on an available empty original body. -/\n"
            f"theorem emptyBodyContinues {parameters} (input : {BODY_SCAN}.Input)\n"
            f"    (ready : {COMPLETE_SCAN}.Available input []) :\n"
            f"    {REGION_SCAN}.evaluate (policy {arguments}) input = .continue :=\n"
            f"  {REGION_SCAN}.{empty_rule} {arguments} input ready"
        )
    return policy_scan_proof(advisory, adapter, digest, write, REGION_SCAN, "RegionScan",
                             specification, REGION_SCAN_THEOREMS, extra)


def early_scan_proof(advisory, adapter, digest, write):
    """Bind the ordered SDK gates to the reviewed evaluator and scan policy."""
    rule, expected_digest = EARLY_SCAN_SOURCES[advisory]
    if digest != expected_digest:
        raise ValueError("ordered policy proof needs review for changed source")
    specification = EARLY_SCAN_PARAMETERS[rule]
    extra = ""
    if rule == "querySignatures":
        extra = (
            f"\n\n/-- Target-query inspection is independent of the completion bit. -/\n"
            f"theorem completionIndependent (exact folded : List (List Nat)) (input : {BODY_SCAN}.Input) :\n"
            f"    {EARLY_SCAN}.evaluate (policy exact folded) {{ input with complete := false }} =\n"
            f"      {EARLY_SCAN}.evaluate (policy exact folded) {{ input with complete := true }} :=\n"
            f"  {EARLY_SCAN}.queryIgnoresCompletion exact folded input"
        )
    elif rule in COMPLETENESS_FIRST_EARLY_RULES:
        parameters, arguments, _ = specification
        extra = (
            f"\n\n/-- Ready headers on an incomplete request cause NeedMore before route selection. -/\n"
            f"theorem waitsBeforeRoute {parameters} (input : {BODY_SCAN}.Input) (count : Nat)\n"
            f"    (ready : input.headers = .ready count) (incomplete : input.complete = false) :\n"
            f"    {EARLY_SCAN}.evaluate (policy {arguments}) input = some .needMore :=\n"
            f"  {EARLY_SCAN}.completenessFirstWaits (policy {arguments}) input count ready incomplete rfl"
        )
    if rule == "unpairedByteLimit":
        extra += (
            "\n\n/-- A matching complete frame refuses even when the body is unavailable. -/\n"
            "theorem frameRefusesBeforeBody (lead : Nat) (continues : Nat → Bool) (limit count : Nat)\n"
            f"    (input : {BODY_SCAN}.Input) (ready : input.headers = .ready count)\n"
            "    (complete : input.complete = true)\n"
            "    (matched : EdenScanLimits.UnpairedMatch lead continues limit input.head) :\n"
            f"    {EARLY_SCAN}.evaluate (policy lead continues limit) input = some .refuse :=\n"
            f"  {EARLY_SCAN}.frameLimitRefuses lead continues limit count input ready complete matched"
        )
    return policy_scan_proof(advisory, adapter, digest, write, EARLY_SCAN, "EarlyScan",
                             specification, EARLY_SCAN_THEOREMS, extra)


def policy_scan_proof(advisory, adapter, digest, write, model, stem, specification, theorems, extra=""):
    """Supply the reviewed policy parameters and cite the matching shared contracts."""
    namespace = advisory.replace("-", "_")
    parameters, arguments, expression = specification
    declarations = "\n\n".join(
        f"/-- {contract} -/\ntheorem {name} {parameters} :\n"
        f"    {model}.{proposition} (policy {arguments}) :=\n"
        f"  {model}.{name} (policy {arguments})"
        for name, (proposition, contract) in theorems.items()
    )
    source_pin = stem[0].lower() + stem[1:] + "SourceSha256"
    body = (
        f"namespace {namespace}\n\n"
        f'/-- Pinned Rust evaluator and region selection for {advisory}. -/\n'
        f'def {source_pin} : String := "{digest}"\n\n'
        f"/-- Parameters represent the policy literals in the reviewed source. -/\n"
        f"def policy {parameters} : {model}.Policy :=\n"
        f"  {expression}\n\n"
        f"{declarations}{extra}\n\n"
        f"end {namespace}\n"
    )
    write_or_check_proof(
        adapter / f"proof/{stem}.lean", f"prelude\nimport {model}\n\n{body}", write,
        f"{stem} decision proof differs from its source binding",
    )
    return body, namespace


# Dependency order for compiling the shared models, followed by their per-advisory records.
DECISION_MODELS = {
    TARGET_SCAN: (TARGET_SCAN_SOURCES, target_scan_proof, TARGET_SCAN_THEOREMS, "request-target"),
    BODY_SCAN: (BODY_SCAN_SOURCES, body_scan_proof, BODY_SCAN_THEOREMS, "scoped body scan"),
    COMPLETE_SCAN: (COMPLETE_SCAN_SOURCES, complete_scan_proof, COMPLETE_SCAN_THEOREMS, "complete body"),
    HEADER_SCAN: (HEADER_SCAN_SOURCES, header_scan_proof, HEADER_SCAN_THEOREMS, "header"),
    EARLY_SCAN: (EARLY_SCAN_SOURCES, early_scan_proof, EARLY_SCAN_THEOREMS, "ordered gate"),
    REGION_SCAN: (REGION_SCAN_SOURCES, region_scan_proof, REGION_SCAN_THEOREMS, "region"),
}
REPLAY_MODELS = (
    SHARED, TARGET_SCAN, BODY_SCAN, COMPLETE_SCAN, HEADER_SCAN, "EdenDecodedScan",
    "EdenFormScan", "EdenHeaderFields", "EdenScanLimits", EARLY_SCAN, "EdenMultipart",
    "EdenMultipartDecoded", REGION_SCAN,
)


def authored_source_proofs(write, proofs, counts):
    """Bind the authored Proof V1 registration proofs to their reviewed Rust sources."""
    for advisory, expected_digest in AUTHORED_SOURCES.items():
        try:
            adapter = ROOT / "cve" / advisory / "http-request-filter"
            source = (adapter / "src/lib.rs").read_bytes()
            digest = sha256(source).hexdigest()
            if digest != expected_digest:
                raise ValueError("authored source differs from the pinned digest")
            complete = bool(re.search(
                r"let message = request\.message\(\);\s*if !message\.is_complete\(\)",
                source.decode("utf-8"),
            ))
            namespace = advisory.replace("-", "_")
            body = (
                f"namespace {namespace}\n\n"
                f"/-- Pinned authored evaluator {advisory} and its observed readiness checks. -/\n"
                f'def source : {SHARED}.Source := ⟨"{digest}", {str(complete).lower()}⟩\n\n'
                f"/-- Readiness contract for this patch's authored evaluator. -/\n"
                f"theorem requestReadiness : {SHARED}.ReadinessHolds source :=\n"
                f"  {SHARED}.readiness source\n\n"
                f"end {namespace}\n"
            )
            proof = adapter / "proof/RequestReadiness.lean"
            if write:
                proof.parent.mkdir(exist_ok=True)
                proof.write_text(IMPORT + "\n" + body, encoding="utf-8")
            elif proof.read_text(encoding="utf-8") != IMPORT + "\n" + body:
                raise ValueError("Lean proof differs from its source binding")
            proofs.append((body, f"{namespace}.requestReadiness"))
            counts[complete] += 1
            stem, _, _ = DEDICATED_DECISION_PROOFS[advisory]
            decision = proof.parent / f"{stem}.lean"
            if not decision.is_file():
                raise ValueError("authored decision proof is missing")
            decision_text = decision.read_text(encoding="utf-8")
            if not decision_text.startswith(IMPORT) or f'def sourceSha256 : String := "{digest}"' not in decision_text:
                raise ValueError("authored decision proof differs from its source binding")
        except (OSError, ValueError) as error:
            raise ValueError(f"{advisory}: {error}") from error


# A revision has its own callback and theorem body. Keep the original
# source proofs and their historical counts independent of this evidence.
SDK_DECISIONS = {
    "CVE-2026-142748": (
        "1.0.2", "NemesIisRevision",
        "0ad4d608799f7afb80dc76df62230c6826391566812781626a6277e33cb47c25",
        {
            "requestReadiness": "",
            "fullwidthExact": "[propext]",
            "scanExact": "[propext, Quot.sound]",
            "refusalExact": "[propext, Quot.sound]",
            "noSeparator": "[propext]",
        },
    ),
}


def sdk_decision_body(advisory):
    """Bind the reviewed Lean model to the exact staged SDK callback."""
    version, _, model_sha, _ = SDK_DECISIONS[advisory]
    directory = ROOT / "cve" / advisory / "http-request-filter/epatch"

    def read(name):
        path = directory / name
        if path.resolve() != path or not path.is_file():
            raise ValueError(f"{advisory}: expected regular {name}")
        return path.read_bytes()

    model = read("GuardDecision.lean")
    if sha256(model).hexdigest() != model_sha or not model.startswith(IMPORT.encode()):
        raise ValueError(f"{advisory}: SDK decision proof differs from reviewed model")
    candidate = json.loads(read("candidate.json"))
    digest = sha256(read("guard.rs")).hexdigest()
    binding = f'def source : Source := ⟨"{digest}", true⟩'
    body = model.decode("utf-8")[len(IMPORT):]
    if (not isinstance(candidate, dict) or candidate.get("advisory") != advisory
            or candidate.get("candidate_version") != version or candidate.get("source_sha256") != digest
            or body.splitlines().count(binding) != 1):
        raise ValueError(f"{advisory}: stale SDK source or version binding")
    return body


def check_sdk_decisions():
    """Every published SDK model must have a reviewed binding and replay entry."""
    for advisory in SDK_DECISIONS:
        sdk_decision_body(advisory)
    for model in (ROOT / "cve").glob("*/http-request-filter/epatch/GuardDecision.lean"):
        advisory = model.parents[2].name
        if advisory not in SDK_DECISIONS:
            raise ValueError(f"{advisory}: unregistered SDK decision proof")


def source_proofs(write):
    """Bind each theorem's source identity and gate to its inventoried Rust blob."""
    inventory = json.loads(subprocess.check_output(
        [sys.executable, str(ROOT / "scripts/check-epatch-inventory.py"), "--source-manifest"],
        cwd=ROOT,
    ))
    candidates = json.loads((ROOT / "proof/abi-candidates.json").read_bytes())
    inventoried = {row["advisory"] for row in inventory["advisories"]}
    missing = sorted(inventoried - candidates.keys())
    extra = sorted(candidates.keys() - inventoried)
    if missing or extra:
        raise ValueError(f"Proof V1 candidate inventory differs (missing {missing}, extra {extra})")
    proofs = []
    decisions = {model: [] for model in DECISION_MODELS}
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
            candidate = candidates[advisory]
            if candidate.get("source_sha256") != digest:
                raise ValueError("Proof V1 candidate differs from the inventoried Rust source")
            if (
                not re.fullmatch(r"[a-f0-9]{64}", candidate.get("elf_sha256", ""))
                or not re.fullmatch(r"[a-zA-Z0-9_]+", candidate.get("crate", ""))
                or not isinstance(candidate.get("edit"), bool)
            ):
                raise ValueError("Proof V1 candidate needs an exact ELF digest, crate and edit capability")
            if candidate.get("port", "standard") != "standard" and not re.fullmatch(
                r"[a-f0-9]{64}", candidate.get("port_source_sha256", "")
            ):
                raise ValueError("Proof V1 port needs an exact generated source digest")
            complete = project(original.decode("utf-8"))
            if advisory == TOMCAT:
                if digest != TOMCAT_SOURCE:
                    raise ValueError("Tomcat decision model needs review for the changed source")
                check_tomcat_port(source.parent.parent, original)
            if advisory == LOG4J and digest != LOG4J_SOURCE:
                raise ValueError("Log4j redaction model needs review for the changed source")
            if advisory == JENKINS and digest != JENKINS_SOURCE:
                raise ValueError("Jenkins token model needs review for the changed source")
            if advisory == CHECK_POINT and digest != CHECK_POINT_SOURCE:
                raise ValueError("Check Point query model needs review for the changed source")
            if advisory == NEXT_JS:
                if (
                    digest != NEXT_JS_SOURCE
                    or candidate.get("port") != "qualifiedHeaderDeletion"
                    or candidate.get("edit") is not True
                ):
                    raise ValueError("header deletion proof requires the pinned qualified-head port")
            if advisory == DECODED_MULTIPART:
                if (
                    candidate.get("port") != "boundedDecodedWindows"
                    or candidate.get("port_source_sha256") != DECODED_MULTIPART_PORT
                    or candidate.get("edit") is not False
                ):
                    raise ValueError("multipart proof requires the pinned bounded decoded-window port")
            if advisory == PREFERRED_FIELD:
                if (
                    candidate.get("port") != "preferredField"
                    or candidate.get("port_source_sha256") != PREFERRED_FIELD_PORT
                    or candidate.get("edit") is not False
                ):
                    raise ValueError("preferred field proof requires the pinned original-view port")
            if advisory in WINDOW_SCAN_PORTS:
                if candidate.get("port") != "boundedWindows":
                    raise ValueError("empty-region theorem requires the source-bound bounded-window Proof V1 port")
            decision_count = 0
            if advisory in DEDICATED_DECISION_PROOFS:
                stem, _, _ = DEDICATED_DECISION_PROOFS[advisory]
                if not (source.parent.parent / "proof" / f"{stem}.lean").is_file():
                    raise ValueError("dedicated Lean decision or effect proof is missing")
                decision_count += 1
            for model, (sources, bind, _, _) in DECISION_MODELS.items():
                if advisory in sources:
                    decisions[model].append(bind(advisory, source.parent.parent, digest, write))
                    decision_count += 1
            if decision_count != 1:
                raise ValueError(f"expected one primary decision or effect proof, found {decision_count}")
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
    authored_source_proofs(write, proofs, counts)
    check_sdk_decisions()
    for model, (sources, _, _, label) in DECISION_MODELS.items():
        if len(decisions[model]) != len(sources):
            raise ValueError(f"reviewed {label} policy is missing from the inventory")
    return proofs, counts, decisions


def audit_reports(proofs, decisions):
    """Pin the exact Lean axiom report for each projected theorem."""
    no_axioms = ""
    extensionality = "[propext]"
    quotient = "[propext, Quot.sound]"
    classical = "[propext, Classical.choice, Quot.sound]"
    dependencies = dict.fromkeys((name for _, name in proofs), no_axioms)
    dependencies.update(dict.fromkeys((f"EdenTomcatGuard.{name}" for name in TOMCAT_THEOREMS), no_axioms))
    dependencies.update(AUTHORED_THEOREM_AXIOMS)
    for _, namespace, _, theorems in SDK_DECISIONS.values():
        dependencies.update({f"{namespace}.{name}": deps for name, deps in theorems.items()})
    dependencies.update({
        f"{HEADER_DELETION}.fieldWidthPositive": quotient,
        f"{HEADER_DELETION}.planExact": extensionality,
        f"{HEADER_DELETION}.planBounded": quotient,
        f"{HEADER_DELETION}.framePlanBounded": quotient,
        f"{HEADER_DELETION}.callbacksAuthorized": extensionality,
        f"{HEADER_DELETION}.callbackFits": quotient,
        f"{HEADER_DELETION}.selectedFrameExact": classical,
        f"{HEADER_DELETION}.callbackRequiresQualifiedHead": classical,
        f"{HEADER_DELETION}.gateNeverEdits": extensionality,
        f"{HEADER_DELETION}.editExact": classical,
        f"{HEADER_DELETION}.nonEditHasNoRewrite": extensionality,
        f"{HEADER_DELETION}.editKeepsOtherFields": classical,
        f"{CHECK_POINT_MODEL}.querySuffix": classical,
        f"{CHECK_POINT_MODEL}.queryBound": classical,
        f"{CHECK_POINT_MODEL}.matchExact": quotient,
        f"{CHECK_POINT_MODEL}.refusalExact": classical,
        f"{CHECK_POINT_MODEL}.refusalWithinOriginalTarget": classical,
        f"{CHECK_POINT_MODEL}.continuationExact": quotient,
        f"{CHECK_POINT_MODEL}.bypassExact": quotient,
        f"{CHECK_POINT_MODEL}.incompleteWaits": quotient,
        f"{CHECK_POINT_MODEL}.neverEdits": quotient,
        f"{JENKINS_MODEL}.scanCandidates": extensionality,
        f"{JENKINS_MODEL}.scanExact": quotient,
        f"{JENKINS_MODEL}.refusalExact": classical,
        f"{JENKINS_MODEL}.continuationExact": quotient,
        f"{JENKINS_MODEL}.incompleteWaits": extensionality,
        f"{JENKINS_MODEL}.outsideScope": extensionality,
        f"{JENKINS_MODEL}.neverEdits": extensionality,
        f"{JENKINS_MODEL}.scanOffsets": classical,
        f"{JENKINS_MODEL}.refusalAtOriginalOffset": classical,
        f"{LOG4J_MODEL}.firstMatchSound": classical,
        f"{LOG4J_MODEL}.planFromSound": classical,
        f"{LOG4J_MODEL}.planFuelSufficient": classical,
        f"{LOG4J_MODEL}.originalEditsBounded": classical,
        f"{LOG4J_MODEL}.writesAuthorized": classical,
        f"{LOG4J_MODEL}.selectBodyExact": quotient,
        f"{LOG4J_MODEL}.callbacksAuthorized": classical,
        f"{LOG4J_MODEL}.editExact": classical,
        f"{LOG4J_MODEL}.spliceAtWrite": extensionality,
        f"{LOG4J_MODEL}.nonEditHasNoRewrite": extensionality,
        f"{LOG4J_MODEL}.editKeepsOutsideBody": classical,
        f"{TARGET_SCAN}.containsExact": quotient,
        f"{TARGET_SCAN}.targetOriginalLine": classical,
        f"{TARGET_SCAN}.originalLineRefusalExact": classical,
        f"{BODY_SCAN}.normalizedLength": extensionality,
        f"{BODY_SCAN}.containsSignatureExact": quotient,
        f"{BODY_SCAN}.matchesExact": quotient,
        f"{BODY_SCAN}.scanInputExact": quotient,
        f"{BODY_SCAN}.originalFrameRefusalExact": quotient,
        f"{BODY_SCAN}.originalSliceLength": extensionality,
        f"{BODY_SCAN}.originalSliceByte": extensionality,
        f"{BODY_SCAN}.originalBytesReady": extensionality,
        f"{BODY_SCAN}.originalBytesPending": extensionality,
        f"{BODY_SCAN}.originalBytesFailure": extensionality,
        f"{COMPLETE_SCAN}.scopeExact": classical,
        f"{COMPLETE_SCAN}.completeBodyExact": quotient,
        f"{COMPLETE_SCAN}.originalAvailableExact": quotient,
        f"{COMPLETE_SCAN}.originalAvailableAnd": quotient,
        f"{COMPLETE_SCAN}.originalFrameRefusalExact": classical,
        f"{COMPLETE_SCAN}.matchExact": quotient,
        f"{HEADER_SCAN}.nextLineShorter": quotient,
        f"{HEADER_SCAN}.headerValueBound": quotient,
        f"{HEADER_SCAN}.lookupBound": quotient,
        f"{HEADER_SCAN}.lookupFuelSufficient": quotient,
        f"{HEADER_SCAN}.ruleExact": classical,
        f"{HEADER_SCAN}.originalFrameRefusalExact": classical,
        f"{REGION_SCAN}.checkExact": classical,
        f"{REGION_SCAN}.originalFrameRefusalExact": classical,
        f"{REGION_SCAN}.anyRegionExact": quotient,
        f"{REGION_SCAN}.accumulatorExact": quotient,
        f"{REGION_SCAN}.selectsExact": classical,
        f"{REGION_SCAN}.bodyOnlyEmpty": classical,
        f"{REGION_SCAN}.bodySuffixEmpty": classical,
        f"{REGION_SCAN}.queryValueBound": quotient,
        f"{REGION_SCAN}.queryLimitExact": quotient,
        f"{REGION_SCAN}.scopedTargetEmpty": classical,
        f"{EARLY_SCAN}.firstMatchBound": quotient,
        f"{EARLY_SCAN}.fieldLinePrefix": quotient,
        f"{EARLY_SCAN}.checkExact": classical,
        f"{EARLY_SCAN}.originalFrameRefusalExact": classical,
        f"{EARLY_SCAN}.completenessFirstWaits": quotient,
        f"{EARLY_SCAN}.queryIgnoresCompletion": quotient,
        "EdenMultipart.partHeadersBound": quotient,
        "EdenMultipart.nextBoundaryBound": quotient,
        "EdenMultipart.nextBoundaryAdvances": quotient,
        "EdenMultipartDecoded.findFoldedBound": quotient,
        "EdenMultipartDecoded.afterEndBound": classical,
        "EdenMultipartDecoded.partStepAdvances": classical,
        "EdenMultipartDecoded.decodedWindowBound": classical,
        "EdenMultipartDecoded.matchesPartExact": quotient,
        "EdenMultipartDecoded.scanPartsFuelSufficient": classical,
        "EdenMultipartDecoded.scanPartsExact": quotient,
        "EdenMultipartDecoded.checkExact": classical,
        "EdenDecodedScan.foldedPrefixExact": classical,
        "EdenDecodedScan.stepConsumes": classical,
        "EdenDecodedScan.decodeFromBound": classical,
        "EdenDecodedScan.decodeFromSufficient": classical,
        "EdenDecodedScan.scanDecodedExact": extensionality,
        "EdenDecodedScan.domainTextExact": classical,
        "EdenFormScan.firstFieldProgress": classical,
        "EdenFormScan.fieldValuePrefix": extensionality,
        "EdenFormScan.firstFieldBound": classical,
        "EdenFormScan.priorityFieldProgress": classical,
        "EdenFormScan.priorityFieldPastEnd": quotient,
        "EdenFormScan.scanPriorityFuelSufficient": classical,
        "EdenFormScan.scanPriorityExact": extensionality,
        "EdenFormScan.priorityCheckExact": classical,
        "EdenFormScan.operandStepBound": quotient,
        "EdenFormScan.operandInExact": quotient,
        "EdenFormScan.operandCheckExact": classical,
        "EdenFormScan.encodedCheckExact": quotient,
        "EdenHeaderFields.originHostBound": extensionality,
        "EdenHeaderFields.hostNamePrefix": extensionality,
        "EdenHeaderFields.originCheckExact": quotient,
        "EdenHeaderFields.fieldTailAdvances": quotient,
        "EdenHeaderFields.anyOverlongFuelSufficient": quotient,
        "EdenHeaderFields.anyOverlongExact": classical,
        "EdenRegionScan.locatedValueBound": quotient,
        "EdenScanLimits.runAtPrefix": extensionality,
        "EdenScanLimits.scanRunsExact": extensionality,
        "EdenScanLimits.dropRunBound": quotient,
        "EdenScanLimits.runFuelSufficient": quotient,
        "EdenScanLimits.peakFromExact": classical,
        "EdenScanLimits.nestingStepBound": quotient,
        "EdenScanLimits.peakFromBound": quotient,
        "EdenRegionScan.decodedValuesExact": extensionality,
        "EdenRegionScan.headerSuffixBound": quotient,
        "EdenFormScan.preferredFieldExact": extensionality,
        "EdenFormScan.preferredFieldBound": classical,
        "EdenFormScan.preferredCheckExact": classical,
        "EdenScanLimits.countUnpairedBound": classical,
        "EdenScanLimits.unpairedCheckExact": extensionality,
        "EdenRegionScan.cookieAssignmentsBound": classical,
        "EdenEarlyScan.frameLimitRefuses": quotient,
        "GHSA_34m4_m9fh_gqp5.frameRefusesBeforeBody": quotient,
        "CVE_2026_21589.completionIndependent": quotient,
    })
    for advisory, (rule, _) in EARLY_SCAN_SOURCES.items():
        if rule in COMPLETENESS_FIRST_EARLY_RULES:
            dependencies[f"{advisory.replace('-', '_')}.waitsBeforeRoute"] = quotient
    for advisory, rule in WINDOW_SCAN_PORTS.items():
        theorem = "emptyTargetContinues" if rule == "scopedTargetEmpty" else "emptyBodyContinues"
        dependencies[f"{advisory.replace('-', '_')}.{theorem}"] = classical
    per_model = {
        TARGET_SCAN: {"refusalExact": quotient, "originalLineRefusalExact": classical},
        BODY_SCAN: {
            "refusalExact": quotient, "continuationExact": quotient, "outsideScope": quotient,
            "incompleteWaits": quotient, "originalFrameRefusalExact": quotient,
        },
        COMPLETE_SCAN: {
            "refusalExact": classical, "continuationExact": classical, "incompleteWaits": extensionality,
            "originalFrameRefusalExact": classical,
        },
        HEADER_SCAN: {
            "refusalExact": classical, "continuationExact": classical, "incompleteWaits": quotient,
            "neverEdits": quotient, "originalFrameRefusalExact": classical,
        },
        REGION_SCAN: {
            "refusalExact": classical, "continuationExact": classical, "incompleteWaits": quotient,
            "neverEdits": quotient, "originalFrameRefusalExact": classical,
        },
        EARLY_SCAN: {
            "refusalExact": classical, "continuationExact": classical, "outsideScope": quotient,
            "incompleteWaits": quotient, "neverEdits": quotient, "originalFrameRefusalExact": classical,
        },
    }
    for model, (_, _, theorems, _) in DECISION_MODELS.items():
        for _, namespace in decisions[model]:
            for name in theorems:
                dependencies[f"{namespace}.{name}"] = per_model[model].get(name, no_axioms)
    return {
        name: f"'{name}' depends on axioms: {axioms}" if axioms
        else f"'{name}' does not depend on any axioms"
        for name, axioms in dependencies.items()
    }


def replay_sources(proofs, decisions, advisory):
    """Assemble ordered Lean source modules and their expected axiom reports for the chosen scope."""
    reports = audit_reports(proofs, decisions)
    dedicated = DEDICATED_DECISION_PROOFS
    direct_models = [SHARED, *DECISION_MODELS]
    if advisory is not None:
        if "_" in advisory:
            raise ValueError(f"advisory is outside the checked inventory: {advisory}")
        namespace = advisory.replace("-", "_")
        readiness_name = f"{namespace}.requestReadiness"
        proofs = [(body, name) for body, name in proofs if name == readiness_name]
        if not proofs and advisory not in SDK_DECISIONS:
            raise ValueError(f"advisory is outside the checked inventory: {advisory}")
        decisions = {
            model: [(body, name) for body, name in group if name == namespace]
            for model, group in decisions.items()
        }
        direct_models = [SHARED, *(model for model, group in decisions.items() if group)]
        dedicated = {advisory: dedicated[advisory]} if advisory in dedicated else {}

    inputs = {}
    namespaces = set()
    bodies = []
    for identifier, (_, namespace, _, _) in SDK_DECISIONS.items():
        if advisory is None or advisory == identifier:
            namespaces.add(namespace)
            bodies.append(sdk_decision_body(identifier))
    for identifier, (stem, model, namespace) in dedicated.items():
        path = ROOT / "cve" / identifier / "http-request-filter/proof" / f"{stem}.lean"
        source = path.read_text(encoding="utf-8")
        imports = f"prelude\nimport {model}\n"
        if not source.startswith(imports):
            raise ValueError(f"{identifier}: decision proof must import {model}")
        if model not in direct_models:
            direct_models.append(model)
        namespaces.add(namespace)
        bodies.append(source[len(imports):])

    needed = set(direct_models)
    for model in reversed(REPLAY_MODELS):
        if model in needed:
            contents = (ROOT / "proof" / f"{model}.lean").read_bytes()
            inputs[model] = contents
            for dependency in re.findall(rb"(?m)^import (\w+)$", contents):
                if dependency != b"Init":
                    needed.add(dependency.decode("ascii"))
    if needed != inputs.keys():
        raise ValueError("shared Lean modules must be listed in dependency order")
    inputs = {model: inputs[model] for model in REPLAY_MODELS if model in inputs}
    sources = proofs + [proof for group in decisions.values() for proof in group]
    bodies.extend(body for body, _ in sources)
    if advisory is not None:
        namespaces.update(inputs)
        namespaces.add(advisory.replace("-", "_"))
        reports = {
            name: report for name, report in reports.items() if name.partition(".")[0] in namespaces
        }
    audited = "".join(f"#print axioms {name}\n" for name in reports)
    imports = "".join(f"import {model}\n" for model in direct_models)
    inputs["CatalogueProofs"] = (
        "prelude\n" + imports + "\n" + "\n".join(bodies) + "\n" + audited
    ).encode("utf-8")
    return inputs, reports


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


def replay(lean_bin, proofs, decisions, advisory, proof_sources):
    """Fresh-kernel replay of the checked scope, optionally saving its portable Lean inputs."""
    lean = lean_bin / "lean"
    checker = lean_bin / "leanchecker"
    toolchain = (ROOT / "proof/lean-toolchain").read_bytes()
    version = toolchain.decode("ascii").strip().split(":v")[1]
    actual_version = subprocess.check_output([lean, "--version"], text=True)
    if not actual_version.startswith(f"Lean (version {version},"):
        raise ValueError(f"expected Lean {version}")
    inputs, reports = replay_sources(proofs, decisions, advisory)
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
                cwd=work, env=env, check=True,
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
        subprocess.run([checker, "--fresh", SHARED], cwd=work, env=env, check=True)
        subprocess.run([checker, "--fresh", "CatalogueProofs"], cwd=work, env=env, check=True)
    if proof_sources is not None:
        save_proof_sources(proof_sources, inputs, reports, toolchain)
    print(f"Replayed {len(reports)} Lean theorems with the expected axiom dependencies.")


def main():
    """Check all pinned advisories and optionally invoke the pinned Lean tools."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true", help="regenerate the individual proofs")
    parser.add_argument("--lean-bin", type=Path, help="directory with pinned lean and leanchecker")
    parser.add_argument("--advisory", help="replay a single inventoried CVE or GHSA")
    parser.add_argument("--proof-sources", type=Path, help="create a new tar of the replayed Lean sources")
    args = parser.parse_args()
    if args.advisory is not None and (args.lean_bin is None or args.write):
        parser.error("--advisory requires --lean-bin and cannot be combined with --write")
    if args.proof_sources is not None and args.advisory is None:
        parser.error("--proof-sources requires --advisory")
    try:
        proofs, counts, decisions = source_proofs(args.write)
        print(f"Checked {len(proofs)} source bindings ({counts[True]} with immediate completeness checks).")
        for model, group in decisions.items():
            label = DECISION_MODELS[model][3]
            print(f"Checked {len(group)} {label} decision proof bindings.")
        print(f"Checked decision or effect proof coverage for all {len(proofs)} catalogue advisories.")
        print("Checked source and Proof V1 ABI pins for all 300 inventoried advisories plus authored registrations.")
        print(f"Checked {len(SDK_DECISIONS)} separate SDK revision proof binding(s).")
        if args.lean_bin is not None:
            replay(args.lean_bin.resolve(), proofs, decisions, args.advisory, args.proof_sources)
    except (ValueError, OSError, subprocess.CalledProcessError) as error:
        parser.exit(1, f"{error}\n")


if __name__ == "__main__":
    main()
