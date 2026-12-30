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
    "CVE-2026-105159": http_control(
        "CVE_2026_105159",
        "06eff75a7e8461180fe2f012247c80f0003d50f3a885dfe0aa562de7fdc2af5f",
        "70677618743b2b85e1565b0401fc7a17822762c42d585bf1f14cacff28ba7811",
        "ea37553b55fc49b4dd36afc416c4da91a7bee414055af23e7dfd7a432e4d756e",
        ("otherPath", "operationRefused", "queryIndependent"),
    ),
    "CVE-2026-160840": http_control(
        "CVE_2026_160840",
        "b3eb5aec0f86dd78ded15415960d1c57b32d18611a4c36279af41151911ef632",
        "794d0130db927bd07e901f5420c1f785498ad10a1f0aeb52f9c142cea0c1d164",
        "9f6dbdfae17bc5db1b64a7e16dc3aff46c4d45ba6118614b90c144c5d1fcb458",
        ("otherMethod", "otherPath", "operationRefused",
         "queryIndependent"),
    ),
    "CVE-2026-160967": http_control(
        "CVE_2026_160967",
        "d8bf660d4c273c3a75cd23a2ef93b5359e735e3c6446a65ef7189a91cfb6a733",
        "2b1fe72246d4ad9ebae4c09cd572df96e08e2ea878b7f5021af256517e4d0568",
        "93958a84477201844fb3d18fdfbbf5044cb17df3d1cb3496d1985742aa2a2857",
        ("otherPath", "operationRefused", "queryIndependent"),
    ),
    "CVE-2026-161185": http_control(
        "CVE_2026_161185",
        "0757049057656464ca3c129c177e398ac8bd35de5f4a02bd08b5988ab98ae094",
        "def74248ce63e5cc635f2484c8e66c11b00914b05fd2033e73ca603bc0492126",
        "0066dcce9c776f78ab1b8dec3a2676b1c39216049696bc21f55315f1d7104ae4",
        ("consumeAppend", "remainderAppend", "otherMethod",
         "otherPath", "missingComponent", "emptyComponent",
         "componentDecision", "operationRefused", "otherTail",
         "beforeQueryAppend", "pathAppendQuery", "queryIndependent"),
    ),
    "CVE-2026-161188": http_control(
        "CVE_2026_161188",
        "a8ee692eba9cd64e83be1194e543f5ec5d70011296c4a28cf51c4b818e7c2fef",
        "17b55557d48f0bcf93af474223c4ec4b1a93e43d3c6193898e14d9e843faa377",
        "19a84e3270ce87007a9b6bc168020b926342f289550b41090b127665e619a7ec",
        ("consumeAppend", "otherPath", "boundaryDecision",
         "operationRefused", "queryIndependent", "descendantRefused",
         "siblingForwarded"),
    ),
    "CVE-2026-161262": http_control(
        "CVE_2026_161262",
        "b95cc0a1fac1e8630a64a95f5bf641bc75eb7680b25b8668a3e34ba279538465",
        "973df8b60a8338d564604f5f5316c83504b16ebc4544f8f78dd6b281a9636620",
        "c6c306518f7a017d4a00d42106a724c5e7f3488344aca35d483aec84630a331c",
        ("consumeAppend", "remainderAppend", "directDecision",
         "emptyName", "absentOperation", "databaseDecision",
         "otherPath", "qualifiedRefused", "operationRefused",
         "queryIndependent", "boundaryDecision", "descendantRefused",
         "siblingForwarded"),
    ),
    "CVE-2026-161268": http_control(
        "CVE_2026_161268",
        "73bda77a7ad446768478094940c2f773ea2479d55d0323ba714e664aaa1ba817",
        "15ad19a3bc8f794c0af4d703af7a09974961dc58995b012e0737bb8dd2498f99",
        "51640497a2b489df24dd339856a946c12ac4d05a90e5aeac7422491778d1779b",
        ("consumeAppend", "remainderAppend", "directDecision",
         "emptyName", "absentOperation", "databaseDecision",
         "otherPath", "qualifiedRefused", "operationRefused",
         "queryIndependent", "boundaryDecision", "descendantRefused",
         "siblingForwarded"),
    ),
    "CVE-2026-161281": http_control(
        "CVE_2026_161281",
        "8b6f129f29ebd01085f3968fb93bdabca8e192263319de945c7270680984c543",
        "4f391c8d61892c9b161bb9d0ffe4332e4a506d2435b0da518c3a3d67b67f7b3c",
        "5152e7991c15d86042bda632d4f37df637f165cd3784f8ae22f28920b34cf7d1",
        ("consumeAppend", "remainderAppend", "otherMethod",
         "directDecision", "emptyName", "absentOperation",
         "databaseDecision", "otherPath", "qualifiedRefused",
         "operationRefused", "queryIndependent"),
    ),
    "CVE-2026-161355": http_control(
        "CVE_2026_161355",
        "1ee0effe5aade9a3b59e6cfbe762696bfa03eddb85ae18b8d02884f563801490",
        "5602a6893565cac9e997a3da8def12c81bbf4eeb620c233f910bad77fe4f58a3",
        "37dba438292da0d982eebe042d82ed3fc8b41c19b1c27ba25d6052e6eab73ac6",
        ("consumeAppend", "remainderAppend", "otherMethod",
         "otherPath", "missingComponent", "emptyComponent",
         "componentDecision", "operationRefused", "otherTail",
         "beforeQueryAppend", "pathAppendQuery", "queryIndependent"),
    ),
    "CVE-2026-161360": http_control(
        "CVE_2026_161360",
        "019308bcd570ffd92b3438439165b96f9abd7981a148610cd69152bf4d508328",
        "c464f96b7f4602482672c40d1e3faeb0363014dc703974e01c4b42eff2ba00b2",
        "e678e0daa99a611595d898e828150fd70fb658eea2736a8839c71808456bdc99",
        ("otherMethod", "otherPath", "operationRefused",
         "queryIndependent"),
    ),
    "CVE-2026-162161": http_control(
        "CVE_2026_162161",
        "a668b2d5343c0383b50c04a6d0833105d3c50014a26a2e56465d8f13241fde91",
        "94b1cba7ba5d62509df758d7bd5e13cf19cd3d39edf485979496b74b86667793",
        "1e41b870c91c01366e1799602a429bdf1e70d1168215caaf43c4635f0c8cfe15",
        ("otherPath", "operationRefused", "queryIndependent"),
    ),
    "CVE-2026-162435": http_control(
        "CVE_2026_162435",
        "6e0fbb94db10e3dcf03954b70541902c5a9734d61249d941033fac3904d8b2eb",
        "3e128820550834829dc8e33a120e9188403d06634fd92c0027e24c8683a96052",
        "ee0f601bf513102790d68488ccb647717d3118dbc9331fdf15cb4280d7f5f602",
        ("ordinaryName", "singleDot", "doubleDot",
         "longerName", "parameterBoundary", "selectedAnywhere",
         "componentRefused", "ordinaryComponents", "otherPath",
         "beforeQueryAppend", "queryIndependent"),
    ),
    "CVE-2026-162530": http_control(
        "CVE_2026_162530",
        "70b875458560e554c710304e6111ce75f2fd1f2040244e46e70dc42f4276beec",
        "f280fb3ed1d1ff128397fd8605cc4977034ae9039109e2e43a5be2b6cd87908a",
        "e1c7be06519be7b669fc461007cc644d2077849b104686439cdbb1056c5126d0",
        ("otherMethod", "otherPath", "operationRefused",
         "queryIndependent"),
    ),
    "CVE-2026-162531": http_control(
        "CVE_2026_162531",
        "81c834a0b1fb9b08d23cbbdddb871ca922865f36b50767546ffcc815a9d8fbfc",
        "eadf0f698d4c3d3aa87bfcea2493dbd4845a48b7d336bc9ea550ef095ff3e3d0",
        "bb6baf2911a12746b9eac69f6839c4e2be53752539f83c6344e9a6a75ad298d6",
        ("consumeAppend", "otherPath", "boundaryDecision",
         "operationRefused", "queryIndependent", "descendantRefused",
         "siblingForwarded"),
    ),
    "CVE-2026-162532": http_control(
        "CVE_2026_162532",
        "5f9c5ac6baf1e2839b730e9a645ce50c3e9248832922f121dd8083b87d90854d",
        "116b089857e9660d289d7c09c86cd031e1e1c735c723e8540278aa43aa7243f5",
        "4a05c1b5a4e264deb6cd41e09aa267229d204539258d832fbd7bf638480aca7c",
        ("consumeAppend", "remainderAppend", "otherMethod",
         "otherPath", "missingComponent", "emptyComponent",
         "componentDecision", "operationRefused", "otherTail",
         "beforeQueryAppend", "pathAppendQuery", "queryIndependent"),
    ),
    "CVE-2026-162534": http_control(
        "CVE_2026_162534",
        "da64fdacd0dcc1a91474a862c49c70ae3fcff3184df55e1ab9633c0b4caa109c",
        "64726417ff09d7fb9605948fd1e19cf5d5b1d881494142c86e9de1fbea679ccc",
        "fb48798b04986f99778c438fe58f3208e62a3855035bfa8e263bacd849088331",
        ("otherMethod", "otherPath", "operationRefused",
         "queryIndependent"),
    ),
    "CVE-2026-162535": http_control(
        "CVE_2026_162535",
        "d6e61e6bae60311a1a992cb1011eeba8b7352cdf948d6877ec070979af46ddae",
        "709a79834729de666ca5d95641119465920c0903eae1e95fca6a722b5b1ac226",
        "40ee2b53d70a5fe8efe640ce8d95e6dc399c9495bbfcfb2a075c99dd24eca7bd",
        ("otherMethod", "otherPath", "operationRefused",
         "queryIndependent"),
    ),
    "CVE-2026-162547": http_control(
        "CVE_2026_162547",
        "fd1a0b4055a8e6abebd705f4b7f5712923a7011eb60588f6247955996fcd1f8e",
        "868a1cbf9dfe5b36a7a5b40a50e311effa585c414aa850258ed4030770933ab1",
        "18b6875368626806198cc83817f2fd361895267003269b26a94384c011a066eb",
        ("consumeAppend", "otherPath", "boundaryDecision",
         "operationRefused", "queryIndependent", "descendantRefused",
         "siblingForwarded"),
    ),
    "CVE-2008-10003": http_control(
        "CVE_2008_10003",
        "964928c8e03a563f9585968de56570a9afabcb233455f1b97b133b43e6837f05",
        "d4018ad466c622235af4a9e52221f9e0a9cc9373def5bfd3f2a62fa8ba7fb5d4",
        "6a2e405fbbc2f75cf3e78522531b619d3b10a68b8624526cfb22c7090dd1e48a",
        ("consumeAppend", "otherPath", "boundaryDecision", "operationRefused",
         "queryIndependent"),
    ),
    "CVE-2019-25139": http_control(
        "CVE_2019_25139",
        "39e8afe6be89614d2581cf8c24476dc808bbcf5aba01823331c6719890a6210d",
        "69a92010e587e33bb0e06d478297b4c32ddc5f5afc59eb9b02e122a3525ac864",
        "d0b42afaccc82e89e0e773c7463c8d48ab55e46c336055db0db1de7e84371c43",
        ("consumeAppend", "otherPath", "boundaryDecision", "operationRefused",
         "queryIndependent"),
    ),
    "CVE-2020-36706": http_control(
        "CVE_2020_36706",
        "e2ad90fcd90d1aae36cbd0e8351a8d2e0ebc8d8a7c3a9c2648dce2579281938f",
        "a4dbf8dcf3a16ea5360d7419a96cbedf6d2a27eab48565d7c51263a440f44631",
        "dbc5eb6b296131d8288eabe369920c782615e0e2c2f20075f49c145e22936a21",
        ("consumeAppend", "otherPath", "boundaryDecision", "operationRefused",
         "queryIndependent"),
    ),
    "CVE-2022-4933": http_control(
        "CVE_2022_4933",
        "7c8a65776c5655a0b1e6e734c8c7056cc27bfacbaab725db23c2f4cc0a4f77d4",
        "a75cfd2c5bd7370b1060f33a986c655ee365f21360e21508d84191058cc54bf4",
        "ac56b1afc056ff30047352082e820a4ec9fc1987161da32d3ffe97dc7528ebb3",
        ("consumeAppend", "otherPath", "boundaryDecision", "operationRefused",
         "queryIndependent"),
    ),
    "CVE-2022-4957": http_control(
        "CVE_2022_4957",
        "1687cedfd662f240fad12f603884a2595bb4771fa3aba0a90021d80bcab8ebb2",
        "22793e84571c4e71b1e6b991f0f8d23524ec86e2b91fd64792a26a9cc4e9138a",
        "f9b296e7dcadeaee89da75dc75f764d06e35d3eb8677a8dceff4378190138343",
        ("consumeAppend", "otherPath", "boundaryDecision", "operationRefused",
         "queryIndependent"),
    ),
    "CVE-2023-1165": http_control(
        "CVE_2023_1165",
        "6e8466ad0cf374c0cf83f020db511b48db4b3c49d2a4e001e809bb37d41293e9",
        "a6003f1d5c04393c9dca5356392ea2a4e838f15254de08255b90d22e936d622c",
        "df19b8d4b538fd891592f506becf42c058869447f436391f9147bd6e300caa79",
        ("consumeAppend", "otherPath", "boundaryDecision", "operationRefused",
         "queryIndependent"),
    ),
    "CVE-2023-1483": http_control(
        "CVE_2023_1483",
        "086db09707a1def62ea4689b9b4ba15b87bde6c8f0d997f93c8a18d1f4bd8116",
        "f5941923a8aa22ece826801ef0a4152006c82716939ed5de4400d6c08810869c",
        "2fb15ce2a8569f70838e8bf57b46ed15c0169179988b631ec5382440dbb0bb90",
        ("consumeAppend", "otherPath", "boundaryDecision", "operationRefused",
         "queryIndependent"),
    ),
    "CVE-2023-1484": http_control(
        "CVE_2023_1484",
        "f14b89f7374ccc4a11daa03c4ef8086b3870b04e2ba14346393d7ee4324be039",
        "a07944bb10835d40a7109a4101d620202a621621b3096b14374a59363c2c66ac",
        "b96b2756c087357601368fdcbbdda2f43bd998629485362e0f6db54c062b81d6",
        ("consumeAppend", "otherPath", "boundaryDecision", "operationRefused",
         "queryIndependent"),
    ),
    "CVE-2023-1608": http_control(
        "CVE_2023_1608",
        "c886d5231b6c09b4ddc15750e9648c318cf3c95279228383b8bf7f7b47fb6c61",
        "1ba75028da3b06fa1de756b9a783d5210b615fbf98c54d9ea443d43a4d749e35",
        "331749a93b1fdcad48656312f4f614773e161f6c3c21d44b6ed8556db2325762",
        ("consumeAppend", "otherPath", "boundaryDecision", "operationRefused",
         "queryIndependent"),
    ),
    "CVE-2023-1609": http_control(
        "CVE_2023_1609",
        "8baa3712fbbe413cca96b451a9fa0b9d6b7d8fcf16187a4999f044a847d48864",
        "84e937b0d1e70941de1249b59f6d04cb7b1e6972fb195554e4c2cbdf6421ffac",
        "8e1f7736e80ae663b4fdb14b734d3ce09a7d43775bc739c8186cf8eab0001173",
        ("consumeAppend", "otherPath", "boundaryDecision", "operationRefused",
         "queryIndependent"),
    ),
    "CVE-2023-2299": http_control(
        "CVE_2023_2299",
        "b36608322ce686f28bc659cac2cddb49123df5632174fc9f1ee379e4d3b2c14b",
        "b2210f461dd5a103468bf970b9174f5d168bc82a9cfcf16adaa241c8cc977685",
        "b743e3422f1bd2d2cd7b090755276b325c80e25db090d8d3b17481484a2c88ca",
        ("consumeAppend", "otherPath", "boundaryDecision", "operationRefused",
         "queryIndependent"),
    ),
    "CVE-2023-2303": http_control(
        "CVE_2023_2303",
        "f3f269ca0dd2ef355f63bc298fb24924588ee00ed101ec66f81fcab79cc64a73",
        "3f83bf2514131f29e3b9c24c4ea4a93edd0de99f283ee5ffa090f0b7d322b170",
        "a0d22ef43ff8401cab2548029acbc93d1e9ab910181636f961b6d79e8a11c75c",
        ("consumeAppend", "otherPath", "boundaryDecision", "operationRefused",
         "queryIndependent"),
    ),
    "CVE-2023-2405": http_control(
        "CVE_2023_2405",
        "f0f16dd6dcfc0e08b879e4e9b6fb6b572dbc39a9d5e8d57b524a76e6d96406c7",
        "199d79ec51c3526bcf072bf6464ce8fa4d006941107cd7f0f65c1965d77e2654",
        "cd4c9a717906ccc4365cf0a16ba33dfd1ec539f12c9199c1cbcc2da9588ff03f",
        ("consumeAppend", "otherPath", "boundaryDecision", "operationRefused",
         "queryIndependent"),
    ),
    "CVE-2023-2681": http_control(
        "CVE_2023_2681",
        "26186a51ec0644c2847e8b6f9c09e71062c8686a3ee086427977a58969297d7e",
        "7da6d25dcd7f20580599ee5a50295057c5eef9b87d4a876f0d4867a91cb1b688",
        "a497d2f1e3fea1284d861f9c447f0570ffb361169cefee8146284f7f62a9d43a",
        ("consumeAppend", "otherPath", "boundaryDecision", "operationRefused",
         "queryIndependent"),
    ),
    "CVE-2023-2862": http_control(
        "CVE_2023_2862",
        "726fe18c23f64b16b447f18eb73855c4267e25dd68ed83e1932df6efe0b4fd3e",
        "a23566085459f1ffd44f56bc3cc414190745ea702ae7c53b3a62438b9673885d",
        "c6b00b2572f544767cad23e365d134ca22fee40ddbc216d32331901d1a9feea7",
        ("consumeAppend", "otherPath", "boundaryDecision", "operationRefused",
         "queryIndependent"),
    ),
    "CVE-2023-3029": http_control(
        "CVE_2023_3029",
        "333293f9ff97ebda8b6e9ebda8f2eb367fc0e8cfaf91c389931cfea5735f818e",
        "5ad0f9fb5c881822ab5ec7de632eb41c9219b114f6edc87498f943da85ae14a6",
        "18f5b82b637e5dec5e5c36b8a4650c3135b0c15c8533373898ff831c26038260",
        ("consumeAppend", "otherPath", "boundaryDecision", "operationRefused",
         "queryIndependent"),
    ),
    "CVE-2023-3683": http_control(
        "CVE_2023_3683",
        "117c762da06d9ee2267456a28ae5565f34c427be770c9c5a63a8bd4e68b3f113",
        "4936cadb5dff615199b61e98c984c5ceb76fc102b513d322cd760831c8d54694",
        "5122c248be80761ced3a8bc96834e61cbdbd1d5707b76b3ed59d35ebf86bbc4e",
        ("consumeAppend", "otherPath", "boundaryDecision", "operationRefused",
         "queryIndependent"),
    ),
    "CVE-2023-3852": http_control(
        "CVE_2023_3852",
        "b5063f9cc6e278689080615687f9ca9f9e34a532759c608e5ea8b41895c04c22",
        "016577f55cd810c5d196316384181cd5053faa78c552d5a7677c24146648fc53",
        "14b6ee8b2ed3908c7d2ffb755541991f04a1759d4fa8b9322002885c03d5a48b",
        ("consumeAppend", "otherPath", "boundaryDecision", "operationRefused",
         "queryIndependent"),
    ),
    "CVE-2023-3875": http_control(
        "CVE_2023_3875",
        "7c681b89a5ade706724843a666542eaa2c8755cb0b0b924ddba237a4d66b7292",
        "c1e336f43e3faaca2e235f759c98aad96724399fa966c0ea89f3cd8937793328",
        "0731de1caaa4d9f2910bf6497cf9c8eefc9fd67f46339f5c8d6e1f102faf4371",
        ("consumeAppend", "otherPath", "boundaryDecision", "operationRefused",
         "queryIndependent"),
    ),
    "CVE-2023-41314": http_control(
        "CVE_2023_41314",
        "acfe4ca6b260848e98e95f1c8f5db7c9ffff6936fe029889de150c949c229c2f",
        "e0e413a1c5d154588a62157ea815f8243ed3de1843617a66be666803829aa8e6",
        "63027f13ae356fd3dd659560dfc5a6fe2c089226c4f99cbb05e688737993fb62",
        ("consumeAppend", "selectedBoundary", "otherPath", "firstSelected", "secondSelected",
         "operationRefused", "queryIndependent"),
    ),
    "CVE-2023-4173": http_control(
        "CVE_2023_4173",
        "85ec402e3b40eec0e7d67611ab3ca920d02c06d25d105d4cc61e385bfc185516",
        "b14f9240e562bfa8b3af6a5c6b5edfe95e4b39887c1bc969762a9ee0dd8af76b",
        "9d1f7ecbb2944b0bb89c7c7b88f38ec7026c61ec59120d2c15762c9ed9094f58",
        ("consumeAppend", "otherPath", "boundaryDecision", "operationRefused",
         "queryIndependent"),
    ),
    "CVE-2023-4220": http_control(
        "CVE_2023_4220",
        "aa4dee938fc47bc8b6c592ea81cdcc5afadbe16520a98f02a9780c82e50b7ce8",
        "ff8ec00d206cf09ee25eb2e234c28c8a19d0400a053e08fac06805f44d16bc04",
        "763a314fa9c6f20da066a120cf7efc17ba674ded53e94a7663ac4c8acc1a2aac",
        ("consumeAppend", "otherPath", "boundaryDecision", "operationRefused",
         "queryIndependent"),
    ),
    "CVE-2023-4223": http_control(
        "CVE_2023_4223",
        "40211f285692110d9a5776ad9e7e8398db7b5d049ec056cad06d238b29f69019",
        "bff7322143994f5ccb96b526955fca77cb5c9f15f0c2a3081d86a35b8ccd7438",
        "cfe51ec481c526ba5fbe1fac0489401410afc8bef2315ec84ee1f2669c879a40",
        ("consumeAppend", "otherPath", "boundaryDecision", "operationRefused",
         "queryIndependent"),
    ),
    "CVE-2023-4224": http_control(
        "CVE_2023_4224",
        "c82752bffe9cceac1d62eaf606f7abb8dcd503a0690323104bf546de6ccd1e1e",
        "9e5525a320df49bdda17c08f3a8dc37319468657eb587e10995cc66dabebd5cd",
        "5cb6c15d82bd0bc4f38c3c07a33843927855e04e6f83135626e122eccd75a367",
        ("consumeAppend", "otherPath", "boundaryDecision", "operationRefused",
         "queryIndependent"),
    ),
    "CVE-2023-4225": http_control(
        "CVE_2023_4225",
        "67651aab7f9cf953fccb45665784b0f9a0113746093093b782c77e5fffb7d84d",
        "7fb278b98f29e9a0e034df4bcd079468a972e7e11e6da085683f0290cca22c16",
        "29708b457f0d92c24f1757349c724ff16318b90c9008d88c24f2bd7fed1604d2",
        ("consumeAppend", "otherPath", "boundaryDecision", "operationRefused",
         "queryIndependent"),
    ),
    "CVE-2023-4226": http_control(
        "CVE_2023_4226",
        "596ea5d00164984aa2c25c38cb9d59314ef21e202726f8e0244303a4db8128fb",
        "76a80f32b24182f985141af993317c5003f8ed05ff3a62b1378b7a837d0ee3e2",
        "b6cc6879aeacd245243929b3eeb78f4494207087240ca9e194a3fa9ac0fb25d5",
        ("consumeAppend", "otherPath", "boundaryDecision", "operationRefused",
         "queryIndependent"),
    ),
    "CVE-2023-43713": http_control(
        "CVE_2023_43713",
        "7d094b1e9b3bf1fbecac329bb71e92faab6f290392d58dfee157573b91ec7906",
        "c02613dd4f7b94b66fee8e86373eb89c0dbd5d7afb9bc34e557162a3c7a4a14e",
        "b2b71d1e90092165c9cc0f6760df727df79f737f28ed29224cd575dcdbdc82c3",
        ("consumeAppend", "otherPath", "boundaryDecision", "operationRefused",
         "queryIndependent"),
    ),
    "CVE-2023-4446": http_control(
        "CVE_2023_4446",
        "0b24fc94fe21ac91eb2056c59f909401fb0b03aa45cff3316eb29143706b4f20",
        "96123cf149a17591f80484f36b126c296dde9de9affb07bf2637c7806d2cd98d",
        "e23a873413128077093eae1124682ba6a97e90f1e798abf4556e9d3260b94324",
        ("consumeAppend", "otherPath", "boundaryDecision", "operationRefused",
         "queryIndependent"),
    ),
    "CVE-2023-4447": http_control(
        "CVE_2023_4447",
        "a0d8e7099b81c6db8220d904ea0d51d39cfe537fd7aa193b074ee77bf0cc04bd",
        "08af7a0dc3615f87144c6354dcb466997e07193464042b8fee60da977b7791ef",
        "95f51540e461a0e5f8e198e85d0bf62ed613f561d88cc276a4e787cb5dd633b9",
        ("consumeAppend", "otherPath", "boundaryDecision", "operationRefused",
         "queryIndependent"),
    ),
    "CVE-2023-4615": http_control(
        "CVE_2023_4615",
        "1339c436f7abcc7aa1b9d8b4e967d9320578b921af9d19139f948ad335dda984",
        "5149efcda349cb9f9e6340edde0d53b5431d0cc9ac205b77ed4eeb90ecf56afc",
        "e0c730ed5ccb90c7df7129a2b379fbee1256a26e63aab87a833611603d8b8ad5",
        ("consumeAppend", "otherPath", "boundaryDecision", "operationRefused",
         "queryIndependent"),
    ),
    "CVE-2023-4616": http_control(
        "CVE_2023_4616",
        "d27da54058ecc3c6e2df4f9815d9b00d7b698363270abd4034e2941a357738d5",
        "e426ded2a8aea956afcd294dae4cde78cb22c95f227f535e204ab82dcc1c27be",
        "4fe594c4ec9f623b631867dbf33b9fb75767240a4f61e939afef727397172fc5",
        ("consumeAppend", "otherPath", "boundaryDecision", "operationRefused",
         "queryIndependent"),
    ),
    "CVE-2023-4707": http_control(
        "CVE_2023_4707",
        "5b9b1d7bda92e4fab3d276d92a358b646dcf6861792ebf720cf27f57e2e1748f",
        "20539baa45e78759499d9b5dabafd58b3a98546e215d1414f76bace9d9c0ce90",
        "f8202ae6b4bced8e22fa16826416a97b3b042174980b9ac6133a0e9cccbfa0a6",
        ("consumeAppend", "otherPath", "boundaryDecision", "operationRefused",
         "queryIndependent"),
    ),
    "CVE-2023-4712": http_control(
        "CVE_2023_4712",
        "9cc6fe2f62f7c5ecdba6891f1edf3e8c5e862a0d39d978eb558872f134b617b0",
        "0abb02cafd1d81781efdea2b468794502bd014b6338c400124a0090b204b8715",
        "f58a72e326771d671362f13cc688a2a0aa9716e4cda5c1ad5b77c81df3180e2f",
        ("consumeAppend", "otherPath", "boundaryDecision", "operationRefused",
         "queryIndependent"),
    ),
    "CVE-2023-4743": http_control(
        "CVE_2023_4743",
        "c08ee18b69b6dde8687c26fdc3b1f26d2c9000d014fc1cd87d78a004ee9f5a98",
        "bbb47321a7965bf8dab701419fcc839c8b478ddc66b0bc4c96b723f591ee904d",
        "13eef3362d058b72669824e734b822be804572ff0df91c24e01ccb9531c1e4aa",
        ("consumeAppend", "otherPath", "boundaryDecision", "queryDecision", "otherQuery",
         "emptyQuery", "fieldBoundary", "laterFields", "operationRefused", "laterSelected",
         "slashQuery"),
    ),
    "CVE-2023-4769": http_control(
        "CVE_2023_4769",
        "7f9066c3672cd44fea5587e57a5d8817c4da6af9194fceb158cac27fabc89c24",
        "6e827fc8ef9306f8eac38b3c664392b572e7a7281048a8689034cb0cb9dacec8",
        "df6383d75d216446052311d5468ad6e9d882b800ae6e915078d3640413ddd8bd",
        ("consumeAppend", "otherPath", "boundaryDecision", "operationRefused",
         "queryIndependent"),
    ),
    "CVE-2023-4939": http_control(
        "CVE_2023_4939",
        "ceef924db089d91d61a048f3363d0a3bb057c2fb861dca8770a4863c8ea2a109",
        "8aef818f1b2d3216c5d1487535946708d7ad9b0ceb1fd03012932dd4d2006ea0",
        "bef9361c235a06ea581eb2c8d28906c5ee2119d326b6d1177e6f759670ed1c12",
        ("consumeAppend", "otherPath", "boundaryDecision", "operationRefused",
         "queryIndependent"),
    ),
    "CVE-2023-50291": http_control(
        "CVE_2023_50291",
        "93fa9a2890dbc64d875534adcaa93debb70ff5405a5ac131020bdd06d356d9e3",
        "07c3c6b7e5dbd0de27ea5addf6475b7d8d9ae42beef868831e82b73853ff8259",
        "6cdef68380948e05730ccccee398d426d03f4527871206e690920c8dd5373745",
        ("consumeAppend", "otherPath", "boundaryDecision", "operationRefused",
         "queryIndependent"),
    ),
    "CVE-2023-50298": http_control(
        "CVE_2023_50298",
        "41630ede864c20131371193ac317c8512aaf7c416d74ae74855729bc392c0b32",
        "6bf8cae82f0b9947c571d0bc7ad343c32b5fe3c97499aa1beda1e57ca02cc49a",
        "5254b0adc913d8e02d4b3a68b8fcbc833b8e607d2c0c93ded652f1cf814217bc",
        ("consumeAppend", "otherPath", "boundaryDecision", "operationRefused",
         "queryIndependent"),
    ),
    "CVE-2023-5031": http_control(
        "CVE_2023_5031",
        "471a8567d6c2eae398988485fbb8f6ddc97604deebf4f51c8778d224783a6059",
        "babcb70d37199d482268d374616c47496950cc95b1e72202ffdfdeb6a2c61994",
        "31c580d4b6e14fcf27be94a3a872ea56d707b1225460f38d38cf1e99df9155f7",
        ("consumeAppend", "otherPath", "boundaryDecision", "operationRefused",
         "queryIndependent"),
    ),
    "CVE-2023-5032": http_control(
        "CVE_2023_5032",
        "db174ad1a3ef7c41ed912b688b0eb1aaca9bf311d3037b1dfc8974045282b8e4",
        "1ead7a8740466b6ce9f7ace7ddf1a96bab0252f972eed6d7f06a2cc95050a978",
        "4c25cf9ba05a2dfbc4a1dbdb5849bdb903b7e62f76c64d8ccb8819482d003060",
        ("consumeAppend", "otherPath", "boundaryDecision", "operationRefused",
         "queryIndependent"),
    ),
    "CVE-2023-5033": http_control(
        "CVE_2023_5033",
        "c7db36d3ec375eb4ea446760b139db8168b0e80292d003c67c2d231a1a786974",
        "0a35b97e9d1bbcbd24f4c9ef066ae98d696f5b82a83f17368410a4158a02a1d1",
        "c81e81ab45acdcaddb39d489e136c702eca3603f719b8cf7357b8560ea8df385",
        ("consumeAppend", "otherPath", "boundaryDecision", "operationRefused",
         "queryIndependent"),
    ),
    "CVE-2023-5054": http_control(
        "CVE_2023_5054",
        "11005faf4e58e36bc980b8293ea452876979aae0a877b618789cec6a9417659c",
        "5ab29a177b29470b061cb4c4058efc905b3570810a654917ddff09df784f185c",
        "11daa1057c0ada3570713c2a6e364595db2a99d06625228d5f04b58765842502",
        ("consumeAppend", "otherPath", "boundaryDecision", "operationRefused",
         "queryIndependent"),
    ),
    "CVE-2023-5118": http_control(
        "CVE_2023_5118",
        "32a3d10dba2cfe4ce3b30242fe6e14ed90d1101451a4c30ea3d156fa9de110e6",
        "01ef6a4b31e93f638851f8f6f6422429244f04754a19773f3c2bb5487b257334",
        "9559ae1d1c599dd87be554a4d1164491007bb6ea744bc2da821d0ced43197aee",
        ("consumeAppend", "otherMethod", "otherPath", "boundaryDecision", "operationRefused",
         "queryIndependent"),
    ),
    "CVE-2023-5258": http_control(
        "CVE_2023_5258",
        "22626108de07d2daa138bd8cd2eb930cfbe40e8833950b7726e27469c6d6144b",
        "6f91e26143537e2a6e980f7cd2af2881ef0e2410c2ca4213b9e868a610807fec",
        "8ecf2feb077941371e86adfb4ee567b62b2798ceb88c0409364b4b47ee636fe8",
        ("consumeAppend", "otherPath", "boundaryDecision", "operationRefused",
         "queryIndependent"),
    ),
    "CVE-2023-5262": http_control(
        "CVE_2023_5262",
        "aba82ebdda9f94e75d7ea6bb34db9715263c54ecf4f63be6b000366cf115fe7c",
        "d3a19792a386de2309d1f61d1bdbc9d64dcaf585f9fa9226cf2c09a518d8b085",
        "300ec1823b5c29b90e6df9d28b33bb5756c7fe6d609a706c841d318961820707",
        ("consumeAppend", "otherPath", "boundaryDecision", "operationRefused",
         "queryIndependent"),
    ),
    "CVE-2023-6307": http_control(
        "CVE_2023_6307",
        "c50151c2640bb053aafed39ec55188a0f35bf7d9233e1083a5ba3ce71de403f4",
        "868ff52c16833a5758500ce1b048cdfd8a7c09ffacf874a19f0833e0ee7fbc9f",
        "fc5be9eeec2ae0754bc361d806807549d289dc57d1e3c130d005deb92505f6b0",
        ("consumeAppend", "otherPath", "boundaryDecision", "operationRefused",
         "queryIndependent"),
    ),
    "CVE-2023-6553": http_control(
        "CVE_2023_6553",
        "0ae1b43168bc4db5c8d296b13f6c8e2517199bab82524e7449111f7ed299291f",
        "1cf103fc5fbfd9aeee194c1be39e9d1477e435e3d8940e1c6114bbe2222db515",
        "a3170fc25b9701098ad9d3b0a710c292021bea9338e8d89a662131ae05ae0146",
        ("consumeAppend", "otherPath", "boundaryDecision", "operationRefused",
         "queryIndependent"),
    ),
    "CVE-2023-6902": http_control(
        "CVE_2023_6902",
        "e6c1af949b1f10aa4919d476fedc78bd83e9db81e6e56e00761fe55c21872d34",
        "98088938edac924c8d35c0f30f8a820a53d11d472cb2a3e52695d0590c9a1fc1",
        "5c03233e55d8b07634a45b90e0d40b4749ed43842317cd56f9e935b3f713f481",
        ("consumeAppend", "otherPath", "boundaryDecision", "operationRefused",
         "queryIndependent"),
    ),
    "CVE-2023-6903": http_control(
        "CVE_2023_6903",
        "8ed207b833d23c7ab61d8ce408056e73b4bfde0384aa846d7daad2d3b9ef633f",
        "b96d8a256351bc25224c283d854b2d5dd6b0bf721f8d1bb736e1957c10bce5d0",
        "1e06457b28f3680385d77ab6eeee462ff067c5641b9056470fdc13e0e79e4ffb",
        ("consumeAppend", "otherPath", "boundaryDecision", "queryDecision", "otherQuery",
         "emptyQuery", "fieldBoundary", "laterFields", "operationRefused", "laterSelected",
         "distinctSlash"),
    ),
    "CVE-2023-7091": http_control(
        "CVE_2023_7091",
        "ec494ae9d9d2b42b6766c85571e0ee92d6c85dcb497dabbfd7171a8b30b53d18",
        "90498037cd1147ab21cdf27a2992e4d3305f58949ac7e9c1fc99e1f9a01368e5",
        "6bea49459309830e9d418ccef9fa21ba3d14a068924d1c63050434a7d92d06c4",
        ("consumeAppend", "otherPath", "boundaryDecision", "operationRefused",
         "queryIndependent"),
    ),
    "CVE-2024-0405": http_control(
        "CVE_2024_0405",
        "7ffdc08e70830057256948c6c28171af3f292d98144d8c92976aa01eb3576479",
        "ea4b56b3c903f3a98356d552f1e164867d9a13f60dd891c4162b3b24a732a6b8",
        "87af5f7e33774b226ec4a7010cf81bbfce3f2d463c5987a68054ddcfc61107da",
        ("consumeAppend", "otherPath", "boundaryDecision", "operationRefused",
         "queryIndependent"),
    ),
    "CVE-2024-0545": http_control(
        "CVE_2024_0545",
        "e05bd37825e6325915d72a1734b04acd1fdd4d13bb60c485708ede8c89099070",
        "aef2e009c211b5ba1e0e994bbe3770343cce26ee0f26074e4f58c4b9b9febb0c",
        "59728dbc25aaf7bc53ac51c288cb4cfce284e00fdfe7b1c8ee321a4a69b4fd94",
        ("consumeAppend", "otherPath", "boundaryDecision", "operationRefused",
         "queryIndependent"),
    ),
    "CVE-2024-1005": http_control(
        "CVE_2024_1005",
        "4732ef89033bf76cc48246f54e58b789e60bd2c0da9f9ca78be09025360b93d2",
        "4e976bae37abe2a8ed03a4c06e9ac13d0e8fd61db38315ca2989e1e4d4940367",
        "6183f3ea5885efee2feeb87a6e8fe683dfec963275a5df8dcbff0648d19575bf",
        ("consumeAppend", "otherPath", "boundaryDecision", "operationRefused",
         "queryIndependent", "descendants", "ordinarySibling"),
    ),
    "CVE-2012-10064": http_control(
        "CVE_2012_10064",
        "4205643dd979e44ff6ae3cc7c76dbb7e8706f0935fd3c68a709451ed287e2cbc",
        "53f4877014d281873be1c42a679e1272360245bb8b469197b2c4a3d3e2856d4f",
        "fd3b8e68fddc5e5aca0412a1889f4c121f96618a1021ea6a7702e4c9a7302e75",
        ("consumeAppend", "otherPath", "boundaryDecision", "operationRefused",
         "queryIndependent"),
    ),
    "CVE-2018-25412": http_control(
        "CVE_2018_25412",
        "8a56c787ee1c9ad739ca27350a89cc432ea999fe9c34f12ea580dcf600c6e02d",
        "bec425fdf9d5ecb7ccb2f78e81d4833e35d436a7ff5202925db2eae736deff61",
        "4eeb53c44fe5bb6295c6e96d7553b8f2372aac24bcc068e683688d11194f0189",
        ("consumeAppend", "otherMethod", "selectedReadiness", "otherPath", "boundaryDecision",
         "operationRefused", "queryIndependent"),
    ),
    "CVE-2019-25337": http_control(
        "CVE_2019_25337",
        "f27931fadf70fc6f20f37406e099f7a07001da3448724b96017a93104f5ca1b2",
        "e195fcae5095f12ea46ad6b76091aac2b1dc19aa514921920592cf7271eed75d",
        "2919fe8e45e0fca08bc312708942e8f9f81076c30165e411d397408afbea72d0",
        ("consumeAppend", "otherMethod", "selectedReadiness", "otherPath", "boundaryDecision",
         "operationRefused", "queryIndependent", "alternateSelected"),
    ),
    "CVE-2020-36849": http_control(
        "CVE_2020_36849",
        "6018775b3cb4fc849951d4d26ee092bd7103732bd7ee19f047b54f46edbd6916",
        "bd89ea66b68499e012061cea3dad009d9eb497a6e80e5ab191f27fb28e70e1a6",
        "934e7494bec0395a808dd1e104a19c57ab5525109653b7ed524570451c6751a4",
        ("consumeAppend", "otherPath", "boundaryDecision", "operationRefused",
         "queryIndependent"),
    ),
    "CVE-2020-37002": http_control(
        "CVE_2020_37002",
        "abb09bf1409a1926c8cd23cbe5a409783547bfe2128fe80fadbd7e639dfd5af7",
        "662b37af7e13117f130000a91cef3a6f96d69a48d6693ee179d2cba1bca9cd9b",
        "1f970e7aea099f1b7f451104a200c81081ee53c8d8c61af6b7776482e451996d",
        ("consumeAppend", "otherPath", "boundaryDecision", "operationRefused",
         "queryIndependent"),
    ),
    "CVE-2021-47851": http_control(
        "CVE_2021_47851",
        "81ab385dc3c87575cf91c0ac8c3cdbf7fb047931278ae2f109323a10c6e1be81",
        "eab60c41ea31e0eab6d5de263abf5a01e4ba89513b6bdd9b12702eda838e3edb",
        "f8ae078191ac2003700acdff1a254f88bb1d67c353a60d86de9c95370b337342",
        ("consumeAppend", "otherPath", "boundaryDecision", "operationRefused",
         "queryIndependent"),
    ),
    "CVE-2024-12264": http_control(
        "CVE_2024_12264",
        "9a7d3a504dbadc2b79df8295cbb5918efd2e8c711b5edb2216c5041d015005bb",
        "844109faea56613061a5cb8f4dca8e83057688f575bc4ffc3b34e3cbd09e51fc",
        "d79de14fb847899ca64a65a8dcf9188001b09874d017172ab3d709e3551bd7e7",
        ("consumeAppend", "selectedBoundary", "otherPath", "firstSelected", "secondSelected",
         "operationRefused", "queryIndependent"),
    ),
    "CVE-2024-21574": http_control(
        "CVE_2024_21574",
        "2fc7e587181fe4fd14014a5283b0addf9a851b67a068f5ba7e1aaef38df0fbcf",
        "203f167649b985ba05ed5ed1c66d987add32b8f70ca56a61fed96e772b02b68d",
        "ef3979ee2fc1e910fd5ce161851b21910d38a3837c7a53713a8ccc98bc080403",
        ("consumeAppend", "otherMethod", "selectedReadiness", "otherPath", "boundaryDecision",
         "operationRefused", "queryIndependent"),
    ),
    "CVE-2024-21575": http_control(
        "CVE_2024_21575",
        "61b3f2aea5623a47382bd3092791f8736e4609a89668687763b63f18f22118c7",
        "f40a89151d036df289a0bc786e4e8905380508fc8b30c191795451c6f3374371",
        "05869c3c098511c643384e922d0162884f3b85b4dc732be818580f0fc5439d3a",
        ("consumeAppend", "otherMethod", "selectedReadiness", "otherPath", "boundaryDecision",
         "operationRefused", "queryIndependent"),
    ),
    "CVE-2024-55585": http_control(
        "CVE_2024_55585",
        "f2c92d9356481c8ccc568c4695de8cb7cb27f95b9353f6194aad6f45483868dc",
        "9fd0851f46c05ad7f6c1eea3e31af13f5bf9c269080db91940be2b85459e43ca",
        "37a9b5cd5b6ec5f02875dea43d718b5fe062ef9de3c7509d64d7ea65c4cf7b64",
        ("consumeAppend", "otherPath", "boundaryDecision", "operationRefused",
         "queryIndependent"),
    ),
    "CVE-2024-58353": http_control(
        "CVE_2024_58353",
        "f64ff038fb35335d1981e7e33ab4ca00b40d9f3c0c17ddc2a93725bb266ed16a",
        "e7b1f1de58b2c193575979f39edb93ab506094f3d10a33dfcfaefb2fcf1d22c1",
        "bf9c49854d34e905d73b51f41111b49389873256a14ccabd6ddbab3c85f76c95",
        ("consumeAppend", "otherPath", "componentDecision", "nonemptyRequired", "ordinaryByte",
         "wholeComponent", "componentQuery"),
    ),
    "CVE-2025-0868": http_control(
        "CVE_2025_0868",
        "080d1773a3eb0bb28acdf07984795bdeb59bc97b74c1bbe5d6b05e19c2cbc382",
        "dc4e71c9269359d9d8af83db53355c048500f2e0dab79e49aeecb5bcc81e61ec",
        "99d0b06cb0bbe8823cbd68008aa60ce57698cffc5af6bcecdd951da3dd15ba9f",
        ("consumeAppend", "otherPath", "boundaryDecision", "operationRefused",
         "queryIndependent"),
    ),
    "CVE-2025-11749": http_control(
        "CVE_2025_11749",
        "6c6d8da04fe976fe15342c9ee09817a4c71146f6077c11586e0eada26cb40e39",
        "e2d1e4f44f218cf568bdc5a2813ea310875fb9c4de75d921c7c6e9e0c41b4373",
        "e973daa190e35b1b0a16f0f404af64f8a10dd8aad00a6d755975ca91ad3d571f",
        ("consumeAppend", "otherPath", "boundaryDecision", "operationRefused",
         "queryIndependent"),
    ),
    "CVE-2025-12421": http_control(
        "CVE_2025_12421",
        "2bee3f8ece506175d77a0fbf5a2e6c4d64a13d9b764cee6d3fcfd3b30e82f0d4",
        "296e073658feb8581bdd140e6e16175cc777f4396b3bc0bae29d173dda5d84e1",
        "d6e73c9a2350e86eeda99d98d81331cf4e5371e1882b8e6c51f4ffb637d377d1",
        ("consumeAppend", "otherPath", "boundaryDecision", "operationRefused",
         "queryIndependent"),
    ),
    "CVE-2025-15501": http_control(
        "CVE_2025_15501",
        "8c129000ac09e152c0052b69766268885c9c60d58cdac5842a98201412cb5ac2",
        "d3d21872538fc20bbbb35742ce5759a7d383a526705b9593cb9192a216c8225a",
        "f19084c43dc8ec82be56c34a01d336b872ca33433c42c416dd7345cb7efe3ee6",
        ("consumeAppend", "otherPath", "boundaryDecision", "operationRefused",
         "queryIndependent"),
    ),
    "CVE-2025-1751": http_control(
        "CVE_2025_1751",
        "8384aaf62cbaace1b9adde9b716279d9df95463edceecc3297c0d8ce36fe47a5",
        "70942204be3489004bcc054fab28d9a23d48050e118c5d0d561563ea2c304185",
        "ab58fceeaca55d1366d165a58516d57b7ba0180b50c8897d5f92a4688b15052e",
        ("consumeAppend", "otherPath", "boundaryDecision", "operationRefused",
         "queryIndependent"),
    ),
    "CVE-2025-34328": http_control(
        "CVE_2025_34328",
        "cf2188b8c2642d22bb41d9119b3b0dc21e0d5020d414d8b25643c6a0c9a17ae5",
        "2230de28a83cc938bdba387b944a75b5087943f9509a7aa3c2d0b7ba337e2c21",
        "f81176e6042f8df86e539501e33dad606ffe081dd79e26daf04d8858fa020bbb",
        ("consumeAppend", "otherPath", "boundaryDecision", "operationRefused",
         "queryIndependent"),
    ),
    "CVE-2025-34329": http_control(
        "CVE_2025_34329",
        "0d9755e72ae560afec1616d8efd99d5557a15a07d6c5443b28546d3022bdb752",
        "67312ad984356232697f69b9f1e8026a936cdce99e8959fecf0fca526f5da34b",
        "b4825276a155dfb0ae15f5834c1aea613c13efc048ddc1facfb0b5518edf61f7",
        ("consumeAppend", "otherPath", "boundaryDecision", "operationRefused",
         "queryIndependent"),
    ),
    "CVE-2025-40635": http_control(
        "CVE_2025_40635",
        "80364ee0ef1a3c34301805002934a3c16c76f92bb8134be9818eb04399517c92",
        "45b2e437e816f2fd246c4913e5d9f728a2518b91f64a8d1f179acad271934f8c",
        "c4dda8f027a7437503f58f632c4ece062fb7d32f5b57e1265947e45d28409d7c",
        ("consumeAppend", "otherPath", "boundaryDecision", "operationRefused",
         "queryIndependent"),
    ),
    "CVE-2025-6187": http_control(
        "CVE_2025_6187",
        "80dcbc16fd5c16248f58c9c1ec7f30ffaa514daa6db64f9e75ea69cb4b548186",
        "a27f98d0049346e7004cfd7abacda753c13bd289fbda7ee62b5c4a15aa83f96c",
        "1acbc46ff80af0445a375891888b78c25f2a6b6fbfc0274a3534dae2dd24ad7f",
        ("consumeAppend", "otherPath", "boundaryDecision", "operationRefused",
         "queryIndependent"),
    ),
    "CVE-2025-7401": http_control(
        "CVE_2025_7401",
        "b9b9e92ac969b6caebaf5fe24c7100c927ed3e53115010329afc89e9b8d13fac",
        "2664fd22407f8f238ae00ee8f2e32eae240c0686e24a0213621afe66736a4343",
        "4c0e23ff3af7817513d3541ff55a69c0cb891aa1db5bf318934a2ee3d5ba996d",
        ("consumeAppend", "otherPath", "boundaryDecision", "operationRefused",
         "queryIndependent"),
    ),
    "CVE-2025-7441": http_control(
        "CVE_2025_7441",
        "4f91f0f71ded7cd694bd07a45863655a17f2ad453b79fe3e0583fc79dbf3b157",
        "e7e9b8c3cb18218b7ca01b12ba2d4a6b9e390b9b35b3ca18999cb05e338bd357",
        "eaeb0ee67154dcafc2b82240abe615574d5b2afe670557921413ed82d9a1ad7f",
        ("consumeAppend", "otherPath", "boundaryDecision", "operationRefused",
         "queryIndependent"),
    ),
    "CVE-2026-103663": http_control(
        "CVE_2026_103663",
        "411838202e004280a1d921f0d9f01247bf31f909e311521d5eb0ba5147e6f249",
        "f5f0e577307bbf78629070958109ca77f7b5355ac6e67d7d12d5dd0a774432f5",
        "b1ce5854be30b46126dfccb519945fa9086b9372c322d263f23608ec21b426b3",
        ("consumeAppend", "selectedBoundary", "otherOperations", "requireRoot", "rootedDecision",
         "otherPath", "operationRefused"),
    ),
    "CVE-2026-10580": http_control(
        "CVE_2026_10580",
        "9c3d8c0247fb9a0558519d9a8f26becc0d35de018804f6f1329d2d616f368c0b",
        "33586237685ed154a6c953e3ce09f3aae3b7791afa360d780a1985d3707f0d61",
        "f5df107e75ee6a429d8667930e2ba7bd0b51994279a45877a066884e9624f9e1",
        ("consumeAppend", "otherPath", "boundaryDecision", "operationRefused",
         "queryIndependent", "descendants", "ordinarySibling"),
    ),
    "CVE-2026-109516": http_control(
        "CVE_2026_109516",
        "b2fe5529832773b2411b5637185884371e75e3d06558f3a33ba8f48a77a5c5d6",
        "8e0e9a050f31e5ddbecef1a480f1734bf64775cfa6495e60187832616a3e6af8",
        "d4ca602379b85fdaf2feb40ff128ba3dbb87bb8bb633509e7206ba08f508b969",
        ("consumeAppend", "otherPath", "boundaryDecision", "operationRefused",
         "queryIndependent"),
    ),
    "CVE-2026-110116": http_control(
        "CVE_2026_110116",
        "d03de581a83cf810fa4971560af2ef884609b068cc0ad79b2c8210821d055378",
        "16cdc72da250f8f032283142802e99d748d584dd15dafde6b1b2c7d81e642c5f",
        "2f23f068c988d3f2f9b949085f0d8aec3a8942fde5d7da44bc0cd1312e81bff8",
        ("consumeAppend", "selectedBoundary", "otherOperations", "requireRoot", "rootedDecision",
         "otherPath", "operationRefused"),
    ),
    "CVE-2026-114278": http_control(
        "CVE_2026_114278",
        "9dffe978d43d8351ee858388b253c15a708cd0d2775d46e7139821c00228089e",
        "45a0cbf53684404d8e30fbebfcfa0d0a2ed49be82b1bb5d5e7898bae5db4758d",
        "2ce7209670ca89ca28e255da3228963cb3f2de8f45eff704226285013fc2b19f",
        ("consumeAppend", "selectedBoundary", "otherPath", "firstSelected", "secondSelected",
         "operationRefused", "queryIndependent"),
    ),
    "CVE-2026-120447": http_control(
        "CVE_2026_120447",
        "2d96097620b11736dc843e72d6572308c5cecf569ebf7b1c332138a02c3f79f5",
        "9549460707869d5ed25354d4f66bbaf3b8a52dac689c1075da2c379439fa8da0",
        "4d2623b83188d4c6df8f52fb71c19cc520c633db5167097256541e6f0f9f03b6",
        ("consumeAppend", "selectedBoundary", "otherOperations", "requireRoot", "rootedDecision",
         "otherPath", "operationRefused", "secondRefused"),
    ),
    "CVE-2026-120753": http_control(
        "CVE_2026_120753",
        "90a069739464224f15913d016ea488d8edde501c23b16c37bd84a71e21d31c05",
        "105d5366560a466ab19930286ae1ed1c141a5228ecfd108332955c7423b27af4",
        "87d4e77541663d403f8a0b3c04e65720aba2a02d202ac65279d9ddd63a2384ff",
        ("consumeAppend", "pathOnly", "queryDecision", "otherQuery", "keyBoundary", "emptyQuery",
         "keySelected", "laterKey", "laterSelected"),
    ),
    "CVE-2026-126937": http_control(
        "CVE_2026_126937",
        "44bc20e9e787b342d78090e099bcedba524a800eb32df27503cd6794dd2a7bda",
        "792ad4573cda3a04d0a97dc0fcd6cd0eb75fc6b7bae4e80eac21592460be9df7",
        "1356e746f0e0c96ab77cef06c0dc720fa6a5ae3bbb54e61f45cde980e386f382",
        ("consumeAppend", "otherMethod", "otherPath", "boundaryDecision", "operationRefused",
         "queryIndependent"),
    ),
    "CVE-2026-130683": http_control(
        "CVE_2026_130683",
        "2a570733364ae47699dec7df9f53263ae8069aa328fb9cc51488b95ab899ae0d",
        "8d30e13ec6fb2a4e10f3946cd0cea3da38205af6d9af177daac9e2241d104f50",
        "7ca5efd9b0299571929d2911f341b1fc6897bb871a59c47ab4c1663d88645235",
        ("consumeAppend", "otherPath", "boundaryDecision", "operationRefused",
         "queryIndependent"),
    ),
    "CVE-2026-133941": http_control(
        "CVE_2026_133941",
        "f197c9c30d3ef65efc3f18ce73729053f0b16352cd7b1fb913d7e8e70521b139",
        "52b6f2046182b381f95e044ef6bd64a06421f37ddbc40e80e28e154fccbf934d",
        "2c2af86d59153d27ff3c38349abac5ddcd99902fada68d2bee8d461eeae4b56c",
        ("consumeAppend", "otherPath", "boundaryDecision", "operationRefused",
         "queryIndependent"),
    ),
    "CVE-2026-136522": http_control(
        "CVE_2026_136522",
        "667fc1718102c909eba70aaf6d76469072be40f5386192583142c489fe6992d5",
        "efbf6917ecef90d97f84d357345ff32cd393025cfc9b547e421c49ae5a774e4f",
        "22f355cdf37fa88b77cd0d5b991d3da1bac2f3a72eff43d2be41f1130e5bc3bf",
        ("consumeAppend", "otherPath", "boundaryDecision", "operationRefused",
         "queryIndependent"),
    ),
    "CVE-2026-138046": http_control(
        "CVE_2026_138046",
        "05d30f097c69a99f644e2acc7d260959fc3816a04258d47d6fbaf32bdf59b84b",
        "47eceeb0ebe64798576b0a2a6ddbbd54345f05a338ea5bd6c360338eca8f3b82",
        "264cb3f4407d9e951367a68b9a6a463e2e384902839c575c59086528f20bdc8a",
        ("otherMethod", "selectedReadiness", "selectedMethod", "nextByte", "queryIndependent",
         "endDecision", "emptyPath", "nonDirectory"),
    ),
    "CVE-2026-140385": http_control(
        "CVE_2026_140385",
        "c45d878a64ac668ecbfd037153c02861df48e11f283be8a22bb725721d5a4ae7",
        "0fa31e159124c32f8df87bf819d7faac382deb184869e256beb7a207ead8611b",
        "ee9334430263fb9bf008454b61dc1fe4de99949f59a55a939610bb7b93ad12c7",
        ("consumeAppend", "otherPath", "boundaryDecision", "operationRefused",
         "queryIndependent"),
    ),
    "CVE-2026-14281": http_control(
        "CVE_2026_14281",
        "3d2861499dae9988c4699922bee8d209d61ae5e96873c8d9131d5ab23a71625b",
        "be7cbb9885acd71edccf3c6f9920f6d6c07a68a7ecf576831d5f976419aada27",
        "e780378ad7cfb9d6822e1f114e494127b579accbe2a7aa15ccbf8f4ceea18deb",
        ("consumeAppend", "otherMethod", "selectedReadiness", "otherPath", "componentDecision",
         "nonemptyRequired", "ordinaryByte", "wholeComponent", "componentQuery"),
    ),
    "CVE-2026-147652": http_control(
        "CVE_2026_147652",
        "9bb686e9cf2a162051facec997782ed2d9cda0e18b00636b52329461c2190b4e",
        "70abdef3c3bbdc2eed49eab49623612a44c03240773d1b3295b106a9e5e7075f",
        "45ee0abb4c2ececb5dbf7cb401536270526feb9bf64b87d191e2066b67d1f9d4",
        ("consumeAppend", "otherPath", "boundaryDecision", "operationRefused",
         "queryIndependent"),
    ),
    "CVE-2026-147724": http_control(
        "CVE_2026_147724",
        "b9d763b333ec902842055b665fd9429333690a31981831ef987068a2c9dfc786",
        "c2e4759c2e195b10ed2bd651a56c661a8baeccb7160d80670ac9154bf9ec8b70",
        "6dadfd2603eb12e350dab25ed97649e2215891eac66478e77b88e842d353ef7a",
        ("consumeAppend", "otherPath", "boundaryDecision", "operationRefused",
         "queryIndependent"),
    ),
    "CVE-2026-149408": http_control(
        "CVE_2026_149408",
        "47a639c871e52878959028086832d5786e26f9015ffa6a0c9ea2172bd9574749",
        "e4fcea09a171d63b149e1a4795a58e7d188a551a48fae756cc8c5947a3ab81fe",
        "f6c1d379ba6de5562b4b1575358cb31d5d1b0a99a14f4e61a7181c875ad8c498",
        ("consumeAppend", "otherMethod", "selectedReadiness", "otherPath", "boundaryDecision",
         "operationRefused", "queryIndependent"),
    ),
    "CVE-2026-155594": http_control(
        "CVE_2026_155594",
        "27847dbb1dd20bb1fb4a544a8db575de6e7d95c972be9951038c769877e2a6a9",
        "8a99beae66f22c5196ca33e9f54ec1cb6a5233366a00f88dceac4f9d9ece6326",
        "0cebbedf9ec3d58951e7b35cf76475f82cfd2f5c3d30030c29e95fbd00adce73",
        ("consumeAppend", "otherMethod", "selectedReadiness", "otherPath", "boundaryDecision",
         "operationRefused", "queryIndependent"),
    ),
    "CVE-2026-15704": http_control(
        "CVE_2026_15704",
        "9f46aeaf576bd3dc569d9384ff812f0b87ad300e4ced624a44002cc8071771b0",
        "c0258cd59c003b6604577f0d40fa7e4a2cb2a02532b998b581c39df7a093a0f4",
        "665304ce19e4ccc443e634b69f0d9f2bc1bede4fee0b6b037eb5fed4b13f3e5d",
        ("consumeAppend", "otherMethod", "selectedReadiness", "otherPath", "boundaryDecision",
         "operationRefused", "queryIndependent", "alternateSelected"),
    ),
    "CVE-2026-23693": http_control(
        "CVE_2026_23693",
        "fdca559779662a262904611aa7864c95a6b769c460d1d38e937285bb84e4bb64",
        "6d5fa8ec1c2eacf6bc712edc0a614309a69eaabc91cd621ea82e59dd3b33603f",
        "87dad4b1e47c0d84499a15ee672f4e0a769ec9f7b8be5d76c077cd1e5c12ef6c",
        ("consumeAppend", "otherPath", "boundaryDecision", "operationRefused",
         "queryIndependent"),
    ),
    "CVE-2026-2550": http_control(
        "CVE_2026_2550",
        "a2b211ec3ea904b9cb5b0f9dee4389a2a43a2a5581bea3dea1500ccb72b3fd6f",
        "5ba82be057be529556c25bbb19cf9bdffd8f4845eeb66c8ebf6243df155eb3ed",
        "a6fb7608ac033b03aea1d3df8913135a203dbd1d3dec65196c406092e33d6708",
        ("consumeAppend", "otherPath", "boundaryDecision", "operationRefused",
         "queryIndependent"),
    ),
    "CVE-2026-3141": http_control(
        "CVE_2026_3141",
        "12da8321392c2db1b26e01f2525b90301858add259185dacc56303d53733c4d0",
        "81cac665209a682587ece70f98b20e703ffb854b6895697f2a5ec61bdf7a39c3",
        "4daf699bb37d69321350f1fad6a80271c6bc72f2ea8b4b85f22c5bf870febead",
        ("consumeAppend", "otherPath", "boundaryDecision", "operationRefused",
         "queryIndependent"),
    ),
    "CVE-2026-3325": http_control(
        "CVE_2026_3325",
        "887e86ec218d3268a1a824a7cbbfdf5e37cca30a36a7bdbf63a85261eed46c80",
        "c9df6c1bdd84d069d6450c761790b6c048ffa6c3ba24f0e1ad2edfc952317edb",
        "501023128aeabf9afac0a26053cb180751e123eb06f9f605c66abf109b7cee23",
        ("consumeAppend", "otherMethod", "selectedReadiness", "otherPath", "boundaryDecision",
         "operationRefused", "queryIndependent"),
    ),
    "CVE-2026-41460": http_control(
        "CVE_2026_41460",
        "87754db2555c39dc383685ca5259ffed956b4e22b1297fe310a049ed97747d5e",
        "57cd84e666b339807c19602edbb8d228c1e9e2b04b3a7282e6f381ca5a19d134",
        "24f4a0b894ac9010dbc778553107df3a24d7a34fd7e11a2c6c14e24feec66387",
        ("consumeAppend", "otherPath", "boundaryDecision", "operationRefused",
         "queryIndependent"),
    ),
    "CVE-2026-4290": http_control(
        "CVE_2026_4290",
        "c3acb1fb1bf3f664df496fd0ae771729bfa13c732a8261709f8950f3d6a827bf",
        "e12edf0f5bc71c7d5e42476c0c4a2d2796a20eb79bd2ed8140ae303d97c9c846",
        "b2c0fe9afd90d367ef5665f0d27bbb1772674c88b1c30941add664181e4ae01c",
        ("consumeAppend", "otherPath", "componentDecision", "nonemptyRequired", "ordinaryByte",
         "wholeComponent", "componentQuery"),
    ),
    "CVE-2026-5779": http_control(
        "CVE_2026_5779",
        "9685a94f311870cef6b8ad12ceb7fa6696efe9df43bca99ac17e2b5e508d37cf",
        "fb86d2a2c2d644aac71b87b42be458d8737eb13626d31ab6189bc00c36e1defd",
        "056bcceca5c79d50a62dfff13e1a797d506f0fad892f5f2e14fca0183554cc9b",
        ("consumeAppend", "otherPath", "boundaryDecision", "operationRefused",
         "queryIndependent"),
    ),
    "CVE-2026-61451": http_control(
        "CVE_2026_61451",
        "7782e8f7c3b2eb613fd0ec1379565292bb978b2b6ea6cb72f933591b72e77894",
        "06c6a6313edd346ae1e645aa0b7b655d3e01abeffb382d6ed5c7fbd7ec200826",
        "dc89ffd95d149dc09a9c3051a4c8097cb803c27878488c41696bc7b8df7b1017",
        ("consumeAppend", "selectedBoundary", "otherOperations", "requireRoot", "otherMethod",
         "otherPath", "operationRefused"),
    ),
    "CVE-2026-64618": http_control(
        "CVE_2026_64618",
        "08d2ce4576f2248110619f56951bfdf4529cbf0174e83f0203eb5477b763e74b",
        "5872c0fd10ba6b9b3914d73a4fb409e13f3ff9615388b8a6c82746a616f10320",
        "13c3024c3a335719e7cf37e88686ecd17f7a4e29c5c1b0d5cb11cfb26ea79578",
        ("consumeAppend", "otherPath", "boundaryDecision", "operationRefused",
         "queryIndependent"),
    ),
    "CVE-2026-72589": http_control(
        "CVE_2026_72589",
        "45976914ec5f81b052cccc5d4480b44c3ba31a8140eb128cb839ec76ad721892",
        "a0eeef5ea01825ef044875bdb15a93111362c2d983a9c2df1b69a1a4f4a6b53b",
        "cde86d8f65a044a47afd243db1342a4f2b28867541e015adc3bf9dd8e0ec4e7e",
        ("consumeAppend", "otherMethod", "otherPath", "boundaryDecision", "operationRefused",
         "queryIndependent"),
    ),
    "CVE-2026-72590": http_control(
        "CVE_2026_72590",
        "4c8fad2d77607940a2a7af6b39e507918baa70094ed849596a875de2b75fe5bb",
        "840d9572c5491a0a58d27d559b7f7aa0ed1d6892528a860ea41a73fba741aaf9",
        "493d58076d54028a28cea01662577e55570a290edb321e85696e4453420b4d4d",
        ("consumeAppend", "otherMethod", "otherPath", "boundaryDecision", "operationRefused",
         "headSelected", "queryIndependent"),
    ),
    "CVE-2026-76178": http_control(
        "CVE_2026_76178",
        "2594880987f550b4d04e42ec23b893af1f36fac8e0c45b12496d8f8450d74081",
        "d0c8afa93b420e4715181d6f5050261801f0b61243b9fea5ae835c4b035c6e41",
        "7bf900a11074269449306674676b69dbcebacb7646eb7997073ffa6c12072c24",
        ("consumeAppend", "otherPath", "boundaryDecision", "queryDecision", "otherQuery",
         "emptyQuery", "fieldBoundary", "laterFields", "operationRefused", "laterSelected",
         "distinctSlash"),
    ),
    "CVE-2026-7834": http_control(
        "CVE_2026_7834",
        "8b7d32fd4c218dadf55ff661cf378688ecaf92daa0440c00b5052e9539efedd8",
        "aef85c3ae2c7e7a2d1ad254d683996baf7b102068031f5337c5d9e8cbbd34cf8",
        "9c75ec0eb82ad1bb6ffa87ad8b800c965070ffa9634ded1df7c9adfa76a6f1eb",
        ("consumeAppend", "otherPath", "boundaryDecision", "operationRefused",
         "queryIndependent"),
    ),
    "CVE-2026-78370": http_control(
        "CVE_2026_78370",
        "02db773c654127de0defd43f00384efd2907bd2663afa209c29c41090caed813",
        "116843c472f6ae1bb0a1eaf5ab0dde25410eb2622854a339a354f8f4408b9931",
        "81f95d85c18a9fb0b56772111ce873fa93f02d3492359ac887f08e0a944f4f7c",
        ("consumeAppend", "otherPath", "componentDecision", "nonemptyRequired", "ordinaryByte",
         "wholeComponent", "componentQuery"),
    ),
    "CVE-2026-78372": http_control(
        "CVE_2026_78372",
        "47563ce74598bbfc68fe3ac9f34f6ed7cafa91f96e0a98b83f1306c3f272694c",
        "4fd396fb19033069971c8ad368485dc5a66be1d672aedf8228546f643800ed87",
        "85fda39e969c6c2e33a4f88b24752ad8ff6c7baa1a0ded56524c7fb98f0ea877",
        ("consumeAppend", "otherPath", "boundaryDecision", "operationRefused",
         "queryIndependent"),
    ),
    "CVE-2026-78387": http_control(
        "CVE_2026_78387",
        "f23cd7ac0198150388216e0c98fde3eb095f6a77ab1d8a8fa36d77223ae3079b",
        "c54019d6b0356cb40543b392438e3744bd8e347d3c002d67ec43a7f45c6bb92f",
        "52d1bb2e092985505102d3fc878832560f32aeb038f0fe6692501626cd754f75",
        ("consumeAppend", "otherPath", "boundaryDecision", "operationRefused",
         "queryIndependent"),
    ),
    "CVE-2026-85614": http_control(
        "CVE_2026_85614",
        "1bea4bf00e15bcc9a4c914c53dce3377bf10aa5b993cfc02821d738d4e0cc636",
        "9aa43a739d14f883392e0da54f9f6caff48f507060c00760f79e350289bc945c",
        "703725b6fa50c984dabc239cba0c9b444e3fd46aa1a8a7c2837197235650c496",
        ("consumeAppend", "otherMethod", "otherPath", "boundaryDecision", "operationRefused",
         "headSelected", "queryIndependent"),
    ),
    "CVE-2026-97637": http_control(
        "CVE_2026_97637",
        "f1594a9c441dad5e0a19d2af468f106e86fe618dae0147ee4523b3a3337e4cb0",
        "f500fc8ca048563e5630d7599685121b237a61f6c825484ca6c2a6f9835c6fa7",
        "93a3bd8ef5ed3699999a7efd7ada4b11c841a6f550b202b36caa547d9e2d87d4",
        ("consumeAppend", "otherPath", "boundaryDecision", "operationRefused",
         "queryIndependent"),
    ),
    "CVE-2025-12999": http_control(
        "CVE_2025_12999",
        "557e0bbf6eecb218c7deed12bdea1e6626bbd5e818cf5d5155176e51a8330976",
        "1b63db44290cdd913b1dd922e94a62ba6df5b4f2007a0577c09c1f1b3140e168",
        "0a430a6dc958ef1481a62db2bb2cba9463852755ed1b0140c51573dbcb04ad76",
        ("emptyHeaders", "selectedHeader", "otherHeader", "skipClear", "allClear",
         "laterSelected", "sourceNames"),
    ),
    "CVE-2026-135150": http_control(
        "CVE_2026_135150",
        "c309b253d8dd4086bcdf8f34a203691257d7004d09a47f1e4de8f4f484324872",
        "2dc7b21445869a0f66ce04f9066931a4596741735929602637168946ee894d9c",
        "bcf695ab76c58a565b43c4e7eae092a4d3c4dc50e1e64235b0615c54be92e888",
        ("emptyHeaders", "selectedHeader", "otherHeader", "skipClear", "allClear",
         "laterSelected", "sourceNames"),
    ),
    "CVE-2026-150549": http_control(
        "CVE_2026_150549",
        "e9ff50dd258c270a60222d3be4237291db60d4ffde4b4a303bf72c28bd44be34",
        "41573627fcae57cb7f03fb48062c1aa96e6fce14e63e319033b6c7b1d594f0a3",
        "e5aa2653e88509f34c38b66452ea75ca6048686dac512488deaaac70b65f0524",
        ("emptyHeaders", "selectedHeader", "otherHeader", "skipClear", "allClear",
         "laterSelected", "sourceNames"),
    ),
    "CVE-2026-20896": http_control(
        "CVE_2026_20896",
        "ac29846702b497afd9bb39bb1d946078647abc30d069b6e9e3e49a786ef60545",
        "66a5527cd89fadc465515b56e0b603ea4cb5a3d6352fb74b7c19a5811360d15a",
        "17468b3ed104c83067fe578c28ad02b9c390312542547cdfe6b6674e6066cd91",
        ("emptyHeaders", "selectedHeader", "otherHeader", "skipClear", "allClear",
         "laterSelected", "sourceNames"),
    ),
    "CVE-2026-77806": http_control(
        "CVE_2026_77806",
        "e199590426e5735cddf6b81fd76ccaa194cf0d48056adf7e4b3bf5ade905826f",
        "d8398a5c7a8fecd18dddbea4f1506e4b29d1709c6d767c747b28b3de00bab5f3",
        "633a8b9ff11eb25cb798d4e98783e2c94879dcac521c24fe9bb0a2c48a7dae0a",
        ("emptyHeaders", "selectedHeader", "otherHeader", "skipClear", "allClear",
         "laterSelected", "sourceNames"),
    ),
    "CVE-2026-93483": http_control(
        "CVE_2026_93483",
        "90509dfbc95e40d54c042f267fa0008c10174be55eb3727b0b9fff80e400a198",
        "77f301c8949358b077c63f0e4e2449cea7d0c3ea42b810502ee79e426e266915",
        "a7e0eb1764cc290fd0fedd3c217f95fc03a0e95682355d5bd918991d72b1d67b",
        ("emptyHeaders", "selectedHeader", "otherHeader", "skipClear", "allClear",
         "laterSelected", "sourceNames"),
    ),
    "CVE-2026-97404": http_control(
        "CVE_2026_97404",
        "f1d533f0af55734f56a81925ea0102d395881b1bf72216492712fd5b3f52a453",
        "f5e37dd54bcc572b5296112c9f9696e790a4262becda5fc55c985fee50039dc3",
        "df41b009bbf8bdcdce1827907561d9d13274318159c3b6216e43165b137a565d",
        ("emptyHeaders", "selectedHeader", "otherHeader", "skipClear", "allClear",
         "laterSelected", "sourceNames"),
    ),
    "CVE-2023-1464": http_control(
        "CVE_2023_1464",
        "635cbf5549df9f51ac02738bbbddedba0bc528241321fdcf03e6eeaf38bd5601",
        "cb87dab7d31e9a8e7b0d19cc215b240b2fb7cc3cf3a7aa87878b88980ee971bc",
        "faa2b723c753d172a4bca2451a5c963ec66c3d94e4d31f9fe18ddda91c18db12",
        ("consumeAppend", "otherPath", "boundaryDecision", "queryDecision", "otherQuery",
         "emptyQuery", "fieldBoundary", "laterFields", "operationRefused", "laterSelected",
         "slashQuery"),
    ),
    "CVE-2023-1734": http_control(
        "CVE_2023_1734",
        "58c579348183192fccf5f58b0d2518b77a787d07171392846cb9651cef98aa5f",
        "b21a7e2d1cf3ad03c5a37a5cb4107a901e303a9c15e98c106dc21f904f2fee2a",
        "7e92ad47d7758e15c5ad0c60dcf4eeff1c84c9207bd5f46ea65e2b056f906e6f",
        ("consumeAppend", "otherPath", "boundaryDecision", "queryDecision", "otherQuery",
         "emptyQuery", "fieldBoundary", "laterFields", "operationRefused", "laterSelected",
         "slashQuery"),
    ),
    "CVE-2023-2094": http_control(
        "CVE_2023_2094",
        "f3c164ca17239b59d29fabb447f6db8531dc76621c4a85ea144618641839c838",
        "4d39651cb1d388a90bced473fa1572735c36e6f56ba9808383a533536eed4b20",
        "f00f5b2e4d3a790e9e268127b94b4c16f028fb430ea5de69ae5e7a2e677b6a6b",
        ("consumeAppend", "otherPath", "boundaryDecision", "operationRefused",
         "queryIndependent"),
    ),
    "CVE-2023-2523": http_control(
        "CVE_2023_2523",
        "f5a59a2cc1437b439da022eb4b121825b344e23317cb63d15816914400b858ae",
        "c65c9e242de98c4f7fcc0fc5d5e10ebd9e235c7597f6d4f25387fd4063d0d78e",
        "06fd4022b74dc8bdb62637d3d786eec5589ce49c48e7dfb17853be22cf332e45",
        ("consumeAppend", "otherPath", "boundaryDecision", "queryDecision", "otherQuery",
         "emptyQuery", "fieldBoundary", "laterFields", "operationRefused", "laterSelected",
         "distinctSlash"),
    ),
    "CVE-2023-2660": http_control(
        "CVE_2023_2660",
        "7a777be945fbfba281124266b52f10c9bcd3abbde7f64291b484165df0443e15",
        "ee0d0c91a02b965e5078fb2fd8cbb368d01dec043a5ea6a1b922e5676cfd1a7e",
        "ab597c18ecb76c61a7fbe352fec574579bb59af704b9fbc70f2fd02c267f96df",
        ("consumeAppend", "otherPath", "boundaryDecision", "operationRefused",
         "queryIndependent"),
    ),
    "CVE-2023-3767": http_control(
        "CVE_2023_3767",
        "7569d6ac3d3686ed913b99e0878212d77d91c39087d370d3e8e2c1adc2c803bb",
        "c8ea1eb45e0083fb04db871829221f43ffa1ca8370a10fc85cad6d24e6683176",
        "2895c4ae6b5953a2475122c2eea976d8cd73fd4abc6f1ff84b05882175608d1b",
        ("consumeAppend", "otherPath", "boundaryDecision", "queryDecision", "otherQuery",
         "emptyQuery", "fieldBoundary", "laterFields", "operationRefused", "laterSelected",
         "slashQuery"),
    ),
    "CVE-2023-3991": http_control(
        "CVE_2023_3991",
        "8ca1484850e1014b5f00c64b29c09623697b7fe3f30b8714d9385917a937fb78",
        "34efefe846da00600f8597a59e156f52b5d329431eac302e97387bb5544d16d7",
        "4c112736c251d1c56a43a1087caabc1701abbd4029b1b5a9c22322d565e5f204",
        ("consumeAppend", "otherPath", "boundaryDecision", "operationRefused",
         "queryIndependent"),
    ),
    "CVE-2023-4180": http_control(
        "CVE_2023_4180",
        "5ceb6f197add2febdb54b1665121bb519bcdb647410fd59ab12c6ef71419900c",
        "5838055cb8553eaddcc4766aeda28b8654ae51d7107b1b925f9da87185b7f16e",
        "c2c052eb0cd25b65cd7fbd46030e14b3fdfc9b9134bcabf3e285aaa4447cd39f",
        ("consumeAppend", "otherPath", "boundaryDecision", "operationRefused",
         "queryIndependent"),
    ),
    "CVE-2023-43014": http_control(
        "CVE_2023_43014",
        "75dbfb90dacb9fd8ec92193d092b9270029b7fd9ed6a8b0a0dae2313dab7b7f7",
        "d0734747fc3c9068b5638c47983023187c7698bd0c76a7b1ff9964c406d9d4cc",
        "35e9bea33616ba1a12023648ee3cae7f179ac3822ed76c1f664b053c250e51a0",
        ("consumeAppend", "otherPath", "boundaryDecision", "operationRefused",
         "queryIndependent"),
    ),
    "CVE-2023-43739": http_control(
        "CVE_2023_43739",
        "7bc777a3960420e82929948a41d1e45a760a56ad6cff096ca6e047a2d38fd7ba",
        "c5e9a5ec935cbf5683c2f26528e8ec89fd5dbf180cdb20484434532f9082ad82",
        "058963f9dedbef207bb2b61abd5c3a74a95336aad66d55385f6c34476e14d171",
        ("consumeAppend", "otherPath", "boundaryDecision", "operationRefused",
         "queryIndependent"),
    ),
    "CVE-2023-44163": http_control(
        "CVE_2023_44163",
        "f2a10bc4e81b807d0f6ce893ad1bec925eb0cd00b58f31f67c26f8d2233937c4",
        "4a1c64f6cdbf1b4fdc0edf8e2dfc02cbd4eca2f090b305035f75d79390808915",
        "d7283c79048c154622db13ff807c99c71eaa52b404ec17740a7d18b09a692078",
        ("consumeAppend", "otherPath", "boundaryDecision", "operationRefused",
         "queryIndependent"),
    ),
    "CVE-2023-44480": http_control(
        "CVE_2023_44480",
        "9b4fe6d3885de1b0f79918cdc05ef9c59cefc34074399f3f5a4b20427004774f",
        "9fc1a57bb41c79f4ec02c08b6db21b73ef7559c490d411e22b994f8097509dc2",
        "792bb199f9aba40de6422cb373ccbb89aa66268388b511f72a5e7f23434627a8",
        ("consumeAppend", "otherPath", "boundaryDecision", "operationRefused",
         "queryIndependent"),
    ),
    "CVE-2023-45015": http_control(
        "CVE_2023_45015",
        "988f33cff9b4089790c469cab935aedf67f58031986a9a503d08b8a15f2ea4ef",
        "f3fb79263c3016ce41dd291d6a571b8a3b730f9255088e25593bfd5c74924548",
        "5dd0378d7eef92f0ed1dc8e4db0423c5e9a4907bcc2861f913e8dc73576c66bc",
        ("consumeAppend", "otherPath", "boundaryDecision", "operationRefused",
         "queryIndependent"),
    ),
    "CVE-2023-45115": http_control(
        "CVE_2023_45115",
        "b3312a7cc0105882e26c42e9e05001e96124a7df4ef46236f96daadcedf15fd5",
        "4755b3e3b0cdbd245fb2675080e46db286b40124dd87098cf1cb14da5af24b88",
        "16d4423c9efd9fab0abb6d8f0cee5a007017984621c8031f5f9136431e192746",
        ("consumeAppend", "otherPath", "boundaryDecision", "queryDecision", "otherQuery",
         "emptyQuery", "fieldBoundary", "laterFields", "operationRefused", "laterSelected",
         "distinctSlash"),
    ),
    "CVE-2023-45117": http_control(
        "CVE_2023_45117",
        "13a9c1a9ba4d92feb499646fa91f76cb09f0e6a38cc61fca71987832e150d6e0",
        "e098dee1621f5c806779c97445d3d8e1560cb6dd915a0a1aeac56310b90464b2",
        "c4c9dd2cc61f83cbf7af9778316f904f9f7c2b7f0df37003070e89b2da3ffcfa",
        ("consumeAppend", "otherPath", "boundaryDecision", "queryDecision", "otherQuery",
         "emptyQuery", "fieldBoundary", "laterFields", "operationRefused", "laterSelected",
         "distinctSlash"),
    ),
    "CVE-2023-45120": http_control(
        "CVE_2023_45120",
        "9a8cd3977c02193c52c250c77e79906d3bc259b2ea115868099292ddac71c9d9",
        "87e81d736415941cfa5fb57c7f1235c2e893fe038ca881bd847475b57540b8eb",
        "d811605a1a092b02abb8de2e031bb71b1ba9f1c34cb51cbcec0dd37da455d21b",
        ("consumeAppend", "otherPath", "boundaryDecision", "queryDecision", "otherQuery",
         "emptyQuery", "fieldBoundary", "laterFields", "operationRefused", "laterSelected",
         "distinctSlash"),
    ),
    "CVE-2023-45121": http_control(
        "CVE_2023_45121",
        "8c91d968f31cba9258ce036b5d94eaf6a7f97f8b196a3377d249de28b9422a3c",
        "31e27a72f21363de24b0f93aaa77799b76e53496e0a1009a07f8d7bf7244f8cc",
        "01af7affdf2c6b5433b8834c19ed4620740c356a65e473ac95f2bf75526ab880",
        ("consumeAppend", "otherPath", "boundaryDecision", "queryDecision", "otherQuery",
         "emptyQuery", "fieldBoundary", "laterFields", "operationRefused", "laterSelected",
         "distinctSlash"),
    ),
    "CVE-2023-45323": http_control(
        "CVE_2023_45323",
        "e00eeccfe8dc1bb5a392f9677140120c0789e7876e8227e608fe0ccabedf856b",
        "9c927da5511efdef9e6d96c7c71c3d23a30d593260937a721512085ce3a67907",
        "67515e042f6fcc102e89701cb171c6bd92a7cf363dba41288a1812bc92e2c2df",
        ("consumeAppend", "otherPath", "boundaryDecision", "operationRefused",
         "queryIndependent"),
    ),
    "CVE-2023-45325": http_control(
        "CVE_2023_45325",
        "159a7afca816aac7744cccbfc7c509b8b017d02494c27b8268c6ecdfc0796e6e",
        "daa655851be29710b4a1fa723528148cd34ba6aa5a47fb374fc628225432f197",
        "6bf299a663cea02fc77ca29639a91156e9948b046cc43954bab9abed5f600012",
        ("consumeAppend", "otherPath", "boundaryDecision", "operationRefused",
         "queryIndependent"),
    ),
    "CVE-2023-45334": http_control(
        "CVE_2023_45334",
        "55e7494f1d1b5b456a629a65b411f8326ca497bcb2c557d03a2cc87a8e61b2df",
        "6a283a759e6d983007b9463622745f578f8a402f49e294dcbeb06556bd49ef6b",
        "8e690b15c7eed975ff7b699bfa0122a9df90822a9f555e484ee738b1a7188225",
        ("consumeAppend", "otherPath", "boundaryDecision", "operationRefused",
         "queryIndependent"),
    ),
    "CVE-2023-45338": http_control(
        "CVE_2023_45338",
        "4246d71ab20fc7cdb023d980613a44cbc1e508b7c7cad5ced10f476daaa7489d",
        "e5b6f8757449c211974cf6ac74ac10d225040393fa32004c092c8e65803442ef",
        "7d87b0dbe63147f78be96a03b2a2de52901b6b1073ed95b79d775c0ff768ba26",
        ("consumeAppend", "otherPath", "boundaryDecision", "operationRefused",
         "queryIndependent"),
    ),
    "CVE-2023-45340": http_control(
        "CVE_2023_45340",
        "d9d40c2bc18d80b7aece00614d70f4a0c528a01aef4199fe578159bb5d0968fd",
        "55614a143bb9d2e64e90b0a992d105bc242f5f50f6af7981ec77f5a9c3704b7d",
        "067c7bed7d4676e04cdfb4273cd4fd98fe08dc6200f5a3fe13b6a0330a250c5f",
        ("consumeAppend", "otherPath", "boundaryDecision", "operationRefused",
         "queryIndependent"),
    ),
    "CVE-2023-45341": http_control(
        "CVE_2023_45341",
        "cf51f8a18fa34699c75521641ad49c8edffe8c3d4409141f5142cab72280d9a0",
        "fb06f81c0a2c387c61918936511b9ab5605dac7f39338142656504fd9414554a",
        "85b5787b164becf1b4259ff6f5abcda2174dd3bbef8569c726d44b76c85f49bd",
        ("consumeAppend", "otherPath", "boundaryDecision", "operationRefused",
         "queryIndependent"),
    ),
    "CVE-2023-45342": http_control(
        "CVE_2023_45342",
        "a54e93f32bb417b471cfc5348daa1987f96ce836867d9ef2ed73b819c5428ac7",
        "255862d6d46d703af3631eb57fe145eea52f0f906df6a82a56abea2bae98a22b",
        "0824044aea32855751c56c8da226ede0660e3570304764bf52b03d7e4dc7491e",
        ("consumeAppend", "otherPath", "boundaryDecision", "operationRefused",
         "queryIndependent"),
    ),
    "CVE-2023-45343": http_control(
        "CVE_2023_45343",
        "5ae37f169ad5e602b6429ba15efa8d44729768d32384620254107a0a6a2954ae",
        "67ffa349c753d18f6434320f5f86b156c98c78c1e59f22518a8460c9c63cd210",
        "32178aab912e8815f5f61cf933466e137bbffa6b3f135eaadf776f15f45fd0b7",
        ("consumeAppend", "otherPath", "boundaryDecision", "operationRefused",
         "queryIndependent"),
    ),
    "CVE-2023-45347": http_control(
        "CVE_2023_45347",
        "344888d462c9a3b352e1aeec331af0434918d172b4e60d3b9bf9d4cae7c8026b",
        "9c840783f9bedaa17e8bf4d1ff395251c36156f31b5472a19a738c551fcbac70",
        "67c0e56c75f198e79c293352a4adc3011e4ca64ffe1529149cd38573660325f1",
        ("consumeAppend", "otherPath", "boundaryDecision", "operationRefused",
         "queryIndependent"),
    ),
    "CVE-2023-46677": http_control(
        "CVE_2023_46677",
        "69c2f65219bd2642212b590b570309dcb1dc857495a5547377ea2f93756c2cf0",
        "73a6dfcba6ce5d952fafab3bfb59b5af5754898ecb62355f6dd967381301dda4",
        "8fec7bc6f403ee51cc43f9c5d5f29efcf373544e6d64673a1e7ebf166d875528",
        ("consumeAppend", "otherPath", "boundaryDecision", "operationRefused",
         "queryIndependent"),
    ),
    "CVE-2023-46785": http_control(
        "CVE_2023_46785",
        "3e6234ce60744d89a305e28758fe5d8d1b522ad1c6773c4e0b9158641b556b35",
        "5b12749dd26166bf26522ef6a6ee357f6fd02ab000fdccab9a5c4efab23b95b1",
        "fd53c4ba0f29d3b53833bd1dbba2c04e1fcc2e836f1e9b8962d6a50913b3dd4c",
        ("consumeAppend", "otherPath", "boundaryDecision", "operationRefused",
         "queryIndependent"),
    ),
    "CVE-2023-46787": http_control(
        "CVE_2023_46787",
        "9a0e9c105f33dd9d8157b04a8f4239725dba370b023b8a4caf4386b4464a60d9",
        "61be17f0bb80f191658e31bff370ff63602499d42ce226ee96c80d5b1f5d2ba0",
        "5f47c7526a2942d0ab6837326e1eb1c240482109689ae9658b61821bfa780345",
        ("consumeAppend", "otherPath", "boundaryDecision", "operationRefused",
         "queryIndependent"),
    ),
    "CVE-2023-5185": http_control(
        "CVE_2023_5185",
        "342a1622867ebd4042b6f6a0584028722b80574a47db5fd1fac57474ae5ec07b",
        "6365cf9bdc652202a060c3385b12211cf8368cb55856f0ca6fd2857152b8e6ba",
        "ce82d46feb88fd85d2b8227b3f9990963851193fc6c2cbdbb400350ca2493d2b",
        ("consumeAppend", "otherPath", "boundaryDecision", "operationRefused",
         "queryIndependent"),
    ),
    "CVE-2023-5780": http_control(
        "CVE_2023_5780",
        "38acd426eac6cd608c92bfda672db56e249778014007d3d7cd7946efe4219db9",
        "4ee9dae58ccd28271602d4da5d6a2e2f5be05e18b611d8b5602ecab0b46f0280",
        "6eded77371d0b5344e4e90f349106dc5395db245d9dcd10ec723c7ad5867da4b",
        ("consumeAppend", "otherPath", "boundaryDecision", "operationRefused",
         "queryIndependent"),
    ),
    "CVE-2023-5804": http_control(
        "CVE_2023_5804",
        "5b355b5bebfd4ae44a7f05964004ffdcee9bb5cb593724a98ad41ae9ff6057e4",
        "42955bc11b1a9a1bfce13b1b195b44c40c715709a1aaf0b84f99aab2270b73be",
        "56e31ef7a4d58a751ffeba6ad65cc9a9e86e4c30bf7e5e7c0dd7f871717fd19d",
        ("consumeAppend", "otherPath", "boundaryDecision", "operationRefused",
         "queryIndependent"),
    ),
    "CVE-2023-6412": http_control(
        "CVE_2023_6412",
        "6319fb457b6b87761bcd41a381f3b9f9287c9ccdd058b4d32908f5290c44d407",
        "de700553fabf10a4c801284ea551f9c2c2bf17e57e71bc22807867bd773caaee",
        "90d5996f14eb2336eec2610855293eef287a93056145ffa84bb2f7b949a8de03",
        ("consumeAppend", "otherPath", "boundaryDecision", "operationRefused",
         "queryIndependent"),
    ),
    "CVE-2023-6413": http_control(
        "CVE_2023_6413",
        "4200d0027e57ab00d6873b0ea1b58b075db200ece4f0b0ffdbfa0e8fbb89e691",
        "4541cf6407d962e0717a88b3f5f643e4a680be5ff068b207daf94f51a6898ff2",
        "fb756ba629fdd87167de12e9eef4818f126813b13a186d6b05330b6470a51f76",
        ("consumeAppend", "otherPath", "boundaryDecision", "operationRefused",
         "queryIndependent"),
    ),
    "CVE-2023-6414": http_control(
        "CVE_2023_6414",
        "685db1d7bff978d03b27c6941cf3c4930eb48d39832b708692ed6954f50a959f",
        "8da401c7c851e3ee370b703be0a38ac3ab6a1ee822ff30d6102c9d0a4ad40678",
        "3d3c4faf899768ed88c60e6ecc0146cd880441e9337338f458f1538a1ab9320c",
        ("consumeAppend", "otherPath", "boundaryDecision", "operationRefused",
         "queryIndependent"),
    ),
    "CVE-2023-6415": http_control(
        "CVE_2023_6415",
        "d55e020f66224acb345031085b24a289734cded3a9b89f38606448bcd204c600",
        "d96270a62f1bc24e00f12d0cfc6e44068dfe2146085088c7d68b9863fc8b954d",
        "106ec60bbd1bd5f39bed4f5091a7aca87320512e3720924bde78e5fb1dcaa22f",
        ("consumeAppend", "otherPath", "boundaryDecision", "operationRefused",
         "queryIndependent"),
    ),
    "CVE-2023-6418": http_control(
        "CVE_2023_6418",
        "a749317e11ff5334437b214f7423534ac11bea0ba077bfac540a5121808589e6",
        "2356141a17a3e26fbb68f552db1e9dfb027f72ddd06b334ebd07f5d726c284d0",
        "dfb82bd7104427dedcbd0803d2507c1e964ae7aefadd0730e22cd1118abca236",
        ("consumeAppend", "otherPath", "boundaryDecision", "operationRefused",
         "queryIndependent"),
    ),
    "CVE-2023-6648": http_control(
        "CVE_2023_6648",
        "5f0092a5b2320b80861dee4c814fbee147a8348b4be6f22e3be9ecec8bae2229",
        "b842a3262212f958b0fde07e25415b3e31e147303fb51c5421a2976cfca510ce",
        "1477faac44177a88bdc528a434c424df0d41cd057145f2c9fc5b36a989bec77d",
        ("consumeAppend", "otherPath", "boundaryDecision", "operationRefused",
         "queryIndependent"),
    ),
    "CVE-2023-6651": http_control(
        "CVE_2023_6651",
        "f6eb50310877f8f7abd6a938a74db3b5717b0d8ac945fa61fe97b4e1b91be664",
        "08a764a5f4f86697df88c89b594b4ddba55fd053d7d0b985a24b71de614bb27b",
        "43b12dab716ece79950e41f35bed7626762d60745734ec18bb6c81ece5323e57",
        ("consumeAppend", "otherPath", "boundaryDecision", "operationRefused",
         "queryIndependent"),
    ),
    "CVE-2023-6652": http_control(
        "CVE_2023_6652",
        "af4110130ec8502f3cc7c1bb25fe7d39639e7dd6d67117f9213e418c372570db",
        "b6b3d98de82b05e335fef62e6b5cd8f490227cde64eb378dfb6a7e124a948e94",
        "f8ef96395a8d9b6d67f8ccc15a11d035ab8038828f2905f5ecb6ae0389dcaf9c",
        ("consumeAppend", "otherPath", "boundaryDecision", "operationRefused",
         "queryIndependent"),
    ),
    "CVE-2024-0264": http_control(
        "CVE_2024_0264",
        "5e51b3425771626c9c350e6bba9fe8148baf748640354fdd6459fb8c941d4946",
        "9f10b4806e0a48947c39e89c0bc362d7c21c37d3ddd105dbaaacd1d15a7dfcef",
        "b5c682198df58cebc7596558bc0980e6dfdc41a4bc78cfccc75477ababdc35ba",
        ("consumeAppend", "otherPath", "boundaryDecision", "operationRefused",
         "queryIndependent"),
    ),
    "CVE-2024-0306": http_control(
        "CVE_2024_0306",
        "d61c2bea23ac9287fba91b9af2640a2e76541c69c1feaece55bdf2facff14c6c",
        "9e09453d039ec36bb2c24e8992260d41086f2bf697aa55ab8353a4ee4c9c1a57",
        "fb82b05fcbd1979a1c756db74ec43a31bea2a91b77a1048ac446511f05713f51",
        ("consumeAppend", "otherPath", "boundaryDecision", "operationRefused",
         "queryIndependent"),
    ),
    "CVE-2024-1009": http_control(
        "CVE_2024_1009",
        "f2b5e798921ea90d8ab4d8bc4f123a55511ac45eb2bba8d6eaca95e1670cb40f",
        "1ff728e6f84f69c954b33369f96567ca96fff11c25972858796dc4df9e9ca96f",
        "fe98fe64b3db437499d0eaac49f843564d99fcbe0323a6549d62cc9966923200",
        ("consumeAppend", "otherPath", "boundaryDecision", "operationRefused",
         "queryIndependent"),
    ),
    "CVE-2023-0997": http_control(
        "CVE_2023_0997",
        "9f510f930d68d196d408bdd1f863d97d33f551939ee172233971e00add83e3dc",
        "14835ba0b2f34c4eef30d3deba5c1fbeaa31a8052969c015aa9d4fa33c407540",
        "4ee44f3020a3f1fdbfc8fe71dc278d61e91758656227671937c318488c16e778",
        ("consumeAppend", "otherMethod", "selectedReadiness", "otherPath", "boundaryDecision",
         "operationRefused", "queryIndependent"),
    ),
    "CVE-2023-1432": http_control(
        "CVE_2023_1432",
        "f9a9ec24776e4f3022cabbfdf32191b76b48f496bb68e4c1ca51fa1241514af1",
        "cdbdc08c1991e6bdb1eb1439ca62f1e6628a6a529ddab571a9fa6f0f554fe242",
        "f8f0e30ef62e4bae7ccad0da0126672f54175ed1a0ee301597d70e631be47820",
        ("consumeAppend", "otherMethod", "selectedReadiness", "otherPath", "boundaryDecision",
         "queryDecision", "otherQuery", "emptyQuery", "fieldBoundary", "laterFields",
         "operationRefused", "laterSelected", "slashQuery"),
    ),
    "CVE-2023-3305": http_control(
        "CVE_2023_3305",
        "e69feafd131a3d3b07cedb844503c3faba5387f3051fdb522fa7c25489fd788c",
        "10256d3a827ef4a4f2742e442f9d149b740dd621c168b41d43e15394b50ab5b5",
        "269204c4b388664b5f7b352ce8ecc1a904476190b638f3c90bff14de59c9f437",
        ("consumeAppend", "otherPath", "queryDecision", "fieldBoundary", "laterField",
         "allRequired", "missingField", "emptyQuery"),
    ),
    "CVE-2023-3337": http_control(
        "CVE_2023_3337",
        "5e33f63508433bdc80bc4f16a8b5ea25a1c35bf48de044965b30062a034c05dc",
        "32a3bf03a99d409476ce0c04084db8e35750a617f047fb4f41c1e3afe65f29d3",
        "39082c52c0187fb5b4681e233f3fe0d0569f42acf84321bf08156f2e6aa9945f",
        ("consumeAppend", "otherPath", "boundaryDecision", "operationRefused",
         "queryIndependent"),
    ),
    "CVE-2023-39358": http_control(
        "CVE_2023_39358",
        "d1bf4521850a7c8be752013aa13b13af3a5c3bd78103436acd35aa911c31f240",
        "01036ba3563d36cbceb78c7d06f26ed82b984c1a0ada2e0cb860223d6f55c842",
        "99c791af8c361c69f398633fc00a5f9652dce8a0011e0de46e7b7f2bf25eaaa5",
        ("consumeAppend", "otherPath", "boundaryDecision", "operationRefused",
         "queryIndependent"),
    ),
    "CVE-2023-39359": http_control(
        "CVE_2023_39359",
        "fe6d41e0819b71a1bcbba3f828d7488089e82a7326f1d1f73530c381fceb4093",
        "23089757011528222b06dc351ff8a90f75c7f5370dfd828a4e893b86a68459df",
        "a5b1448518881de2403915894eb8089fda57d25cef7f51d9d3e8b2ad3b8c0e09",
        ("consumeAppend", "otherPath", "boundaryDecision", "operationRefused",
         "queryIndependent"),
    ),
    "CVE-2023-6906": http_control(
        "CVE_2023_6906",
        "f528628e71c006b67dcdf2ee98cdc15ad62ba41ef7286bb4544e86da5e73b0a5",
        "9b077c21e4c95ba2192dbec7404a43b324bba0be635dc83e7911da895bada1d9",
        "a2cfbefff061618e878a93e0203f533426af1cae2689779b906f5be77dd53f7f",
        ("consumeAppend", "otherMethod", "selectedReadiness", "otherPath", "boundaryDecision",
         "queryDecision", "otherQuery", "emptyQuery", "fieldBoundary", "laterFields",
         "operationRefused", "laterSelected", "distinctSlash"),
    ),
    "CVE-2024-0182": http_control(
        "CVE_2024_0182",
        "d06712409160d96400ea7bb79e9888a4f75b7d5661198e386bba91aeb26575eb",
        "2d9abdd1e45673120bc56c37d46251549b15bca7047e7ef69db63977aa447acf",
        "fe7b2e5736d78e1b616dd245fbf86b7ea4224d008ab31ab9d5d92a7ea30238e0",
        ("consumeAppend", "otherPath", "boundaryDecision", "operationRefused",
         "queryIndependent"),
    ),
    "CVE-2024-0531": http_control(
        "CVE_2024_0531",
        "64088eaa297d606e01504d0947f702126537cfa3da272a10b316dcd1251eba83",
        "157dffec153808f3b2cc56794a0e9a8433a4f204d10cc7e19617d2ff208904ab",
        "e30acc0d76f2cba0844f61c155b7dbd9be70af739048029e01c7f374ed975b20",
        ("consumeAppend", "otherPath", "boundaryDecision", "operationRefused",
         "queryIndependent"),
    ),
    "CVE-2024-0532": http_control(
        "CVE_2024_0532",
        "bca9bea25c54fb25c491b3b5d474b7a9c07a93e4798b7a6da575f249c954019a",
        "d617a5474c7b044fb4152b3da592e736f6f930b9030b32f0248a27568ad94575",
        "a0b81aa0827cb58ff2e3d0c4dbaa77ad61d4075b918c6338334668c7ecdf406c",
        ("consumeAppend", "otherPath", "boundaryDecision", "operationRefused",
         "queryIndependent"),
    ),
    "CVE-2024-0534": http_control(
        "CVE_2024_0534",
        "e479302c3355e9f346bdd314bbdced88d57ec2436c02eacfcbf331dc48ace42f",
        "3ba2e3fe08b6773ceb47228f87d7a5f773f55233180864db68d4c4988141e521",
        "f79905f01c8cc78f63a32367549a56bca14b65fb80a44b026a4fb6851c4d286a",
        ("consumeAppend", "otherPath", "boundaryDecision", "operationRefused",
         "queryIndependent"),
    ),
    "CVE-2024-0535": http_control(
        "CVE_2024_0535",
        "11d0cd61587f68e6d4bbe2c4656a88779a63a585488b8b4dc5b24993f9d62a04",
        "6610c6f02fa11f719215a43584276c7c07f9fa6ac18c3cfa6e9d3315e52c790b",
        "877ac0e585905d3759ce2405f296080ec3a6149aa0677436b895a77b8601774c",
        ("consumeAppend", "otherPath", "boundaryDecision", "operationRefused",
         "queryIndependent"),
    ),
    "CVE-2024-0920": http_control(
        "CVE_2024_0920",
        "fdf4c363ba5155b9482847da3f54dd0b13af5880089c4a4071b1661e149ad265",
        "bbf1831f855a5a649805f063fb1f466a7c3f9f72b38ed835e4af8bb7fa2f4441",
        "e7edc3ab135e5f1633ed48ad610a8e04447d083c5bf0c3b9b75a9c1f42cc4460",
        ("consumeAppend", "otherMethod", "otherPath", "boundaryDecision", "operationRefused",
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
    "CVE-2026-105159": ("f432ae92bdb10c57ec9a49aa94d1223987fb539bc45cba0f32c51ca99d9ddff4", False),
    "CVE-2026-160840": ("a872c832f22a98f37d8f24656e1c4a4f6e4dc72fc21048cefb84516fc6720c6e", True),
    "CVE-2026-160967": ("1bcce0c80f08b003e0dc7a8a7ee2c9858f933efefe92987bc02d9db8bde682ce", False),
    "CVE-2026-161185": ("5e3ac596041570d4fc69bb9346ca3f642df9940dda6fdd2d327465d355c753a8", True),
    "CVE-2026-161188": ("f6c67e57bc452c66be98206b3118095d6478f36c1c7b2a81945566f4007d4cab", False),
    "CVE-2026-161262": ("c1ca8c0c8cb6491ba6ff2da77cf8dc8362452998ae4ef1d55215f09d2998d812", False),
    "CVE-2026-161268": ("4ca0a73f091cf20b0e070722b2500717f11317b59cb470ca688eae6f535545e2", False),
    "CVE-2026-161281": ("9c5dbb3455bf9804f15368b1cb18996eba207e6480cd3b04e91fd9c4078eb3f0", True),
    "CVE-2026-161355": ("78ccb9f1055fafb6a425a488de540a5f735dbc8296d9279c243df4c1b240fafe", True),
    "CVE-2026-161360": ("ac40954027ac47d11ce3c9d6262cfe5ca9ebb479d0ad840d089d932c8ff536c4", True),
    "CVE-2026-162161": ("74b77f9ffedb7c64b80a2c2c18255e90ae6f2065b6bffb12e845f0a48d635eec", False),
    "CVE-2026-162435": ("10e36c906459303bed32e6ef82dd6d093b151b01530b5af0c44a3bca88f755b4", False),
    "CVE-2026-162530": ("7e64d0b84599bb1cc2f308ecd7ce4d05c3b005d8189465bbfabf712dc3dae82a", True),
    "CVE-2026-162531": ("8621f914835e240872c8e23452a82e4b9d135563e562e359e2e01df1a2c7d251", False),
    "CVE-2026-162532": ("5f9ba2afafb8cbbfbc7430fe7fc77ac447f9ce54582b03cbf94bb42026b93d83", True),
    "CVE-2026-162534": ("01515a180ac9651705d06b4ae95a34e22a85f241d009758d9f32e088d5e8e419", True),
    "CVE-2026-162535": ("43a873b384f0c0d542a5fb5b6fd96fff1a2667030be29a91ee9df3e1433c4dc8", True),
    "CVE-2026-162547": ("72fcc1f1d1e8dffb94e26bb6f98f8e8fa291e106a6ad60c7183a8a447b0e18ef", False),
    "CVE-2008-10003": ("237638c43054a94aa34529d512b51b7bb1c54e146f7ace57f6167db453c4b4f0", False),
    "CVE-2019-25139": ("2048decf7bb5823cbcfc2742aa46737d9d8b5674ddb5302fe014b47da7f5d71e", False),
    "CVE-2020-36706": ("bd8101a6bd7a2854de7922f92fa5e37c731d39306d7d30adf9df97c987a7b295", False),
    "CVE-2022-4933": ("01dd548e60926485e3d5fd0d49365130287ba6feceed53916a5e8ab4d5ea5da0", False),
    "CVE-2022-4957": ("a682b9414d94251676c083ede1167e05b2e6895a146d4ba433ec42c6f894c2cf", False),
    "CVE-2023-1165": ("c2351093023b000914160eedc49c7826f44b39124522b81e34465ffdbbad14bc", False),
    "CVE-2023-1483": ("9d6a287af598cf04f143226f56a25657aeca1519a6bf51907d2f84352c4e9a8c", False),
    "CVE-2023-1484": ("104f2527c8c8c6ff93abbd4d022952725f8d97e18b946ac888505f273edf4996", False),
    "CVE-2023-1608": ("6ad8d0315bdbff50f87d572cbe3c44c084683b1c55c1f6c5ed1d911bad01772a", False),
    "CVE-2023-1609": ("f769867d2790c071f293cd4f1bb90a84f8895eec241506699e14a70ff712f4df", False),
    "CVE-2023-2299": ("b4d47efc816f7edc5a16c885710a46ba9e25ad99eb2483809ba1b301612edf40", False),
    "CVE-2023-2303": ("eb5a7171daab9df483f106c4da27efceff0732971fc922f1ba7d1dc5e88933f8", False),
    "CVE-2023-2405": ("70726e69f02243581c24f6db779da24bd1f6790fab1ee400f334dcd56ae97075", False),
    "CVE-2023-2681": ("b77f8b6d6d00e65007faadc0bc413267d28cda51aed6b9acc1f8ce368fbfde26", False),
    "CVE-2023-2862": ("713a2d4e555126cad035f228e31aa65a280902352df8dae643e21bdf6bbb4707", False),
    "CVE-2023-3029": ("cfee759c2a62a3bc62cfb19ea186d019a3a5abfe4739af0e0a513c51be4e667c", False),
    "CVE-2023-3683": ("da965322c86bd8e9ed3d138ba7ed3b9d8ce81963132338443882e4f18f0c71af", False),
    "CVE-2023-3852": ("50693eb68de7417d0bbcd7530cc02198a454eea644c6d22df045861f815f2b62", False),
    "CVE-2023-3875": ("cf36e91ce484589ff84a0bae869a4ec76cb3e85cae4069b65c04969006737e6b", False),
    "CVE-2023-41314": ("2b66faeacc0489c4b041557c19d95811838d35f5780238086ddb430abd7131e0", False),
    "CVE-2023-4173": ("8c92a2d9a213beb01defe53f9629ce791bdefb02806cdca2048d2f2a5379596f", False),
    "CVE-2023-4220": ("3c4511bdffec646079b16fa0de557967ec0f317f0e0bc6d7155082d01eb30d72", False),
    "CVE-2023-4223": ("f64b748c50011fb6acd0e48839af4cac793f0f56c7ae3ead89b6ca7cc4978f83", False),
    "CVE-2023-4224": ("0531ffb819aebacf4f75cedf2d46b8051e9751748a12fcb86d58668f843c3236", False),
    "CVE-2023-4225": ("2bc77621c80fd6cb63b0f4e79100c163e43857e42bc1f1fa6a1f5f6dd67baff1", False),
    "CVE-2023-4226": ("c28080bf22e1c54face1ef7939b2e7fec88f2fd5afc1bec3049779822327c837", False),
    "CVE-2023-43713": ("973138746eb374b01c3871c9fe3e87e8ab4adc1d5171440376ac9d9ff587ee38", False),
    "CVE-2023-4446": ("56919e2974db8eff25a9eae33ba7327d2e0b4fa2b2a79b5dfc7c13694b5dbb76", False),
    "CVE-2023-4447": ("fedf71b7137b15cae3ac1439e14da7b5473f0387ada9b6559f08f8f04ec9ed05", False),
    "CVE-2023-4615": ("3029a5edf3ac171db2c4322f7b744f7260b8f47926f860e6a0504c67840d71d7", False),
    "CVE-2023-4616": ("79db5a9d1313ea011f6042937af96d40e102417c85bc46bb2b5c5b8c95946c3f", False),
    "CVE-2023-4707": ("8adf172f65f559322bdf2d190c27a0c0789c861528dcc61de8d373b09674df21", False),
    "CVE-2023-4712": ("95296c941da74aa87367574142273b3411f2bbfb7415b541a4167778244d7bbe", False),
    "CVE-2023-4743": ("bc19fe258d4827af6a1b0fffdedf0cc3093bd01d6551c796615561f963fca9d7", False),
    "CVE-2023-4769": ("98a72255eca3112ebea3561b36f87b7b8b27444156641a7d4ca32d6974fedc98", False),
    "CVE-2023-4939": ("9a510a2040ad27953c4db0251e1d269f4a77d607111d825fd4f8e89f9aa27db6", False),
    "CVE-2023-50291": ("8d2e3abfdc638aad6f8a7081d9ec1e7e1c89a2e80c432a9412c958aa53bcef86", False),
    "CVE-2023-50298": ("f260cbe9f8f7203284fd361434b8a0d7163d758cccbf2153f3946ff47b73c94b", False),
    "CVE-2023-5031": ("e57dbaa7c486e553901482416cf55847de1121bf9c8f12951a040d9e3ea18f4e", False),
    "CVE-2023-5032": ("931085bbf46acbc40d7b59b3cb01cf3682cc3957c8133e5bf636c442d3f6e9d9", False),
    "CVE-2023-5033": ("77c2007b9d449f4317bf29fcdf518b66f90ce913fba3491d7b77a605d7f979ba", False),
    "CVE-2023-5054": ("b7b589e0a64f716261ef1bfa0d49c0fcee035d9e06aa1ad5b30dc0b8662299c1", False),
    "CVE-2023-5118": ("755b4d941b73671b19350438fdf3772e1eece315c426efe10d64b7414954841f", True),
    "CVE-2023-5258": ("9c7b85cbffae061acfa27d987ece536150a7dd28948462e4321d119e29404cd3", False),
    "CVE-2023-5262": ("a1ffe1d6cd29655ea09ff3887c850b429b766958fc99f6eb5748119daaf46b4d", False),
    "CVE-2023-6307": ("fdda7a89e8cef7e693bf6d19978cb5474c982a569774ed2bcb5f8774868f17a0", False),
    "CVE-2023-6553": ("8b99f223a02b52224bf2e64ad67a444c83d7ad219e1d1ecf2a8e44a29027c145", False),
    "CVE-2023-6902": ("1cfc4daef70d3c8d60b303ee813bf52ea48c52533c001728d91a0c81146a4f60", False),
    "CVE-2023-6903": ("433495dea075a772edc6695fbc92716769f8b21a06bcd42c90e14e9f361fd093", False),
    "CVE-2023-7091": ("3c97a4fbdb284db8938d2dd8779f7e8ad4ae65c59ae0e6c440bac10fd0c6222e", False),
    "CVE-2024-0405": ("29d6d48d1f5710d21024139362b04bbfc9c0e904b644a6a801d5cb44482593e9", False),
    "CVE-2024-0545": ("579a4860a1048c78cb6e1b08401f175e6c0aaab8039085a60ee4fe2f90a6ee0d", False),
    "CVE-2024-1005": ("2e3c3f0c0d2e84b0789af20513b90007bd5e40bd0c97bfddc86f31e2ed164f7e", False),
    "CVE-2012-10064": ("de77342e2384bb686ad2d6c722d3b9dba95da964d4d66ed3f30c7a9e1245d3fc", False),
    "CVE-2018-25412": ("2669123b233a040aad27a6778b4fd0ba7f300bbbd6de9a53ad178b1defb7233b", True),
    "CVE-2019-25337": ("e9b807525fe051bc0048536bc134efa9286ec17e9f0a1117d3806bf9ded59946", True),
    "CVE-2020-36849": ("36058ef0f102f61d95d2c55c77f933dc78269d92eb96b1294b62f318dc4f348a", False),
    "CVE-2020-37002": ("ef03ce1976c828b1a64b0b05bdd9be603df01eac49a55b4f177477a4b53a29a3", False),
    "CVE-2021-47851": ("d2ac98197d2a837cb93c1e3270afe725cfcf4eac1378a6a5a7043e1e899fdda3", False),
    "CVE-2024-12264": ("7e73168643520307f633f810f09643bd56260a018d441b36a5820d537643f850", False),
    "CVE-2024-21574": ("9791df6f69e3e769db7aa1dad4d7a19bfcebb3312dddebe8be4a5972615b65a2", True),
    "CVE-2024-21575": ("e1cbde841509b0b35d3a3140c0d1e6777d4b04d20bb929b8e6fb9ebe9ab66d77", True),
    "CVE-2024-55585": ("a0dac5f732f55287e5145750a09ed1d7054e17e40a52e23de5431f36a45691c5", False),
    "CVE-2024-58353": ("35487aa34e7211a9d2bba295041e5d9998f9c18d56526eaf7760718a576b5e54", False),
    "CVE-2025-0868": ("0576b9e85f7201d99d73ff72f8bd68563f40ab807830af2a07b66291c7c58c59", False),
    "CVE-2025-11749": ("89bd7396dd761297104fbd6eb721388d5867b33cf4ef4fdc5032e55786d999a8", False),
    "CVE-2025-12421": ("7528765b6ae53a4a17981d62df3eae6b7df3f203a921c4e22e0b9ecd2fd25829", False),
    "CVE-2025-15501": ("6591dcf394496a4926a4d314b5c3f24eef65cfc8885f621d39528d062accaa2c", False),
    "CVE-2025-1751": ("8c753ad4c364d162a307f41992aaecde81e115f0130fb5f064dfa7a995fb3f1a", False),
    "CVE-2025-34328": ("49329ccf4b8e9f4fc6434b5c75494d22f3e78959a3f0ca5069a98d985609e2e7", False),
    "CVE-2025-34329": ("037fb447e0dacb52085a9470e0a21f8b72b4610f93723cc946d347a8ae23779a", False),
    "CVE-2025-40635": ("dd55d58ea6211de25811d60802fc9730723136ff0b0819c7711dc4e1c645cfa8", False),
    "CVE-2025-6187": ("aa5a7154ba8fcee59d78a75d0d08c43d1fd041edeffd07ede160a284a7f1e0cb", False),
    "CVE-2025-7401": ("c050ce8cd06f4a75423f92041ed76eaa7404cfd5edf503719df50cdafa789a90", False),
    "CVE-2025-7441": ("c74225970d15d0de7aa24af8bc1f8c82719253c043cc7116019e386b72184440", False),
    "CVE-2026-103663": ("45af154e97183dd37ec9c8d9e66db2add6b6811110ef4d13284fd93dd911a5e8", False),
    "CVE-2026-10580": ("272ac9b0adc768684f80891e795c99aebc4c3fd3f8f25505ed9327437cb568ba", False),
    "CVE-2026-109516": ("c1f78c06d4757c433ec3b1d27fca9b766d6f2d754637c994a5379d299e9a5d24", False),
    "CVE-2026-110116": ("a62741e32fcd0e6299efb65cb0d90799c1b29f2304b7cbfc0d6c1f41be0816bb", False),
    "CVE-2026-114278": ("f0440423da4a3a28ea5063a02863798bf42f8277afede9aae4d340fd7b43c9f8", False),
    "CVE-2026-120447": ("925c13cd62f053a83cb1ffcd5796fbad86dc145f991e7d96f7e6db666af279c2", False),
    "CVE-2026-120753": ("fdefbfe5a55b0b42aa1e5f44fdbf356a5ad29270652c4889e4b84c42065016b9", False),
    "CVE-2026-126937": ("4784cd0ceb514aa9359b4b852c114b28ade943f4dab0e4bc55167910d91203d3", True),
    "CVE-2026-130683": ("7d6bac82b6d7f9d3f2c57fe9d7ab12880cc94aa82e67a7bf591079300ec0148c", False),
    "CVE-2026-133941": ("ea1e6c0b521046ee20cd85700c6742dccf54797d9eacff435e0608b850dda6f2", False),
    "CVE-2026-136522": ("fb58d2046d0ea97fbf85a580fad2c096a6f0bfba32587c507124701b25fde45d", False),
    "CVE-2026-138046": ("5404dbcee3db94ba0131edbe0ac0017471d50077862621e6180c3e35a6072b6d", True),
    "CVE-2026-140385": ("642298274fe6cc4025c2bd0242c6497556e5409a16da71e8bf5cda8fa6cd79dc", False),
    "CVE-2026-14281": ("05113073535bc5a4e65055d6bf1b36043bc1315b2768515f4f19721a4b19e107", True),
    "CVE-2026-147652": ("68224bbacac8f407d9e81b3fd677c43338b5cc59eef37490d2f2bc72c804def8", False),
    "CVE-2026-147724": ("99eb5ffe87df0ce1f8f273c4f6c6f46a27dcd693ca89b846cf7bd6952df4b2a4", False),
    "CVE-2026-149408": ("36b9a219668890df6c3372616e9cb912bbb6eb8599b8b192d232357a1b4a8220", True),
    "CVE-2026-155594": ("64f923eda9614dd6a08027dba2e2707624da7bc05b65687c1be509b4de760713", True),
    "CVE-2026-15704": ("35450b16ea253f33157976e0023d97b70e846e7b314c72cfb2392a5e545faef5", True),
    "CVE-2026-23693": ("804e3b163c1512314519de2faca2662a2c74cd0f04864b9f18cb86e57f2f713f", False),
    "CVE-2026-2550": ("1aaf9a9aadb9ee877c65f018779abd31f55a0d0fcc76e641e8a7c29fec0405b3", False),
    "CVE-2026-3141": ("2e89b260e93999b2f953d5303415ec813e22956551575e6d98151c38269f0a4a", False),
    "CVE-2026-3325": ("9fe4bf89ebd511af0d6eb3eb81d749547f5f26c7ae7eda87cdfd001ad0a79bc1", True),
    "CVE-2026-41460": ("e0b82021408b96ce5a115ea7d1639cafc4c71a75716dd1308ca233056e4a512d", False),
    "CVE-2026-4290": ("e55b2aa88db88b600e8c3d96b75550ec9609b5d31d1752cd985a2ad1a0c4c590", False),
    "CVE-2026-5779": ("1a0363e0f657dab16cac6f22ec43c8e456b2eec4fa1b38b76b39a8a41347a3a0", False),
    "CVE-2026-61451": ("0fb489aeaf0231f4f68c60df7a5aef00e7df355715e27d3d31b18a24fbc92c0a", True),
    "CVE-2026-64618": ("402151aab57d75643a450e8d7ca93017078727f8714cf9197acc0326b507b382", False),
    "CVE-2026-72589": ("06341f24ea4661b1457c3ee637ef3b3157410ba8cdee7a757439d9c100261467", True),
    "CVE-2026-72590": ("a87632b7fe6fb9d1044cee011e868ee1884b89a853901a03ba99df770ffecb33", True),
    "CVE-2026-76178": ("224e061591a23e65b6c9576232bd1279b5613b27434e581ae91b7dd4a4af4aed", False),
    "CVE-2026-7834": ("3175a3ee11d0758bf570fa32fc97d904ab2c5e3709079e0587c675f87c602fe0", False),
    "CVE-2026-78370": ("c200071917382ff2ce63952b46b9deb3c547468f4f75f9839f8e98b2c4982ddf", False),
    "CVE-2026-78372": ("09525ce2a4c5e1c9409df88e8c57d5629a9c027a9d4e3910e370625d7f1518c8", False),
    "CVE-2026-78387": ("401e1f9647bb79a90f5d240ad84723780b1363c84d993575fe8996997d2d20d7", False),
    "CVE-2026-85614": ("b1a26e2a4be6cdd3da8999cda9b72abb01fd413c3b44d56b4bdb371481ef9eab", True),
    "CVE-2026-97637": ("978175bd252febfd9da4f7b425636a5d58315dee3fc764c9480e7b25f3af6818", False),
    "CVE-2023-1464": ("ec5b5c41705a48d3476615a91d3cf640d5118e535c4f08ecdc565abe48e38043", False),
    "CVE-2023-1734": ("03271b34b66f82ad94f8729b82b0185da6cd5725e6c36aae5dcf87972f1570ca", False),
    "CVE-2023-2094": ("083086985a2dd93e7a4ae24f81ef667bba5ca19efd5cd64ad7e08ee17c4b3292", False),
    "CVE-2023-2523": ("0f6a36eefda34ac1cbe4f307403c77062f7db6ba4b74b6b1ba1f6f1f877e5187", False),
    "CVE-2023-2660": ("93975bfa8dd36eaff4738b6211eec249321d880bae5cc0eaf72297c521cf4028", False),
    "CVE-2023-3767": ("a89349640a2084864998fc6f55efc41a0dfe6fa0d8623c38e2aab3dbb5a22aa4", False),
    "CVE-2023-3991": ("ee2bee03189707cceda9eaa2937472ead4d7170499679947de59bf36f3e57cba", False),
    "CVE-2023-4180": ("971a1c8a635246ba106a3b5cbd69796450ac87dd7fa78494003fd8016886a759", False),
    "CVE-2023-43014": ("7d7105d6a304650bc853d5a15c98b88e68bb4fd8d9d0c31e12b5fc0ecf8e86c4", False),
    "CVE-2023-43739": ("8b8baae428c629909f87ac75f31ce73912845b840dfac375983493852d279df7", False),
    "CVE-2023-44163": ("f7b8116c3e4b356bfedbc8381e73886c12b0899b7779b9341139fc1cf67a152a", False),
    "CVE-2023-44480": ("eef334c684e84318c56757644fbd26d32387712272c0fff8ef9e9a7dd57119f4", False),
    "CVE-2023-45015": ("2d90a79bb73b59ecd688fc8271ddbdc891237421c2f9da40989616a434253564", False),
    "CVE-2023-45115": ("db1bc2d959489e1b4f67e5db4c5ecf93f2032d308362686a1c117a570979a86f", False),
    "CVE-2023-45117": ("67f7122b349bb27ad33858b87cf83b74213077f351cbdd2437e0238faa39b733", False),
    "CVE-2023-45120": ("eda7c11ee87811a8ab154e4dbf35088b7f46fffe9d6eda6f72d0e85d60ef2728", False),
    "CVE-2023-45121": ("5b1aeae4c9bb80b993035f134d1312bce94c3c7db973ab9e331fb55922bd5140", False),
    "CVE-2023-45323": ("bf52e638992e3cfc31e042bc01cc0701e608034df5468186c0ed5bb2781a4b41", False),
    "CVE-2023-45325": ("644b891a0cd86a60b08ace4ad838f6d9201078e8bf064e7a20732acd7b58b283", False),
    "CVE-2023-45334": ("3d7ab2e7feef8db69abcaa88cbdc114973a5d7a47d5dd7d400bb911745ba6080", False),
    "CVE-2023-45338": ("dcbbd6ae3f33712a97dec4bb044c9a8f367eeeb95654ec82bea238754ea56377", False),
    "CVE-2023-45340": ("366daf2344ae2f76a6a3c3d9c80772e4538d827d3391839a4b4b359639394b5a", False),
    "CVE-2023-45341": ("1751cfe8a5b74a31eb4b2284d7bd9a1f8bf302b22b79fe6de9f339a043eed4db", False),
    "CVE-2023-45342": ("3bf200858669b385d2ceaf192ad9aed538f3b16f4883446e5996d3361981c76d", False),
    "CVE-2023-45343": ("75ca83b418aa6b4250c945de0d5b2ab9080df913d40e40e23a84042bd73e22a6", False),
    "CVE-2023-45347": ("81b2ea9f95fbca12d2ec0a5c26b7ca5fc2e8ef97976cf5c151c1593963eddb99", False),
    "CVE-2023-46677": ("558217291307bdc9e7ea49ee85207b33b965a1faaa59a2a9462b42dc594be3fe", False),
    "CVE-2023-46785": ("c364330bc2b1b9a740f09f93400c1125a81cf1d0706b52004badf03016fbcba6", False),
    "CVE-2023-46787": ("75ac38ae2b5f902c95f3af7b6f744bf26f47f3966b9397b19981ae42a15898cc", False),
    "CVE-2023-5185": ("bbb811474c563b9bb04886fbd02d7dc7b033209b909321ce0c75182d59fd905f", False),
    "CVE-2023-5780": ("5430410708d55ec4c3ea2a0f92c58af899690a2a4013d4dab0711d49f97ef7ac", False),
    "CVE-2023-5804": ("2158928da062e62a51086070f7b03a6efd5a54dd979c791ed3cdff931b1f2d63", False),
    "CVE-2023-6412": ("6e2eba4208dc231910a370a86bf7922aec2e31a7f3a0b5fa9df3e70f3e32a3e3", False),
    "CVE-2023-6413": ("bd66052c36fc1e31c42439f56412d7671d7fd827e5910d69f38d61af0a41301d", False),
    "CVE-2023-6414": ("ea22e9fc02d172caebc15ce9da1b8c1f0c5c16ee42f097f395d22cc34e3da803", False),
    "CVE-2023-6415": ("7a8800fde8faffb9d903a7d02734001f9db77b3202e4446f5ae7247745c17aec", False),
    "CVE-2023-6418": ("5425f5aa53d0cc64480599f23adabec3dd1302081174f74bdce306d87063915c", False),
    "CVE-2023-6648": ("f19a4a8649bd31518542f9477eb1697b3f6091c500e90ecd2b475a96a6882f44", False),
    "CVE-2023-6651": ("86478eb2093c59743e14bc2cfa66df774b3b973dc6244810977c7fd551d10e63", False),
    "CVE-2023-6652": ("cba5e7b5aaae1b8449abb63a395b79076bf60036e0a4e78ad7e34dbd22f5ed0f", False),
    "CVE-2024-0264": ("76f427306cf0698f117fe5498c9e3a5f368689c679a788079b47e817781b27ef", False),
    "CVE-2024-0306": ("d8849951541ee8b3ef55274786a33d90fbd5c2182d8f8415f2a8436c0019f412", False),
    "CVE-2024-1009": ("d0b2f31ee4fad4945fcba917101fe893b8ba602f597710d73bc65dc5e96c1518", False),
    "CVE-2023-0997": ("ced813800bfa2fdcba499d7ff5d9cae6b9f2f65a2a50ed106c1e1625a04cb6ca", True),
    "CVE-2023-1432": ("c717440d06f3e4248991888eecbd451aa657bdba7b18b983b6b749967349d00c", True),
    "CVE-2023-3305": ("d0cfdd01c476f17762ee98779920c7a5fcd24949fa114585de25a5bebc520625", False),
    "CVE-2023-3337": ("15b71878e22fb2f58b44e01bd932af69825c80eb88c071e938f8a500b57b3e42", False),
    "CVE-2023-39358": ("7a5f00d27f7fbe7601bb08e6da2a9bff5858a07eb5fa672377c97e3ab669561b", False),
    "CVE-2023-39359": ("95326d73311146073794a8672d1361aeb6dec969f78e465dc81efd28915bb9ee", False),
    "CVE-2023-6906": ("2dac09721ab7f0500bf639c9772b7a2e87f6d7e2aa5c75b26df3b67a267b140a", True),
    "CVE-2024-0182": ("1fbbedf3727dcddaacb0ff173cd4c869d0d34b38fd42bc7b0cb7bf8052a9999d", False),
    "CVE-2024-0531": ("625bb3876e888c1892fa88dec3a2cdccb04f0aa3466b833f2dd3c552f1c514d4", False),
    "CVE-2024-0532": ("cbe338d96158769d283c0354afb589568a702bad66908cd67f69a09b0b9750aa", False),
    "CVE-2024-0534": ("4de2a45c3e92e3ee2e8db18133309ac32d1cfb9c96daa075986c82df6f4a25f7", False),
    "CVE-2024-0535": ("fb8295f6fa27d9ee2cedee6456df9328269192f3cae5c756151e26c2cf5d8ce8", False),
    "CVE-2024-0920": ("0dd783b5c90d5bb754b8ac5fc1a3f22b04975645498fdb5693e536812d91b37c", True),
}


# These callbacks read header names in order, including duplicates, and ignore values.
HEADER_CASES = {
    "CVE-2025-12999": "0a6f3603f177a7118507694676f128779aa278bf1ad844d539500c2368cd8afe",
    "CVE-2026-135150": "d62c72ec8ac4eaef71095ef06d4ee990e7e89a336f4ddb471683012d7de674a9",
    "CVE-2026-150549": "d2a10913a0df0c4ad596cc1ef50e0606b9ce8e266547ecc5cfc8d6b0c0a0bc7e",
    "CVE-2026-20896": "efa16830fb3fe6bd6bff364959778829fdf75fbfbc780043836eaf145a5a6cac",
    "CVE-2026-77806": "70cc79391b78c7bfd38280589a31ba28d068134219be7d2b4e638b0c790adc80",
    "CVE-2026-93483": "a06387d131b775860db674f047943d303cb5306eb0e830d261c8d3ab7243d598",
    "CVE-2026-97404": "1b0c15c42042cbd78fd287760d63e7dcfdbc7ee8d5b6692cb39c21d1f9423f05",
}


def header_model_cases(name, row):
    """Translate the ordered names in the pinned HTTP/1 heads into decimal octets."""
    data = SDK["read_file"](ROOT / "projects" / row["module"] / "vectors.json")
    if sha256(data).hexdigest() != HEADER_CASES[name]:
        raise ValueError(f"{name}: changed HTTP/1 header cases, review the new inputs")
    cases = json.loads(data, object_pairs_hook=SDK["unique_fields"])
    namespace = name.replace("-", "_")
    lines = ["prelude", "import Decision", f"open {namespace}", ""]
    for case in cases:
        head, end, _ = case["request"].partition("\r\n\r\n")
        first, *fields = head.split("\r\n")
        method, target, protocol = first.split(" ")
        if not end or not method or not target or protocol not in ("HTTP/1.0", "HTTP/1.1"):
            raise ValueError(f"{name}: expected a complete HTTP/1 head")
        names = []
        for field in fields:
            key, colon, _ = field.partition(":")
            if not colon or not re.fullmatch(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+", key):
                raise ValueError(f"{name}: expected a single field name before the colon")
            octets = list(key.encode("ascii"))
            chunks = (str(octets[i:i + 14]) for i in range(0, len(octets), 14))
            names.append(".present (" + " ++\n    ".join(chunks) + ")")
        outcome = {"continue": "forward", "refuse": "refuse"}[case["expected"]]
        args = ",\n    ".join(names)
        lines.append(f"example : evaluate (.ready [{args}]) = .{outcome} := rfl")
    return ("\n".join(lines) + "\n").encode(), len(cases)


def model_cases(name, row):
    """Use the reviewed input shape for each pinned HTTP/1 fixture."""
    if name in HEADER_CASES:
        if name in HTTP_CASES:
            raise ValueError(f"{name}: ambiguous HTTP/1 input shape")
        return header_model_cases(name, row)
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
        if advisory in HTTP_CASES or advisory in HEADER_CASES:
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
        if advisory in HTTP_CASES or advisory in HEADER_CASES:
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
