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
        "9ea5f5ed90521001bb448652647b1f25494ea25d605d282c6bc5a8c16026dd9b",
        "d4018ad466c622235af4a9e52221f9e0a9cc9373def5bfd3f2a62fa8ba7fb5d4",
        "6a2e405fbbc2f75cf3e78522531b619d3b10a68b8624526cfb22c7090dd1e48a",
        ("consumeAppend", "otherPath", "boundaryDecision", "operationRefused",
         "queryIndependent"),
    ),
    "CVE-2019-25139": http_control(
        "CVE_2019_25139",
        "f181ee6d0cb1ffa70664b54c1dd57e2f8744759ea0796ed9702f51b96cef38f3",
        "69a92010e587e33bb0e06d478297b4c32ddc5f5afc59eb9b02e122a3525ac864",
        "d0b42afaccc82e89e0e773c7463c8d48ab55e46c336055db0db1de7e84371c43",
        ("consumeAppend", "otherPath", "boundaryDecision", "operationRefused",
         "queryIndependent"),
    ),
    "CVE-2020-36706": http_control(
        "CVE_2020_36706",
        "19a111ce6e467e854079d19a8d4b220b5dda32421229b2f5312a5ead8979eba7",
        "a4dbf8dcf3a16ea5360d7419a96cbedf6d2a27eab48565d7c51263a440f44631",
        "dbc5eb6b296131d8288eabe369920c782615e0e2c2f20075f49c145e22936a21",
        ("consumeAppend", "otherPath", "boundaryDecision", "operationRefused",
         "queryIndependent"),
    ),
    "CVE-2022-4933": http_control(
        "CVE_2022_4933",
        "40472299e44f83b406eeb5068eeb03db14f2a3bfb707571ed21a05ba84d1a3af",
        "a75cfd2c5bd7370b1060f33a986c655ee365f21360e21508d84191058cc54bf4",
        "ac56b1afc056ff30047352082e820a4ec9fc1987161da32d3ffe97dc7528ebb3",
        ("consumeAppend", "otherPath", "boundaryDecision", "operationRefused",
         "queryIndependent"),
    ),
    "CVE-2022-4957": http_control(
        "CVE_2022_4957",
        "8bd4508c2b40cce312faa4e4ded4c784c384fb9d6f428f761a61717e0934a646",
        "22793e84571c4e71b1e6b991f0f8d23524ec86e2b91fd64792a26a9cc4e9138a",
        "f9b296e7dcadeaee89da75dc75f764d06e35d3eb8677a8dceff4378190138343",
        ("consumeAppend", "otherPath", "boundaryDecision", "operationRefused",
         "queryIndependent"),
    ),
    "CVE-2023-1165": http_control(
        "CVE_2023_1165",
        "01f6f0b2753d7ebcaf9535a20d2e4294e8725705cb79bfe90f1a5193ffd68e0c",
        "a6003f1d5c04393c9dca5356392ea2a4e838f15254de08255b90d22e936d622c",
        "df19b8d4b538fd891592f506becf42c058869447f436391f9147bd6e300caa79",
        ("consumeAppend", "otherPath", "boundaryDecision", "operationRefused",
         "queryIndependent"),
    ),
    "CVE-2023-1483": http_control(
        "CVE_2023_1483",
        "6c0b7d81a4dbbc5803523ad82338db2af00fa6eff32df01db779b95ba1c30fa3",
        "f5941923a8aa22ece826801ef0a4152006c82716939ed5de4400d6c08810869c",
        "2fb15ce2a8569f70838e8bf57b46ed15c0169179988b631ec5382440dbb0bb90",
        ("consumeAppend", "otherPath", "boundaryDecision", "operationRefused",
         "queryIndependent"),
    ),
    "CVE-2023-1484": http_control(
        "CVE_2023_1484",
        "12c26ae93c4258ce98a337e4de2436c1553c7e5c3524dc174685eb03dec6e61e",
        "a07944bb10835d40a7109a4101d620202a621621b3096b14374a59363c2c66ac",
        "b96b2756c087357601368fdcbbdda2f43bd998629485362e0f6db54c062b81d6",
        ("consumeAppend", "otherPath", "boundaryDecision", "operationRefused",
         "queryIndependent"),
    ),
    "CVE-2023-1608": http_control(
        "CVE_2023_1608",
        "8132449130ee778f84a8e6012e53bfeaee7bb89c8039e17ac390efdae552ee51",
        "1ba75028da3b06fa1de756b9a783d5210b615fbf98c54d9ea443d43a4d749e35",
        "331749a93b1fdcad48656312f4f614773e161f6c3c21d44b6ed8556db2325762",
        ("consumeAppend", "otherPath", "boundaryDecision", "operationRefused",
         "queryIndependent"),
    ),
    "CVE-2023-1609": http_control(
        "CVE_2023_1609",
        "a030ad219e502138d3282525b97eb3f668463ed45ffb91ae80504be9a6c66016",
        "84e937b0d1e70941de1249b59f6d04cb7b1e6972fb195554e4c2cbdf6421ffac",
        "8e1f7736e80ae663b4fdb14b734d3ce09a7d43775bc739c8186cf8eab0001173",
        ("consumeAppend", "otherPath", "boundaryDecision", "operationRefused",
         "queryIndependent"),
    ),
    "CVE-2023-2299": http_control(
        "CVE_2023_2299",
        "3cfa9f279af28230547569104d5659b6249f5e78f36d139666f8fd6a8fa5d567",
        "b2210f461dd5a103468bf970b9174f5d168bc82a9cfcf16adaa241c8cc977685",
        "b743e3422f1bd2d2cd7b090755276b325c80e25db090d8d3b17481484a2c88ca",
        ("consumeAppend", "otherPath", "boundaryDecision", "operationRefused",
         "queryIndependent"),
    ),
    "CVE-2023-2303": http_control(
        "CVE_2023_2303",
        "c148c52f5fe5b56447255deb79064bf855e82fb8ce1670e90bac5f8f420ff32a",
        "3f83bf2514131f29e3b9c24c4ea4a93edd0de99f283ee5ffa090f0b7d322b170",
        "a0d22ef43ff8401cab2548029acbc93d1e9ab910181636f961b6d79e8a11c75c",
        ("consumeAppend", "otherPath", "boundaryDecision", "operationRefused",
         "queryIndependent"),
    ),
    "CVE-2023-2405": http_control(
        "CVE_2023_2405",
        "17d1d93a64e54bdd27ec9482e666b89f52f4f9f51aefe9e71596265fec6820a9",
        "199d79ec51c3526bcf072bf6464ce8fa4d006941107cd7f0f65c1965d77e2654",
        "cd4c9a717906ccc4365cf0a16ba33dfd1ec539f12c9199c1cbcc2da9588ff03f",
        ("consumeAppend", "otherPath", "boundaryDecision", "operationRefused",
         "queryIndependent"),
    ),
    "CVE-2023-2681": http_control(
        "CVE_2023_2681",
        "f6877968962f9d2d1f152090a8d9b02da97879ad770266100639314be686fc39",
        "7da6d25dcd7f20580599ee5a50295057c5eef9b87d4a876f0d4867a91cb1b688",
        "a497d2f1e3fea1284d861f9c447f0570ffb361169cefee8146284f7f62a9d43a",
        ("consumeAppend", "otherPath", "boundaryDecision", "operationRefused",
         "queryIndependent"),
    ),
    "CVE-2023-2862": http_control(
        "CVE_2023_2862",
        "ce39e8aa023d04e73c29d9fa35f7dd2d4a8b0260c12354079e1c9227d39888bc",
        "a23566085459f1ffd44f56bc3cc414190745ea702ae7c53b3a62438b9673885d",
        "c6b00b2572f544767cad23e365d134ca22fee40ddbc216d32331901d1a9feea7",
        ("consumeAppend", "otherPath", "boundaryDecision", "operationRefused",
         "queryIndependent"),
    ),
    "CVE-2023-3029": http_control(
        "CVE_2023_3029",
        "cd7550ab24b3d47b51ae4158c29a7876b9ab0299efb059ecc379bb3b3d83ed41",
        "5ad0f9fb5c881822ab5ec7de632eb41c9219b114f6edc87498f943da85ae14a6",
        "18f5b82b637e5dec5e5c36b8a4650c3135b0c15c8533373898ff831c26038260",
        ("consumeAppend", "otherPath", "boundaryDecision", "operationRefused",
         "queryIndependent"),
    ),
    "CVE-2023-3683": http_control(
        "CVE_2023_3683",
        "f4161ea9013b95f38fe2fb72274aaeff585dd05305a47ce572df9b94958c709e",
        "4936cadb5dff615199b61e98c984c5ceb76fc102b513d322cd760831c8d54694",
        "5122c248be80761ced3a8bc96834e61cbdbd1d5707b76b3ed59d35ebf86bbc4e",
        ("consumeAppend", "otherPath", "boundaryDecision", "operationRefused",
         "queryIndependent"),
    ),
    "CVE-2023-3852": http_control(
        "CVE_2023_3852",
        "15ba1a1c2ec68e826c6055fc6e177b107ecc4de48150d67acd58025d3f1bfcce",
        "016577f55cd810c5d196316384181cd5053faa78c552d5a7677c24146648fc53",
        "14b6ee8b2ed3908c7d2ffb755541991f04a1759d4fa8b9322002885c03d5a48b",
        ("consumeAppend", "otherPath", "boundaryDecision", "operationRefused",
         "queryIndependent"),
    ),
    "CVE-2023-3875": http_control(
        "CVE_2023_3875",
        "5500edbc6eb1fc660b3133789aa145735d5bb06f6d5755488cd556a180cfd9ff",
        "c1e336f43e3faaca2e235f759c98aad96724399fa966c0ea89f3cd8937793328",
        "0731de1caaa4d9f2910bf6497cf9c8eefc9fd67f46339f5c8d6e1f102faf4371",
        ("consumeAppend", "otherPath", "boundaryDecision", "operationRefused",
         "queryIndependent"),
    ),
    "CVE-2023-41314": http_control(
        "CVE_2023_41314",
        "efceab7e7799b02c223841722634391efa876efffebbaef28900fc2463002757",
        "e0e413a1c5d154588a62157ea815f8243ed3de1843617a66be666803829aa8e6",
        "63027f13ae356fd3dd659560dfc5a6fe2c089226c4f99cbb05e688737993fb62",
        ("consumeAppend", "selectedBoundary", "otherPath", "firstSelected", "secondSelected",
         "operationRefused", "queryIndependent"),
    ),
    "CVE-2023-4173": http_control(
        "CVE_2023_4173",
        "4107a6e87499a6d3819d33e56ac1434870dac787a3070b63fcc745311355a805",
        "b14f9240e562bfa8b3af6a5c6b5edfe95e4b39887c1bc969762a9ee0dd8af76b",
        "9d1f7ecbb2944b0bb89c7c7b88f38ec7026c61ec59120d2c15762c9ed9094f58",
        ("consumeAppend", "otherPath", "boundaryDecision", "operationRefused",
         "queryIndependent"),
    ),
    "CVE-2023-4220": http_control(
        "CVE_2023_4220",
        "8f7f66687e4ddd5dff7a287404d8aed6472c51bad77582a102784e61b8b9c079",
        "ff8ec00d206cf09ee25eb2e234c28c8a19d0400a053e08fac06805f44d16bc04",
        "763a314fa9c6f20da066a120cf7efc17ba674ded53e94a7663ac4c8acc1a2aac",
        ("consumeAppend", "otherPath", "boundaryDecision", "operationRefused",
         "queryIndependent"),
    ),
    "CVE-2023-4223": http_control(
        "CVE_2023_4223",
        "f264217995f5f2dab4f2b11861b5aa93b9bd8dd8d87138b44d406d372ff658ca",
        "bff7322143994f5ccb96b526955fca77cb5c9f15f0c2a3081d86a35b8ccd7438",
        "cfe51ec481c526ba5fbe1fac0489401410afc8bef2315ec84ee1f2669c879a40",
        ("consumeAppend", "otherPath", "boundaryDecision", "operationRefused",
         "queryIndependent"),
    ),
    "CVE-2023-4224": http_control(
        "CVE_2023_4224",
        "741d818562bd4f6c568fb2e83f4f15f5d3671e351fb3ff737ffd70b2afa6874c",
        "9e5525a320df49bdda17c08f3a8dc37319468657eb587e10995cc66dabebd5cd",
        "5cb6c15d82bd0bc4f38c3c07a33843927855e04e6f83135626e122eccd75a367",
        ("consumeAppend", "otherPath", "boundaryDecision", "operationRefused",
         "queryIndependent"),
    ),
    "CVE-2023-4225": http_control(
        "CVE_2023_4225",
        "eb03ce6f3a51da759aa44df59217215ced4a2fd0bb1b7bbba4b5abb941e19560",
        "7fb278b98f29e9a0e034df4bcd079468a972e7e11e6da085683f0290cca22c16",
        "29708b457f0d92c24f1757349c724ff16318b90c9008d88c24f2bd7fed1604d2",
        ("consumeAppend", "otherPath", "boundaryDecision", "operationRefused",
         "queryIndependent"),
    ),
    "CVE-2023-4226": http_control(
        "CVE_2023_4226",
        "1a53b91a189db373c5077816424bf4fb390f3f605c0a1da5abeba5128da259fe",
        "76a80f32b24182f985141af993317c5003f8ed05ff3a62b1378b7a837d0ee3e2",
        "b6cc6879aeacd245243929b3eeb78f4494207087240ca9e194a3fa9ac0fb25d5",
        ("consumeAppend", "otherPath", "boundaryDecision", "operationRefused",
         "queryIndependent"),
    ),
    "CVE-2023-43713": http_control(
        "CVE_2023_43713",
        "dd95bf083e703c0704f6b1891fabf918e1ab2613ee867380cd8692498826e2a6",
        "c02613dd4f7b94b66fee8e86373eb89c0dbd5d7afb9bc34e557162a3c7a4a14e",
        "b2b71d1e90092165c9cc0f6760df727df79f737f28ed29224cd575dcdbdc82c3",
        ("consumeAppend", "otherPath", "boundaryDecision", "operationRefused",
         "queryIndependent"),
    ),
    "CVE-2023-4446": http_control(
        "CVE_2023_4446",
        "561eb47dfeb3e32df68ff247b50f018b45feed13cc0102727f73e54c6a0bcc70",
        "96123cf149a17591f80484f36b126c296dde9de9affb07bf2637c7806d2cd98d",
        "e23a873413128077093eae1124682ba6a97e90f1e798abf4556e9d3260b94324",
        ("consumeAppend", "otherPath", "boundaryDecision", "operationRefused",
         "queryIndependent"),
    ),
    "CVE-2023-4447": http_control(
        "CVE_2023_4447",
        "06786a092e7873d1042125205e1b369f4143dd7a995c1ce3a264dab2b3e2445e",
        "08af7a0dc3615f87144c6354dcb466997e07193464042b8fee60da977b7791ef",
        "95f51540e461a0e5f8e198e85d0bf62ed613f561d88cc276a4e787cb5dd633b9",
        ("consumeAppend", "otherPath", "boundaryDecision", "operationRefused",
         "queryIndependent"),
    ),
    "CVE-2023-4615": http_control(
        "CVE_2023_4615",
        "b9abd4770accf8e380193d54eb98f54781f7299a33ce960ae0cba0148a0a71a8",
        "5149efcda349cb9f9e6340edde0d53b5431d0cc9ac205b77ed4eeb90ecf56afc",
        "e0c730ed5ccb90c7df7129a2b379fbee1256a26e63aab87a833611603d8b8ad5",
        ("consumeAppend", "otherPath", "boundaryDecision", "operationRefused",
         "queryIndependent"),
    ),
    "CVE-2023-4616": http_control(
        "CVE_2023_4616",
        "aaf8c5e3fe3c94639212506a8ce1a466cf6d954e1482d541b35b76382081e023",
        "e426ded2a8aea956afcd294dae4cde78cb22c95f227f535e204ab82dcc1c27be",
        "4fe594c4ec9f623b631867dbf33b9fb75767240a4f61e939afef727397172fc5",
        ("consumeAppend", "otherPath", "boundaryDecision", "operationRefused",
         "queryIndependent"),
    ),
    "CVE-2023-4707": http_control(
        "CVE_2023_4707",
        "368974695e4f62b73c0088786c40fda0bc2fe13c1e80c248ccb6eefffde7a91d",
        "20539baa45e78759499d9b5dabafd58b3a98546e215d1414f76bace9d9c0ce90",
        "f8202ae6b4bced8e22fa16826416a97b3b042174980b9ac6133a0e9cccbfa0a6",
        ("consumeAppend", "otherPath", "boundaryDecision", "operationRefused",
         "queryIndependent"),
    ),
    "CVE-2023-4712": http_control(
        "CVE_2023_4712",
        "87497f47790601073a8360142faa78d417a319d3ee2112b1422b418fd476e1ed",
        "0abb02cafd1d81781efdea2b468794502bd014b6338c400124a0090b204b8715",
        "f58a72e326771d671362f13cc688a2a0aa9716e4cda5c1ad5b77c81df3180e2f",
        ("consumeAppend", "otherPath", "boundaryDecision", "operationRefused",
         "queryIndependent"),
    ),
    "CVE-2023-4743": http_control(
        "CVE_2023_4743",
        "6de47d83dc4c9ed04c8160b1fc549e03e975eabe20655796e3fc98bc44f24d53",
        "bbb47321a7965bf8dab701419fcc839c8b478ddc66b0bc4c96b723f591ee904d",
        "13eef3362d058b72669824e734b822be804572ff0df91c24e01ccb9531c1e4aa",
        ("consumeAppend", "otherPath", "boundaryDecision", "queryDecision", "otherQuery",
         "emptyQuery", "fieldBoundary", "laterFields", "operationRefused", "laterSelected",
         "slashQuery"),
    ),
    "CVE-2023-4769": http_control(
        "CVE_2023_4769",
        "46a51937cb5bc1ff411ce149fc6940431577ffb1036f947676aeb436eec695dd",
        "6e827fc8ef9306f8eac38b3c664392b572e7a7281048a8689034cb0cb9dacec8",
        "df6383d75d216446052311d5468ad6e9d882b800ae6e915078d3640413ddd8bd",
        ("consumeAppend", "otherPath", "boundaryDecision", "operationRefused",
         "queryIndependent"),
    ),
    "CVE-2023-4939": http_control(
        "CVE_2023_4939",
        "2064320aefa0651abfe0fb3143b68ba5bc5a84112c197b2b55bae416ef6f91f2",
        "8aef818f1b2d3216c5d1487535946708d7ad9b0ceb1fd03012932dd4d2006ea0",
        "bef9361c235a06ea581eb2c8d28906c5ee2119d326b6d1177e6f759670ed1c12",
        ("consumeAppend", "otherPath", "boundaryDecision", "operationRefused",
         "queryIndependent"),
    ),
    "CVE-2023-50291": http_control(
        "CVE_2023_50291",
        "a9dea58b0efa52d206257d45075420c3d39d89ab45f8b82efb128b2724a02681",
        "07c3c6b7e5dbd0de27ea5addf6475b7d8d9ae42beef868831e82b73853ff8259",
        "6cdef68380948e05730ccccee398d426d03f4527871206e690920c8dd5373745",
        ("consumeAppend", "otherPath", "boundaryDecision", "operationRefused",
         "queryIndependent"),
    ),
    "CVE-2023-50298": http_control(
        "CVE_2023_50298",
        "1735336495cfd0a33af229c48185bd17bfcae25cab5eba1a0f1cf09b57e9713c",
        "6bf8cae82f0b9947c571d0bc7ad343c32b5fe3c97499aa1beda1e57ca02cc49a",
        "5254b0adc913d8e02d4b3a68b8fcbc833b8e607d2c0c93ded652f1cf814217bc",
        ("consumeAppend", "otherPath", "boundaryDecision", "operationRefused",
         "queryIndependent"),
    ),
    "CVE-2023-5031": http_control(
        "CVE_2023_5031",
        "96a9626bb9276ff033d3fe2aaf93e6f9aef256eb082f579fa2f655b4577b0b04",
        "babcb70d37199d482268d374616c47496950cc95b1e72202ffdfdeb6a2c61994",
        "31c580d4b6e14fcf27be94a3a872ea56d707b1225460f38d38cf1e99df9155f7",
        ("consumeAppend", "otherPath", "boundaryDecision", "operationRefused",
         "queryIndependent"),
    ),
    "CVE-2023-5032": http_control(
        "CVE_2023_5032",
        "78cdcc660af9fd7d50225135fd79ee8cac0fc8d63c06eaa5d3df288ddd935bca",
        "1ead7a8740466b6ce9f7ace7ddf1a96bab0252f972eed6d7f06a2cc95050a978",
        "4c25cf9ba05a2dfbc4a1dbdb5849bdb903b7e62f76c64d8ccb8819482d003060",
        ("consumeAppend", "otherPath", "boundaryDecision", "operationRefused",
         "queryIndependent"),
    ),
    "CVE-2023-5033": http_control(
        "CVE_2023_5033",
        "89cb60a7706bbe8d36949bbbf1b60e867e5fa4c1a3b4a17704c8ffb57be897ad",
        "0a35b97e9d1bbcbd24f4c9ef066ae98d696f5b82a83f17368410a4158a02a1d1",
        "c81e81ab45acdcaddb39d489e136c702eca3603f719b8cf7357b8560ea8df385",
        ("consumeAppend", "otherPath", "boundaryDecision", "operationRefused",
         "queryIndependent"),
    ),
    "CVE-2023-5054": http_control(
        "CVE_2023_5054",
        "ebc147a95533a3f5e01b7e9d8e2a8ab60f2c92aeddd35f0e062247f5d370245d",
        "5ab29a177b29470b061cb4c4058efc905b3570810a654917ddff09df784f185c",
        "11daa1057c0ada3570713c2a6e364595db2a99d06625228d5f04b58765842502",
        ("consumeAppend", "otherPath", "boundaryDecision", "operationRefused",
         "queryIndependent"),
    ),
    "CVE-2023-5118": http_control(
        "CVE_2023_5118",
        "e66b16421682d9d381150885a8e8bf74ffbe5230119bbdf64cf2d10caef23248",
        "01ef6a4b31e93f638851f8f6f6422429244f04754a19773f3c2bb5487b257334",
        "9559ae1d1c599dd87be554a4d1164491007bb6ea744bc2da821d0ced43197aee",
        ("consumeAppend", "otherMethod", "otherPath", "boundaryDecision", "operationRefused",
         "queryIndependent"),
    ),
    "CVE-2023-5258": http_control(
        "CVE_2023_5258",
        "0464021403dde9a18b1f5b196bb71556c15d7190b7dc3a145c3fdbf88918a3af",
        "6f91e26143537e2a6e980f7cd2af2881ef0e2410c2ca4213b9e868a610807fec",
        "8ecf2feb077941371e86adfb4ee567b62b2798ceb88c0409364b4b47ee636fe8",
        ("consumeAppend", "otherPath", "boundaryDecision", "operationRefused",
         "queryIndependent"),
    ),
    "CVE-2023-5262": http_control(
        "CVE_2023_5262",
        "c3cc1755bf3abdb0c67bbf717b536be36e22c1387c8809b4b1b9ddc6e6e35ba1",
        "d3a19792a386de2309d1f61d1bdbc9d64dcaf585f9fa9226cf2c09a518d8b085",
        "300ec1823b5c29b90e6df9d28b33bb5756c7fe6d609a706c841d318961820707",
        ("consumeAppend", "otherPath", "boundaryDecision", "operationRefused",
         "queryIndependent"),
    ),
    "CVE-2023-6307": http_control(
        "CVE_2023_6307",
        "9d3d230b84a4f7b16f21cecc6595979c7fed0a8fc780107a2098b23b061657a1",
        "868ff52c16833a5758500ce1b048cdfd8a7c09ffacf874a19f0833e0ee7fbc9f",
        "fc5be9eeec2ae0754bc361d806807549d289dc57d1e3c130d005deb92505f6b0",
        ("consumeAppend", "otherPath", "boundaryDecision", "operationRefused",
         "queryIndependent"),
    ),
    "CVE-2023-6553": http_control(
        "CVE_2023_6553",
        "92b71efb8bb4b7a3dd06316bffb21e1236a684ea2063cfe5ae3e0a83f38a9cb3",
        "1cf103fc5fbfd9aeee194c1be39e9d1477e435e3d8940e1c6114bbe2222db515",
        "a3170fc25b9701098ad9d3b0a710c292021bea9338e8d89a662131ae05ae0146",
        ("consumeAppend", "otherPath", "boundaryDecision", "operationRefused",
         "queryIndependent"),
    ),
    "CVE-2023-6902": http_control(
        "CVE_2023_6902",
        "56b81fb3176a6aaad481302dbf820cb3077b76bfa332b1ee8fca34abf32c7cc0",
        "98088938edac924c8d35c0f30f8a820a53d11d472cb2a3e52695d0590c9a1fc1",
        "5c03233e55d8b07634a45b90e0d40b4749ed43842317cd56f9e935b3f713f481",
        ("consumeAppend", "otherPath", "boundaryDecision", "operationRefused",
         "queryIndependent"),
    ),
    "CVE-2023-6903": http_control(
        "CVE_2023_6903",
        "608801a05b0fed401d57508e86cd8cd0596bce837a8823cddbf29f5e1490b941",
        "b96d8a256351bc25224c283d854b2d5dd6b0bf721f8d1bb736e1957c10bce5d0",
        "1e06457b28f3680385d77ab6eeee462ff067c5641b9056470fdc13e0e79e4ffb",
        ("consumeAppend", "otherPath", "boundaryDecision", "queryDecision", "otherQuery",
         "emptyQuery", "fieldBoundary", "laterFields", "operationRefused", "laterSelected",
         "distinctSlash"),
    ),
    "CVE-2023-7091": http_control(
        "CVE_2023_7091",
        "b148b79e4e768055a356b343045a9aa54bc3e2b81b5de0678d39eb60d140b4eb",
        "90498037cd1147ab21cdf27a2992e4d3305f58949ac7e9c1fc99e1f9a01368e5",
        "6bea49459309830e9d418ccef9fa21ba3d14a068924d1c63050434a7d92d06c4",
        ("consumeAppend", "otherPath", "boundaryDecision", "operationRefused",
         "queryIndependent"),
    ),
    "CVE-2024-0405": http_control(
        "CVE_2024_0405",
        "22390ad54d3101af807d2f85c633eca080dc23c035ee0596e8a4db93c674b3fb",
        "ea4b56b3c903f3a98356d552f1e164867d9a13f60dd891c4162b3b24a732a6b8",
        "87af5f7e33774b226ec4a7010cf81bbfce3f2d463c5987a68054ddcfc61107da",
        ("consumeAppend", "otherPath", "boundaryDecision", "operationRefused",
         "queryIndependent"),
    ),
    "CVE-2024-0545": http_control(
        "CVE_2024_0545",
        "3c4f71d770ca6eed627db3c0fc7adf432e257f649f7654389f21ad0f826163a1",
        "aef2e009c211b5ba1e0e994bbe3770343cce26ee0f26074e4f58c4b9b9febb0c",
        "59728dbc25aaf7bc53ac51c288cb4cfce284e00fdfe7b1c8ee321a4a69b4fd94",
        ("consumeAppend", "otherPath", "boundaryDecision", "operationRefused",
         "queryIndependent"),
    ),
    "CVE-2024-1005": http_control(
        "CVE_2024_1005",
        "16de034fc4f08c1f86ce24159d884c9d128ea899583a3f8fd256a54bd8dc9596",
        "4e976bae37abe2a8ed03a4c06e9ac13d0e8fd61db38315ca2989e1e4d4940367",
        "6183f3ea5885efee2feeb87a6e8fe683dfec963275a5df8dcbff0648d19575bf",
        ("consumeAppend", "otherPath", "boundaryDecision", "operationRefused",
         "queryIndependent", "descendants", "ordinarySibling"),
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
