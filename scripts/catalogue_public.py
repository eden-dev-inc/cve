"""Verify the active catalogue, observations and article links without executing patch code."""

import csv
from hashlib import sha256
import io
import json
from pathlib import Path
import re
import subprocess
from urllib.parse import unquote, urlsplit

from catalogue_layouts import GUARD_HOLDS, WITHDRAWN, read
from catalogue_sdk import SDK_ARCHIVE, SDK_MANIFEST
import local_projects

ROOT = Path(__file__).resolve().parents[1]
ARTICLE = re.compile(r"(?:CVE_\d{4}_\d{4,}|GHSA_(?:[0-9a-z]{4}_){2}[0-9a-z]{4})\.md")
SIGNATURE = re.compile(r"reproduction-pack\.sig|pack-signature\.json|BEGIN [A-Z ]+ KEY", re.I)
RETIRED = re.compile(
    r"native_http(?:3)?_v\d|native-http-v3|eden_http_remediation_v3|"
    r"epatch/(?:guard\.rs|prepared\.rs|proof/|rebuild\.sh)|"
    r"case-studies/modules/|modules/(?:CVE|GHSA)-[^ ]+\.rs|"
    r"deployment\.json|http-request-filter/(?:patch\.toml|Cargo\.toml|api\.md)|"
    r"(?:sdk-revisions|abi-candidates)\.json|gen-epatch-layouts|"
    r"(?:sphinx-preview|local-checks)-1\.0\.0|CLI 2\.(?:10\.6|22\.6|38\.[01])\b|"
    r"original source snapshot|historical (?:proof|artifact|comparison|build|timing)|"
    r"recorded fixture comparison|earlier (?:proof|artifact|comparison|measurement)|"
    r"(?m:^\| (?:Evidence status|Test environment|Eden release and module version|Tested at) \|)|"
    r"(?m:^## (?:Measured comparison|Signed module authority|Performance trace|Complete native module source))",
    re.I,
)
ADAPTER_FILES = {
    "README.md", "module.toml", "epatch/README.md", "epatch/epatch.toml.in",
    "epatch/candidate.json", "epatch/guard.md",
}
CONTROL_FIELDS = ["advisory", "source_sha256", "artifact_sha256", "controls_passed",
                  "controls_sha256", "sdk_archive_sha256", "sdk_manifest_sha256", "patch_version"]


PREVIEW_RECORD = local_projects.PREVIEW_RECORD.name
CLI_RECORD = local_projects.CLI_RECORD.name
ORIGINAL_RELEASE = local_projects.ORIGINAL_RELEASE.name
CONTROL_RELEASE = "cli-controls-2.41.1.json"
CONTROL_CHECKS = "local-checks-2.41.1.csv"
ROUTED_RELEASE = "cli-routed-2.41.1.json"
ROUTED_CHECKS = "local-routed-2.41.1.csv"
ROUTED_SERVICE = "service-checks-2.41.1.csv"
RELEASE_RECORD = local_projects.RELEASE_RECORD.name
AIOHTTP_RECORD = "aiohttp-compatibility.json"
AIOHTTP_SHA256 = "610273b22e017d4312fbee682e753048c4bf8af0020825e9937c81fe5c73c3bb"
# Each manifest stays pinned to its own revision. See proof/README.md.
LISTENER_PROJECTS = "36ac779ec999f172788ee428ea495ba0185e4ec51fa73c17fa908b504249a3cb"
CLI_PROJECTS = "6016f3b3b250af42866f70dd9e4a958342f7323e0559eeae8b644282deba21f4"
ORIGINAL_PROJECTS = "c79285da7cf94fcff550898f6f215dcad4e13cd889d938057fc51239e6f69b07"
CONTROL_PROJECTS = "c770f51336b08e0e2aad9eda63580a8ca76082056f1e3112a2ea425ed002d615"
ENCODING_PROJECTS = "3513b0d7fabfbafd6a5b3fc2e2dd8ff3eb37c6ac96406e086ff54d7162ba072d"
ENCODING_MANIFEST = {"manifest_sha256": ENCODING_PROJECTS, "regular_files": 2434, "sdk_links": 301}
CURRENT_PROJECTS = "bc4be8b6c8536d2cd2acb760ae55f1895487734a67c30a8ec3dd03e6bc296be1"
ROUTED_PROJECTS = "82758bc2d17540d50516390fce46ef44fc5c5ed17b85d9a9d9d230ac2959f8b1"
# Select only independently reviewed measurements. Changed inputs require a new run.
PREVIEW_SHA256 = "ec5b01e7a296f352bca56e8c53151594c7f253b87c11339e8861fbd4b0154956"
CLI_SHA256 = "8ead69a45315ef2904aeb322cd534c7957e221f2362c45380356aecf0cfd0b64"
ORIGINAL_SHA256 = "045ea13a6cffb79269b83072a862218af41da6d64988d6db17ef4fe33d9db40c"
CONTROL_SHA256 = "9b323f66838e6bcfa06f76db51b1ccb6658bfe843d6624ece87f5206daff0506"
RELEASE_SHA256 = "2199857c931c34ba88f6745807812def4e8e841e0d15cd6fe5541c965a032c9d"
ROUTED_SHA256 = "3c5078130c9369a292d3ac768d44502b17aee5d1e165d78827c7582ad3cff23a"
CLI_CSV = ("sdk-catalogue.csv", "local-controls.csv", local_projects.LOCAL_CHECKS.name)
PREVIEW_CSV = (local_projects.PREVIEW_CHECKS.name, "sdk-control-results.csv", local_projects.PREVIEW.name)
PROOF_CSV = (*CLI_CSV, *PREVIEW_CSV, CONTROL_CHECKS, ROUTED_CHECKS, ROUTED_SERVICE)
# The originals are recoverable at the recorded revisions. A shallow checkout
# has the current indexes only. Never compare their bytes to an earlier run.
ORIGINAL_INDEXES = {
    "sdk-catalogue.csv": "2359f741073a7657c2146e8e3d47d468cbcd843a22b2d503ee9de5fb76685fc1",
    "local-controls.csv": "789a406866c8e45e1100c06a6f9f68e68ea8db667633d01467871e7e403ad3d8",
}
ENCODING_INDEXES = {
    "sdk-catalogue.csv": "a0f03ef0f2203bbe15763153b7cdd6192b27f8fad92681981df439613155e43e",
    "local-controls.csv": "9a0b935ea01e014588391fdcc4dd8a9619ee6472b93658c630af52f2f561e527",
}
CURRENT_INDEXES = {
    "sdk-catalogue.csv": "e91a6f60089a234fa072d7e7bc53e85bcc653cb23d1d4d966e451333e6fdc55b",
    "local-controls.csv": "76358f8a39c20459d68d37059a672ef9c7849d96165d391bf1a7c5cbcce271e7",
}


def reviewed_record(proof, name, pin, schema, files, hashes):
    """Verify the selected run and only the inputs it actually measured."""
    raw = local_projects.read(proof / name)
    if sha256(raw).hexdigest() != pin:
        raise ValueError(f"{name}: unreviewed identities or results")
    receipt = json.loads(raw)
    if (receipt["schema"] != schema or receipt["project_files"] != files
            or receipt["sdk"]["archive_sha256"] != SDK_ARCHIVE
            or receipt["sdk"]["manifest_sha256"] != SDK_MANIFEST):
        raise ValueError(f"{name}: measured inputs differ from the catalogue or SDK")
    if receipt["proof_files_sha256"] != hashes:
        raise ValueError(f"{name}: observations differ from the reviewed record")
    return receipt


def verify_preview_record(root, files):
    """Check the active CLI run and preserve independent historical receipts."""
    proof = root / "proof"
    hashes = {name: sha256(local_projects.read(proof / name)).hexdigest() for name in PROOF_CSV}
    if any(hashes[name] != pin for name, pin in CURRENT_INDEXES.items()):
        raise ValueError("catalogue observations differ from the reviewed project indexes")
    measured = ENCODING_INDEXES | {local_projects.LOCAL_CHECKS.name: hashes[local_projects.LOCAL_CHECKS.name]}
    if hashes[ROUTED_SERVICE] != "7e19c3b5b4fa1fb9da6099a2b0b87fa3be8e82770ca62fc8832b6d589bb555cd":
        raise ValueError(f"{ROUTED_SERVICE}: observations differ from the historical Service results")
    routed = {
        ROUTED_CHECKS: hashes[ROUTED_CHECKS],
        "local-controls.csv": "139134381ff694f3b66f0dd5be60aefb5a97b8d814823d705c9ed4e244e97ad9",
        "sdk-catalogue.csv": "4fbe7019022827e2ae5e714803e3a000d375f6d827ef83d0209a7b03af4a14a2",
    }
    controls = {
        CONTROL_CHECKS: hashes[CONTROL_CHECKS],
        "local-controls.csv": "98f1bcfc35e45660a08680fad264dffb339f26cc3d9b90d22684de89fa73ef97",
        "sdk-catalogue.csv": routed["sdk-catalogue.csv"],
    }
    original = ORIGINAL_INDEXES | {local_projects.PREVIEW_CHECKS.name: hashes[local_projects.PREVIEW_CHECKS.name]}
    listener = original | {name: hashes[name] for name in PREVIEW_CSV}
    original_inputs = files | {"manifest_sha256": ORIGINAL_PROJECTS}
    cli_inputs = files | {"manifest_sha256": CLI_PROJECTS}
    listener_inputs = files | {"manifest_sha256": LISTENER_PROJECTS}
    release = reviewed_record(proof, RELEASE_RECORD, RELEASE_SHA256, "eden.catalogue.local-release.v1",
                              files, measured)
    reviewed_record(proof, ROUTED_RELEASE, ROUTED_SHA256, "eden.catalogue.local-release.v1",
                    files | {"manifest_sha256": ROUTED_PROJECTS}, routed)
    reviewed_record(proof, CONTROL_RELEASE, CONTROL_SHA256, "eden.catalogue.local-release.v1",
                    files | {"manifest_sha256": CONTROL_PROJECTS}, controls)
    first = reviewed_record(proof, ORIGINAL_RELEASE, ORIGINAL_SHA256, "eden.catalogue.local-release.v1",
                            original_inputs, original)
    local = reviewed_record(proof, CLI_RECORD, CLI_SHA256, "eden.catalogue.local-preview.v1", cli_inputs, original)
    receipt = reviewed_record(proof, PREVIEW_RECORD, PREVIEW_SHA256, "eden.catalogue.preview.v1",
                              listener_inputs, listener)
    table = local_projects.SPHINX_CHECKS.name
    installed = reviewed_record(
        proof, local_projects.SPHINX_RECORD.name, local_projects.SPHINX_SHA256,
        "eden.catalogue.listener-release.v1", files,
        {table: sha256(local_projects.read(proof / table)).hexdigest(),
         local_projects.LOCAL_CHECKS.name: hashes[local_projects.LOCAL_CHECKS.name]})
    if any(installed[k] != release[k] for k in ("cli", "sdk", "catalogue_revision")):
        raise ValueError("The released image and offline results require the same CLI, SDK and projects")
    if (files["manifest_sha256"] != ENCODING_PROJECTS
            or release["cli"] != first["cli"] or release["sdk"] != first["sdk"]
            or release["sdk"] != local["sdk"] or local["sdk"] != receipt["sdk"]):
        raise ValueError("measured inputs differ from the catalogue or SDK")

    signed = receipt.get("signed_file_check")
    if signed is not None:
        checks = csv.DictReader(io.StringIO(read(proof / local_projects.LOCAL_CHECKS.name)))
        matching = [row for row in checks if row["advisory"] == signed["advisory"]]
        if (len(matching) != 1 or signed["profile"] != "http1-sdk-isolated-v1"
                or any(signed[field] != matching[0][field] for field in ("patch_version", "artifact_sha256"))):
            raise ValueError("signed preview differs from the measured CLI executable")
    return {"cli": release["cli"]["version"], "listener_cli": receipt["cli"]["version"],
            "sphinx_release": installed["sphinx"]["version"],
            "sphinx": receipt["sphinx"]["version"]}


def control_results(records, root=ROOT, *, projects=None):
    """Bind the additional control groups to their driver, source, version and SDK."""
    driver = root / "proof/sdk-controls.rs"
    names = re.findall(r'"(CVE-[0-9]{4}-[0-9]{4,}|GHSA-[a-z0-9-]+)"', read(driver))
    driver_digest = sha256(driver.read_bytes()).hexdigest()
    reader = csv.DictReader(io.StringIO(read(root / "proof/sdk-control-results.csv")))
    if reader.fieldnames != CONTROL_FIELDS or not names or len(set(names)) != len(names):
        raise ValueError("invalid SDK control groups or result columns")
    results = {}
    for item in reader:
        name = item["advisory"]
        if name not in records or name in results or None in item or None in item.values():
            raise ValueError(f"{name}: unexpected SDK control result")
        row = records[name][0]
        if (row["source_sha256"] != item["source_sha256"] or driver_digest != item["controls_sha256"]
                or row["candidate_version"] != item["patch_version"] or item["sdk_archive_sha256"] != SDK_ARCHIVE
                or item["sdk_manifest_sha256"] != SDK_MANIFEST
                or not re.fullmatch("[a-f0-9]{64}", item["artifact_sha256"])
                or not re.fullmatch("[1-9][0-9]*", item["controls_passed"])):
            raise ValueError(f"{name}: stale SDK control evidence")
        if projects is not None:
            for field in ("preview_artifact_sha256", "cli_artifact_sha256"):
                if projects[name][field] not in (None, item["artifact_sha256"]):
                    raise ValueError(f"{name}: CLI, preview or SDK controls used different artifacts")
        results[name] = item
    if set(names) != results.keys():
        raise ValueError("SDK control groups and results differ")
    return results


def check_article(path, text, row, project=None):
    """Allow advisory facts and current source links, never a copied implementation or receipt."""
    if (RETIRED.search(text) or SIGNATURE.search(text) or re.search(r"\b[0-9a-fA-F]{64}\b|```(?:rust|json)", text)):
        raise ValueError(f"{path}: stale claim, implementation reference, digest or signature")
    if row is None:
        if "**Advisory only.**" not in text or "](../../projects/" in text or "](../../cve/" in text:
            raise ValueError(f"{path}: report-only advisory must not claim a project")
        return
    name = row["advisory"]
    if (project and (project["refusal_cases"] or project["edit_cases"])
            and "Only continuation is covered." in text):
        raise ValueError(f"{path}: update the case study to match the project's controls")
    if (f"](../../{row['source']})" not in text or f"](../../cve/{name}/README.md)" not in text
            or (row["notice"] and row["notice"] not in text)
            or (row["migration"] == "blocked" and "**Blocked.**" not in text)
            or ((name in GUARD_HOLDS or name in WITHDRAWN) and "Do not deploy." not in text)):
        raise ValueError(f"{path}: restore current source and advisory limitations")


def check_links(path, text, root, anchors):
    """Check repository-local Markdown targets and heading fragments."""
    text = re.sub(r"^```[^\n]*\n.*?^```\s*$", "", text, flags=re.M | re.S)
    for link in re.findall(r"\]\(([^)\s]+)\)", text):
        parsed = urlsplit(link)
        if parsed.scheme or parsed.netloc:
            continue
        target = (path.parent / unquote(parsed.path)).resolve() if parsed.path else path
        if not target.is_relative_to(root) or not target.exists():
            raise ValueError(f"{path}: broken repository link {link}")
        if parsed.fragment and target.suffix == ".md":
            if target not in anchors:
                headings = re.findall(r"^#{1,6}\s+(.+)$", read(target), re.M)
                anchors[target] = {re.sub(r"[^\w -]", "", h.lower()).replace(" ", "-") for h in headings}
            if unquote(parsed.fragment) not in anchors[target]:
                raise ValueError(f"{path}: broken heading link {link}")


def verify_adapter(folder, row, evidence_files):
    """A module can have one current source and independently reviewed evidence."""
    allowed = set(ADAPTER_FILES)
    if row["source"].startswith("cve/"):
        allowed.add("src/lib.rs")
    for path in folder.rglob("*"):
        if path.is_symlink():
            raise ValueError(f"unexpected link in advisory {path}")
        if path.is_dir():
            continue
        relative = path.relative_to(folder).as_posix()
        if relative == "README.md":
            continue
        if not relative.startswith("http-request-filter/"):
            raise ValueError(f"unexpected advisory file {path}")
        child = relative.split("/", 1)[1]
        if child in allowed:
            continue
        if re.fullmatch(r"proof/[A-Za-z][A-Za-z0-9_]*\.lean", child):
            continue
        if child.startswith("evidence/") and (child[9:] in evidence_files
                                               or re.fullmatch(r"evidence/observations/[^/]+\.json", child)):
            continue
        raise ValueError(f"unexpected module file or signature sidecar {path}")


def check_project_paths(root):
    """Bind the regular project files in path-component order and verify each SDK link."""
    output = subprocess.check_output(
        ["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard", "--", "projects"],
        cwd=root,
    )
    allowed = {"Cargo.toml", "LICENSE", "README.md", "epatch.example.toml", "patch.toml",
               "rust-toolchain.toml", "sdk", "src/lib.rs", "vectors.json"}
    manifest = sha256()
    files = links = 0
    for path in sorted(Path(name) for name in output.decode().split("\0") if name):
        full = root / path
        if len(path.parts) < 3 or not (full.exists() or full.is_symlink()):
            continue
        member = "/".join(path.parts[2:])
        if path.parts[1] != "sdk" and member not in allowed:
            raise ValueError(f"unexpected project file or signature sidecar {path}")
        if member == "sdk":
            if not full.is_symlink() or full.readlink() != Path("../sdk"):
                raise ValueError(f"unexpected project SDK link {path}")
            links += 1
            continue
        digest = sha256(local_projects.read(full)).hexdigest()
        manifest.update(f"{digest}  {path.as_posix()}\n".encode())
        files += 1
    return {"regular_files": files, "sdk_links": links, "manifest_sha256": manifest.hexdigest()}


def check_preview_authoring(root):
    """Keep active rehearsal inputs on the same SDK as the CLI without loading any study code."""
    folder = root / "evals"
    target = json.loads(read(folder / "rounds/sphinx-013.json")).get("target")
    if (not isinstance(target, dict) or target.get("sdk_sha256") != SDK_ARCHIVE
            or target.get("sdk_manifest_sha256") != SDK_MANIFEST
            or target.get("workspace") != "local-http1-author"
            or read(folder / "http-013/patch.toml").encode() != local_projects.PROFILE):
        raise ValueError("Sphinx 0.13 rehearsal and catalogue SDK inputs differ")
    starter = read(folder / "starter.rs")
    if "eden_gateway_remediation::http1::Request" not in starter or RETIRED.search(starter):
        raise ValueError("Sphinx 0.13 starter must use the protocol SDK")


PRODUCT_VERSION = re.compile(
    r"\b(?:CLI|Sphinx(?: Full)?|SDK|Registry(?: Data API)?)\s+v?\d+\.\d+(?:\.\d+)?\b", re.I,
)


def check_page(path, text, root):
    """Reject unbound digests and superseded instructions on current catalogue pages."""
    if RETIRED.search(text):
        raise ValueError(f"{path}: stale implementation or release reference")
    if path.is_relative_to(root / "cve") or path.is_relative_to(root / "projects"):
        if SIGNATURE.search(text):
            raise ValueError(f"{path}: unbound signature on catalogue page")
        if set(re.findall(r"\b[0-9a-fA-F]{64}\b", text)) - {SDK_ARCHIVE, SDK_MANIFEST}:
            raise ValueError(f"{path}: unexpected digest on catalogue page")
    skill = path.is_relative_to(root / "skills") or path.is_relative_to(root / "evals/skills")
    if skill and "projects/README.md#check-your-tools)" not in text:
        raise ValueError(f"{path}: link to the shared tool check")
    relative = path.relative_to(root)
    if (skill or relative.parts[0] in {"README.md", "CONTRIBUTING.md", ".github"}
            or relative in {Path("projects/README.md"), Path("projects/INDEX.md"), Path("docs/case-studies/TEMPLATE.md")}
            or relative.match("projects/*/README.md") or relative.match("cve/*/*/epatch/README.md")
            or (relative.parent == Path("docs") and relative.suffix == ".md")):
        if PRODUCT_VERSION.search(text):
            raise ValueError(f"{path}: use release metadata or the shared tool check for product versions")


def check_aiohttp_compatibility(root):
    """Bind the direct receiver and emulator comparison to the exact inputs it measured."""
    raw = local_projects.read(root / "proof" / AIOHTTP_RECORD)
    if sha256(raw).hexdigest() != AIOHTTP_SHA256:
        raise ValueError("Reproduce and review the ordinary aiohttp comparison")
    record = json.loads(raw)
    driver = local_projects.read(root / "scripts/check-aiohttp-traffic.py")
    if sha256(driver).hexdigest() != record["script_sha256"]:
        raise ValueError("The aiohttp receiver or its inputs changed. Repeat both comparisons.")
    report = json.loads(local_projects.read(root / "proof" / local_projects.CURRENT_RECORD.name))
    emulator = record["emulator"]
    if emulator["cli"] != report["cli"] or emulator["sdk_sha256"] != report["sdk_archive_sha256"]:
        raise ValueError("Recheck the aiohttp modules with the selected CLI and SDK")
    for name, result in emulator["checks"].items():
        if any(result[key] != report["checks"][name][key]
               for key in ("source_sha256", "artifact_sha256", "patch_version")):
            raise ValueError(f"{name}: recheck ordinary aiohttp requests for the current module")


def verify_public_tree(records, evidence_files, projects, root=ROOT):
    """Check all maintained paths. The vendored SDK has a separate exact member check."""
    files = check_project_paths(root)
    if files["manifest_sha256"] != CURRENT_PROJECTS:
        raise ValueError("project contents differ from the reviewed catalogue")
    # The release used an earlier tree. Its reviewed manifest is independent of
    # the current checkout, which includes later editors and revised guards.
    measured = verify_preview_record(root, ENCODING_MANIFEST)
    target = local_projects.release_target()
    measured.update(sphinx_release_cli=measured["cli"], cli=target["cli"]["version"],
                    sphinx_target=target["sphinx"]["version"],
                    sphinx_target_cli=target.get("listener_cli", target["cli"])["version"]
                    if "listener_sha256" in target else None)
    check_preview_authoring(root)
    articles = root / "docs/case-studies"
    article_index = read(articles / "README.md")
    for path in articles.iterdir():
        if path.name in ("README.md", "TEMPLATE.md", "SCOPE-AND-DISPOSITIONS.md"):
            continue
        if not ARTICLE.fullmatch(path.name) or f"]({path.name})" not in article_index:
            raise ValueError(f"unexpected or unindexed article file {path}")
        name = path.stem.replace("_", "-")
        entry = records.get(name)
        check_article(path, read(path), entry[0] if entry else None, projects.get(name))
    for name, (row, _) in records.items():
        verify_adapter(root / "cve" / name, row, evidence_files)
    proof_files = {AIOHTTP_RECORD, "README.md", "lean-toolchain", "sdk-controls.rs", PREVIEW_RECORD, CLI_RECORD,
                   RELEASE_RECORD, ORIGINAL_RELEASE, CONTROL_RELEASE, ROUTED_RELEASE,
                   local_projects.SPHINX_RECORD.name, local_projects.SPHINX_CHECKS.name,
                   local_projects.SERVICE_CHECKS.name, local_projects.BRANCH_RECORD.name,
                   local_projects.CURRENT_RECORD.name, local_projects.RELEASE_TARGET.name,
                   local_projects.ROUTE_SAMPLES.name, local_projects.PRIOR_CHECKS.name, *PROOF_CSV}
    if "listener_sha256" in target:
        proof_files.add(local_projects.TARGET_LISTENER.name)
    if {p.name for p in (root / "proof").iterdir()} != proof_files:
        raise ValueError("unexpected or missing proof record")
    check_aiohttp_compatibility(root)
    control_results(records, root, projects=projects)
    for folder, names in (("cve", {"README.md", "patch-titles.json", "patch-title-policy.md"}),
                          ("projects", {".gitignore", "README.md", "INDEX.md", "CHANGELOG.md",
                                        "PREVIEW.md", "VERSION", "epatch.example.toml.in"})):
        for path in (root / folder).iterdir():
            if path.is_symlink() or (path.is_file() and path.name not in names):
                raise ValueError(f"unexpected catalogue record {path}")
    anchors = {}
    pages = [root / "README.md", root / "CONTRIBUTING.md", root / ".github/pull_request_template.md"]
    for folder in ("docs", "skills", "proof", "cve"):
        pages.extend((root / folder).rglob("*.md"))
    pages.extend((root / "evals").glob("*.md"))
    pages.extend((root / "evals/skills").glob("*/SKILL.md"))
    pages.extend((root / "projects").glob("*.md"))
    pages.extend(path for path in (root / "projects").glob("*/README.md") if path.parent.name != "sdk")
    for path in sorted(pages):
        text = read(path)
        check_page(path, text, root)
        check_links(path, text, root, anchors)
    return measured
