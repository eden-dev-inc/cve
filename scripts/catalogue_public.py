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


PREVIEW_RECORD = "preview-2.38.2.json"
# Verify this pin against the independent build and observation receipts before changing it.
PREVIEW_SHA256 = "ec5b01e7a296f352bca56e8c53151594c7f253b87c11339e8861fbd4b0154956"
PROOF_CSV = ("sdk-catalogue.csv", "local-controls.csv", "sdk-control-results.csv",
             local_projects.LOCAL_CHECKS.name, local_projects.PREVIEW.name)


def verify_preview_record(root, files):
    """The reviewed preview identifies one build, one test window and its exact observations."""
    proof = root / "proof"
    raw = local_projects.read(proof / PREVIEW_RECORD)
    if sha256(raw).hexdigest() != PREVIEW_SHA256:
        raise ValueError("unreviewed preview identities or results")
    receipt = json.loads(raw)
    if (receipt["schema"] != "eden.catalogue.preview.v1" or receipt["project_files"] != files
            or receipt["sdk"]["archive_sha256"] != SDK_ARCHIVE
            or receipt["sdk"]["manifest_sha256"] != SDK_MANIFEST):
        raise ValueError("preview inputs differ from the catalogue or SDK")
    hashes = {name: sha256(local_projects.read(proof / name)).hexdigest() for name in PROOF_CSV}
    if receipt["proof_files_sha256"] != hashes:
        raise ValueError("preview observations differ from the reviewed record")
    signed = receipt.get("signed_file_check")
    if signed is not None:
        checks = csv.DictReader(io.StringIO(read(proof / local_projects.LOCAL_CHECKS.name)))
        matching = [row for row in checks if row["advisory"] == signed["advisory"]]
        if (len(matching) != 1 or signed["profile"] != "http1-sdk-isolated-v1"
                or any(signed[field] != matching[0][field] for field in ("patch_version", "artifact_sha256"))):
            raise ValueError("signed preview differs from the measured CLI executable")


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


def check_article(path, text, row):
    """Allow advisory facts and current source links, never a copied implementation or receipt."""
    if (RETIRED.search(text) or SIGNATURE.search(text) or re.search(r"\b[0-9a-fA-F]{64}\b|```(?:rust|json)", text)):
        raise ValueError(f"{path}: stale claim, implementation reference, digest or signature")
    if row is None:
        if "**Advisory only.**" not in text or "](../../projects/" in text or "](../../cve/" in text:
            raise ValueError(f"{path}: report-only advisory must not claim a project")
        return
    name = row["advisory"]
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


def check_page(path, text, root):
    """Reject unbound digests and superseded instructions on current catalogue pages."""
    if RETIRED.search(text):
        raise ValueError(f"{path}: stale implementation or release reference")
    if path.is_relative_to(root / "cve") or path.is_relative_to(root / "projects"):
        if SIGNATURE.search(text):
            raise ValueError(f"{path}: unbound signature on catalogue page")
        if set(re.findall(r"\b[0-9a-fA-F]{64}\b", text)) - {SDK_ARCHIVE, SDK_MANIFEST}:
            raise ValueError(f"{path}: unexpected digest on catalogue page")
    if path.is_relative_to(root / "skills") or path.is_relative_to(root / "evals/skills"):
        if "0.1.0" not in text or "2.38.2" not in text:
            raise ValueError(f"{path}: review the CLI and patch version")


def verify_public_tree(records, evidence_files, projects, root=ROOT):
    """Check all maintained paths. The vendored SDK has a separate exact member check."""
    files = check_project_paths(root)
    verify_preview_record(root, files)
    check_preview_authoring(root)
    articles = root / "docs/case-studies"
    article_index = read(articles / "README.md")
    for path in articles.iterdir():
        if path.name in ("README.md", "TEMPLATE.md", "SCOPE-AND-DISPOSITIONS.md"):
            continue
        if not ARTICLE.fullmatch(path.name) or f"]({path.name})" not in article_index:
            raise ValueError(f"unexpected or unindexed article file {path}")
        entry = records.get(path.stem.replace("_", "-"))
        check_article(path, read(path), entry[0] if entry else None)
    for name, (row, _) in records.items():
        verify_adapter(root / "cve" / name, row, evidence_files)
    proof_files = {"README.md", "lean-toolchain", "sdk-controls.rs", PREVIEW_RECORD, *PROOF_CSV}
    if {p.name for p in (root / "proof").iterdir()} != proof_files:
        raise ValueError("unexpected or missing proof record")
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
