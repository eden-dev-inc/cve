"""Keep the public SDK layouts in step with the reviewed catalogue."""
import csv
import json
import re
import tomllib
from pathlib import Path

from catalogue_sdk import SDK_ARCHIVE, sdk_version
from epatch_inventory_identity import SUPPLEMENT

ROOT = Path(__file__).resolve().parents[1]

WITHDRAWN = {"CVE-2026-116606"}
# A capability declaration alone cannot authorize a correction. Review the exact
# source and field scope before adding a project here.
EDIT_PROJECTS = {
    "CVE-2021-44228": ("log4j-jndi-lookup-guard", "99770c0220954abe18b071ca8e7b416ce0c6c82abd5331bbe9aa39607927504a"),
}
GUARD_HOLDS = {
    "CVE-2026-0342": "A body marker cannot verify the identity provider's signature.",
    "CVE-2026-130807": "Every request is refused. TLS shutdown needs a transport fix.",
    "CVE-2026-136280": "Every request is refused. Connection cleanup requires lifecycle state.",
    "CVE-2026-137827": "Authority bounds cannot establish concurrency safety in the HTTP/2 host lookup.",
    "CVE-2026-137884": "Every request is refused. Mapping lifetime requires server state.",
    "CVE-2026-138782": "A semantic method check cannot inspect the original HTTP/2 pseudo-headers.",
    "CVE-2026-138785": "Every request is refused. Worker pool safety requires server state.",
    "CVE-2026-39987": "The HTTP write fixture cannot establish authentication of a terminal WebSocket.",
}

START = "<!-- sdk-catalogue -->"
END = "<!-- /sdk-catalogue -->"
LINK = "[Module and release limits](http-request-filter/README.md)"
STATUS = {
    "blocked": "**Blocked.** Resolve the recorded hold before release.",
    "pending": "Pending migration review.",
    None: "No ledger entry. Separate release intake required.",
    "qualified": "The ledger records a qualified release. Check the exact digest.",
    "published": "The ledger records a published release. Check the exact digest.",
}


def read(path):
    if path.is_symlink() or path.resolve() != path or not path.is_file():
        raise ValueError(f"expected a regular file at {path}")
    return path.read_text(encoding="utf-8")


def read_module(adapter):
    """Read the module declaration and validate optional public model IDs."""
    metadata = tomllib.loads(read(adapter / "module.toml"))
    if "generation_models" in metadata:
        models = metadata["generation_models"]
        part = r"[A-Za-z0-9][A-Za-z0-9_.+-]*"
        if (not isinstance(models, list) or not models
                or any(not isinstance(item, str) or len(item) > 160
                       or not re.fullmatch(rf"{part}(?:/{part})*(?::{part})?", item) for item in models)
                or len(set(models)) != len(models)):
            raise ValueError("generation_models must be a nonempty list of unique public model IDs")
    return metadata


def model_section(models):
    """Keep self-reported authorship separate from verification and licensing."""
    if not models:
        return ""
    entries = "\n".join(f"- `{model}`" for model in models)
    return f"\n\n## Models used to write this patch\n\nReported by the author.\n\n{entries}"


def runtime_readme(body, notice, *, models=()):
    """Carry the full patch notice in the Runtime README, whose LICENSE is only an identifier."""
    preface = ("\n\n## Patch license\n\n"
               "The following license covers the Eden-authored patch code. "
               "The SDK and third-party components retain their own terms and notices.\n\n")
    data = (body.rstrip("\n") + model_section(models) + preface).encode("utf-8") + notice
    if len(data) > 128 * 1024:
        raise ValueError("Runtime README.md with the patch notice exceeds 128 KiB")
    return data


def reviewed_editor(row):
    """Accept only the reviewed HTTP/1 callback, including at receipt recovery."""
    pin = EDIT_PROJECTS.get(row.get("advisory"))
    return (pin is not None and (row.get("module"), row.get("source_sha256")) == pin
            and row.get("profile") == "native-http-proof-v1"
            and type(row.get("abi_version")) is int and row["abi_version"] == 1
            and row.get("entrypoint") == "eden_http_proof_remediation_v1"
            and type(row.get("required_capabilities")) is int and row["required_capabilities"] == 15)


def eligibility(row):
    """Local test support and release intake are independent."""
    name = row["advisory"]
    if name in WITHDRAWN:
        return "withdrawn", "Withdrawn after a bypass. Do not deploy. A replacement needs independent review."
    guard = GUARD_HOLDS.get(name)
    if row["profile"] == "http3-native-incremental-v1":
        return "http3", "Use the HTTP/3 producer and semantic tests." + (f" {guard}" if guard else "")
    if guard:
        return "guard_hold", guard
    if name in EDIT_PROJECTS:
        if not reviewed_editor(row):
            raise ValueError(f"{name}: review the updated edit source and field scope before generating a project")
        return "local", "Block by default. Sanitize only eligible unsigned plain text on a compatible listener."
    if row["required_capabilities"] & 4:
        if name == "CVE-2025-29927":
            return "edits", "Held. The listener does not authorize edits to this application header."
        return "edits", "Held for review of edit scope and final request delivery."
    if not (row["profile"] == "native-http-proof-v1" and row["abi_version"] == 1
            and row["entrypoint"] == "eden_http_proof_remediation_v1"
            and row["required_capabilities"] in (3, 11)):
        raise ValueError(f"{name}: unsupported local profile")
    return "local", "Build and test locally. Review scope and release status before use."


def project_name(row):
    name = row["module"]
    if not re.fullmatch(r"[a-z0-9]+(?:-[a-z0-9]+)*", name) or name == "sdk":
        raise ValueError(f'{row["advisory"]}: invalid project name')
    return name


def current_source(row, state):
    """One canonical file per callback, including sources outside local HTTP/1."""
    if state == "local":
        return Path("projects") / project_name(row) / "src/lib.rs"
    return Path("cve") / row["advisory"] / "http-request-filter/src/lib.rs"


def description(adapter):
    """The opening paragraph of the advisory page is the editable summary."""
    parts = read(adapter.parent / "README.md").split("\n\n", 3)
    if (len(parts) < 3 or not parts[0].startswith("# ") or parts[2].rstrip() != LINK
            or not 10 <= len(parts[1].encode()) <= 2000 or parts[1] != parts[1].strip()
            or not parts[1].isprintable()):
        raise ValueError("expected a one-paragraph plain text summary and patch link")
    return parts[1]


def authoring(row, title, summary, http3):
    """Emit only known Runtime fields. A private release supplies the rest."""
    quote = json.dumps
    permissions = ["refuse"]
    if row["required_capabilities"] & 4:
        permissions.append("edit")
    lines = [
        "# Unsigned inputs. Append the reviewed release fields before building a Runtime TAR.",
        f'schema_version = {row["schema_version"]}',
        f'name = {quote(row["module"])}',
        f'version = {quote(row["candidate_version"])}',
        f"title = {quote(title)}",
        f"summary = {quote(summary, ensure_ascii=False)}",
        f'advisory = {quote(row["advisory"])}',
        'kind = "rust_module"',
        'protocol = "http"',
        'license = "MIT"',
        f'permissions = {quote(permissions)}',
        'signatures = []',
        '',
        'remediation.version = 1',
        f'remediation.profile = {quote(row["profile"])}',
    ]
    if not http3:
        lines.append('remediation.native_transport = "http1"')
    lines.extend([
        f'remediation.policy.required_capabilities = {row["required_capabilities"]}',
        '',
        f'compatibility.sdk_requirement = {quote(sdk_version())}',
        'compatibility.stage = "request"',
        f'compatibility.capabilities = {row["required_capabilities"]}',
        'compatibility.required_inputs = 0',
        f'compatibility.entrypoint = {quote(row["entrypoint"])}',
        '',
        f'compatibility.native_manifest.version = {1 if http3 else 3}',
        'compatibility.native_manifest.target = "x86_64-unknown-linux-gnu"',
        f'compatibility.native_manifest.source_sha256 = {quote(row["source_sha256"])}',
        f'compatibility.native_manifest.abi_symbol = {quote(row["entrypoint"])}',
        f'compatibility.native_manifest.abi_version = {row["abi_version"]}',
        'compatibility.native_manifest.state_bytes = 0',
    ])
    return ("\n".join(lines) + "\n").encode()


def package_readme(row, state, action):
    name = row["advisory"]
    lines = [
        f"# {name} package inputs", "",
        f"[Source](../../../../{row['source']}) · [Scope and limits](../README.md)", "",
        STATUS[row["migration"]], "",
    ]
    if name in GUARD_HOLDS:
        lines.extend(["**Do not deploy.** See the [guard limits](guard.md).", ""])
    if row["notice"] and state != "withdrawn":
        lines.extend([row["notice"], ""])
    if state == "local":
        project = f"projects/{project_name(row)}"
        lines.extend([
            "## Build and test locally", "",
            f"Start with the [CLI project](../../../../{project}/README.md).",
            "[Check your tools](../../../../projects/README.md#check-your-tools), then run these commands from the repository root.", "",
            "```sh", f"project={project}", 'eden patch build "$project"', 'eden patch test "$project"',
            "```", "",
            "Local checks need no sign-in, release manifest or proof bundle.",
            f"The optional [isolated release example](../../../../{project}/epatch.example.toml)",
            "uses `http1-sdk-isolated-v1`.", "",
        ])
    else:
        lines.extend([action, ""])
    lines.extend([
        "## Prepare native release inputs", "",
        f"The native release profile is `{row['profile']}` with ABI {row['abi_version']}.",
        f"Use the protocol SDK with archive SHA-256 `{SDK_ARCHIVE}`.",
        "Check [candidate.json](candidate.json) for the source and SDK digests.",
        "[epatch.toml.in](epatch.toml.in) contains the known Runtime fields.",
        "The inputs are unsigned and confer no deployment or publication approval.", "",
        "Follow the [offline instructions](../../../../docs/sdk-catalogue.md) to obtain the SDK.",
        "From the repository root, choose a new output directory outside the checkout.", "",
        "```sh",
        f"python3 -B scripts/prepare-sdk-catalogue.py --advisory {name} \\",
        '  --sdk "$sdk" --output "$work/project"',
        "```", "",
        "See the [package standard](../../../../docs/epatch-standard.md) for the separate",
        "Runtime package and signed proof bundle.",
    ])
    return ("\n".join(lines) + "\n").encode()


def advisory_page(row, title, summary, state, action, *, models=()):
    name = row["advisory"]
    source = row["source"]
    links = [f"[Source](../../{source})"]
    if state == "local":
        links.append(f"[CLI project](../../projects/{project_name(row)}/README.md)")
    links.append(f'[Advisory references](../../docs/case-studies/{name.replace("-", "_")}.md)')
    lines = [f"# {title}", "", summary, "", LINK, "", " · ".join(links), ""]
    if name in GUARD_HOLDS:
        lines += ["**Do not deploy.**"]
    if row["notice"] and state != "withdrawn":
        lines += [row["notice"]]
    lines += [action, STATUS[row["migration"]]]
    return ("\n".join(lines) + model_section(models) + "\n").encode()


def adapter_page(adapter, row, title, http3, state, action, source_path, supplemental):
    """Replace the marked section only. Keep hand-authored notes and links."""
    path = adapter / "README.md"
    previous = read(path) if path.exists() else f"# {title}\n"
    if previous.count(START) != previous.count(END) or previous.count(START) > 1:
        raise ValueError("damaged SDK section markers")
    if not previous.startswith("# "):
        raise ValueError("missing adapter heading")
    if START in previous:
        before, _, tail = previous.partition(START)
        _, marker, after = tail.partition(END)
        if not marker:
            raise ValueError("misordered SDK section markers")
    else:
        header, sep, body = previous.partition("\n")
        before, after = header + "\n\n", sep + body
    advisory = row["advisory"]
    version = row["candidate_version"]
    protocol = "HTTP/3" if http3 else "HTTP/1"
    lines = [
        START, f'## [{advisory}](../README.md) · {protocol} · unsigned {version}', "",
        STATUS[row["migration"]], "",
    ]
    if state == "local":
        lines.extend([
            f"Start with the [CLI project](../../../projects/{project_name(row)}/README.md).",
            "Build and test the callback locally without a proof bundle.",
            "Optional private packaging uses `http1-sdk-isolated-v1`.", "",
        ])
    lines.append(f"- [Source](../../../{source_path}) · [Module declaration](module.toml)")
    if state == "local":
        lines.append("- Review the [case and refusal counts](../../../projects/INDEX.md) before use.")
        if reviewed_editor(row):
            lines.append("- " + action)
    else:
        lines.append("- " + ("**Do not deploy.** " if advisory in GUARD_HOLDS else "") + action)
    if row["notice"] and state != "withdrawn":
        lines.append("- " + row["notice"])
    if (adapter / "epatch/guard.md").exists() or advisory in GUARD_HOLDS:
        read(adapter / "epatch/guard.md")
        lines.append("- [Request scope and limits](epatch/guard.md)")
    if row["migration"] == "blocked":
        if advisory in supplemental:
            lines.append(f"- Look up `{advisory}` in the [supplemental ledger](../../../docs/epatch-supplement.csv).")
        else:
            lines.append(f"- Look up `{advisory}` in the [migration ledger](../../../docs/epatch-migration.csv).")
    lines += [
        "", f"Native release inputs use `{row['profile']}` with ABI {row['abi_version']}.",
        "Use the [protocol SDK](../../../docs/sdk-catalogue.md) pinned in [candidate.json](epatch/candidate.json).", "",
        "- [Native Runtime manifest](epatch/epatch.toml.in) and [offline build](epatch/README.md)",
        "- [Release format and evidence requirements](../../../docs/epatch-standard.md)",
        "", "An unsigned build or a local test grants no proof, verification tier or publication approval.", END,
    ]
    return (before + "\n".join(lines) + after).encode()


def source_index(records):
    lines = [
        "# Advisory sources", "",
        "Each advisory links to one maintained source and its release limits.",
        "The [project index](../projects/INDEX.md) lists local control counts and compile-only modules.",
        "An empty ledger entry needs separate release intake. All versions below are unsigned inputs.", "",
        "| Advisory | Source | Version | Use | Release intake |", "| --- | --- | --- | --- | --- |",
    ]
    for name, (row, _) in records.items():
        state, _ = eligibility(row)
        profile = {"local": "CLI", "http3": "HTTP/3", "guard_hold": "Hold",
                   "withdrawn": "Withdrawn", "edits": "Edit review held"}[state]
        if state == "local" and reviewed_editor(row):
            profile = "CLI · Block or Sanitize"
        if state == "http3" and name in GUARD_HOLDS:
            profile += " · Hold"
        lines.append(f"| [{name}]({name}/README.md) | [{row['module']}](../{row['source']}) | "
                     f"{row['candidate_version']} | {profile} | {row['migration'] or 'No ledger entry'} |")
    return ("\n".join(lines) + "\n").encode()


def layouts(root: Path, records, candidate_bytes, http3_profile, *, write=False):
    """Verify every path before allowing writes, including previously absent files."""
    supplemental = {entry["advisory"] for entry in csv.DictReader(read(SUPPLEMENT).splitlines())}
    changes = {}
    for name, (row, source) in records.items():
        adapter = root / "cve" / name / "http-request-filter"
        try:
            summary = description(adapter)
            module = read_module(adapter)
            title = module["title"]
            http3 = row["profile"] == http3_profile
            state, action = eligibility(row)
            source_path = current_source(row, state)
            if row["source"] != str(source_path) or read(root / source_path).encode() != source:
                raise ValueError("source differs from the checked module")
            expected = {
                adapter.parent / "README.md": advisory_page(row, title, summary, state, action,
                                                           models=module.get("generation_models")),
                adapter / "epatch/README.md": package_readme(row, state, action),
                adapter / "epatch/candidate.json": candidate_bytes(row),
                adapter / "epatch/epatch.toml.in": authoring(row, title, summary, http3),
                adapter / "README.md": adapter_page(adapter, row, title, http3, state, action, source_path, supplemental),
            }
            for path, data in expected.items():
                relative = path.relative_to(root)
                if path.resolve() != path or path.is_symlink() or (path.exists() and not path.is_file()):
                    raise ValueError(f"unsafe layout path {relative}")
                if not path.exists() or path.read_bytes() != data:
                    changes[path] = data
        except (KeyError, ValueError, OSError) as exc:
            raise ValueError(f"{name}: {exc}") from exc
    index = root / "cve/README.md"
    if index.is_symlink() or index.resolve() != index:
        raise ValueError("unsafe index path")
    if not index.exists() or index.read_bytes() != source_index(records):
        changes[index] = source_index(records)
    if changes and not write:
        paths = ", ".join(str(path.relative_to(root)) for path in changes)
        raise ValueError(f"stale catalogue layouts (run --write-layouts): {paths}")
    for path, data in changes.items():
        path.parent.mkdir(exist_ok=True)
        path.write_bytes(data)
    return len(changes)
