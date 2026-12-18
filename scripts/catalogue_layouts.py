"""Keep the public SDK layouts in step with the reviewed catalogue."""
import json
import tomllib
from pathlib import Path

from catalogue_evidence import evidence

# These holds describe the current source independently of the earlier
# migration ledger. Compatibility compilation is still useful for regressions.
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
LINK = "[Patch inputs and recorded results](http-request-filter/README.md)"
STATUS = {
    "blocked": "**Blocked.** Resolve the recorded hold before release.",
    "pending": "Pending migration review.",
    "unlisted": "Outside the original inventory. Needs separate intake.",
    "qualified": "The ledger records a qualified earlier release.",
    "published": "The ledger records a published earlier release.",
}


def read(path):
    if path.is_symlink() or path.resolve() != path or not path.is_file():
        raise ValueError(f"expected a regular file at {path}")
    return path.read_text(encoding="utf-8")


def description(adapter):
    """The opening paragraph of the advisory page is the editable summary."""
    parts = read(adapter.parent / "README.md").split("\n\n", 3)
    if (len(parts) < 3 or not parts[0].startswith("# ") or parts[2] != LINK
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
        'compatibility.sdk_requirement = "1.0.0"',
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


def package_readme(name, *, historical, revised=False):
    page = f"""# {name} package inputs

Use [candidate.json](candidate.json) for the SDK and source digests and
[epatch.toml.in](epatch.toml.in) for the known schema 1 fields. See the
[patch page](../README.md) for migration status, measurements and proof links.
These files describe an unsigned candidate.

From the repository root, use the [pinned SDK](../../../../docs/sdk-catalogue.md)
and a new output directory outside the checkout.

```sh
python3 -B scripts/prepare-sdk-catalogue.py --advisory {name} \\
  --sdk "$sdk" --output "$work/project"
```

The [release format](../../../../docs/epatch-standard.md) defines the separate
Runtime package and signed proof bundle.
"""
    if revised:
        page += "\nThe current SDK source is [guard.rs](guard.rs). Review it separately from the original source.\n"
    if name in GUARD_HOLDS:
        page += f"\n**Do not deploy.** {GUARD_HOLDS[name]} See [guard limits](guard.md).\n"
    if historical:
        page += """
## Historical Proof V1 rebuild

The local `proof/` inputs and `rebuild.sh` reproduce the earlier artifact.
Keep its SDK pin separate from the candidate SDK. Use Linux x86-64 GNU,
Rust 1.93.1 through Rustup, a GNU C linker, Bubblewrap with user namespaces
and the [original SDK archive](https://raw.githubusercontent.com/eden-dev-inc/cve/737fb1f1c9ff19e4c45293c537d33d0a1a32a45f/sdk/releases/1.0.0/eden-epatch-sdk-1.0.0.tar.gz).
From this directory, choose a new output path.

```sh
bash rebuild.sh /path/to/eden-epatch-sdk-1.0.0.tar.gz /path/to/new/patch.bin
```

The rebuild checks the SDK, compiler, source and output digests. The
[source proof checks](../../../../proof/README.md) apply to their recorded inputs.
"""
    return page.encode()


def adapter_page(adapter, row, title, http3):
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
        f'`{row["module"]}` uses `{row["profile"]}` with ABI {row["abi_version"]}.',
        STATUS[row["migration"]], "",
        "- [Runtime manifest inputs](epatch/epatch.toml.in) and [SDK and source digests](epatch/candidate.json)",
        "- [Original source](src/lib.rs) and [original build metadata](patch.toml)",
        "- [Prepare this candidate](../../../docs/sdk-catalogue.md) with "
        f"`--advisory {advisory}`. See the [release format](../../../docs/epatch-standard.md).",
    ]
    if http3:
        lines.append("- The SDK build checks compatibility only. A release needs the closed HTTP/3 producer.")
    if (adapter / "epatch/guard.rs").exists():
        read(adapter / "epatch/guard.md")
        lines.append("- [Current SDK source](epatch/guard.rs) supersedes the earlier candidate. "
                     "Collect fresh evidence for these bytes.")
        if advisory not in GUARD_HOLDS:
            lines.append("- [Request scope and limits](epatch/guard.md)")
    if advisory in GUARD_HOLDS:
        read(adapter / "epatch/guard.md")
        lines.append(f"- **Do not deploy.** {GUARD_HOLDS[advisory]} See [guard limits](epatch/guard.md).")
    if row["migration"] == "blocked":
        lines.append(f"- Look up `{advisory}` in the [migration ledger](../../../docs/epatch-migration.csv).")
    lines += ["", "### Proofs and measurements", "", *evidence(adapter, row), END]
    return (before + "\n".join(lines) + after).encode()


def layouts(root: Path, records, candidate_bytes, http3_profile, *, write=False):
    """Verify every path before allowing writes, including previously absent files."""
    changes = {}
    for name, (row, _) in records.items():
        adapter = root / "cve" / name / "http-request-filter"
        try:
            summary = description(adapter)
            title = tomllib.loads(read(adapter / "patch.toml"))["patch"]["title"]
            http3 = row["profile"] == http3_profile
            expected = {
                "epatch/README.md": package_readme(name, historical=row["migration"] != "unlisted",
                                                   revised=(adapter / "epatch/guard.rs").exists()),
                "epatch/candidate.json": candidate_bytes(row),
                "epatch/epatch.toml.in": authoring(row, title, summary, http3),
                "README.md": adapter_page(adapter, row, title, http3),
            }
            for relative, data in expected.items():
                path = adapter / relative
                if path.resolve() != path or path.is_symlink() or (path.exists() and not path.is_file()):
                    raise ValueError(f"unsafe layout path {relative}")
                if not path.exists() or path.read_bytes() != data:
                    changes[path] = data
        except (KeyError, ValueError, OSError) as exc:
            raise ValueError(f"{name}: {exc}") from exc
    if changes and not write:
        paths = ", ".join(str(path.relative_to(root)) for path in changes)
        raise ValueError(f"stale catalogue layouts (run --write-layouts): {paths}")
    for path, data in changes.items():
        path.parent.mkdir(exist_ok=True)
        path.write_bytes(data)
    return len(changes)
