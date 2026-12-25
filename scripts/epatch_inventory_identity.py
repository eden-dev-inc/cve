"""Shared inputs and canonical identity for a catalogue release."""

from hashlib import sha256
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MIGRATION = ROOT / "docs/epatch-migration.csv"
SUPPLEMENT = ROOT / "docs/epatch-supplement.csv"
SOURCE_PINS = ("pinned_module_sha256", "pinned_project_tree_sha", "pinned_sdk_sha256")

SIGNED_INPUTS = ("runtime.tar", "proof.json", "build-inputs.tar", "bundle.json")
PUBLISHER_INPUTS = ("targets.json", "publisher-statement.json", "publisher-source.tar")

# The extension is optional so the pinned migration snapshot and pending
# proof journals keep their original identities. Only approved rows opt in.
RUNTIME_MODE = "without_lean"
RUNTIME_PINS = ("coverage_sha256", "publisher_source_sha256",
                "publisher_public_key_sha256", "organization_public_key_sha256")
RUNTIME_RECEIPTS = ("registry_version_metadata_sha256", "registry_download_receipt_sha256",
                    "organization_countersignature_sha256")
RUNTIME_COLUMNS = ("release_mode", *RUNTIME_PINS, *RUNTIME_RECEIPTS)


def inventory_row_sha256(row):
    """Preserve existing attempt identities when adding empty extension columns."""
    if not any(row.get(k) for k in RUNTIME_COLUMNS):
        row = {k: v for k, v in row.items() if k not in RUNTIME_COLUMNS}
    canonical = json.dumps(row, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return sha256(canonical.encode("utf-8")).hexdigest()
