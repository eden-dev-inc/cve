"""Shared inputs and canonical identity for a catalogue release."""

from hashlib import sha256
import json

SIGNED_INPUTS = ("runtime.tar", "proof.json", "build-inputs.tar", "bundle.json")
PUBLISHER_INPUTS = ("targets.json", "publisher-statement.json", "publisher-source.tar")


def inventory_row_sha256(row):
    """Digest every CSV field as sorted, compact UTF-8 JSON."""
    canonical = json.dumps(row, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return sha256(canonical.encode("utf-8")).hexdigest()
