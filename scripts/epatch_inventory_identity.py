"""Canonical identity for an exact CSV catalogue row."""

from hashlib import sha256
import json


def inventory_row_sha256(row):
    """Digest every CSV field as sorted, compact UTF-8 JSON."""
    canonical = json.dumps(row, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return sha256(canonical.encode("utf-8")).hexdigest()
