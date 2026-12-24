"""Exact protocol SDK shared by the offline producer and CLI projects."""

from functools import cache
from hashlib import sha256
import json
from pathlib import Path

SDK_ARCHIVE = "def44899f6c666976475eadae33c494198dd44749f7cea55273e7905798dc22c"
SDK_ARCHIVE_BYTES = 42066
SDK_MANIFEST = "43d48745abd33d554daa66fe23a09d14897db0ccc60caa041594bb4436aee7ac"


@cache
def sdk_version():
    """Use the release identity authenticated by the catalogue manifest pin."""
    path = Path(__file__).resolve().parents[1] / "projects/sdk/release.json"
    if path.is_symlink() or path.resolve() != path or not path.is_file():
        raise ValueError("expected the vendored SDK release manifest")
    raw = path.read_bytes()
    if sha256(raw).hexdigest() != SDK_MANIFEST:
        raise ValueError("SDK manifest digest mismatch")
    return json.loads(raw)["version"]
