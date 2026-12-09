"""Load optional regression fixtures by content from user-supplied archives."""

import hashlib
import json
import lzma
import os
from functools import cache
from pathlib import Path
from unittest import SkipTest

MANIFEST = json.loads(Path(__file__).with_name("corpus.json").read_bytes())


@cache
def _archive_files(root: Path, group: str) -> dict[str, Path]:
    entries = MANIFEST[group].values()
    sizes = {entry["size"] for entry in entries}
    wanted = {entry["sha256"] for entry in entries}
    found = {}
    for directory, _, filenames in os.walk(root):
        for filename in filenames:
            path = Path(directory, filename)
            if not path.is_file() or path.stat().st_size not in sizes:
                continue
            with path.open("rb") as stream:
                digest = hashlib.file_digest(stream, "sha256").hexdigest()
            if digest in wanted:
                found[digest] = path
                wanted.remove(digest)
                if not wanted:
                    return found
    return found


def firmware(name: str, group: str = "bios") -> bytes:
    expected = MANIFEST[group][name]["sha256"]
    variable = f"UNIBIOS_{group.upper()}_DIR"
    directory = os.getenv(variable)
    if not directory:
        raise SkipTest(f"Set {variable} to run tests using {name}")
    root = Path(directory)
    path = root / name
    if not path.is_file():
        match = _archive_files(root, group).get(expected)
        if match is None:
            raise SkipTest(f"Optional fixture {name} is missing from {variable}")
        path = match
    data = path.read_bytes()
    assert hashlib.sha256(data).hexdigest() == expected, f"SHA-256 mismatch for {name}"
    return lzma.decompress(data) if name.endswith(".xz") else data
