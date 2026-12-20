import json
import struct

import pytest
from firmware import firmware

from unibios import BiosError, BiosImage
from unibios.cli import main
from unibios.slab import Slab


def directory(names=()):
    metadata = b""
    if names:
        metadata = bytes(33) + b"".join(struct.pack("<BH", 1, 4 + 8 * i) + n + b"\0" for i, n in enumerate(names))
    records = struct.pack("<6I", 0xF0000, 0x80000003, 0x4000, 0x8000, 0x60000, 0x80000002)
    return struct.pack("<HH", 3, 28 + len(metadata)) + records + metadata + b"abcde"


def test_initialized_segments_and_names():
    slab = Slab.parse(directory([b"FIRST", b"RESERVED", b"LAST"]))
    assert slab.extract("FIRST") == slab.extract(0) == b"abc"
    assert slab.segments[1].offset is None
    assert slab.extract("LAST") == b"de"
    assert slab.segments[2].load_address == 0x60000
    with pytest.raises(BiosError, match="no stored"):
        slab.extract("1")
    with pytest.raises(BiosError, match="ambiguous"):
        Slab.parse(directory([b"SAME"] * 3)).extract("SAME")
    assert Slab.parse(directory()).extract("2") == b"de"


def test_bad_directory():
    for payload in (b"", bytes(4), directory()[:-1], directory() + b"x", directory([b"FIRST"])):
        with pytest.raises(BiosError):
            Slab.parse(payload)
    for pos in (2, 4, 8, 62, 64, -6):
        bad = bytearray(directory([b"A", b"B", b"C"]))
        bad[pos] = 0xFF
        if pos == 4:
            bad[4:8] = b"\xff" * 4
        with pytest.raises(BiosError):
            Slab.parse(bytes(bad))


@pytest.mark.parametrize(
    "name,count,stored,segment",
    [
        ("pundit-1006.004-retroweb.rom", 30, 18, "0"),
        ("acer-915g-m5.rom", 33, 21, "RUN_CSEG"),
        ("a4g-0219aa.rom", 33, 21, "RUN_CSEG"),
        ("msi-x58-8f0.rom", 61, 39, "RUN_CSEG"),
    ],
)
def test_main_directory_and_cli(name, count, stored, segment, tmp_path, capsys):
    path = tmp_path / "source.rom"
    path.write_bytes(firmware(name, "recovery" if name.startswith("pundit") else "bios"))
    key = "1b:00000000"
    assert main(["inspect", str(path), "--module", key]) == 0
    slab = json.loads(capsys.readouterr().out)["slab"]
    segments = slab["segments"]
    assert len(segments) == count
    assert sum(s["initialized"] for s in segments) == stored
    assert segments[0]["offset"] == slab["header_size"]
    assert segments[0]["load_address"] == 0xF0000
    out = tmp_path / "runtime"
    assert main(["extract", str(path), key, "--segment", segment, "-o", str(out)]) == 0
    runtime = out.read_bytes()
    assert len(runtime) == 65536 and runtime[0xF400:].startswith(b"AMIBIOS ")
    assert main(["extract", str(path), key, "--segment", "999", "-o", str(out)]) == 1
    assert out.read_bytes() == runtime
    assert BiosImage.parse(path.read_bytes()).module(key).payload[slab["header_size"] :][:65536] == runtime
