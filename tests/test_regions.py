import json
import struct

import pytest
from firmware import firmware
from test_ami import ami7_image

from unibios import BiosImage
from unibios.cli import main


def test_escd_bounds_and_checksums():
    data = bytearray(ami7_image())
    start = 0x3A000
    block = bytearray(512)
    block[:4] = b"\x55\xaa\x01\xcb"
    struct.pack_into("<H", block, 10, 64)
    block[64:70] = b"\x08\0ACFG"
    block[-1] = -sum(block) % 256
    data[start : start + 512] = block
    good = BiosImage.parse(bytes(data))
    assert good.regions()[0]["records"][0]["checksum_valid"]
    assert good.region_changes(good) == []
    data[start + 100] ^= 1
    bad = BiosImage.parse(bytes(data))
    assert "ESCD container" in bad.verify()["warnings"][0]
    assert good.region_changes(bad)[0]["changed_bytes"] == 1
    for pos, value in [(2, 0xFF), (10, 0xFF), (65, 2), (66, 0)]:
        corrupt = data.copy()
        corrupt[start + pos] = value
        assert BiosImage.parse(bytes(corrupt)).regions()[0]["records"] == []


def test_ms6309_update_erases_persistent_area(tmp_path, capsys):
    before, after = tmp_path / "before.rom", tmp_path / "after.rom"
    before.write_bytes(firmware("ms6309-36.rom"))
    after.write_bytes(firmware("ms6309-38.rom"))
    assert main(["diff", str(before), str(after)]) == 0
    data = json.loads(capsys.readouterr().out)
    persistent, boot = data["region_changes"]
    assert persistent["key"] == "persistent" and persistent["changed_bytes"] == 12229
    assert "warning" in persistent and persistent["after"]["erased"]
    assert boot["key"] == "boot" and boot["changed_bytes"] == 4470
    dmi, escd = persistent["before"]["records"]
    assert dmi["start"] == 0x38000 and dmi["checksum"] == "word-le" and dmi["checksum_valid"]
    assert escd["start"] == 0x3A000 and escd["checksum"] == "byte" and escd["checksum_valid"]
    corrupt = bytearray(before.read_bytes())
    corrupt[0x39FFF] ^= 1
    bios = BiosImage.parse(bytes(corrupt))
    assert "DMI container" in bios.verify()["warnings"][0]
    assert "warning" not in BiosImage.parse(after.read_bytes()).region_changes(bios)[0]


@pytest.mark.parametrize(("name", "group"), [("acer-915g-m5.rom", "bios"), ("pundit-flash-backup.rom.xz", "recovery")])
def test_ami8_block_directory(name, group):
    image = firmware(name, group)
    nvram, boot = BiosImage.parse(image).inspect()["regions"]
    assert nvram["end"] == boot["start"] == 0x70000
    escd, dmi = nvram["records"]
    assert escd["start"] == 0x6C010 and escd["checksum_valid"]
    assert dmi["start"] == 0x6D010 and dmi["name"] == "DMI system"
    corrupt = bytearray(image)
    corrupt[0x6D006] ^= 1
    assert not BiosImage.parse(bytes(corrupt)).regions()[0]["records"]


def test_award_persistent_slots():
    pcm = BiosImage.parse(firmware("pcm5825-readback.rom"))
    assert [r["start"] for r in pcm.regions()[0]["records"]] == [0x39000, 0x3A000]
    blank = BiosImage.parse(firmware("pcm5825-v1.rom"))
    assert blank.regions()[0]["erased"]
    linutop = BiosImage.parse(firmware("linutop-stock.rom"))
    assert linutop.regions()[0]["end"] == 0x10000
    assert pcm.region_changes(linutop) == []
