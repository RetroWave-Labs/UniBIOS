import struct

import pytest
from firmware import firmware

from unibios import BiosImage
from unibios.award import AwardLayout
from unibios.identity import dmi_identity, register_tables
from unibios.model import Module


def test_dmi_bounds_and_privacy():
    records = [bytes((i, 8, i, 0, 1, 2, 3, 4)) + b"Manufacturer\0Product\0Revision\0Serial\0\0" for i in range(3)]
    table = b"".join(records)
    wrapped = b"_AMIDMI_" + bytes(5) + struct.pack("<H", len(table) + 16) + b"\0" + table
    prefixed = b"".join(struct.pack("<H", len(r)) + r for r in records)
    identity = dmi_identity(table)
    assert identity["board"] == {"manufacturer": "Manufacturer", "product": "Product", "version": "Revision"}
    assert "Serial" not in repr(identity)
    assert dmi_identity(wrapped) == dmi_identity(prefixed, prefixed=True) == identity
    assert not dmi_identity(wrapped[:-1])
    assert not dmi_identity(b"\x04\0" + prefixed[2:], prefixed=True)
    assert not dmi_identity(table[:-1])
    assert not dmi_identity(table.replace(b"\x02\x03\x04", b"\x05\x03\x04"))


def test_award_stale_padding_is_readable_only():
    data = bytearray(0x20000)
    for pos, value in [(0x1E060, b"Award test"), (0x1E0C0, b"Hello\0stale"), (0x1EC70, b"BIOS-ID")]:
        data[pos] = len(value) + 1
        data[pos + 1 : pos + 1 + len(value)] = value
    module = Module("award:5000:0", 0x5000, 0, "test", 0, 1, bytes(data), b"X")
    bios = BiosImage(b"X", AwardLayout(b"X", "award-generic", [module], False, {}))
    assert bios.identity()["post"] == "Hello"
    assert "strings" not in bios.describe_module(module)
    assert not bios.layout.writable


def test_register_markers():
    assert register_tables(b"x$$CT\x01Registers\0$$CT\x02truncated") == [{"offset": 1, "name": "Registers"}]


def test_ms6309_runtime_identity():
    bios = BiosImage.parse(firmware("ms6309-38.rom"))
    info = bios.inspect()["identity"]
    assert info["core"] == "062710" and info["setup"] == "AMIBIOS Simple"
    assert info["bios_id"] == "62-0326-000000-00101111-071595-V694V686-1V133001"
    assert info["rom_id"] == "1V133001" and info["chipset"] == "V694V686"
    assert info["post"] == "A6309VMS V3.8 032602"
    assert info["dmi"]["board"]["version"] == "2.0" and info["dmi"]["system"]["version"] == "1.0"
    module = bios.module("00:f0000000")
    table = bios.describe_module(module)["register_tables"][0]
    assert table["name"] == "VIA 82C691 Table" and module.payload.startswith(b"$$CT", table["offset"])


def test_pundit_runtime_and_language():
    bios = BiosImage.parse(firmware("pundit-1006.004-retroweb.rom", "recovery"))
    info = bios.identity()
    assert info["post"].startswith("ASUS P4R8L ACPI BIOS Revision") and info["post_source"].startswith("21:")
    assert info["runtime_post"].startswith("BIOS Date:") and info["runtime_source"].startswith("1b:")
    assert info["dmi"]["system"]["product"] == "Pundit-R" and info["dmi"]["board"]["product"] == "P4R8L"


@pytest.mark.parametrize(
    ("name", "product", "post"),
    [
        ("linutop-stock.rom", "ION603", "Version ADA07LT"),
        ("cuv4x-m-1008.003.rom", "CUV4X-M", "ASUS CUV4X-M"),
        ("k7s5a-stock.rom", "K7S5A", "K7S5A Release"),
        ("msi-x58-8f0.rom", "MSI X58 Pro (MS-7522)", "A7522IMS V8.15"),
    ],
)
def test_board_and_banner(name, product, post):
    info = BiosImage.parse(firmware(name)).identity()
    assert info["dmi"]["board"]["product"] == product
    assert info["post"].startswith(post)
