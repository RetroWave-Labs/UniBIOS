import json
import struct

import pytest
from firmware import firmware

from unibios import BiosError, BiosImage
from unibios.acpi import extract_table, tables
from unibios.cli import main


def table(signature, body):
    hdr = struct.pack("<4sIBB6s8sI4sI", signature, 36 + len(body), 2, 0, b"OEM", b"TABLE   ", 1, b"INTL", 5)
    raw = bytearray(hdr + body)
    raw[9] = -sum(raw) & 255
    return bytes(raw)


def test_keys_and_bounds():
    first = table(b"SSDT", b"aaa" + table(b"DSDT", b"nested"))
    second = table(b"SSDT", b"bbb")
    payload = b"prefix" + first + b"\0" + second + second[:-1]
    result = tables(payload)
    assert [t.key for t in result] == ["SSDT:0", "SSDT:1"]
    assert result[0].offset == 6 and result[0].oem_id == "OEM" and result[0].oem_table_id == "TABLE"
    assert result[0].checksum_valid
    assert extract_table(payload, "ssdt:1") == second
    with pytest.raises(BiosError, match="Ambiguous"):
        extract_table(payload, "SSDT")
    with pytest.raises(BiosError, match="No ACPI"):
        extract_table(payload, "DSDT")
    assert not tables(b"DSDT" + bytes(40))
    assert not tables(second.replace(b"INTL", b"\x04\x05\x06\x07"))
    assert not tables(second[:-2])
    assert not tables(first[:-1] + b"!")[0].checksum_valid


def test_ms6309_has_two_distinct_dsdts():
    bios = BiosImage.parse(firmware("ms6309-38.rom"))
    for key, size in (("10:00000000", 10727), ("28:00000000", 10695)):
        m = bios.module(key)
        info = bios.describe_module(m)["acpi"]
        assert len(info) == 1 and info[0]["checksum_valid"]
        assert info[0]["length"] == size and info[0]["oem_table_id"] == "APOLLO-P"
        assert extract_table(m.payload, "DSDT") == m.payload


def test_acer_embedded_tables(tmp_path, capsys):
    path = tmp_path / "input.rom"
    path.write_bytes(firmware("acer-915g-m5.rom"))
    key = "1b:00000000"
    assert main(["inspect", str(path), "--module", key]) == 0
    records = json.loads(capsys.readouterr().out)["acpi"]
    assert len([r for r in records if r["signature"] == "SSDT"]) == 6
    out = tmp_path / "result.aml"
    assert main(["extract", str(path), key, "--acpi", "SSDT", "-o", str(out)]) == 1
    assert not out.exists()
    assert main(["extract", str(path), key, "--acpi", "DSDT", "-o", str(out)]) == 0
    data = out.read_bytes()
    assert data.startswith(b"DSDT") and len(data) == 15798 and sum(data) % 256 == 0
    assert BiosImage.parse(path.read_bytes()).verify()["status"] == "verified"


def test_award_templates():
    bios = BiosImage.parse(firmware("linutop-stock.rom"))
    records = tables(bios.module("award:4003:0").payload)
    assert [(r.signature, r.checksum_valid) for r in records] == [("RSDT", False), ("FACP", False), ("DSDT", True)]
