import hashlib
import json
import struct
from pathlib import Path

import pytest

from unibios import BiosError, BiosImage
from unibios.cli import main
from unibios.microcode import Bank, parse_patch
from unibios.pci import inspect_rom


def synthetic_ami7() -> bytes:
    """Build a small AMI7 record chain with an independent test implementation."""
    size = 256 * 1024
    image = bytearray(b"\xff" * size)
    head_end = size - 0x8000
    header = head_end - 22
    end = head_end - 32
    body = b"synthetic runtime"
    record = bytearray(struct.pack("<IIHHHBBI", len(body), 0, 65535, 65535, len(body), 2, 0x80, 0) + body)
    record[4] = -sum(record) & 255
    image[end - len(record) : end] = record
    address = 0x100000 - size + end - len(record) + 8
    image[header - 2 : header] = bytes((5, 10))
    image[header:head_end] = b"AMIBIOSC0700" + struct.pack("<HIHH", 4, 0, address % 16, address // 16)
    checksum = -sum(struct.unpack_from("<8I", image, end)) & 0xFFFFFFFF
    struct.pack_into("<I", image, header + 14, checksum)
    image[head_end : head_end + 4] = b"KEEP"
    image[-0x4000:] = bytes(0x4000)
    return bytes(image)


def option(last=True, vendor=0x1234, pnp=True):
    image = bytearray(512)
    image[:3] = b"\x55\xaa\x01"
    struct.pack_into("<HH", image, 24, 32, 80 if pnp else 0)
    image[32:36] = b"PCIR"
    struct.pack_into("<HH", image, 36, vendor, 0x5678)
    struct.pack_into("<H", image, 42, 24)
    struct.pack_into("<H", image, 48, 1)
    image[53] = 128 if last else 0
    if pnp:
        image[80:86] = b"$PnP\x01\x02"
        image[89] = -sum(image[80:112]) & 255
    image[-1] = -sum(image) & 255
    return bytes(image)


def patch(revision=6, extended=False):
    size = 2048
    blob = bytearray(size)
    data_size = 1968 if extended else 0
    struct.pack_into("<9I", blob, 0, 1, revision, 0x07012000, 0x632, 0, 1, 0, data_size, size if extended else 0)
    checksum = -sum(struct.unpack_from("<12I", blob)) & 0xFFFFFFFF
    struct.pack_into("<I", blob, 16, checksum)
    if extended:
        start = 48 + data_size
        check = (0x632 + checksum - 0x633 - 1) & 0xFFFFFFFF
        struct.pack_into("<8I", blob, start, 1, 0, 0, 0, 0, 0x633, 1, check)
        struct.pack_into("<I", blob, start + 4, -sum(struct.unpack_from("<8I", blob, start)) & 0xFFFFFFFF)
    return bytes(blob)


def test_verify_emulation_unsupported(tmp_path, capsys):
    image = tmp_path / "synthetic.rom"
    image.write_bytes(synthetic_ami7())
    assert main(["verify", str(image), "--emulate"]) == 2
    result = json.loads(capsys.readouterr().out)
    assert result["status"] == result["decompressor"]["status"] == "partial"
    assert result["decompressor"]["modules"] == []
    assert "decompressor" not in BiosImage.parse(image.read_bytes()).verify()


def test_transaction_and_readback():
    base = synthetic_ami7()
    bios = BiosImage.parse(base)
    assert bios.layout.writable
    assert bios.apply([]) == base
    rom = option()
    other = option(vendor=0x1235)
    operations = [{"op": "insert", "kind": 32, "data": b} for b in (rom, other)]
    plan = bios.plan(operations)
    result = BiosImage.parse(plan.image)
    assert [m.ident for m in result.modules[1:]] == [0x56781234, 0x56781235]
    assert result.modules[0].payload == bios.modules[0].payload
    assert result.data[-0x8000:] == base[-0x8000:]
    assert result.verify()["payload_diagnostics"] == []
    restored = result.apply([{"op": "remove", "target": m.key} for m in result.modules[1:]])
    assert restored == base
    with pytest.raises(BiosError, match="SHA-256"):
        result.plan([{"op": "replace", "target": result.modules[1].key, "sha256": "wrong", "data": rom}])
    with pytest.raises(BiosError, match="identifier"):
        result.plan([{"op": "replace", "target": result.modules[1].key, "data": other}])
    with pytest.raises(BiosError):
        bios.plan(operations + [operations[0]])


def test_multi_image_and_pnp():
    assert [v.vendor for v in inspect_rom(option(False) + option(vendor=0x1235))] == [0x1234, 0x1235]
    with pytest.raises(BiosError, match="signature"):
        inspect_rom(option(False))
    broken = bytearray(option())
    broken[90] ^= 1
    broken[-1] = (broken[-1] + 1) & 255 if broken[90] == 0 else (broken[-1] - 1) & 255
    with pytest.raises(BiosError, match="PnP"):
        inspect_rom(bytes(broken))
    with pytest.raises(BiosError, match="checksum"):
        inspect_rom(option()[:-1] + b"\x01")
    with pytest.raises(BiosError, match="final"):
        inspect_rom(option() + bytes(512))


def test_undi_requires_an_intact_pointed_header():
    def rom_with_undi(pointer=144, length=22, loader=256, checksum=0):
        rom = bytearray(option())
        struct.pack_into("<H", rom, 0x16, pointer)
        struct.pack_into("<4s6B4H4s", rom, 144, b"UNDI", length, 0, 0, 0, 1, 2, loader, 128, 256, 512, b"PCIR")
        rom[149] = (checksum - sum(rom[144:166])) & 255
        rom[-1] = -sum(rom[:-1]) & 255
        return bytes(rom)

    image = inspect_rom(rom_with_undi())[0]
    assert image.role == "Network option ROM" and image.undi
    assert image.undi.revision == "2.1.0" and image.undi.loader_offset == 256
    assert image.undi.offset == 144 and image.undi.stack_bytes == 128
    assert image.undi.data_bytes == 256 and image.undi.code_bytes == 512
    for data in (rom_with_undi(length=16), rom_with_undi(loader=512), rom_with_undi(checksum=1)):
        image = inspect_rom(data)[0]
        assert image.undi is None and image.warning and "UNDI" in image.warning
        assert image.role == "PCI option ROM"
    image = inspect_rom(rom_with_undi(pointer=0))[0]
    assert image.undi is None and image.warning is None


def test_chained_pnp_products(tmp_path, capsys):
    rom = bytearray(option())
    rom[47] = 2  # Network controller.
    rom[224:241] = b"iPXE\0Sector Zero\0"
    for offset, next_header, name in ((80, 112, 224), (112, 144, 229), (144, 0, 224)):
        rom[offset : offset + 6] = b"$PnP\x01\x02"
        struct.pack_into("<H", rom, offset + 6, next_header)
        struct.pack_into("<H", rom, offset + 16, name)
        rom[offset + 9] = 0
        rom[offset + 9] = -sum(rom[offset : offset + 32]) & 255
    rom[-1] = 0
    rom[-1] = -sum(rom) & 255

    bios = BiosImage.parse(synthetic_ami7())
    path = tmp_path / "chained.rom"
    path.write_bytes(bios.apply([{"op": "insert", "kind": 32, "data": bytes(rom)}]))
    assert main(["inspect", str(path)]) == 0
    row = next(line for line in capsys.readouterr().out.splitlines() if line.startswith("20:56781234"))
    assert row.endswith("Network option ROM (iPXE, Sector Zero)")
    assert main(["inspect", str(path), "--module", "20:56781234"]) == 0
    (image,) = json.loads(capsys.readouterr().out)["option_rom"]
    assert image["pnp_headers"] == 3
    assert image["products"] == ["iPXE", "Sector Zero"]
    assert image["product"] == "iPXE"


def test_additional_pci_device_binding(tmp_path, capsys):
    rom = bytearray(option())
    struct.pack_into("<HHB", rom, 40, 32, 28, 3)
    struct.pack_into("<HH", rom, 64, 0x9876, 0)
    rom[47] = 2  # PCI base class for network controllers.
    struct.pack_into("<H", rom, 96, 120)
    rom[89] = 0
    rom[89] = -sum(rom[80:112]) & 255
    rom[120:128] = b"NetBoot\0"
    rom[-1] = 0
    rom[-1] = -sum(rom) & 255
    assert inspect_rom(bytes(rom))[0].additional_devices == (0x9876,)
    src = BiosImage.parse(synthetic_ami7())
    result = src.apply([{"op": "insert", "kind": 32, "ident": "0x98761234", "data": bytes(rom)}])
    assert BiosImage.parse(result).verify()["warnings"] == []
    path = tmp_path / "pci.rom"
    path.write_bytes(result)
    assert main(["inspect", str(path)]) == 0
    row = next(line for line in capsys.readouterr().out.splitlines() if line.startswith("20:98761234"))
    assert "1234:5678, 1234:9876" in row
    assert "Network option ROM (NetBoot)" in row
    assert "selector" not in row


def test_cli_inspect_multi_image_and_unknown_module(tmp_path, capsys):
    source = BiosImage.parse(synthetic_ami7())
    pci = option(False) + option(False) + option(vendor=0x0009)
    path = tmp_path / "multi.rom"
    path.write_bytes(
        source.apply([{"op": "insert", "kind": 32, "data": pci}, {"op": "insert", "kind": 0x77, "data": b"?"}])
    )
    assert main(["inspect", str(path)]) == 0
    rows = capsys.readouterr().out.splitlines()
    pci_row = next(row for row in rows if row.startswith("20:56781234"))
    assert pci_row.count("1234:5678") == 1 and "0009:5678" in pci_row
    assert next(row for row in rows if row.startswith("77:00000000")).endswith("Unknown module")


def test_patch_headers_extended_signatures_and_slots():
    p = parse_patch(patch(extended=True))
    assert p.signatures == ((0x632, 0), (0x633, 1))
    update = patch()
    extended = patch(7, extended=True)
    b = Bank.parse(update + bytes(8))
    b.edit("replace", hashlib.sha256(update).hexdigest(), extended)
    b.edit("add", None, update)
    assert b.pack() == extended + update + bytes(8)
    assert b.describe()["coverage"] == {"00000632/legacy": 7, "00000633/0": 7}
    b.edit("remove", hashlib.sha256(extended).hexdigest(), None)
    assert b.pack() == update + bytes(8)
    bad = bytearray(extended)
    bad[-1] ^= 8
    with pytest.raises(BiosError, match="extended"):
        parse_patch(bytes(bad))
    bad[10] ^= 1
    with pytest.raises(BiosError, match="payload checksum"):
        parse_patch(bytes(bad))


def test_ami_trailing_empty_microcode_slot():
    data = patch() + bytes(2048) + bytes(8)
    bank = Bank.parse(data)
    assert bank.slots == [parse_patch(patch()), None]
    assert bank.pack() == data
    bank.edit("add", None, patch(7))
    assert bank.pack() == patch() + patch(7) + bytes(8)
    bank = Bank.parse(data)
    bank.edit("remove", parse_patch(patch()).sha256, None)
    assert bank.pack() == bytes(8)
    with pytest.raises(BiosError):
        Bank.parse(patch() + bytes(2048) + patch(7) + bytes(8))


def test_far_pointer_directory():
    prefix = struct.pack("<HHHHH", 10, 0x4000, 2058, 0x4000, 0xFFFF)
    bank = Bank.parse(prefix + bytes(2048) + patch())
    bank.edit("add", None, patch(2))
    assert bank.pack() == prefix + patch(2) + patch()
    bank.edit("remove", parse_patch(patch()).sha256, None)
    assert bank.pack() == prefix + patch(2) + bytes(2048)
    with pytest.raises(BiosError, match="pointer"):
        Bank.parse(prefix[:4] + bytes(2) + prefix[6:] + bytes(4096))


def test_cli_paths_preview_atomic_output(tmp_path: Path, capsys):
    source = tmp_path / "source.rom"
    recipe = tmp_path / "recipe.json"
    payload = tmp_path / "option.rom"
    output = tmp_path / "output.rom"
    source.write_bytes(synthetic_ami7())
    payload.write_bytes(option())
    entry = {"op": "insert", "kind": "0x20", "file": payload.name}
    recipe.write_text(json.dumps({"operations": [entry]}))
    args = ["apply", str(source), str(recipe)]
    assert main(args + ["--dry-run"]) == 0
    preview = json.loads(capsys.readouterr().out)
    assert not output.exists()
    assert main(args + ["-o", str(output)]) == 0
    assert hashlib.sha256(output.read_bytes()).hexdigest() == preview["output_sha256"]
    assert main(["inspect", str(output), "--module", "20:56781234"]) == 0
    assert main(["verify", str(output)]) == 0
    assert main(["diff", str(source), str(output)]) == 0
    extracted = tmp_path / "readback"
    assert main(["extract", str(output), "20:56781234", "-o", str(extracted)]) == 0
    assert extracted.read_bytes() == payload.read_bytes()
    assert main(args + ["-o", str(source)]) == 1
    assert main(args + ["-o", str(payload)]) == 1
    good = output.read_bytes()
    recipe.write_text(json.dumps({"operations": [entry, {"op": "remove", "target": "missing"}]}))
    assert main(args + ["-o", str(output)]) == 1
    assert output.read_bytes() == good
    recipe.write_text('{"operations": [], "operations": []}')
    assert main(args + ["--dry-run"]) == 1
    assert source.read_bytes() == synthetic_ami7()


def test_bank_editing_through_public_api():
    bios = BiosImage.parse(synthetic_ami7())
    original = patch() + bytes(8)
    candidate = BiosImage.parse(bios.apply([{"op": "insert", "kind": 17, "flags": 128, "data": original}]))
    plan = candidate.plan([{"op": "microcode-add", "target": "11:00000000", "data": patch(9)}])
    assert plan.report["microcode"][0]["coverage_after"] == {"00000632/legacy": 9}
    assert BiosImage.parse(plan.image).module("11:00000000").payload == patch() + patch(9) + bytes(8)
    with pytest.raises(BiosError):
        candidate.apply([{"op": "replace", "target": "11:00000000", "data": b"bad bank"}])
    with pytest.raises(BiosError, match="framing"):
        candidate.apply([{"op": "replace", "target": "11:00000000", "data": patch()}])


def test_ami_duplicate_occurrences_from_existing_firmware():
    source = BiosImage.parse(synthetic_ami7())
    data = source.apply([{"op": "insert", "kind": 0x77, "ident": i, "flags": 128, "data": bytes([i])} for i in (1, 2)])
    second = BiosImage.parse(data).modules[-1]
    record = bytearray(second.record)
    struct.pack_into("<I", record, 16, 1)
    record[4] = 0
    record[4] = -sum(record) & 255
    duplicated = BiosImage.parse(data[: second.offset] + record + data[second.end :])
    first, other = duplicated.modules[1:]
    assert first.key.endswith("#1") and other.key.endswith("#2")
    with pytest.raises(BiosError, match="matched 2"):
        duplicated.module(first.name)
    revised = BiosImage.parse(duplicated.apply([{"op": "replace", "target": other.key, "data": b"second"}]))
    assert revised.module(first.key).payload == first.payload
    assert revised.module(other.key).payload == b"second"
