import hashlib
import struct

import pytest
from firmware import firmware

from unibios import BiosImage
from unibios.ami import parse, probe
from unibios.model import BiosError, Item


def items(layout):
    return [Item.from_module(m) for m in layout.modules]


def module_map(layout):
    return {m.key: m for m in layout.modules}


def sum32(data):
    return sum(v for (v,) in struct.iter_unpack("<I", data)) & 0xFFFFFFFF


def test_ami6_short_headers_and_image_checksums():
    image = bytearray(0x40000)
    header = 0x37FEA
    runtime = b"example runtime"
    first = header - 12 - len(runtime)
    last = first - 12 - 8
    image[last:first] = struct.pack("<IHBBI", 0xFFFFFFFF, 8, 0x0C, 0x80, 0) + b"TEST-ROM"
    image[first:header] = struct.pack("<HHHBBI", last % 16, 0xC000 + last // 16, len(runtime), 2, 0x80, 0) + runtime
    span = 0x38000 - (last & ~7)
    image[header:0x38000] = b"AMIBIOSC0627" + struct.pack("<HIHH", span // 8, 0, first % 16, 0xC000 + first // 16)
    struct.pack_into("<I", image, header + 14, -sum32(image[0x38000 - span : 0x38000]) & 0xFFFFFFFF)
    image[0x3E004:0x3E00F] = b"AMIBOOT ROM"
    struct.pack_into("<I", image, 0x3E000, -sum32(image[0x3C000:]) & 0xFFFFFFFF)

    layout = parse(bytes(image))
    assert probe(bytes(image)) and layout.profile == "ami6-segmented" and not layout.writable
    assert BiosImage(bytes(image), layout).flashrom_layout().splitlines()[0] == "000000:037fff main"
    assert [(m.offset, m.payload) for m in layout.modules] == [(first, runtime), (last, b"TEST-ROM")]
    assert layout.modules[0].record == image[first:header]
    with pytest.raises(BiosError, match="Read-only"):
        layout.build(items(layout)[:-1])
    for pos in (first - 1, 0x3C010):
        broken = image.copy()
        broken[pos] ^= 1
        with pytest.raises(BiosError, match="checksum"):
            parse(bytes(broken))
    struct.pack_into("<HH", image, first, first % 16, 0xC000 + first // 16)
    with pytest.raises(BiosError, match="Loop"):
        parse(bytes(image))


def ami7_image(label=b"TEST-OEM"):
    """Hand-built fixture with independently calculated checksums and far pointers."""
    image = bytearray(b"\xff" * 0x40000)
    header = 0x37FEA
    image[header - 10 : header + 22] = bytes(8) + b"\x05\x0aAMIBIOSC0700" + bytes(10)
    end = header - 10
    offsets = []
    for kind, body in [(2, b"fixture runtime"), (0x0C, label), (0x50, b"x" * 47)]:
        record = bytearray(struct.pack("<IIII", len(body), 0, 0xFFFFFFFF, len(body) | kind << 16 | 0x80 << 24))
        record += bytes(4) + body
        end -= len(record)
        offsets.append(end)
        image[end : end + len(record)] = record
    for idx, start in enumerate(offsets):
        if idx + 1 < len(offsets):
            addr = 0xC0000 + offsets[idx + 1] + 8
            struct.pack_into("<HH", image, start + 8, addr % 16, addr // 16)
        bound = offsets[idx - 1] if idx else header - 10
        image[start + 4] = -sum(image[start:bound]) & 255
    root = 0xC0000 + offsets[0] + 8
    struct.pack_into("<HIHH", image, header + 12, 4, 0, root % 16, root // 16)
    struct.pack_into("<I", image, header + 14, -sum32(image[header - 10 : header + 22]) & 0xFFFFFFFF)
    image[-0x4000:] = bytes(0x4000)
    return bytes(image)


def test_ami7_layout_works_for_other_oem_and_enforces_region_protection():
    image = ami7_image()
    p = parse(image)
    assert probe(image) and p.writable and p.profile == "ami7-segmented"
    assert p.build(items(p)).data == image
    edits = items(p)
    edits[1].payload = b"OTHER-ID"
    edits.append(Item(0x60, 0, "alternate", b"extra", flags=0x80))
    built = p.build(edits)
    assert built.data[0x38000:] == image[0x38000:]
    after = parse(built.data)
    assert [m.payload for m in after.modules] == [i.payload for i in edits]
    assert after.profile == p.profile
    assert sum32(built.data[0x37FE0:0x38000]) == 0


def test_ami_rejects_corruption_and_truncated_files():
    data = ami7_image()
    p = parse(data)
    for pos in (p.modules[1].end - 1, p.header + 14, len(data) - 8):
        damaged = bytearray(data)
        damaged[pos] ^= 1
        with pytest.raises(BiosError, match="checksum"):
            parse(bytes(damaged))
    with pytest.raises(BiosError):
        parse(data[: p.header + 16])

    damaged = bytearray(data)
    old = p.modules[1]
    # Recompute the record's byte checksum so that it is the traversal, rather
    # than the checksum, that detects the self-referential link.
    address = 0xC0000 + old.offset + 8
    struct.pack_into("<HH", damaged, old.offset + 8, address % 16, address // 16)
    damaged[old.offset + 4] = 0
    damaged[old.offset + 4] = -sum(damaged[old.offset : old.end]) & 255
    with pytest.raises(BiosError, match="Loop"):
        parse(bytes(damaged))


def test_ami_rejects_overflow_and_duplicate_identity():
    p = parse(ami7_image())
    edits = items(p)
    edits.append(edits[-1])
    with pytest.raises(BiosError, match="Duplicate"):
        p.build(edits)
    edits.pop()
    edits[-1].payload = b"z" * len(p.data)
    with pytest.raises(BiosError, match="free space"):
        p.build(edits)


def test_stale_size_uses_the_disambiguated_key():
    image = bytearray(ami7_image())
    _, first, second = parse(bytes(image)).modules
    start = second.offset
    struct.pack_into("<HBBI", image, start + 12, 0x1234, first.kind, first.flags, first.ident)
    image[start + 4] = 0
    image[start + 4] = -sum(image[start : second.end]) & 255
    bios = BiosImage.parse(bytes(image))
    assert bios.layout.details["historical_size16_mismatches"] == ["0c:00000000#2"]
    assert "size_warning" not in bios.describe_module(bios.modules[1])
    assert "4660" in bios.describe_module(bios.modules[2])["size_warning"]
    assert bios.verify()["warnings"][0].startswith("0c:00000000#2:")
    assert bios.apply([]) == image


def test_pundit_microcode_boundary():
    image = firmware("pundit-flash-backup.rom.xz", "recovery")
    bios = BiosImage.parse(image)
    m = bios.module("11:00000000")
    assert len(m.payload) == 47112 and m.end == 0x224E8
    assert m.payload == image[m.offset + 20 : m.end]
    next_record = bios.module("30:00000000")
    assert image[m.end : next_record.offset] == b"\xff" * 4
    assert next_record.end < m.end + 6144
    warning = bios.describe_module(m)["size_warning"]
    assert "53256" in warning and "47112" in warning
    assert f"{m.key}: {warning}" in bios.verify()["warnings"]


def test_pundit_upstream_network_upgrade_exact_hardware_image_and_reverse():
    before = firmware("pundit-flash-backup.rom.xz", "recovery")
    option = firmware("pundit-ipxe.bin", "recovery")
    p = parse(before)
    edits = items(p)
    old = next(it for it in edits if it.ident == 0x920210B7)
    orig_rom = old.payload
    old.payload = option
    candidate = p.build(edits).data
    assert hashlib.sha256(candidate).hexdigest() == "152e938095be30064c089f9fb5492a61bebed8152acd4fc46630fe41ae37d1b9"
    assert candidate[0x60000:] == before[0x60000:]
    q = parse(candidate)
    assert module_map(q)["20:920210b7"].payload == option
    edits = items(q)
    next(it for it in edits if it.ident == 0x920210B7).payload = orig_rom
    assert q.build(edits).data == before


def test_pundit_factory_to_public_logo_microcode_language_dmi_and_pci():
    factory = parse(firmware("pundit-factory-1006.004.rom.xz", "recovery"))
    public = parse(firmware("pundit-1006.004-retroweb.rom", "recovery"))
    ref = module_map(public)
    edits = items(factory)
    for it in edits:
        if it.kind in (0x06, 0x0E, 0x11, 0x21):
            it.payload = ref[it.original.key].payload
    edits.insert(-1, Item(0x20, 0x920210B7, "PCI", ref["20:920210b7"].payload))
    built = factory.build(edits)
    result = parse(built.data)
    assert result.writable and len(result.modules) == 17
    assert [m.key for m in result.modules] == [m.key for m in public.modules]
    assert set(built.fixups) == {"15:00000000"}
    for m in result.modules:
        if m.kind == 0x80:
            # AMIMMWIN rewrote the factory's producer metadata. Our writer
            # preserves its original descriptors and moves the complete record.
            assert m.payload == module_map(factory)[m.key].payload
        else:
            assert (m.payload, m.flags) == (ref[m.key].payload, ref[m.key].flags)
    assert result.data[0x60000:] == factory.data[0x60000:] == public.data[0x60000:]
    assert module_map(result)["11:00000000"].flags == 0x90


def test_k7s5a_replaces_pci_and_preserves_other_modules_and_tail():
    p = parse(firmware("k7s5a-custom.rom"))
    gold = parse(firmware("k7s5a-ipxe.rom"))
    edits = items(p)
    edits[-1].payload = gold.modules[-1].payload
    result = parse(p.build(edits).data)
    assert len(result.modules) == 22
    assert [m.payload for m in result.modules] == [m.payload for m in gold.modules]
    assert result.data[0x38000:] == p.data[0x38000:]
    assert result.modules[-1].offset == gold.modules[-1].offset


def test_acer_distinguishes_four_pci_devices_and_removes_only_selected_rom():
    layout = parse(firmware("acer-915g-m5.rom"))
    pci = [m for m in layout.modules if m.kind == 0x20]
    assert len({m.ident for m in pci}) == 4 and layout.writable
    rows = [i for i in items(layout) if i.ident != 0x813910EC]
    edited = parse(layout.build(rows).data)
    assert [m.payload for m in edited.modules] == [i.payload for i in rows]
    assert edited.data[0x60000:] == layout.data[0x60000:]


def test_msi_linear_32bit_layout_remains_inspectable():
    layout = parse(firmware("msi-x58-8f0.rom"))
    assert layout.details["pointer_format"] == "linear32"
    assert not layout.writable and len(layout.modules) == 19
    assert layout.build(items(layout)).data == layout.data
    with pytest.raises(BiosError, match="Read-only"):
        layout.build(items(layout)[:-1])


def test_asus_a4g_unknown_layout_round_trips_without_recompression():
    layout = parse(firmware("a4g-0219aa.rom"))
    assert not layout.writable and len(layout.modules) == 19
    assert layout.build(items(layout)).data == layout.data
