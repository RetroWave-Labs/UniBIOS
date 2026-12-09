import struct
import unittest

from firmware import firmware

from unibios import award
from unibios.model import BiosError, Item


def items(layout):
    return [Item.from_module(module) for module in layout.modules]


class AwardTests(unittest.TestCase):
    def test_generic_stored_module(self):
        payload = b"test payload"
        name = b"one.bin"
        header = bytearray(27 + len(name))
        header[0] = len(header) - 2
        header[2:7] = b"-lh0-"
        struct.pack_into("<II", header, 7, len(payload), len(payload))
        header[17:22] = bytes((2, 64, 32, 1, len(name)))
        header[22 : 22 + len(name)] = name
        struct.pack_into("<H", header, 22 + len(name), award.crc16(payload))
        header[-3:] = b" \0\0"
        header[1] = sum(header[2:]) & 255
        image = bytes(header) + payload + b"\0Award BootBlock"
        layout = award.parse(image)
        self.assertFalse(layout.writable)
        self.assertEqual(layout.modules[0].payload, payload)
        self.assertEqual(layout.build(items(layout)).data, image)
        with self.assertRaisesRegex(BiosError, "read-only"):
            layout.build([])
        with self.assertRaisesRegex(BiosError, "CRC"):
            award.parse(image.replace(payload, b"Xest payload"))

    def test_linutop_option_rom_rebuild(self):
        source = award.parse(firmware("linutop-stock.rom"))
        edited = items(source)
        pci = next(item for item in edited if item.kind == 0x4086)
        pci.name = "10ec8139.rom"
        pci.payload = firmware("linutop-ipxe.bin")
        image = source.build(edited).data
        self.assertEqual(image, firmware("linutop-ipxe.rom"))
        output = award.parse(image)
        self.assertEqual(output.details["free_bytes"], 96155)
        self.assertEqual(
            [m.record for m in source.modules if m.kind != pci.kind],
            [m.record for m in output.modules if m.kind != pci.kind],
        )
        self.assertEqual(output.build(items(output)).data, image)

    def test_linutop_known_corruptions(self):
        base = firmware("linutop-stock.rom")
        for address, message in [
            (0x6EFFE, "decompressor"),
            (0x7F010, "boot block"),
            (0x6FFFF, "boot checksum"),
            (0, "DMI prefix"),
        ]:
            with self.subTest(address=hex(address)):
                damaged = bytearray(base)
                damaged[address] ^= 1
                with self.assertRaisesRegex(BiosError, message):
                    award.parse(bytes(damaged))
        # Correct the outer checksum to exercise record/padding validation independently.
        for address, message in [(0x10001, "header checksum"), (0x20055, "record checksum"), (0x6CFFF, "padding")]:
            with self.subTest(address=hex(address)):
                damaged = bytearray(base)
                damaged[address] ^= 1
                chk = sum(damaged[0x10000:0x6FFFE]) & 255
                damaged[0x6FFFE:0x70000] = bytes((chk, chk))
                with self.assertRaisesRegex(BiosError, message):
                    award.parse(bytes(damaged))

    def test_new_oem_id_and_individual_dmi_are_preserved(self):
        base = bytearray(firmware("linutop-stock.rom"))
        base[-24:-16] = b"NEWMODEL"
        base[0xF00] ^= 1
        base[0x70008] ^= 1
        image = bytes(base)
        source = award.parse(image)
        self.assertTrue(source.writable)
        result = source.build(items(source)[:-1]).data
        self.assertEqual(result[:0x10000], image[:0x10000])
        self.assertEqual(result[0x70000:], image[0x70000:])
        self.assertTrue(award.parse(result).writable)

    def test_duplicate_types_insert_remove_and_reuse_record(self):
        source = award.parse(firmware("linutop-stock.rom"))
        edited = items(source)
        edited.append(Item(0x4086, 1, "secondary.rom", b"separate payload" * 55))
        result = award.parse(source.build(edited).data)
        pci = [m for m in result.modules if m.kind == 0x4086]
        self.assertEqual([m.key for m in pci], ["award:4086:0", "award:4086:1"])
        self.assertEqual(pci[1].payload, edited[-1].payload)
        self.assertEqual(result.build(items(result)[:-1]).data, source.image)

    def test_pcm_both_golden_builds(self):
        base = award.parse(firmware("pcm5825-v200.rom"))
        v1 = award.parse(firmware("pcm5825-v1.rom"))
        v2 = award.parse(firmware("pcm5825-v2.rom"))
        # CBROM release/reinsert moved the option ROM after the LCD record.
        by_kind = {m.kind: m for m in base.modules}
        edited = []
        for target in v1.modules:
            item = Item.from_module(by_kind[target.kind])
            item.payload = target.payload
            item.name = target.name
            edited.append(item)
        self.assertEqual(base.build(edited).data, v1.image)
        edited = items(v1)
        for item, target in zip(edited, v2.modules):
            if item.kind in (0x4100, 0x5000):
                item.payload = target.payload
        self.assertEqual(v1.build(edited).data, v2.image)
        self.assertEqual(v2.modules[-1].offset, 0x20000)
        self.assertEqual(v2.details["free_bytes"], 9)

    def test_pcm_checksums_anchors_and_readback(self):
        image = firmware("pcm5825-readback.rom")
        source = award.parse(image)
        edited = items(source)
        edited.pop(next(i for i, m in enumerate(edited) if m.kind == 0x4086))
        result = award.parse(source.build(edited).data)
        self.assertEqual(result.image[0x38000:0x3B000], image[0x38000:0x3B000])
        self.assertEqual(result.image[0x36000:0x37FFE], image[0x36000:0x37FFE])
        self.assertEqual(result.modules[-1].offset, 0x20000)
        with self.assertRaisesRegex(BiosError, "anchored"):
            source.build(items(source)[:-1])
        damaged = bytearray(image)
        damaged[0x3E054] ^= 1
        with self.assertRaisesRegex(BiosError, "word checksum"):
            award.parse(bytes(damaged))

    def test_pcm_reject_aggregate_size_overflow(self):
        base = award.parse(firmware("pcm5825-v2.rom"))
        edited = items(base)
        edited.insert(-1, Item(0x4086, 1, "extra.rom", b"\0" * 32))
        with self.assertRaisesRegex(BiosError, "compressed size exceeds budget"):
            base.build(edited)

    def test_asus_banks_and_decompressor(self):
        image = firmware("cuv4x-m-1008.003.rom")
        base = award.parse(image)
        self.assertTrue(base.writable)
        self.assertEqual(base.build(items(base)).data, image)
        self.assertEqual([m.key for m in base.modules if m.kind == 0x5000], ["award:5000:0", "award:5000:1"])
        edited = items(base)
        microcode = edited[0]
        self.assertEqual(microcode.kind, 0x4001)
        # Delete one Intel slot from the indexed bank without moving its pointers.
        table_size = struct.unpack_from("<H", microcode.payload)[0]
        start = next(i for i in range(table_size, len(microcode.payload), 2048) if any(microcode.payload[i : i + 2048]))
        microcode.payload = microcode.payload[:start] + bytes(2048) + microcode.payload[start + 2048 :]
        result = award.parse(base.build(edited).data)
        self.assertEqual(result.modules[0].payload, microcode.payload)
        self.assertEqual(result.modules[-2].offset, 0x20000)
        self.assertEqual(result.modules[-1].offset, 0x34000)
        self.assertEqual(result.image[0x20000:], image[0x20000:])
        self.assertEqual([m.record for m in base.modules[1:]], [m.record for m in result.modules[1:]])
        damaged = bytearray(image)
        damaged[0x3AFF0] ^= 1
        with self.assertRaisesRegex(BiosError, "decompressor checksum"):
            award.parse(bytes(damaged))
        damaged = bytearray(image)
        damaged[base.modules[-2].end - 1] ^= 1
        with self.assertRaisesRegex(BiosError, "record checksum"):
            award.parse(bytes(damaged))
