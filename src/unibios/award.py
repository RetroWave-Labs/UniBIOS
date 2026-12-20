"""Award level-1 LHA records and their bank allocation and boot checksum rules."""

from __future__ import annotations

import hashlib
import re
import struct
from collections import Counter
from dataclasses import dataclass

from .codec import crc16, decode_lh5, encode_lh5
from .model import BiosError, Built, Item, Module

_MAIN = 0x5000
_ROLES = {
    0x2400: "On-screen strings",
    0x4000: "Boot logo",
    0x4001: "CPU microcode",
    0x4002: "EPA logo",
    0x4003: "ACPI tables",
    0x4004: "Virtual System Architecture (VSA) driver",
    0x4005: "HPM ROM",
    0x4006: "HPC ROM",
    0x4007: "VRS ROM",
    0x400E: "BIOS extension (YGROUP)",
    0x407F: "BIOS extension (XGROUP)",
    _MAIN: "Main BIOS",
}
_DECODING_LIMIT = 32 * 1024 * 1024
_METHODS = re.compile(rb"-lh[05]-")
# These digests identify the loader and boot code used to verify each write profile.
# The AwdBedit file-table layout describes the trailer bytes of contiguous LHA records.
_LINUTOP2_LOADER_BOOT_SHA256 = "252361b29c2bf1895647a29ac4d7ce6ae6c605eb885a4664604993ade06658f4"
_PCM5825F_LOADER_BOOT_SHA256 = "33815f872114992213c6580291755887af01b5ef3635a8103c429a623e11cff5"
_CUV4XM_DECOMPRESSOR_SHA256 = "58aa440412bb9eae03a17f21b2bb46619c50d2d49b7f4d928c13ac40b7ca8f31"
_CUV4XM_BOOT_ROUTINES_SHA256 = "6012d9fffe085af0ec862666ed08c55e13c38739e6dd13618048999dfd794ec0"


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise BiosError(message)


def _fixed_digest(data: bytes, intervals: list[tuple[int, int]]) -> str:
    digest = hashlib.sha256()
    for start, end in intervals:
        digest.update(data[start:end])
    return digest.hexdigest()


def _pcm_sum(data: bytes | bytearray) -> int:
    # A programmed chip may have updated CMOS/ESCD after the image was built.
    # The factory and both readbacks validate with this region normalized to FF.
    words = sum(w[0] for w in struct.iter_unpack("<H", data))
    persistent = sum(w[0] for w in struct.iter_unpack("<H", data[0x38000:0x3B000]))
    return (words - persistent + 0x1800 * 0xFFFF) & 0xFFFF


def _check_header(header: bytes) -> None:
    _require(len(header) >= 27, "Truncated Award LHA header")
    _require(
        header[0] + 2 == len(header) and header[0] == 25 + header[21], "Inconsistent Award LHA header or filename size"
    )
    _require(header[20] == 1 and header[-2:] == b"\0\0", "Unsupported Award LHA header layout")
    _require(header[2:7] in (b"-lh5-", b"-lh0-"), "Unsupported Award compression method")
    _require(sum(header[2:]) & 255 == header[1], "Invalid Award LHA header checksum")


def _read_module(data: bytes, offset: int, limit: int, counts: Counter, double_trailer: bool, remaining: int) -> Module:
    header = data[offset : offset + data[offset] + 2]
    _check_header(header)
    packed, expanded = struct.unpack_from("<II", header, 7)
    _require(0 < expanded <= remaining, "Award expanded size exceeds the decoding budget")
    start = offset + len(header)
    end_archive = start + packed
    end = end_archive + 1 + int(double_trailer)
    _require(end <= limit, f"Award record at {offset:#x} exceeds its region")
    _require(data[end_archive] == 0, f"Invalid Award record terminator at {end_archive:#x}")
    if double_trailer:
        _require(
            data[end_archive + 1] == sum(data[offset:end_archive]) & 255,
            f"Invalid Award main record checksum at {end_archive + 1:#x}",
        )
    packed_data = data[start:end_archive]
    if header[2:7] == b"-lh0-":
        payload = packed_data
    else:
        payload = decode_lh5(packed_data, expanded)
    name = header[22 : 22 + header[21]].decode("latin-1")
    _require(len(payload) == expanded, f"Wrong expanded size for {name}")
    _require(
        crc16(payload) == struct.unpack_from("<H", header, 22 + header[21])[0], f"Invalid Award payload CRC for {name}"
    )
    kind = struct.unpack_from("<H", header, 17)[0]
    ident = counts[kind]
    counts[kind] += 1
    return Module(f"award:{kind:04x}:{ident}", kind, ident, name, offset, end, payload, data[offset:end])


def _records_in(
    data: bytes, start: int, end: int, counts: Counter, *, main_first: bool, single: bool = False
) -> list[Module]:
    modules = []
    offset = start
    remaining = _DECODING_LIMIT
    while offset < end and data[offset] != 0xFF:
        module = _read_module(data, offset, end, counts, main_first and not modules, remaining)
        _require(
            module.record[2:7] == b"-lh5-"
            and module.record[19] == 0x20
            and module.record[module.record[0] - 1 : module.record[0] + 2] == b"\x20\0\0",
            "Unsupported compression or header attributes for this Award loader",
        )
        modules.append(module)
        remaining -= len(module.payload)
        offset = module.end
        if single:
            break
    _require(
        data.count(b"\xff", offset, end) == end - offset, f"Unexpected data in Award padding at or beyond {offset:#x}"
    )
    if main_first:
        _require(
            bool(modules) and modules[0].kind == _MAIN and len(modules[0].payload) == 0x20000,
            f"Expected 128 KiB Award system BIOS at {start:#x}",
        )
    return modules


def _inventory(data: bytes) -> list[Module]:
    counts: Counter = Counter()
    modules = []
    pos = 0
    remaining = _DECODING_LIMIT
    while (match := _METHODS.search(data, pos)) is not None:
        pos = match.end()
        start = match.start() - 2
        if start < 0 or start + 27 > len(data):
            continue
        header = data[start : start + 2 + data[start]]
        try:
            _check_header(header)
        except BiosError:
            continue
        archive_end = start + len(header) + struct.unpack_from("<I", header, 7)[0]
        # A system record often has a second trailer. OEMs can reuse its type
        # for auxiliary records, so check the actual trailer before recording it.
        is_main = struct.unpack_from("<H", header, 17)[0] == _MAIN
        trailer = data[archive_end : archive_end + 2]
        double = is_main and len(trailer) == 2 and trailer == bytes((0, sum(data[start:archive_end]) & 255))
        module = _read_module(data, start, len(data), counts, double, remaining)
        modules.append(module)
        remaining -= len(module.payload)
        pos = module.end
    _require(bool(modules), "No supported Award modules found")
    return modules


def _encode(item: Item, *, main: bool) -> bytes:
    original = item.original
    raw_header = item.options.get("header_hex")
    if (
        original
        and raw_header is None
        and item.name == original.name
        and item.kind == original.kind
        and item.payload == original.payload
    ):
        return original.record

    _require(0 < len(item.payload) <= _DECODING_LIMIT, "Invalid Award expanded module size")
    _require(0 <= item.kind <= 0xFFFF, "Award module type must fit a 16-bit field")
    if raw_header is not None:
        try:
            template = bytes.fromhex(raw_header)
        except (TypeError, ValueError) as exc:
            raise BiosError("Invalid Award header_hex") from exc
        _check_header(template)
        _require(
            template[2:7] == b"-lh5-" and template[19] == 0x20 and template[-3:] == b"\x20\0\0",
            "Unsupported compression or header attributes for this Award loader",
        )
    elif original:
        template = original.record[: original.record[0] + 2]
    else:
        # CBROM-compatible shape for new level-1 records. Preserve the
        # original attribute, OS byte, and vendor bytes on a replacement.
        template = bytes(2) + b"-lh5-" + bytes(12) + b"\x20\x01\x00" + bytes(2) + b"\x20\x00\x00"

    try:
        name = item.name.encode("latin-1")
    except UnicodeEncodeError as exc:
        raise BiosError("Award filename cannot be represented by this header") from exc
    # 0xFF denotes the end of the chain for these loaders. A 230-byte
    # filename would give the record a 0xFF header-size byte.
    _require(0 < len(name) < 230 and b"\0" not in name, "Invalid Award filename length or NUL")
    header = bytearray(template[:22] + name + template[-5:])
    header[0] = len(header) - 2
    header[21] = len(name)
    struct.pack_into("<H", header, 17, item.kind)
    if original and item.payload == original.payload and original.record[2:7] == header[2:7]:
        old_start = original.record[0] + 2
        old_len = struct.unpack_from("<I", original.record, 7)[0]
        packed = original.record[old_start : old_start + old_len]
    else:
        packed = encode_lh5(item.payload)
    struct.pack_into("<II", header, 7, len(packed), len(item.payload))
    struct.pack_into("<H", header, 22 + len(name), crc16(item.payload))
    header[1] = sum(header[2:]) & 255
    record = bytes(header) + packed
    return record + (bytes((0, sum(record) & 255)) if main else b"\0")


@dataclass
class AwardLayout:
    image: bytes
    profile: str
    modules: list[Module]
    writable: bool
    details: dict
    family = "award"

    @property
    def profile_verified(self) -> bool:
        # All recognized Award profiles currently support editing.
        return self.writable

    def module_role(self, module: Module) -> str | None:
        if module.key == self.details.get("logo_key"):
            return "OEM boot logo"
        kind = module.kind
        filename = module.name.replace("\\", "/").rsplit("/", 1)[-1].lower()
        if self.profile == "pcm-5825f" and kind == 0x1800 and filename == "lcd.bin":
            return "LCD panel data"
        if kind in (0x4100, 0x6000) and filename == "awardext.rom":
            return "Award BIOS extension"
        if 0x4029 <= kind <= 0x4044:
            if module.payload.startswith(b"_EN_CODE.BIN\0"):
                return "English language resources"
            return f"Group ROM {kind - 0x4029}"
        if 0x4080 <= kind <= 0x4085:
            return "VGA option ROM"
        if 0x4086 <= kind <= 0x409F:
            return "PCI option ROM"
        return _ROLES.get(kind)

    def build(self, items: list[Item]) -> Built:
        originals = {m.key: m for m in self.modules}
        seen = set()
        for item in items:
            if item.original:
                m = item.original
                _require(m == originals.get(m.key) and m.key not in seen, "Invalid Award source module")
                seen.add(m.key)
        if len(items) == len(self.modules) and all(
            item.original == m
            and (item.kind, item.ident, item.name, item.payload, item.flags)
            == (m.kind, m.ident, m.name, m.payload, m.flags)
            and not item.options
            for item, m in zip(items, self.modules)
        ):
            return Built(self.image, [])
        _require(self.writable, f"Award layout {self.profile} is read-only")
        is_pcm = self.profile == "pcm-5825f"
        is_asus = self.profile == "cuv4x-m"
        main_index = len(items) - 2 if is_asus else len(items) - 1 if is_pcm else 0
        _require(
            sum(i.kind == _MAIN for i in items) == (2 if is_asus else 1)
            and main_index >= 0
            and items[main_index].kind == _MAIN,
            "System BIOS must stay at its anchored position",
        )
        main_source = items[main_index].original
        _require(
            main_source is not None
            and main_source.key == self.details["main_key"]
            and len(items[main_index].payload) == 0x20000,
            "Invalid replacement for anchored Award main",
        )
        if is_asus:
            _require(
                items[-1].original == self.modules[-1] and items[-1].kind == _MAIN,
                "ASUS OEM logo must remain at its anchored position",
            )
        _require(all(i.flags == 0 for i in items), "Award records do not have AMI flags")

        records = [_encode(item, main=index == main_index) for index, item in enumerate(items)]
        output = bytearray(self.image)
        regions = []
        if is_pcm:
            required = sum(map(len, records))
            _require(required <= 0x33825, f"PCM combined compressed size exceeds budget: {required} > {0x33825} bytes")
            tables = [
                (0, 0x20000, self.modules[:-1], b"".join(records[:-1])),
                (0x20000, 0x36000, self.modules[-1:], records[-1]),
            ]
            sum_start, checksum = 0, 0x37FFE
        elif is_asus:
            tables = [
                (0, 0x20000, self.modules[:-2], b"".join(records[:-2])),
                (0x20000, 0x34000, self.modules[-2:-1], records[-2]),
                (0x34000, 0x36000, self.modules[-1:], records[-1]),
            ]
        else:
            tables = [(0x10000, 0x6D000, self.modules, b"".join(records))]
            sum_start, checksum = 0x10000, 0x6FFFE

        for start, limit, old, packed in tables:
            end = start + len(packed)
            _require(
                end <= limit,
                f"Award compressed modules exceed space before {limit:#x}: "
                f"{len(packed)} bytes required, {limit - start} available",
            )
            old_end = old[-1].end if old else start
            changed_end = max(old_end, end)
            region = packed + b"\xff" * (changed_end - end)
            if self.image[start:changed_end] != region:
                output[start:changed_end] = region
                regions.append((start, changed_end))

        if is_asus:
            # The boot block checks the main LHA sum (part of its trailer)
            # and the checksum of the stationary first 4 KiB of decompressor.
            return Built(bytes(output), regions)
        first = sum(output[sum_start:checksum]) & 255
        delta = first - self.image[checksum]
        output[checksum : checksum + 2] = bytes((first, (self.image[checksum + 1] + delta) & 255))
        regions.append((checksum, checksum + 2))
        if is_pcm:
            struct.pack_into("<H", output, 0x3E054, 0)
            struct.pack_into("<H", output, 0x3E054, -_pcm_sum(output) & 0xFFFF)
            regions.append((0x3E054, 0x3E056))
        return Built(bytes(output), regions)


def parse(data: bytes) -> AwardLayout:
    board_id = data[-24:-16]
    counts: Counter = Counter()
    matches_linutop_loader = (
        len(data) == 0x80000
        and _fixed_digest(data, [(0x6EC00, 0x6FFFE), (0x7E000, 0x7FFE8), (0x7FFF0, 0x80000)])
        == _LINUTOP2_LOADER_BOOT_SHA256
    )
    if matches_linutop_loader or (len(data) == 0x80000 and board_id == b"6A43AF0A"):
        _require(data[0x6EFFE:0x6F000] == b"\x8b\xd0", "Damaged Linutop decompressor at 0x6effe")
        _require(data.startswith(b"IMD$"), "Damaged Linutop DMI prefix")
        _require(matches_linutop_loader, "Unrecognized Linutop fixed code or boot block")
        chk = sum(data[0x10000:0x6FFFE]) & 255
        _require(data[0x6FFFE:0x70000] == bytes((chk, chk)), "Invalid Linutop boot checksum")
        modules = _records_in(data, 0x10000, 0x6D000, counts, main_first=True)
        return AwardLayout(
            data,
            "linutop-2",
            modules,
            True,
            {
                "free_bytes": 0x6D000 - modules[-1].end,
                "main_key": modules[0].key,
                "module_ranges": [(0x10000, 0x6D000)],
                "persistent_range": (0, 0x10000),
                "post_checksum_offset": 0x6FFFE,
            },
        )

    matches_pcm_loader = (
        len(data) == 0x40000
        and _fixed_digest(data, [(0x36000, 0x37FFE), (0x3E000, 0x3E054), (0x3E056, 0x3FFE8), (0x3FFF0, 0x40000)])
        == _PCM5825F_LOADER_BOOT_SHA256
    )
    if matches_pcm_loader or (len(data) == 0x40000 and board_id == b"2A434AKC"):
        _require(matches_pcm_loader, "Unrecognized PCM fixed code or boot block")
        chk = sum(data[:0x37FFE]) & 255
        _require(data[0x37FFE:0x38000] == bytes((chk, (chk - 0x46) & 255)), "Invalid PCM POST checksum")
        _require(_pcm_sum(data) == 0, "Invalid PCM whole-image word checksum")
        aux = _records_in(data, 0, 0x20000, counts, main_first=False)
        main = _records_in(data, 0x20000, 0x36000, counts, main_first=True, single=True)
        _require(not any(m.kind == _MAIN for m in aux), "Unexpected system BIOS in PCM auxiliary area")
        used = sum(m.end - m.offset for m in aux + main)
        _require(used <= 0x33825, "PCM combined compressed size exceeds budget")
        return AwardLayout(
            data,
            "pcm-5825f",
            aux + main,
            True,
            {
                "free_bytes": 0x33825 - used,
                "main_key": main[0].key,
                "module_ranges": [(0, 0x20000), (0x20000, 0x36000)],
                "persistent_range": (0x38000, 0x3B000),
                "post_checksum_offset": 0x37FFE,
            },
        )

    if len(data) == 0x40000 and _fixed_digest(data, [(0x3E05B, 0x3E262)]) == _CUV4XM_BOOT_ROUTINES_SHA256:
        # F000:E1E5 validates the main's length-dependent byte sum, then
        # F000:E223 checks the first 0xFFF bytes of the decompressor bank.
        _require(sum(data[0x3A000:0x3AFFF]) & 255 == data[0x3AFFF], "Invalid ASUS decompressor checksum at 0x3afff")
        _require(
            _fixed_digest(data, [(0x3A000, 0x3C000)]) == _CUV4XM_DECOMPRESSOR_SHA256,
            "Unrecognized ASUS decompressor or module lookup code",
        )
        # The lookup at F000:A9C0 walks headerSize + packedSize + 3 from
        # the start of the auxiliary bank. Main and OEM splash have the same
        # type but occupy distinct anchored banks. Reserve 0x36000 onward.
        aux = _records_in(data, 0, 0x20000, counts, main_first=False)
        main = _records_in(data, 0x20000, 0x34000, counts, main_first=True, single=True)
        logo = _records_in(data, 0x34000, 0x36000, counts, main_first=False, single=True)
        _require(
            len(logo) == 1 and logo[0].kind == _MAIN and not any(m.kind == _MAIN for m in aux),
            "Invalid ASUS anchored module layout",
        )
        used = sum(m.end - m.offset for m in aux + main + logo)
        return AwardLayout(
            data,
            "cuv4x-m",
            aux + main + logo,
            True,
            {
                "free_bytes": 0x36000 - used,
                "main_key": main[0].key,
                "logo_key": logo[0].key,
                "module_ranges": [(0, 0x20000), (0x20000, 0x34000), (0x34000, 0x36000)],
                "decompressor_checksum_offset": 0x3AFFF,
            },
        )

    _require(
        b"Award BootBlock" in data or b"Award Decompression" in data,
        "Image does not contain a recognized Award boot block or decompressor",
    )
    modules = _inventory(data)
    return AwardLayout(
        data,
        "award-generic",
        modules,
        False,
        {"reason": "A verified allocation and checksum profile is required for editing."},
    )
