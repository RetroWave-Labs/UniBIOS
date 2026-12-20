"""Legacy AMIBIOS 6/7/8 record chains, payloads and profile-specific writers."""

from __future__ import annotations

import re
import struct
from collections import Counter
from dataclasses import dataclass, replace

from .codec import decode_lh5, encode_lh5
from .model import BiosError, Built, Item, Module
from .strings import fields

_SIGNATURE = re.compile(rb"AMIBIOSC(0627|0700|0800)")
_LINKED_HEADER = struct.Struct("<HHHBBI")
_RECORD = struct.Struct("<IIHHHBBI")
_LIMIT = 16 << 20
_NAMES = {
    0x00: "POST",
    0x02: "Runtime",
    0x04: "Setup",
    0x06: "DMI",
    0x08: "Interface",
    0x0C: "ROM ID",
    0x0E: "OEM logo",
    0x11: "CPU microcode",
    0x15: "Memory sizing",
    0x1A: "Small logo",
    0x1B: "Main BIOS",
    0x20: "PCI option ROM",
    0x21: "Language",
    0x31: "OEM logo data",
    0x80: "ImageInfo",
}

# Keep the names accepted by existing recipes separate from inventory descriptions.
_ROLES = {
    0x00: "Power-on self-test (POST)",
    0x01: "Setup server",
    0x03: "Device initialization manager (DIM)",
    0x04: "Setup engine",
    0x06: "DMI / SMBIOS data",
    0x09: "Multiprocessor support",
    0x0A: "Notebook support",
    0x0D: "BIOS disk services (INT 13h)",
    0x0F: "ACPI tables",
    0x10: "ACPI AML",
    0x12: "Configuration",
    0x13: "DMI code",
    0x18: "AMI display manager",
    0x19: "Display manager font",
    0x80: "BIOS image information",
}
_AMI67_ROLES = {
    0x2A: "User ROM",
    0x2B: "PXE code",
    0x30: "Font database",
    0x31: "OEM logo data",
    0x32: "Graphics logo code",
    0x33: "Graphics logo data",
    0x34: "Action logo code",
    0x35: "Action logo data",
    0x3C: "OEM-defined module",
}
_AMI8_ROLES = {
    0x1D: "Dual logo",
    0x1E: "Intel on-screen branding",
    0x29: "MBI file",
    0x2B: "Memory support above 4 GiB",
    0x2E: "PXE base ROM",
    0x2F: "Serial redirection",
    0x30: "PARTIES logo",
    0xF0: "OEM-defined module",
}


def probe(data: bytes) -> bool:
    return any((m.start() + 22) % 0x1000 == 0 for m in _SIGNATURE.finditer(data))


def _sum32(data: bytes | bytearray) -> int:
    if len(data) % 4:
        raise BiosError("Unaligned AMI DWORD checksum domain")
    return sum(v for (v,) in struct.iter_unpack("<I", data)) & 0xFFFFFFFF


def _pointer(data: bytes, pos: int) -> int | None:
    lo, hi = struct.unpack_from("<HH", data, pos)
    if lo == hi == 0xFFFF:
        return None
    if len(data) > 0x100000:
        return hi << 16 | lo
    if lo == 0xFFFF or hi == 0xFFFF:
        raise BiosError("Incomplete AMI segment:offset link")
    return hi * 16 + lo - (0x100000 - len(data))


def _link(record: bytearray, offset: int, target: int | None, image_size: int, version: str) -> None:
    if target is None:
        struct.pack_into("<I", record, offset, 0xFFFFFFFF)
    else:
        address = 0x100000 - image_size + target
        # AMI8 segments are relative to the start of the record prefix. AMI7
        # segments are relative to the link itself. Both resolve to the header.
        lo, hi = struct.unpack_from("<HH", record, offset)
        if hi * 16 + lo != address:
            origin = address - 8 if version == "0800" else address
            struct.pack_into("<HH", record, offset, address - (origin & ~15), origin >> 4)


def _key(kind: int, ident: int) -> str:
    return f"{kind:02x}:{ident:08x}"


def _name(kind: int, ident: int) -> str:
    if kind == 0x20:
        return f"PCI option ROM {ident & 0xFFFF:04x}:{ident >> 16:04x}"
    if kind == 0x21:
        lang = (ident & 0xFFFF).to_bytes(2, "big")
        if lang.isalpha():
            return f"Language {lang.decode('ascii')}"
    return _NAMES.get(kind, f"AMI module {kind:02x}")


def _image_info(raw: bytes) -> dict[int, bytes]:
    """Read linked ImageInfo descriptors; some producers append unlinked metadata."""
    fields = {}
    offset = 0
    while offset + 5 <= len(raw):
        following, kind, width, count = struct.unpack_from("<HBBB", raw, offset)
        end = offset + 5 + width * count
        if end > len(raw) or kind in fields:
            raise BiosError("Invalid AMI ImageInfo descriptor")
        fields[kind] = raw[offset + 5 : end]
        if following == 0xFFFF:
            return fields
        if following < end:
            raise BiosError("Overlapping AMI ImageInfo descriptors")
        offset = following
    raise BiosError("Truncated AMI ImageInfo descriptor list")


def _layout_profile(data: bytes, version: str, header: int, modules: list[Module]) -> str | None:
    if len(data) > 0x100000:
        return None
    if version == "0627":
        if header + 22 == len(data) - 0x8000 and modules[0].kind == 0x02 and data.startswith(b"AMIBOOT ROM", -0x1FFC):
            return "ami6-segmented"
    elif version == "0700":
        if (
            header + 22 == len(data) - 0x8000
            and modules[0].kind == 0x02
            and data[header - 2 : header] == bytes((5, 10))
            and struct.unpack_from("<H", data, header + 12)[0] == 4
        ):
            return "ami7-segmented"
    elif (
        header + 22 == len(data) - 0x20000
        and modules[0].kind == 0x08
        and modules[-1].kind == 0x80
        and data[header - 2 : header] == bytes((8, 10))
    ):
        info = _image_info(modules[-1].payload)
        if (
            info.keys() <= {0x10, 0x20, 0x2F, 0x30, 0x40, 0x60}
            and info.get(0x10) == b"\x00\x00"
            and info.get(0x30) == struct.pack("<II", 0x10000, 0x10000)
        ):
            return "ami8-segmented"
    return None


def _memory_header(raw: bytes, old_addr: int, new_addr: int) -> bytes:
    # Pundit maps the flash at the top of the 32-bit address space. Its memory
    # sizing entry points into the embedded GDT at +0x18. Two descriptors
    # use the flash payload's linear base in discontiguous x86 fields.
    if len(raw) < 0x50 or struct.unpack_from("<I", raw, 0x12)[0] != old_addr + 0x18:
        raise BiosError("Unrecognized Pundit memory-sizing entry address")
    edited = bytearray(raw)
    struct.pack_into("<I", edited, 0x12, new_addr + 0x18)
    for offset, access in ((0x20, 0x9B), (0x28, 0x93)):
        limit, low, mid, attr, high_limit, high = struct.unpack_from("<HHBBBB", raw, offset)
        if (low | mid << 16 | high << 24) != old_addr or attr != access or high_limit:
            raise BiosError("Unrecognized Pundit memory-sizing GDT")
        if not len(raw) <= limit <= len(raw) + 15 or len(raw) > 0xFFFF:
            raise BiosError("Unrecognized Pundit memory-sizing segment limit")
        struct.pack_into(
            "<HHBBBB",
            edited,
            offset,
            len(raw),
            new_addr & 0xFFFF,
            new_addr >> 16 & 0xFF,
            attr,
            high_limit,
            new_addr >> 24,
        )
    return bytes(edited)


@dataclass
class AmiLayout:
    data: bytes
    version: str
    header: int
    modules: list[Module]
    profile: str
    profile_verified: bool
    details: dict

    family = "ami"

    @property
    def writable(self) -> bool:
        return self.profile_verified and self.version in ("0700", "0800")

    def module_role(self, module: Module) -> str | None:
        kind, data = module.kind, module.payload
        if self.version == "0627":
            if kind == 0x28 and data.startswith(b"DSDT"):
                return "ACPI differentiated system description table (DSDT)"
            if kind == 0x0A and b"AMIBIOS Power Management" in data:
                return "Power management"
        if kind == 0x21:
            return module.name
        # ECS uses different OEM class numbers for these records on AMI7 and AMI8.
        if kind in (0x50, 0x70) and data.startswith(b"$PCCHIPS"):
            return "OEM board identification"
        if kind in (0x51, 0x71) and data.startswith(b"$_bL2_2$"):
            return "OEM BIOS lock data"
        if kind == 0x3F and data.startswith(b"BIOSINFO"):
            return "OEM BIOS information"
        if self.version == "0800":
            if kind == 0x29 and data[32:36] == b"$VBT":
                return "Intel video BIOS table (MBI)"
            if kind == 0x2A and data[16:29] == b"testfile.bin\xff":
                return "MBI test pattern"
            # The AMI7 logo class also occurs on AMI8 with OEM-specific code.
            if kind == 0x31:
                return "OEM logo data" if data.startswith(b"GLE\x01") else None
            role = _AMI8_ROLES.get(kind)
        else:
            role = _AMI67_ROLES.get(kind)
        return role or _ROLES.get(kind) or _NAMES.get(kind)

    def _record(self, item: Item) -> bytearray:
        old = item.original
        if old is not None:
            if (item.kind, item.ident, item.flags) != (old.kind, old.ident, old.flags):
                raise BiosError("Changing an existing AMI module's identity or flags is unsupported")
            if item.payload == old.payload:
                return bytearray(old.record)
        if not item.payload or len(item.payload) > _LIMIT:
            raise BiosError("Invalid AMI payload size")
        if not (0 <= item.kind <= 255 and 0 <= item.ident <= 0xFFFFFFFF and 0 <= item.flags <= 255):
            raise BiosError("Invalid AMI module metadata")
        if item.flags & 0x80 or item.kind in (0x40, 0x60):
            body = item.payload
            if self.version == "0800" and len(body) % 4:
                raise BiosError("Stored AMI8 payload must be DWORD aligned")
        else:
            packed = encode_lh5(item.payload) + b"\0"
            if decode_lh5(packed, len(item.payload)) != item.payload:
                raise BiosError("AMI LH5 encoder failed independent decode")
            body = struct.pack("<II", len(packed) + 8, len(item.payload)) + packed
            if self.version == "0800":
                body += b"\xff" * (-len(body) % 4)
        size = len(body)
        header = _RECORD.pack(size, 0, 0xFFFF, 0xFFFF, min(size, 0xFFFF), item.kind, item.flags, item.ident)
        return bytearray(header + body)

    def build(self, items: list[Item]) -> Built:
        if len(items) == len(self.modules) and all(
            i.original == m and (i.kind, i.ident, i.flags, i.payload) == (m.kind, m.ident, m.flags, m.payload)
            for i, m in zip(items, self.modules)
        ):
            return Built(self.data, [])
        if not self.writable:
            raise BiosError(f"Read-only AMI layout: {self.profile}")
        if not items or len(items) > 512:
            raise BiosError("Invalid AMI module count")
        originals = {m.key: m for m in self.modules}
        counts = Counter((i.kind, i.ident) for i in items)
        source_keys = [i.original.key for i in items if i.original is not None]
        if len(set(source_keys)) != len(source_keys) or any(
            i.original is None and counts[i.kind, i.ident] > 1 for i in items
        ):
            raise BiosError("Duplicate AMI module identity")
        if any(i.original is not None and originals.get(i.original.key) != i.original for i in items):
            raise BiosError("AMI edit uses a module from a different image")
        if items[0].original != self.modules[0]:
            raise BiosError("The AMI chain anchor must be preserved")
        if self.version == "0800":
            info = self.modules[-1]
            if items[-1].original != info or items[-1].payload != info.payload:
                raise BiosError("AMI ImageInfo must remain the original terminal record")
        mandatory = {0x0C, 0x15, 0x1B}
        if any(m.key not in source_keys for m in self.modules if m.kind in mandatory):
            raise BiosError("Cannot delete the core or layout metadata")

        # Pack downwards from the fixed BIOS header. Only the contiguous erased
        # prefix adjacent to the chain may be consumed by additional records.
        upper = self.header - 10
        top = upper
        old_low = self.modules[-1].offset
        floor = len(self.data[:old_low].rstrip(b"\xff"))
        old_tops = {m.key: boundary for m, boundary in zip(self.modules, [top] + [m.offset for m in self.modules])}
        placements: list[tuple[int, bytearray]] = []
        fixups: dict[str, bytes] = {}
        for item in items:
            old = item.original
            record = self._record(item)
            start = upper - len(record)
            if old is not None and upper == old_tops[old.key] and len(record) == len(old.record):
                start = old.offset
            elif self.version == "0800" and item.kind == 0x80:
                start &= ~7
            elif self.version == "0800" and item.flags & 0x10:
                start -= (start + _RECORD.size) % 16
            if start < floor:
                raise BiosError(
                    f"AMI records exceed contiguous free space by {floor - start} bytes "
                    f"(capacity {top - floor} bytes, floor {floor:#x})"
                )
            if item.kind == 0x15 and old is not None and start != old.offset:
                flash = 0x100000000 - len(self.data) + _RECORD.size
                payload = _memory_header(item.payload, flash + old.offset, flash + start)
                record[_RECORD.size :] = payload
                fixups[old.key] = payload
            placements.append((start, record))
            upper = start

        new_low = upper
        image = bytearray(self.data)
        image[min(old_low, new_low) : top] = b"\xff" * (top - min(old_low, new_low))
        for idx, (start, record) in enumerate(placements):
            target = placements[idx + 1][0] + 8 if idx + 1 < len(placements) else None
            _link(record, 8, target, len(image), self.version)
            struct.pack_into("<I", record, 4, 0)
            checksum = -_sum32(record) & 0xFFFFFFFF if self.version == "0800" else -sum(record) & 255
            struct.pack_into("<I", record, 4, checksum)
            image[start : start + len(record)] = record
        header_end = self.header + 22
        _link(image, self.header + 18, placements[0][0] + 8, len(image), self.version)
        covered = header_end - (new_low & ~7) if self.version == "0800" else 32
        if covered // 8 > 0xFFFF:
            raise BiosError("AMI checksum length overflow")
        struct.pack_into("<HI", image, self.header + 12, covered // 8, 0)
        checksum = -_sum32(image[header_end - covered : header_end]) & 0xFFFFFFFF
        struct.pack_into("<I", image, self.header + 14, checksum)
        return Built(bytes(image), [(min(old_low, new_low), top), (self.header + 12, header_end)], fixups)


def parse(data: bytes) -> AmiLayout:
    headers = [m for m in _SIGNATURE.finditer(data) if (m.start() + 22) % 0x1000 == 0]
    if len(headers) != 1 or len(data) > _LIMIT:
        raise BiosError("Missing or ambiguous legacy AMI BIOS header")
    header = headers[0].start()
    version = headers[0][1].decode("ascii")
    if header < 10 or header + 22 > len(data):
        raise BiosError("Truncated AMI header")
    head_end = header + 22
    # AMIBIOS 6.27 links directly to the 12-byte record. Generations 7 and 8
    # put a size and checksum before each link and reserve ten bytes at the top.
    legacy = version == "0627"
    chain_end = header if legacy else header - 10
    span = struct.unpack_from("<H", data, header + 12)[0] * 8
    large = len(data) > 0x100000
    simple_main = not large and 32 <= span <= head_end
    main_valid = _sum32(data[head_end - span : head_end]) == 0 if simple_main else None
    ptr = _pointer(data, header + 18)
    seen: set[int] = set()
    counts: Counter[str] = Counter()
    modules: list[Module] = []
    total = 0
    stale_sizes = []
    while ptr is not None:
        if ptr in seen or len(seen) >= 512:
            raise BiosError("Loop or excessive length in AMI chain")
        start = ptr if legacy else ptr - 8
        body = ptr + _LINKED_HEADER.size
        if start < 0 or body > chain_end:
            raise BiosError("AMI module pointer is outside the main BIOS")
        seen.add(ptr)
        _, _, size16, kind, flags, ident = _LINKED_HEADER.unpack_from(data, ptr)
        size = size16 if legacy else struct.unpack_from("<I", data, start)[0]
        end = body + size
        if size == 0 or end > chain_end or any(start < m.end and m.offset < end for m in modules):
            raise BiosError("AMI record size is invalid or overlaps another record")
        record = data[start:end]
        if version == "0800" and _sum32(record):
            raise BiosError(f"AMI module {kind:02x} DWORD checksum failed")
        if version == "0700" and (struct.unpack_from("<I", record, 4)[0] > 255 or sum(record) % 256):
            raise BiosError(f"AMI module {kind:02x} byte checksum failed")

        key = _key(kind, ident)
        counts[key] += 1
        raw = data[body:end]
        if size16 not in (len(raw), 0, 0xFFFF):
            # Older module editors left the previous size16 in a valid
            # checksummed record. The physical extent is the outer DWORD.
            stale_sizes.append(len(modules))
        if flags & 0x80 or kind in (0x40, 0x60):
            payload = raw
        else:
            if size < 8:
                raise BiosError("Truncated AMI compression header")
            packed_end, expanded = struct.unpack_from("<II", raw)
            if not 8 < packed_end <= size or size - packed_end > 3 or not 0 < expanded <= _LIMIT:
                raise BiosError(f"Invalid AMI compressed lengths in {key}")
            if total + expanded > 64 << 20:
                raise BiosError("AMI expanded module budget exceeded")
            payload = decode_lh5(raw[8:packed_end], expanded)
        total += len(payload)
        modules.append(Module(key, kind, ident, _name(kind, ident), start, end, payload, record, flags))
        ptr = _pointer(data, ptr)
    if not modules:
        raise BiosError("Empty AMI chain")
    if any(n > 1 for n in counts.values()):
        occurrences: Counter[str] = Counter()
        for idx, module in enumerate(modules):
            if counts[module.key] > 1:
                occurrences[module.key] += 1
                modules[idx] = replace(module, key=f"{module.key}#{occurrences[module.key]}")

    profile = _layout_profile(data, version, header, modules)
    details: dict = {
        "version": version,
        "header": header,
        "pointer_format": "linear32" if large else "segment:offset",
        "historical_size16_mismatches": [modules[i].key for i in stale_sizes],
        "module_checksum": {"0627": None, "0700": "byte", "0800": "dword-le"}[version],
        "main_checksum_range": [head_end - span, head_end] if simple_main else None,
        "main_checksum_valid": main_valid,
    }
    if not profile:
        details["reason"] = "Module records are readable; placement and checksum rules for writing are unverified"
    if profile:
        if not main_valid:
            raise BiosError("Invalid AMI main checksum or coverage")
        boot_start = len(data) - (0x10000 if version == "0800" else 0x4000)
        if _sum32(data[boot_start:]):
            raise BiosError("AMI boot block checksum failed")
        if modules[0].end != chain_end:
            raise BiosError("AMI chain does not reach the fixed header")
        for before, after in zip(modules, modules[1:]):
            if after.end > before.offset or data[after.end : before.offset].strip(b"\xff"):
                raise BiosError("Unexpected data or layout between AMI records")
        if version == "0800":
            for module in modules:
                if module.kind == 0x15:
                    address = 0x100000000 - len(data) + module.offset + _RECORD.size
                    _memory_header(module.payload, address, address)
        if version == "0700" and span != 32:
            raise BiosError("Unexpected AMIBIOS7 checksum coverage")
        if version != "0700" and head_end - span != (modules[-1].offset & ~7):
            raise BiosError("AMI checksum boundary disagrees with chain")
        details.update(
            {
                "protected_ranges": [[head_end, boot_start], [boot_start, len(data)]],
                "boot_checksum_range": [boot_start, len(data)],
            }
        )
        if legacy:
            details["reason"] = "AMIBIOS 6.27 record editing is not supported"
            runtime = modules[0]
            post = fields("ami", runtime.kind, runtime.payload).get("post")
            if post:
                details["post"] = post.text
        else:
            details["free_bytes"] = modules[-1].offset - len(data[: modules[-1].offset].rstrip(b"\xff"))
    return AmiLayout(
        data, version, header, modules, profile or f"ami-{version}-unprofiled", profile is not None, details
    )
