"""POST and version fields in recognized Award main and AMI language layouts."""

import re
import struct
from dataclasses import dataclass

from .model import BiosError

AWARD_FIELDS = (("version", 0x1E060, 0x60), ("post", 0x1E0C0, 0x100), ("bios-id", 0x1EC70, 0x70))


@dataclass(frozen=True)
class TextField:
    start: int
    size: int
    text: str
    pointers: tuple[int, ...] = ()


def _printable(raw: bytes) -> bool:
    return bool(raw) and all(32 <= b < 127 or b in (10, 13, 9) for b in raw)


def _dmi_version(data: bytes) -> TextField | None:
    wrapped = data.startswith(b"_AMIDMI_") and len(data) >= 16
    start = 16 if wrapped else 0
    limit = struct.unpack_from("<H", data, 13)[0] if wrapped else len(data)
    if not start + 6 <= limit <= len(data) or (wrapped and any(data[limit:])):
        return None
    if data[start] != 0 or not 6 <= data[start + 1] <= limit - start:
        return None
    version_index = data[start + 5]
    pos = start + data[start + 1]
    end = data.find(b"\0\0", pos, limit)
    if end == -1 or not version_index:
        return None
    strings = data[pos:end].split(b"\0")
    if version_index > len(strings):
        return None
    value = strings[version_index - 1]
    if not _printable(value):
        return None
    pos += sum(len(s) + 1 for s in strings[: version_index - 1])
    return TextField(pos, len(value), value.decode("ascii").rstrip())


def fields(family: str, kind: int, data: bytes) -> dict[str, TextField]:
    result = {}
    if family == "ami" and kind == 0x0C and len(data) == 8:
        raw = data.rstrip(b"\0 ")
        if _printable(raw):
            result["bios-id"] = TextField(0, len(data), raw.decode("ascii"))
    elif family == "ami" and kind == 0x06:
        version = _dmi_version(data)
        if version:
            result["smbios-version-template"] = version
    elif family == "ami" and kind == 0x02 and b"AMIBIOS 0627" in data:
        # The runtime banner follows the ROM ID tag and a copyright line.
        banner = re.search(rb"_TG_[ -~]{8}\x00 +AMIBIOS [ -~]+\r\n([ -~]{78})\r\n", data)
        if banner and banner[1].strip():
            result["post"] = TextField(banner.start(1), len(banner[1]), banner[1].decode("ascii").rstrip())
    elif family == "award" and kind == 0x5000 and len(data) == 0x20000:
        for name, offset, limit in AWARD_FIELDS:
            size = data[offset] - 1
            if not 0 < size < limit:
                continue
            area = data[offset + 1 : offset + 1 + size]
            text, term, tail = area.partition(b"\0")
            if _printable(text) and (not term or not tail.strip(b"\0 ")):
                result[name] = TextField(offset + 1, size, text.decode("ascii"))
        # Only expose the known string layout when the surrounding fields agree.
        if len(result) != 3:
            return {}
        short = data[0x1ECE0 : 0x1ECE0 + 64].split(b"\0", 1)[0]
        if 0 < len(short) < 64 and _printable(short):
            result["short-id"] = TextField(0x1ECE0, len(short), short.decode("ascii"))
    elif family == "ami" and kind == 0x21 and data.startswith(b"GNAL") and len(data) > 28:
        # AMIBIOS8 language offsets are relative to the start of the string table index.
        base = struct.unpack_from("<I", data, 8)[0]
        if base < 24 or base + 2 > len(data):
            return {}
        first = struct.unpack_from("<H", data, base)[0]
        if first < 2 or first & 1 or base + first >= len(data):
            return {}
        offsets = tuple(range(base, base + first, 2))
        positions = [base + struct.unpack_from("<H", data, idx)[0] for idx in offsets]
        if any(pos < base + first or pos >= len(data) for pos in positions):
            return {}
        candidates = {p for p in positions if data.startswith(b"ASUS ", p)}
        # Pundit language builds locate the OEM message just before the floppy
        # and keyboard messages. This also recognizes a customized sign-on.
        for i, p in enumerate(positions[:-2]):
            if data.startswith(b"NO Floppy Drive Detected!\0", positions[i + 1]) and data.startswith(
                b"NO Keyboard Detected!\0", positions[i + 2]
            ):
                candidates.add(p)
        for pos in candidates:
            end = data.find(b"\0", pos)
            raw = data[pos:end]
            if end < 0 or not _printable(raw):
                continue
            if b" ACPI BIOS Revision " not in raw and not data.startswith(b"NO Floppy Drive Detected!\0", end + 1):
                continue
            if "post" in result or any(pos < p <= end for p in positions):
                return {}
            pointers = tuple(idx for idx, p in zip(offsets, positions, strict=True) if p > end)
            result["post"] = TextField(pos, end - pos, raw.decode("ascii"), pointers)
    return result


def edit_text(family: str, kind: int, payload: bytes, name: str, value: str) -> bytes:
    field = fields(family, kind, payload).get(name)
    if field is None:
        raise BiosError(f"Unrecognized text field {name!r} in this module")
    try:
        text = value.encode("ascii")
    except UnicodeEncodeError as exc:
        raise BiosError("BIOS text must be ASCII") from exc
    if not _printable(text):
        raise BiosError("BIOS text must contain printable text")
    if value == field.text:
        return payload
    result = bytearray(payload)
    if family == "ami" and kind == 0x21:
        delta = len(text) - field.size
        base = struct.unpack_from("<I", payload, 8)[0]
        if len(payload) - base + delta > 65536:
            raise BiosError("Edited AMI string table exceeds its 16-bit address space")
        for idx in field.pointers:
            pointer = struct.unpack_from("<H", result, idx)[0] + delta
            if not 0 <= pointer <= 0xFFFF:
                raise BiosError("Edited language pointer exceeds 16 bits")
            struct.pack_into("<H", result, idx, pointer)
    elif family == "ami" and kind == 0x06 and payload.startswith(b"_AMIDMI_"):
        used = struct.unpack_from("<H", payload, 13)[0]
        new_used = used + len(text) - field.size
        if new_used > min(65535, len(payload)):
            raise BiosError("SMBIOS version exceeds the AMI template capacity")
        result[field.start : field.start + field.size] = text
        struct.pack_into("<H", result, 13, new_used)
        return bytes(result[:new_used]).ljust(len(payload), b"\0")
    else:
        if len(text) > field.size:
            raise BiosError(f"{name} has a capacity of {field.size} bytes")
        padding = b" " if family == "ami" and (kind == 0x06 or payload.endswith(b" ")) else b"\0"
        text = text.ljust(field.size, padding)
    result[field.start : field.start + field.size] = text
    # Award 4.51 images may also verify the decoded upper 64 KiB as a byte sum.
    if family == "award" and b"4.51PG" in payload[0x1E061:0x1E0C0] and sum(payload[0x10000:]) % 256 == 0:
        result[-1] = -sum(result[0x10000:-1]) & 255
    return bytes(result)
