"""Read-only identification from known POST, runtime and SMBIOS structures."""

import re
import struct

from .model import BiosError, Layout, Module
from .slab import Slab
from .strings import AWARD_FIELDS, fields


def _text(raw: bytes) -> str:
    raw = raw.split(b"\0", 1)[0].strip(b" ")
    return raw.decode("ascii") if all(32 <= c < 127 for c in raw) else ""


def dmi_identity(data: bytes, *, prefixed: bool = False) -> dict:
    """Read the type 0, 1, 2 sequence used in legacy DMI templates and IMD$ records."""
    pos = 0
    if data.startswith(b"_AMIDMI_"):
        if len(data) < 16:
            return {}
        limit = struct.unpack_from("<H", data, 13)[0]
        if limit > len(data):
            return {}
        data = data[:limit]
        pos = 16
    result = {}
    for kind, name in enumerate(("bios", "system", "board")):
        limit = len(data)
        if prefixed:
            if pos + 2 > limit:
                return {}
            size = struct.unpack_from("<H", data, pos)[0]
            pos += 2
            limit = pos + size
            if limit > len(data):
                return {}
        if pos + 8 > limit:
            return {}
        code, length, handle = struct.unpack_from("<BBH", data, pos)
        if code != kind or handle != kind or length < 8 or pos + length > limit:
            return {}
        end = data.find(b"\0\0", pos + length, limit)
        if end < 0 or (prefixed and end + 2 != limit):
            return {}
        if kind:
            strings = data[pos + length : end].split(b"\0")
            values = {}
            for i, key in enumerate(("manufacturer", "product", "version"), pos + 4):
                index = data[i]
                if index > len(strings):
                    return {}
                if index and (value := _text(strings[index - 1])):
                    values[key] = value
            if values:
                result[name] = values
        pos = end + 2
    return result


def register_tables(payload: bytes) -> list[dict]:
    return [
        {"offset": match.start(), "name": _text(match[1])}
        for match in re.finditer(rb"\$\$CT[\x01\x02]([ -~]{2,80})\0", payload)
        if match[1].strip()
    ]


def _ami_runtime(module: Module) -> dict:
    # The header is at F000:F400, even in older images whose runtime starts partway through F000.
    if module.kind == 0x02 and module.ident >> 16 == 0xF000:
        offset = 0xF400 - (module.ident & 0xFFFF)
    elif module.kind == 0x1B:
        try:
            slab = Slab.parse(module.payload)
        except BiosError:
            return {}
        segment = slab.segments[0]
        if segment.offset is None or segment.load_address != 0xF0000 or segment.size < 0xF600:
            return {}
        offset = segment.offset + 0xF400
    else:
        return {}
    if offset < 0:
        return {}
    header = module.payload[offset : offset + 512]
    version = re.match(rb"AMIBIOS ([0-9]{6})[ \0]{2}([0-9]{2}/[0-9]{2}/[0-9]{2})\(C\)", header)
    if not version:
        return {}
    result = {
        "core": version[1].decode("ascii"),
        "core_date": version[2].decode("ascii"),
        "runtime_source": module.key,
        "runtime_offset": offset,
    }
    base = _text(header[120:160])
    ident = re.fullmatch(r"\d{2}-\d{4}-\d{6}-\d{8}-\d{6}-([\w-]+)", base)
    if ident:
        result.update(bios_id=base, chipset=ident[1])
        if header[236:240] == b"_TG_" and (tag := _text(header[240:248])):
            result["bios_id"] = f"{base}-{tag}"
    # Some OEMs leave the copyright line blank and use a lone CR as separator.
    lines = re.split(rb"\r\n?", header[256:], maxsplit=2)
    if len(lines) == 3 and (banner := _text(lines[1])):
        result["runtime_post"] = banner
    return result


def _award(data: bytes, layout: Layout) -> dict:
    result = {}
    for module in layout.modules:
        payload = module.payload
        if module.kind != 0x5000 or len(payload) != 0x20000 or module.key == layout.details.get("logo_key"):
            continue
        # Some POST strings have stale bytes after their terminator. Only the
        # stricter field parser can establish safe capacities for editing.
        values = {
            name: _text(payload[pos + 1 : pos + payload[pos]])
            for name, pos, limit in AWARD_FIELDS
            if 1 < payload[pos] <= limit
        }
        if "award" not in values.get("version", "").lower() and module.key != layout.details.get("main_key"):
            continue
        for key, name in (("core", "version"), ("post", "post"), ("bios_id", "bios-id")):
            if values.get(name):
                result[key] = values[name]
        result["runtime_source"] = module.key
        if "post" in result:
            result["post_source"] = module.key
        start = payload.find(b"Award Software, Inc.\0") - 20
        if start >= 0 and payload.startswith(b"\0\x14\0\0\x01\x02", start):
            if dmi := dmi_identity(payload[start:]):
                result["dmi"] = {"source": module.key, "offset": start, **dmi}
        break
    if data.startswith(b"IMD$") and (dmi := dmi_identity(data[8:0x10000], prefixed=True)):
        result["dmi"] = {"source": "image", "offset": 8, **dmi}
    return result


def identify(data: bytes, layout: Layout) -> dict:
    if layout.family == "award":
        return _award(data, layout)

    result: dict = {}
    for module in layout.modules:
        payload = module.payload
        if module.kind in (0x02, 0x1B):
            result.update(_ami_runtime(module))
        elif module.kind == 0x04 and b"AMIBIOS SIMPLE SETUP UTILITY" in payload:
            result.update(setup="AMIBIOS Simple", setup_source=module.key)
        elif module.kind == 0x06 and (dmi := dmi_identity(payload)):
            result["dmi"] = {"source": module.key, "offset": 16 if payload.startswith(b"_AMIDMI_") else 0, **dmi}
        elif module.kind == 0x0C and (rom_id := fields("ami", module.kind, payload).get("bios-id")):
            result.update(rom_id=rom_id.text, rom_id_source=module.key)
        elif module.kind == 0x21 and (post := fields("ami", module.kind, payload).get("post")):
            result.update(post=post.text, post_source=module.key)
    if "post" not in result and "runtime_post" in result:
        result.update(post=result["runtime_post"], post_source=result["runtime_source"])
    return result
