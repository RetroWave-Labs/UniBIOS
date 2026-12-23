"""Persistent flash data, boot blocks and flashrom maps for verified layouts."""

import hashlib
import struct

from .identity import dmi_identity
from .model import BiosError, Layout


def _escd_size(data: bytes, pos: int) -> int:
    if pos + 8 > len(data) or not data.startswith(b"ACFG", pos + 2):
        return 0
    size = struct.unpack_from("<H", data, pos)[0]
    return size if 8 <= size <= len(data) - pos else 0


def _ami_escd(data: bytes, base: int) -> dict | None:
    if len(data) < 12 or not data.startswith(b"\x55\xaa") or data[3] != 0xCB:
        return None
    size = data[2] * 512
    pos = struct.unpack_from("<H", data, 10)[0]
    if size > len(data) or pos < 12 or not _escd_size(data[:size], pos):
        return None
    return {
        "key": "escd",
        "name": "ESCD container",
        "start": base,
        "end": base + size,
        "checksum": "byte",
        "checksum_valid": sum(data[:size]) % 256 == 0,
    }


def _ami_legacy(data: bytes, base: int) -> list[dict]:
    records = []
    # AMIBIOS 6.27 and 7 use separate 8 KiB slots. The checksum covers the
    # whole first slot and only the declared length of the ESCD container.
    dmi = data[:0x2000]
    if dmi.startswith(b"\x01\0") and dmi[4:8] == b"\0\x80\0\x02" and dmi_identity(dmi[32:]):
        records.append(
            {
                "key": "dmi",
                "name": "DMI container",
                "start": base,
                "end": base + len(dmi),
                "slot_range": [base, base + len(dmi)],
                "checksum": "word-le",
                "checksum_valid": sum(word for (word,) in struct.iter_unpack("<H", dmi)) % 65536 == 0,
            }
        )
    if escd := _ami_escd(data[0x2000:], base + 0x2000):
        escd["slot_range"] = [base + 0x2000, base + len(data)]
        records.append(escd)
    return records


def _ami8(data: bytes, base: int) -> list[dict]:
    # The Pundit and Acer NVRAM directories use consecutive 16-byte block
    # headers with offsets relative to the final 16 KiB of the area.
    pos = 0
    records = []
    for index, expected in enumerate((7, 5, 1, 2, 8)):
        if pos + 16 > len(data):
            return []
        kind, seq, size, offset, used = struct.unpack_from("<5H", data, pos)
        if kind != expected or seq != index or offset != pos or not 16 <= used <= size <= len(data) - pos:
            return []
        body = data[pos + 16 : pos + size]
        start = base + pos + 16
        slot = [base + pos, base + pos + size]
        if kind == 7 and (escd := _ami_escd(body, start)):
            escd["slot_range"] = slot
            records.append(escd)
        if kind == 5 and used >= 16 + 8 and body[0] == 1 and 8 <= body[1] <= used - 18:
            if body.find(b"\0\0", body[1], used - 16) == used - 18:
                records.append(
                    {"key": "dmi", "name": "DMI system", "start": start, "end": base + pos + used, "slot_range": slot}
                )
        pos += size
    return records


def _persistent(data: bytes, base: int, layout: Layout) -> list[dict]:
    if layout.family == "ami":
        if layout.details["version"] == "0800" and len(data) == 0x10000:
            return _ami8(data[0xC000:], base + 0xC000)
        if layout.details["version"] in ("0627", "0700") and len(data) == 0x4000:
            return _ami_legacy(data, base)
    if layout.profile == "pcm-5825f":
        records = []
        if data.startswith(b"*CMOS*", 0x1000):
            records.append({"name": "CMOS backup slot", "start": base + 0x1000, "end": base + 0x2000})
        if size := _escd_size(data, 0x2000):
            records.append({"name": "ESCD", "start": base + 0x2000, "end": base + 0x2000 + size})
        return records
    return []


def regions(image: bytes, layout: Layout) -> list[dict]:
    if not layout.profile_verified:
        return []
    if layout.family == "ami":
        bounds = layout.details["protected_ranges"]
    elif "persistent_range" in layout.details:
        bounds = [layout.details["persistent_range"]]
    else:
        return []
    result = []
    for key, (start, end) in zip(("persistent", "boot"), bounds):
        data = image[start:end]
        region: dict = {"key": key, "start": start, "end": end, "sha256": hashlib.sha256(data).hexdigest()}
        if key == "persistent":
            region["erased"] = data.count(0xFF) == len(data)
            region["records"] = _persistent(data, start, layout)
        result.append(region)
    return result


# Keep half-open intervals throughout. Only flashrom's text format uses inclusive ends.
_Range = tuple[str, int, int]


def _nvram_slots(image: bytes, layout: Layout, start: int, end: int) -> list[_Range]:
    records = _persistent(image[start:end], start, layout)
    if len(records) != 2 or {r.get("key") for r in records} != {"dmi", "escd"}:
        raise BiosError("Cannot identify both DMI and ESCD slots reliably. Omit --split-nvram or use a populated dump.")
    for record in records:
        if record.get("checksum_valid") is False:
            raise BiosError(f"Cannot split NVRAM with an invalid {record['name']} checksum")

    # Include AMI8 directory headers and slot padding, even when the payload is shorter.
    parts: list[_Range] = []
    cursor = records[0]["slot_range"][0]
    if start < cursor:
        parts.append(("nvram0", start, cursor))
    for record in records:
        low, high = record["slot_range"]
        if low != cursor or not start <= low <= record["start"] < record["end"] <= high <= end:
            raise BiosError("Invalid DMI or ESCD slot boundaries")
        parts.append((record["key"], low, high))
        cursor = high
    if cursor < end:
        parts.append(("nvram1", cursor, end))
    return parts


def _award_ranges(image: bytes, layout: Layout) -> list[_Range]:
    # The verified profiles have a final 8 KiB boot block. The CUV4X-M
    # fingerprint covers routines within it, so also check the actual start.
    boot = len(image) - 0x2000
    if layout.profile not in ("linutop-2", "pcm-5825f", "cuv4x-m") or not image.startswith(b"Award BootBlock", boot):
        raise BiosError(f"Unverified Award boot block boundary for {layout.profile}")
    details = layout.details
    banks = details["module_ranges"]
    # Include both POST checksum bytes when present. Leave the fixed area
    # beyond the checksummed bank separate from the boot block.
    end = details["post_checksum_offset"] + 2 if "post_checksum_offset" in details else banks[-1][1]
    parts = [("main", banks[0][0], end)]
    if "persistent_range" in details:
        start, stop = details["persistent_range"]
        parts.append(("nvram", start, stop))
        end = max(end, stop)
    return [*parts, ("reserved", end, boot), ("bootblock", boot, len(image))]


def flashrom_layout(image: bytes, layout: Layout, *, split_nvram: bool = False) -> str:
    """Export a complete, non-overlapping flashrom layout for a verified profile."""
    if not layout.profile_verified:
        raise BiosError(f"No verified flashrom layout for {layout.profile}")
    if layout.family == "ami":
        (start, end), (boot, limit) = layout.details["protected_ranges"]
        nvram = _nvram_slots(image, layout, start, end) if split_nvram else [("nvram", start, end)]
        parts = [("main", 0, start), *nvram, ("bootblock", boot, limit)]
    else:
        if split_nvram:
            raise BiosError("Separate DMI and ESCD slots are only supported on AMI images")
        parts = _award_ranges(image, layout)

    lines = []
    cursor = 0
    for name, start, end in sorted(parts, key=lambda part: part[1]):
        if start != cursor or not start < end <= len(image):
            raise BiosError(f"Invalid flashrom boundaries for {name}")
        lines.append(f"{start:06x}:{end - 1:06x} {name}\n")
        cursor = end
    if cursor != len(image):
        raise BiosError("Incomplete flashrom layout")
    return "".join(lines)
