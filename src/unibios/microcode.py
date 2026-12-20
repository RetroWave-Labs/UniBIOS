"""Intel legacy update headers, extended signatures and firmware bank framing."""

import hashlib
import struct
from dataclasses import dataclass

from .model import BiosError


def _sum32(data: bytes) -> int:
    return sum(word for (word,) in struct.iter_unpack("<I", data)) & 0xFFFFFFFF


@dataclass(frozen=True)
class Patch:
    revision: int
    date: int
    signatures: tuple[tuple[int, int], ...]
    blob: bytes

    @property
    def sha256(self) -> str:
        return hashlib.sha256(self.blob).hexdigest()

    def describe(self) -> dict:
        return {
            "sha256": self.sha256,
            "bytes": len(self.blob),
            "revision": hex(self.revision),
            "date": f"{self.date:08x}",
            "signatures": [{"cpuid": hex(cpu), "platform_mask": hex(mask)} for cpu, mask in self.signatures],
        }


def parse_patch(blob: bytes) -> Patch:
    if len(blob) < 48:
        raise BiosError("Truncated Intel microcode header")
    hdr, rev, date, cpu, checksum, loader, mask, data_size, total, *reserved = struct.unpack_from("<12I", blob)
    if hdr != 1 or loader != 1 or any(reserved) or not rev or not cpu:
        raise BiosError("Unrecognized Intel microcode header")
    total = total or 2048
    main_end = 48 + (data_size or 2000)
    if total != len(blob) or total % 1024 or main_end > total or main_end % 4:
        raise BiosError("Invalid Intel microcode size")
    if _sum32(blob[:main_end]):
        raise BiosError("Invalid Intel microcode payload checksum")
    signatures = [(cpu, mask)]
    extra = blob[main_end:]
    if extra:
        if len(extra) < 20 or _sum32(extra):
            raise BiosError("Invalid Intel extended signature table checksum or size")
        count, _, *reserved = struct.unpack_from("<5I", extra)
        if not count or any(reserved) or len(extra) != 20 + count * 12:
            raise BiosError("Malformed Intel extended signature table")
        for sig, flags, check in struct.iter_unpack("<III", extra[20:]):
            if (sig + flags + check - cpu - mask - checksum) & 0xFFFFFFFF:
                raise BiosError("Invalid Intel extended signature checksum")
            signatures.append((sig, flags))
    return Patch(rev, date, tuple(signatures), blob)


def _read_slot(slot: bytes) -> Patch:
    if len(slot) < 48:
        raise BiosError("Truncated Intel update slot")
    total = struct.unpack_from("<I", slot, 32)[0] or 2048
    if total > len(slot) or any(slot[total:]):
        raise BiosError("Invalid Intel update slot length or padding")
    return parse_patch(slot[:total])


@dataclass
class Bank:
    format: str
    slots: list[Patch | None]
    segment: int = 0

    @classmethod
    def parse(cls, data: bytes) -> "Bank":
        # ASUS Award cpucode.exe: an array of far pointers, FFFF, then 2 KiB slots.
        if len(data) >= 6:
            first, segment = struct.unpack_from("<HH", data)
            if (
                segment
                and first >= 6
                and first % 4 == 2
                and first <= len(data)
                and data[first - 2 : first] == b"\xff\xff"
            ):
                count = (first - 2) // 4
                if len(data) != first + count * 2048:
                    raise BiosError("Unexpected indexed Award microcode bank size")
                slots = []
                for index in range(count):
                    offset = first + index * 2048
                    if struct.unpack_from("<HH", data, 4 * index) != (offset, segment):
                        raise BiosError("Invalid Award microcode slot pointer")
                    slot = data[offset : offset + 2048]
                    slots.append(_read_slot(slot) if any(slot) else None)
                return cls("award-far-pointers", slots, segment)
        # AMI pads each update to 2 KiB and terminates the list with eight zero bytes.
        terminated = len(data) % 2048 == 8 and data[-8:] == bytes(8)
        end = len(data) - 8 if terminated else len(data)
        if not data:
            raise BiosError("Empty or unrecognized microcode bank")
        slots = []
        pos = 0
        while pos < end:
            if pos + 48 > end:
                raise BiosError("Truncated Intel microcode bank")
            # Some AMI banks reserve empty slots after the last update.
            if terminated and slots and data[pos : pos + 4] == bytes(4) and not any(data[pos:end]):
                slots.extend([None] * ((end - pos) // 2048))
                break
            total = struct.unpack_from("<I", data, pos + 32)[0] or 2048
            width = (total + 2047) // 2048 * 2048 if terminated else total
            if width > end - pos:
                raise BiosError("Microcode update extends past the bank")
            slots.append(_read_slot(data[pos : pos + width]))
            pos += width
        return cls("ami-slots" if terminated else "concatenated", slots)

    def describe(self) -> dict:
        coverage = {}
        for patch in self.slots:
            if patch is None:
                continue
            for cpu, mask in patch.signatures:
                platforms = [str(i) for i in range(32) if mask & (1 << i)] if mask else ["legacy"]
                for platform in platforms:
                    key = f"{cpu:08x}/{platform}"
                    coverage[key] = max(coverage.get(key, 0), patch.revision)
        return {
            "format": self.format,
            "slots": [p.describe() if p else None for p in self.slots],
            "coverage": coverage,
        }

    def edit(self, action: str, digest: str | None, blob: bytes | None) -> None:
        patch = parse_patch(blob) if blob is not None else None
        if action == "add" and patch:
            if any(p and p.sha256 == patch.sha256 for p in self.slots):
                raise BiosError("Patch is already present in the bank")
            if None in self.slots:
                self.slots[self.slots.index(None)] = patch
            else:
                self.slots.append(patch)
            return
        matches = [i for i, p in enumerate(self.slots) if p and p.sha256 == digest]
        if len(matches) != 1:
            raise BiosError("Expected exactly one update matching patch_sha256")
        index = matches[0]
        if action == "remove" and patch is None:
            if self.format == "award-far-pointers":
                self.slots[index] = None
            else:
                self.slots.pop(index)
                if self.format == "ami-slots" and not any(self.slots):
                    # Without a leading patch only the AMI terminator is recognizable.
                    self.slots.clear()
        elif action == "replace" and patch:
            if any(i != index and p and p.sha256 == patch.sha256 for i, p in enumerate(self.slots)):
                raise BiosError("Replacement duplicates another patch")
            self.slots[index] = patch
        else:
            raise BiosError("Invalid microcode operation")

    def pack(self) -> bytes:
        if self.format == "award-far-pointers":
            first = 4 * len(self.slots) + 2
            if first + len(self.slots) * 2048 > 0x10000:
                raise BiosError("Award microcode bank exceeds its 16-bit segment")
            parts = [struct.pack("<HH", first + i * 2048, self.segment) for i in range(len(self.slots))]
            parts.append(b"\xff\xff")
            for patch in self.slots:
                blob = patch.blob if patch else b""
                if len(blob) > 2048:
                    raise BiosError("Update exceeds the 2048-byte Award slot")
                parts.append(blob.ljust(2048, b"\0"))
        else:
            parts = []
            for patch in self.slots:
                if patch is None:
                    parts.append(bytes(2048))
                    continue
                parts.append(patch.blob)
                if self.format == "ami-slots":
                    parts.append(bytes(-len(patch.blob) % 2048))
            if self.format == "ami-slots":
                parts.append(bytes(8))
            elif not parts:
                raise BiosError("An empty unframed microcode bank cannot be recognized")
        result = b"".join(parts)
        if self.parse(result).slots != self.slots:
            raise BiosError("Microcode bank failed independent readback")
        return result
