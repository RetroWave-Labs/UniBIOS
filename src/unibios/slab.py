"""Read the segment directory of decoded AMIBIOS 8 main modules."""

import struct
from dataclasses import asdict, dataclass

from .model import BiosError


@dataclass(frozen=True)
class Segment:
    index: int
    name: str | None
    kind: int | None
    load_address: int
    size: int
    offset: int | None

    def describe(self) -> dict:
        return {**asdict(self), "initialized": self.offset is not None}


@dataclass(frozen=True)
class Slab:
    payload: bytes
    header_size: int
    segments: tuple[Segment, ...]

    @classmethod
    def parse(cls, payload: bytes) -> "Slab":
        if len(payload) < 4:
            raise BiosError("Truncated SLAB header")
        count, header = struct.unpack_from("<HH", payload)
        descriptors_end = 4 + count * 8
        if not count or not descriptors_end <= header <= len(payload):
            raise BiosError("Invalid SLAB descriptor count or header size")

        # Known named directories have 33 bytes of build metadata before
        # their name records. The shorter Pundit directory has neither.
        named = header != descriptors_end
        pos = descriptors_end + 33 if named else descriptors_end
        cursor = header
        segments = []
        for index in range(count):
            descriptor = 4 + 8 * index
            address, flags = struct.unpack_from("<II", payload, descriptor)
            size = flags & 0x7FFFFFFF
            if not size or address + size > 1 << 32:
                raise BiosError("Invalid SLAB segment address or length")
            name = kind = None
            if named:
                if pos + 4 > header:
                    raise BiosError("Truncated SLAB name record")
                kind, ref = struct.unpack_from("<BH", payload, pos)
                if ref != descriptor:
                    raise BiosError("Unexpected SLAB descriptor reference")
                end = payload.find(b"\0", pos + 3, header)
                if end <= pos + 3 or not all(32 <= c < 127 for c in payload[pos + 3 : end]):
                    raise BiosError("Invalid SLAB segment name")
                name = payload[pos + 3 : end].decode("ascii")
                pos = end + 1
            offset = None
            if flags & 0x80000000:
                offset = cursor
                cursor += size
                if cursor > len(payload):
                    raise BiosError("Truncated SLAB segment data")
            segments.append(Segment(index, name, kind, address, size, offset))
        if pos != header or cursor != len(payload):
            raise BiosError("Unaccounted bytes in SLAB header or payload")
        return cls(payload, header, tuple(segments))

    def extract(self, selector: str | int) -> bytes:
        key = str(selector)
        matches = [s for s in self.segments if key in (str(s.index), s.name)]
        if len(matches) != 1:
            raise BiosError(f"Unknown or ambiguous SLAB segment {selector!r}")
        segment = matches[0]
        if segment.offset is None:
            raise BiosError(f"SLAB segment {selector!r} has no stored data")
        return self.payload[segment.offset : segment.offset + segment.size]

    def describe(self) -> dict:
        return {"header_size": self.header_size, "segments": [s.describe() for s in self.segments]}
