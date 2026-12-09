"""Header-independent LH5 for Award LHA records and compressed AMIBIOS modules."""

from __future__ import annotations

from io import BytesIO
from types import SimpleNamespace

import lzhlib

from . import _lh5
from .model import BiosError


def _crc_entry(value: int) -> int:
    for _ in range(8):
        value = (value >> 1) ^ (0xA001 if value & 1 else 0)
    return value


_CRC16 = tuple(_crc_entry(value) for value in range(256))


def crc16(data: bytes) -> int:
    """Return the LHA CRC-16/ARC, initialized to zero."""
    crc = 0
    for byte in data:
        crc = (crc >> 8) ^ _CRC16[(crc ^ byte) & 0xFF]
    return crc


def decode_lh5(packed: bytes, size: int) -> bytes:
    """Validate the block trees, size and stream end before independent decoding."""
    try:
        _lh5.validate(packed, size)
        output = BytesIO()
        fields = SimpleNamespace(compress_type=b"-lh5-", compress_size=len(packed), file_size=size, CRC=0)
        decoder = lzhlib.LZHDecodeSession(BytesIO(packed), output, fields)
        while not decoder.do_next():
            if decoder.output_pos > size:
                raise BiosError("LH5 output exceeds declared size")
        if decoder.output_pos != size:
            raise BiosError("LH5 output length differs from declared size")
        return output.getvalue()
    except (RuntimeError, ValueError, OverflowError) as exc:
        raise BiosError(f"Invalid LH5 stream: {exc}") from exc


def encode_lh5(data: bytes) -> bytes:
    """Return an LH5 stream, including when it is larger than the source."""
    try:
        return _lh5.encode(data)
    except (ValueError, OverflowError) as exc:
        raise BiosError(str(exc)) from exc
