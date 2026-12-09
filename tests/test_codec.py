import random
import struct
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256

import pytest
from firmware import firmware

from unibios.codec import crc16, decode_lh5, encode_lh5
from unibios.model import BiosError


@pytest.mark.parametrize("source", [b"x", b"123456789", bytes(40000), random.Random(83).randbytes(18000)])
def test_roundtrip_even_if_incompressible(source):
    packed = encode_lh5(source)
    assert decode_lh5(packed, len(source)) == source
    assert decode_lh5(packed + b"\0", len(source)) == source
    if len(source) == 1:
        assert len(packed) > len(source)


def test_crc_and_repeated_encodes():
    assert crc16(b"123456789") == 0xBB3D
    inputs = [random.Random(seed).randbytes(9000 + seed) for seed in range(4)]
    expected = list(map(encode_lh5, inputs))
    with ThreadPoolExecutor(4) as pool:
        assert list(pool.map(encode_lh5, inputs * 4)) == expected * 4


def test_reject_bad_sizes_and_streams():
    data = bytes(range(100))
    good = encode_lh5(data)
    for packed, size in [
        (b"", 1),
        (b"\0" * 16, 16),
        (good[:-6], len(data)),
        (good, len(data) - 1),
        (good, len(data) + 1),
        (good + b"\x80", len(data)),
        (good, 1 << 34),
        (b"\0\1\xff\xff", 10),
    ]:
        with pytest.raises(BiosError):
            decode_lh5(packed, size)
    with pytest.raises(BiosError):
        encode_lh5(b"")


def test_linutop_hardware_reference_if_available():
    record = firmware("linutop-pci.lha")
    assert sha256(record).hexdigest() == "e0d4a92828359d33ddcea738161b82a7b9d4d8985e89e3be30a37c0426a2d2e7"
    packed = record[record[0] + 2 : -1]
    size = struct.unpack_from("<I", record, 11)[0]
    payload = decode_lh5(packed, size)
    assert encode_lh5(payload) == packed
