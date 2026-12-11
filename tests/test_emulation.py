import struct
import sys

import pytest
from firmware import firmware

from unibios import BiosError, BiosImage
from unibios.emulation import _DECODERS, _check_record, _Decoder
from unibios.model import Module


def literal_record(data, expected):
    header = bytearray(27)
    header[0] = len(header) - 2
    struct.pack_into("<II", header, 7, len(data), len(expected))
    record = bytes(header) + data + b"\0"
    return Module("test", 0, 0, "test", 0, len(record), expected, record)


def test_missing_optional_dependency(monkeypatch):
    monkeypatch.setitem(sys.modules, "unicorn", None)
    with pytest.raises(BiosError, match="unicorn extra"):
        _check_record(b"", _DECODERS["linutop-2"], literal_record(b"A", b"A"))


def test_emulator_checks_return_size_and_bytes():
    pytest.importorskip("unicorn")
    # A test-only real-mode procedure copies literal input to output using the
    # supplied far pointers. The ROMs and their decoders are external fixtures.
    get_count = bytes.fromhex("8b 0e 14 03")  # mov cx,[0x314]
    clear_count = bytes.fromhex("c7 06 14 03 00 00")  # mov word [0x314],0
    copy = bytes.fromhex("c4 3e 04 01 c5 36 00 01 f3 a4")  # les di,[0x104] / lds si,[0x100] / rep movsb
    record = literal_record(b"\0test", b"\0test")

    def run(procedure, module=record):
        layout = _Decoder(0, len(procedure), 0, 0x100, 0x310, offset_first=True)
        return _check_record(procedure, layout, module)[0]

    routine = get_count + clear_count + copy + b"\xc3"  # ret
    assert run(routine) == "verified"
    assert run(routine, literal_record(b"\0test", b"\0Test")) == "invalid"
    assert run(clear_count + b"\xc3", literal_record(bytes(3), bytes(3))) == "invalid"
    assert run(b"\xc3") == "invalid"  # Returns with a nonzero output count.
    assert run(b"\xf4") == "partial"  # Halts without returning.


@pytest.mark.parametrize(
    "filename",
    ["linutop-stock.rom", "linutop-ipxe.rom", "pcm5825-readback.rom", "cuv4x-m-1008.003.rom"],
)
def test_real_decoders(filename):
    pytest.importorskip("unicorn")
    bios = BiosImage.parse(firmware(filename))
    if filename == "cuv4x-m-1008.003.rom":
        bios = BiosImage.parse(
            bios.apply([{"op": "text", "target": "award:5000:0", "field": "post", "value": "UniBIOS decoder test"}])
        )
    result = bios.verify(emulate=True)
    assert result["status"] == "verified"
    assert result["decompressor"]["modules"] == [{"key": m.key, "status": "verified"} for m in bios.modules]


def test_linutop_awdbedit_decoder_corruption():
    pytest.importorskip("unicorn")
    bios = BiosImage.parse(firmware("linutop-ipxe.rom"))
    damaged = bytearray(bios.data)
    damaged[:0x10000] = b"\xff" * 0x10000
    checksum = sum(damaged[:0x6EFFE]) & 255
    damaged[0x6EFFE:0x6F000] = bytes([checksum, (checksum + 0xF8) & 255])
    assert damaged[0x6EFFE:0x6F000] != bios.data[0x6EFFE:0x6F000]
    # Normal verify rejects the damaged loader during parsing. Run it directly
    # to check that the independent execution test also catches this change.
    status, _ = _check_record(bytes(damaged), _DECODERS["linutop-2"], bios.module("award:4086:0"))
    assert status == "invalid"
