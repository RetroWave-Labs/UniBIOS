"""Verify LH5 streams with the decoder from a recognized Award firmware image."""

import struct
from dataclasses import dataclass

from .model import BiosError, Layout, Module


@dataclass(frozen=True)
class _Decoder:
    rom_start: int
    rom_end: int
    entry_ip: int
    pointers: int
    sizes: int
    offset_first: bool = False


# Real-mode near procedures within the fixed code checked by the Award parser.
# DS addresses the decoder's workspace. The two far pointers select the input
# stream and output buffer, followed elsewhere by two 32-bit byte counters.
_DECODERS = {
    "linutop-2": _Decoder(0x6EC00, 0x70000, 0xF2DE, 0x100, 0x310),
    "pcm-5825f": _Decoder(0x37000, 0x38000, 0x776F, 0x100, 0x310),
    "cuv4x-m": _Decoder(0x3A000, 0x3B000, 0xA71B, 0x3100, 0x3310, offset_first=True),
}
_INVERT = bytes(range(255, -1, -1))


def _check_record(data: bytes, decoder: _Decoder, module: Module) -> tuple[str, str]:
    try:
        from unicorn import UC_ARCH_X86, UC_MODE_16, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE, Uc, UcError
        from unicorn.x86_const import UC_X86_REG_CS, UC_X86_REG_DS, UC_X86_REG_IP, UC_X86_REG_SP, UC_X86_REG_SS
    except ImportError as exc:
        raise BiosError("Install the unicorn extra (UniBIOS[unicorn]) to emulate the firmware decoder.") from exc

    packed_size = struct.unpack_from("<I", module.record, 7)[0]
    packed_start = module.record[0] + 2
    size = len(module.payload)
    workspace, source, code_base = 0x10000, 0x20000, 0xF0000
    destination = (source + packed_size + 15) & ~15
    if destination + size > code_base:
        return "partial", "Input and output exceed the emulator's real-mode buffer space"

    # Each invocation gets fresh RAM. Only the code segment is executable.
    # Place the stream at a paragraph boundary so both far pointers start at offset zero.
    pointers = (source >> 4, 0, destination >> 4, 0)
    if decoder.offset_first:
        pointers = (0, source >> 4, 0, destination >> 4)
    stack, return_ip = 0x8000, 0x1000
    try:
        cpu = Uc(UC_ARCH_X86, UC_MODE_16)
        cpu.mem_map(0, code_base, UC_PROT_READ | UC_PROT_WRITE)
        cpu.mem_map(code_base, 0x10000, UC_PROT_READ | UC_PROT_EXEC)
        cpu.mem_write(code_base + (decoder.rom_start & 0xFFFF), data[decoder.rom_start : decoder.rom_end])
        cpu.mem_write(source, module.record[packed_start : packed_start + packed_size])
        # An unwritten byte must always differ, including in an all-zero payload.
        cpu.mem_write(destination, module.payload.translate(_INVERT))
        cpu.mem_write(workspace + decoder.pointers, struct.pack("<4H", *pointers))
        cpu.mem_write(workspace + decoder.sizes, struct.pack("<2I", packed_size, size))
        cpu.mem_write(stack, struct.pack("<H", return_ip))
        cpu.reg_write(UC_X86_REG_CS, code_base >> 4)
        cpu.reg_write(UC_X86_REG_DS, workspace >> 4)
        cpu.reg_write(UC_X86_REG_SS, 0)
        cpu.reg_write(UC_X86_REG_SP, stack)
        cpu.emu_start(code_base + decoder.entry_ip, code_base + return_ip, timeout=10_000_000, count=100_000_000)
        if cpu.reg_read(UC_X86_REG_IP) != return_ip or cpu.reg_read(UC_X86_REG_SP) != stack + 2:
            return "partial", "Firmware decoder did not return within the execution limits"
        if cpu.mem_read(workspace + decoder.sizes + 4, 4) != bytes(4):
            return "invalid", "Firmware decoder returned before producing the declared output size"
        if cpu.mem_read(destination, size) != module.payload:
            return "invalid", "Firmware output differs from the independently decoded payload"
    except UcError as exc:
        return "invalid", f"Firmware emulation failed: {exc}"
    return "verified", ""


def verify_decompressor(data: bytes, layout: Layout) -> dict:
    decoder = _DECODERS.get(layout.profile)
    if decoder is None:
        return {"status": "partial", "reason": "No firmware decoder profile for this layout", "modules": []}

    results = []
    for module in layout.modules:
        status, reason = _check_record(data, decoder, module)
        entry = {"key": module.key, "status": status}
        if reason:
            entry["reason"] = reason
        results.append(entry)
    statuses = {entry["status"] for entry in results}
    status = "invalid" if "invalid" in statuses else "partial" if "partial" in statuses else "verified"
    return {"status": status, "modules": results}
