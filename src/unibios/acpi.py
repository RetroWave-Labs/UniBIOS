"""Locate self-contained ACPI description tables within decoded firmware modules."""

import re
import struct
from collections import Counter
from dataclasses import dataclass

from .model import BiosError

_HEADER = struct.Struct("<4sIBB6s8sI4sI")
_SIGNATURE = re.compile(rb"DSDT|SSDT|PSDT|RSDT|XSDT|FACP|APIC|MCFG|HPET|BOOT|SBST|ECDT|SRAT|SLIC|SLIT|SPCR|TCPA")


@dataclass(frozen=True)
class Table:
    key: str
    signature: str
    offset: int
    length: int
    revision: int
    oem_id: str
    oem_table_id: str
    creator: str
    checksum_valid: bool


def tables(data: bytes) -> list[Table]:
    """Accept padded ASCII identifiers and report checksums as stored, including firmware templates."""
    counts: Counter[str] = Counter()
    result = []
    pos = 0
    while match := _SIGNATURE.search(data, pos):
        start = match.start()
        if start + _HEADER.size > len(data):
            break
        pos = match.end()
        sig, size, revision, _, oem, table, _, creator, _ = _HEADER.unpack_from(data, start)
        end = start + size
        if size < _HEADER.size or end > len(data) or not revision:
            continue
        identifiers = [v.rstrip(b" \0") for v in (oem, table, creator)]
        if any(not v or not all(32 <= c < 127 for c in v) for v in identifiers):
            continue
        signature = sig.decode("ascii")
        key = f"{signature}:{counts[signature]}"
        counts[signature] += 1
        if len(result) >= 512:
            raise BiosError("Too many ACPI tables in one module")
        result.append(
            Table(
                key,
                signature,
                start,
                size,
                revision,
                *(v.decode("ascii") for v in identifiers),
                checksum_valid=sum(memoryview(data)[start:end]) % 256 == 0,
            )
        )
        # AML itself often references other signatures such as SSDT.
        pos = end
    return result


def extract_table(data: bytes, selector: str) -> bytes:
    matches = [t for t in tables(data) if selector.upper() in (t.key, t.signature)]
    if not matches:
        raise BiosError(f"No ACPI table matches {selector!r} in this module")
    if len(matches) > 1:
        raise BiosError(f"Ambiguous ACPI signature {selector!r}, use a key such as {matches[0].key}")
    table = matches[0]
    return data[table.offset : table.offset + table.length]
