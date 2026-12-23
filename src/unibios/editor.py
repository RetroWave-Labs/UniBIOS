"""Transactional BIOS edits shared by the Python API and command-line interface."""

from __future__ import annotations

import hashlib
from dataclasses import asdict, dataclass
from typing import Any

from . import ami, award
from .acpi import tables
from .identity import identify, register_tables
from .logo import import_logo, raster_info
from .microcode import Bank
from .model import BiosError, Item, Layout, Module
from .pci import RomImage, inspect_rom
from .regions import flashrom_layout, regions
from .slab import Slab
from .strings import edit_text, fields

MAX_IMAGE = 32 * 1024 * 1024


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def integer(value: Any, name: str, maximum: int) -> int:
    try:
        n = int(value, 0) if isinstance(value, str) else value
    except ValueError:
        n = None
    if type(n) is not int or not 0 <= n <= maximum:
        raise BiosError(f"{name} must be an integer from 0 to {maximum:#x}")
    return n


def _text(op: dict, key: str) -> str:
    value = op.get(key)
    if not isinstance(value, str) or not value:
        raise BiosError(f"{key} must be a non-empty string")
    return value


def _data(op: dict) -> bytes:
    data = op.get("data")
    if not isinstance(data, bytes) or not 0 < len(data) <= MAX_IMAGE:
        raise BiosError("Operation needs a nonempty payload within the image size limit")
    return data


def _option(family: str, kind: int, payload: bytes) -> bool:
    if (family == "ami" and kind == 0x20) or (family == "award" and 0x4080 <= kind <= 0x408F):
        return True
    if len(payload) < 28 or not payload.startswith(b"\x55\xaa"):
        return False
    pci = int.from_bytes(payload[24:26], "little")
    return bool(pci and payload[pci : pci + 4] == b"PCIR")


def _intel(family: str, kind: int) -> bool:
    return kind == (0x11 if family == "ami" else 0x4001)


def _description(module: Module) -> dict:
    return {
        "key": module.key,
        "name": module.name,
        "kind": module.kind,
        "ident": module.ident,
        "flags": module.flags,
        "offset": module.offset,
        "end": module.end,
        "record_bytes": len(module.record),
        "expanded_bytes": len(module.payload),
        "sha256": sha(module.payload),
    }


def _match(items: list[Item], selector: str) -> int:
    matches = [i for i, x in enumerate(items) if x.original and x.original.key == selector]
    if not matches:
        matches = [i for i, x in enumerate(items) if x.name == selector]
    if len(matches) != 1:
        raise BiosError(f"Selector {selector!r} matched {len(matches)} modules; choose a unique key from inspect")
    return matches[0]


def _require_unchanged_outside(base: bytes, result: bytes, allowed: list[tuple[int, int]]) -> None:
    if len(base) != len(result):
        raise BiosError("The flash image changed size")
    pos = 0
    for start, end in sorted(allowed):
        if not 0 <= start <= end <= len(base):
            raise BiosError("Writer declared an out-of-bounds edit")
        if base[pos:start] != result[pos:start]:
            raise BiosError(f"Writer changed protected bytes below {start:#x}")
        pos = max(pos, end)
    if base[pos:] != result[pos:]:
        raise BiosError(f"Writer changed protected bytes after {pos:#x}")


def _binding_mismatch(family: str, item: Item | Module, roms: list[RomImage]) -> bool:
    if family != "ami" or item.kind != 0x20:
        return False
    return not any(
        item.ident == (did << 16 | rom.vendor)
        for rom in roms
        if rom.vendor is not None
        for did in (rom.device, *rom.additional_devices)
        if did is not None
    )


def _check_rom(item: Item | Module) -> list[RomImage]:
    roms = inspect_rom(item.payload)
    if not any(rom.code_type == 0 for rom in roms):
        raise BiosError("Option ROM has no x86 legacy image")
    return roms


def _verify_payload(family: str, item: Item, before: bytes | None) -> None:
    if _option(family, item.kind, item.payload) or (before and _option(family, item.kind, before)):
        if _binding_mismatch(family, item, _check_rom(item)) and before != item.payload:
            raise BiosError("AMI module identifier disagrees with the PCI vendor/device")
    if _intel(family, item.kind):
        # Preserve opaque vendor banks as whole modules, but never replace a
        # known Intel container with arbitrary bytes disguised as an update.
        if before is None:
            Bank.parse(item.payload)
            return
        try:
            old = Bank.parse(before)
        except BiosError:
            if item.payload[:4] == b"\x01\0\0\0":
                Bank.parse(item.payload)
            return
        new = Bank.parse(item.payload)
        if (old.format, old.segment) != (new.format, new.segment):
            raise BiosError("Replacement changes the microcode bank framing or segment")


_COMMON = {"op", "target", "sha256"}
_ARGUMENTS = {
    "insert": {"kind", "ident", "flags", "name", "data", "before", "after", "header_hex"},
    "replace": {"data", "name", "header_hex"},
    "remove": set(),
    "text": {"field", "value"},
    "logo": {"data"},
    "microcode-add": {"data"},
    "microcode-remove": {"patch_sha256"},
    "microcode-replace": {"data", "patch_sha256"},
}


@dataclass(frozen=True)
class EditPlan:
    input_sha256: str
    output_sha256: str
    image: bytes
    report: dict


class BiosImage:
    def __init__(self, data: bytes, layout: Layout):
        self.data = data
        self.layout = layout

    @property
    def modules(self) -> list[Module]:
        return self.layout.modules

    @classmethod
    def parse(cls, data: bytes) -> BiosImage:
        if not isinstance(data, bytes) or not 0 < len(data) <= MAX_IMAGE:
            raise BiosError(f"Expected BIOS bytes (maximum {MAX_IMAGE} bytes)")
        layout = ami.parse(data) if ami.probe(data) else award.parse(data)
        return cls(data, layout)

    def module(self, selector: str) -> Module:
        return self.modules[_match([Item.from_module(m) for m in self.modules], selector)]

    def _is_slab(self, module: Module) -> bool:
        return self.layout.family == "ami" and self.layout.details.get("version") == "0800" and module.kind == 0x1B

    def slab(self, module: Module) -> Slab:
        if not self._is_slab(module):
            raise BiosError("Expected an AMIBIOS 8 main module (class 1b)")
        return Slab.parse(module.payload)

    def describe_module(self, module: Module) -> dict:
        info = _description(module)
        role = self.layout.module_role(module)
        if module.key in self.layout.details.get("historical_size16_mismatches", ()):
            outer = int.from_bytes(module.record[:4], "little")
            inner = int.from_bytes(module.record[12:14], "little")
            info["size_warning"] = f"size16 declares {inner} bytes, using the {outer}-byte stored body"
        if self.layout.family == "ami" and (registers := register_tables(module.payload)):
            info["register_tables"] = registers
        if self.layout.family == "ami" and module.kind in (0x0E, 0x0F, 0x1A, 0x31, 0x33):
            try:
                if logo := raster_info(module.payload):
                    info["logo"] = logo
                    role = f"{logo['format']} logo"
            except BiosError as exc:
                info["logo_diagnostic"] = str(exc)
        text = fields(self.layout.family, module.kind, module.payload)
        if text:
            info["strings"] = {k: v.text for k, v in text.items()}
        try:
            if acpi := tables(module.payload):
                info["acpi"] = [asdict(table) for table in acpi]
        except BiosError as exc:
            info["acpi_diagnostic"] = str(exc)
        if self._is_slab(module):
            try:
                info["slab"] = Slab.parse(module.payload).describe()
            except BiosError as exc:
                info["slab_diagnostic"] = str(exc)
        if _option(self.layout.family, module.kind, module.payload):
            role = role or "PCI option ROM"
            try:
                roms = _check_rom(module)
                info["option_rom"] = [asdict(r) for r in roms]
                rom_roles = {r.role for r in roms}
                if role == "PCI option ROM" and len(rom_roles) == 1:
                    role = rom_roles.pop()
                if _binding_mismatch(self.layout.family, module, roms):
                    info["binding_warning"] = "OEM module selector differs from the IDs declared by PCIR"
            except BiosError as exc:
                info["option_rom_diagnostic"] = str(exc)
        if _intel(self.layout.family, module.kind):
            try:
                info["microcode"] = Bank.parse(module.payload).describe()
            except BiosError as exc:
                info["microcode_diagnostic"] = str(exc)
        info["role"] = role or "Unknown module"
        return info

    def identity(self) -> dict:
        return identify(self.data, self.layout)

    def regions(self) -> list[dict]:
        return regions(self.data, self.layout)

    def flashrom_layout(self, *, split_nvram: bool = False) -> str:
        """Return a flashrom layout using inclusive hexadecimal offsets."""
        return flashrom_layout(self.data, self.layout, split_nvram=split_nvram)

    def inspect(self) -> dict:
        return {
            "family": self.layout.family,
            "profile": self.layout.profile,
            "writable": self.layout.writable,
            "bytes": len(self.data),
            "sha256": sha(self.data),
            "identity": self.identity(),
            "regions": self.regions(),
            "layout": self.layout.details,
            "modules": [self.describe_module(m) for m in self.modules],
        }

    def verify(self, *, emulate: bool = False) -> dict:
        parsed = type(self).parse(self.data)
        checked = parsed.layout.profile_verified
        payload_checks = []
        warnings = []
        for region in parsed.regions():
            for record in region.get("records", []):
                if record.get("checksum_valid") is False:
                    warnings.append(f"{record['name']} at {record['start']:#x} has a nonzero {record['checksum']} sum")
        for m in parsed.modules:
            info = parsed.describe_module(m)
            payload_checks.extend(
                f"{m.key}: {info[k]}" for k in ("option_rom_diagnostic", "microcode_diagnostic") if k in info
            )
            warnings.extend(f"{m.key}: {rom['warning']}" for rom in info.get("option_rom", []) if rom["warning"])
            if "binding_warning" in info:
                warnings.append(f"{m.key}: {info['binding_warning']}")
            if "size_warning" in info:
                warnings.append(f"{m.key}: {info['size_warning']}")
        result = {
            "status": "invalid" if payload_checks else "verified" if checked else "partial",
            "family": parsed.layout.family,
            "profile": parsed.layout.profile,
            "modules": len(parsed.modules),
            "sha256": sha(self.data),
            "layout_checks": "verified" if checked else "record inventory only",
            "layout": parsed.layout.details,
            "payload_diagnostics": payload_checks,
            "warnings": warnings,
        }
        if emulate:
            from .emulation import verify_decompressor

            check = verify_decompressor(parsed.data, parsed.layout)
            result["decompressor"] = check
            if result["status"] == "verified" or check["status"] == "invalid":
                result["status"] = check["status"]
        return result

    def diff(self, other: BiosImage) -> list[dict]:
        old = {m.key: m for m in self.modules}
        new = {m.key: m for m in other.modules}
        result = []
        for key in dict.fromkeys((*old, *new)):
            a, b = old.get(key), new.get(key)
            if a == b:
                continue
            result.append(
                {
                    "key": key,
                    "before": _description(a) if a else None,
                    "after": _description(b) if b else None,
                    "payload_changed": not (a and b and a.payload == b.payload),
                    "record_changed": not (a and b and a.record == b.record),
                }
            )
        return result

    def region_changes(self, other: BiosImage) -> list[dict]:
        """Compare like-for-like protected areas, including initialized versus erased data."""
        if self.layout.profile != other.layout.profile or len(self.data) != len(other.data):
            return []
        changes = []
        for before, after in zip(self.regions(), other.regions(), strict=True):
            start, end = before["start"], before["end"]
            if before["sha256"] == after["sha256"]:
                continue
            a, b = self.data[start:end], other.data[start:end]
            change = {
                "key": before["key"],
                "changed_bytes": sum(x != y for x, y in zip(a, b, strict=True)),
                "before": before,
                "after": after,
            }
            if after.get("erased"):
                change["warning"] = "The second image contains only FF bytes in the persistent area"
            changes.append(change)
        return changes

    def non_module_changes(self, other: BiosImage) -> list[dict]:
        """Physical differences in the gaps outside both sets of module records."""
        regions = sorted((m.offset, m.end) for image in (self, other) for m in image.modules)
        end = max(len(self.data), len(other.data))
        regions.append((end, end))
        result = []
        pos = 0
        for start, stop in regions:
            if start > pos:
                a, b = self.data[pos:start], other.data[pos:start]
                if a != b:
                    count = abs(len(a) - len(b)) + sum(left != right for left, right in zip(a, b))
                    result.append({"start": pos, "end": start, "changed_bytes": count})
            pos = max(pos, stop)
        return result

    def _insert(self, items: list[Item], op: dict) -> None:
        family = self.layout.family
        if family == "ami" and ("header_hex" in op or "name" in op):
            raise BiosError("AMI records use kind and ident; name and header_hex apply to Award")
        if family == "award" and ("flags" in op or "ident" in op):
            raise BiosError("Award identifiers are occurrence indices; flags and ident apply to AMI")
        kind = integer(op.get("kind"), "kind", 0xFF if family == "ami" else 0xFFFF)
        payload = _data(op)
        default_ident = 0
        if family == "ami" and kind == 0x20:
            first = inspect_rom(payload)[0]
            if first.vendor is not None and first.device is not None:
                default_ident = first.vendor | (first.device << 16)
        ident = integer(op.get("ident", default_ident), "ident", 0xFFFFFFFF)
        name = _text(op, "name") if "name" in op or family == "award" else f"{kind:02x}:{ident:08x}"
        default_flags = 0x90 if family == "ami" and kind == 0x11 and self.layout.details.get("version") == "0800" else 0
        flags = integer(op.get("flags", default_flags), "flags", 255)
        item = Item(kind, ident, name, payload, flags=flags)
        if "header_hex" in op:
            item.options["header_hex"] = _text(op, "header_hex")
        _verify_payload(family, item, None)
        if "before" in op and "after" in op:
            raise BiosError("Choose one insertion position")
        if "before" in op:
            index = _match(items, _text(op, "before"))
        elif "after" in op:
            index = 1 + _match(items, _text(op, "after"))
        elif family == "ami" and items and items[-1].kind == 0x80:
            index = len(items) - 1
        elif family == "award" and items and items[0].kind != 0x5000 and any(x.kind == 0x5000 for x in items):
            index = next(i for i, x in enumerate(items) if x.kind == 0x5000)
        else:
            index = len(items)
        items.insert(index, item)

    def _operate(self, items: list[Item], op: dict) -> None:
        action = _text(op, "op")
        if action not in _ARGUMENTS:
            raise BiosError(f"Unknown operation {action!r}")
        common = {"op"} if action == "insert" else _COMMON
        unexpected = op.keys() - common - _ARGUMENTS[action]
        if unexpected:
            raise BiosError(f"Unexpected {action} arguments: {sorted(unexpected)}")
        if action == "insert":
            self._insert(items, op)
            return
        index = _match(items, _text(op, "target"))
        item = items[index]
        before = item.payload
        if "sha256" in op and sha(before) != op["sha256"]:
            raise BiosError(f"Source payload SHA-256 mismatch for {op['target']}")
        if action == "remove":
            items.pop(index)
        elif action == "replace":
            item.payload = _data(op)
            if "name" in op or "header_hex" in op:
                if self.layout.family != "award":
                    raise BiosError("Name and LHA header metadata apply to Award records")
                if "name" in op:
                    item.name = _text(op, "name")
                if "header_hex" in op:
                    item.options["header_hex"] = _text(op, "header_hex")
            _verify_payload(self.layout.family, item, before)
        elif action == "text":
            item.payload = edit_text(self.layout.family, item.kind, before, _text(op, "field"), _text(op, "value"))
        elif action == "logo":
            item.payload = import_logo(before, _data(op))
        else:
            if not _intel(self.layout.family, item.kind):
                raise BiosError("Target is not a recognized microcode module type")
            bank = Bank.parse(before)
            bank.edit(action.removeprefix("microcode-"), op.get("patch_sha256"), _data(op) if "data" in op else None)
            item.payload = bank.pack()

    def _coverage(self, other: BiosImage) -> list[dict]:
        tables = []
        for layout in (self, other):
            tables.append({m.key: m.payload for m in layout.modules if _intel(layout.layout.family, m.kind)})
        old, new = tables
        changes = []
        for key in sorted(old.keys() | new.keys()):
            if old.get(key) == new.get(key):
                continue
            row: dict = {"target": key}
            for table, target in ((old, "coverage_before"), (new, "coverage_after")):
                try:
                    row[target] = Bank.parse(table[key]).describe()["coverage"] if key in table else {}
                except BiosError:
                    row[target] = None
            changes.append(row)
        return changes

    def plan(self, operations: list[dict]) -> EditPlan:
        if not isinstance(operations, list):
            raise BiosError("operations must be a list")
        items = [Item.from_module(m) for m in self.modules]
        for i, op in enumerate(operations, start=1):
            if not isinstance(op, dict):
                raise BiosError(f"Operation {i} must be an object")
            try:
                self._operate(items, op)
            except BiosError as exc:
                raise BiosError(f"Operation {i}: {exc}") from exc
        built = self.layout.build(items)
        _require_unchanged_outside(self.data, built.data, built.allowed)
        parsed = type(self).parse(built.data)
        if parsed.layout.profile != self.layout.profile or len(parsed.modules) != len(items):
            raise BiosError("Readback changed the layout or module count")
        for actual, expected in zip(parsed.modules, items, strict=True):
            if actual.kind != expected.kind or actual.flags != expected.flags:
                raise BiosError(f"Module type or flags differ on readback: {actual.key}")
            if self.layout.family == "ami" and actual.ident != expected.ident:
                raise BiosError(f"AMI module identifier differs on readback: {actual.key}")
            if self.layout.family == "award" and actual.name != expected.name:
                raise BiosError(f"Award module name differs on readback: {actual.key}")
            if actual.payload != built.fixups.get(actual.key, expected.payload):
                raise BiosError(f"Decoded payload differs on readback: {actual.key}")
        source, output = sha(self.data), sha(built.data)
        report = {
            "profile": self.layout.profile,
            "input_sha256": source,
            "output_sha256": output,
            "authorized_ranges": built.allowed,
            "changed_bytes": sum(a != b for a, b in zip(self.data, built.data, strict=True)),
            "modules": self.diff(parsed),
            "layout_before": self.layout.details,
            "layout_after": parsed.layout.details,
            "microcode": self._coverage(parsed),
            "relocation_fixups": sorted(built.fixups),
            "notes": built.notes,
        }
        return EditPlan(source, output, built.data, report)

    def apply(self, operations: list[dict]) -> bytes:
        return self.plan(operations).image
