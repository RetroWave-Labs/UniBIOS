"""Command-line entry point. Recipes contain paths relative to their own directory."""

import argparse
import json
import os
import sys
import tempfile
from pathlib import Path

from .acpi import extract_table
from .editor import MAX_IMAGE, BiosImage, sha
from .logo import export_logo
from .microcode import Bank
from .model import BiosError


def _read(path: Path, limit: int = MAX_IMAGE) -> bytes:
    with path.open("rb") as stream:
        data = stream.read(limit + 1)
    if len(data) > limit:
        raise BiosError(f"Input exceeds {limit} bytes: {path}")
    return data


def _write(path: Path, data: bytes, inputs: list[Path]) -> None:
    for source in inputs:
        if path.resolve() == source.resolve() or (path.exists() and path.samefile(source)):
            raise BiosError(f"Output would overwrite an input: {source}")
    with tempfile.NamedTemporaryFile(prefix=".unibios-", dir=path.parent, delete=False) as tmp:
        pending = Path(tmp.name)
        try:
            tmp.write(data)
            tmp.flush()
            os.fsync(tmp.fileno())
        except BaseException:
            tmp.close()
            pending.unlink(missing_ok=True)
            raise
    try:
        os.replace(pending, path)
    finally:
        pending.unlink(missing_ok=True)


def _unique_keys(pairs: list[tuple[str, object]]) -> dict:
    result = {}
    for key, value in pairs:
        if key in result:
            raise BiosError(f"Duplicate JSON property: {key}")
        result[key] = value
    return result


def _recipe(path: Path, image: BiosImage) -> tuple[list[dict], list[Path]]:
    entry = json.loads(_read(path, 2 * 1024 * 1024), object_pairs_hook=_unique_keys)
    if not isinstance(entry, dict) or entry.keys() - {"operations", "input_sha256"}:
        raise BiosError("Recipe must contain operations and optionally input_sha256")
    if "input_sha256" in entry and sha(image.data) != entry["input_sha256"]:
        raise BiosError("Input BIOS SHA-256 does not match recipe")
    ops = entry.get("operations")
    if not isinstance(ops, list) or not all(isinstance(op, dict) for op in ops):
        raise BiosError("Recipe operations must be a list of objects")
    inputs = [path]
    for op in ops:
        if "data" in op:
            raise BiosError("Use file for payloads in JSON recipes")
        if "file" in op:
            name = op.pop("file")
            if not isinstance(name, str) or not name:
                raise BiosError("file must be a path")
            source = path.parent / name
            op["data"] = _read(source)
            inputs.append(source)
    return ops, inputs


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="unibios", description="Inspect and edit legacy Award and AMI BIOS images.")
    commands = parser.add_subparsers(dest="command", required=True)
    for cmd, summary in (
        ("inspect", "Display layout, space and module inventory"),
        ("layout", "Export a verified flashrom layout"),
        ("extract", "Extract a module or export its logo"),
        ("verify", "Validate image structure, checksums and decoded records"),
        ("diff", "Compare two parsed BIOS images"),
        ("apply", "Preview or atomically save a transaction"),
    ):
        sub = commands.add_parser(cmd, help=summary)
        sub.add_argument("image", type=Path)
        if cmd == "inspect":
            sub.add_argument("--json", action="store_true", help="Emit a machine-readable inventory")
            sub.add_argument("--module", help="Show all decoded fields of a single module")
        elif cmd == "layout":
            sub.add_argument("-o", "--output", type=Path, help="Write the layout to a file (default: stdout)")
            sub.add_argument("--split-nvram", action="store_true", help="Separate verified AMI DMI and ESCD slots")
        elif cmd == "extract":
            sub.add_argument("selector", help="Module key or unique name from inspect")
            sub.add_argument("-o", "--output", type=Path, required=True)
            sub.add_argument("--format", choices=("raw", "record", "png", "bmp"), default="raw")
            part = sub.add_mutually_exclusive_group()
            part.add_argument("--patch", metavar="SHA256", help="Extract one Intel patch from a microcode bank")
            part.add_argument("--segment", metavar="INDEX_OR_NAME", help="Extract one AMI SLAB segment")
            part.add_argument("--frame", type=int, help="Select a zero-based GIF frame for PNG or BMP export")
            part.add_argument("--acpi", metavar="SIG[:INDEX]", help="Extract an ACPI table from this module")
        elif cmd == "diff":
            sub.add_argument("other", type=Path)
        elif cmd == "verify":
            sub.add_argument("--emulate", action="store_true", help="Run the firmware's LH5 decoder in Unicorn")
        elif cmd == "apply":
            sub.add_argument("recipe", type=Path)
            mode = sub.add_mutually_exclusive_group(required=True)
            mode.add_argument("--dry-run", action="store_true")
            mode.add_argument("-o", "--output", type=Path)
    return parser


def _print_inventory(image: BiosImage) -> None:
    award = image.layout.family == "award"
    header = ["Module key", "ROM offset", "Stored (B)", "Decoded (B)"]
    if award:
        header.append("Filename")
    rows = [header + ["PCI VID:DID", "Role"]]
    for module in image.modules:
        info = image.describe_module(module)
        roms = info.get("option_rom", [])
        ids = dict.fromkeys(
            f"{rom['vendor']:04x}:{device:04x}"
            for rom in roms
            for device in (rom["device"], *rom["additional_devices"])
            if rom["vendor"] is not None and device is not None
        )
        pci = ", ".join(ids) or ("invalid" if "option_rom_diagnostic" in info else "-")
        if "binding_warning" in info:
            pci += f" (selector {module.ident & 0xFFFF:04x}:{module.ident >> 16:04x})"
        products = dict.fromkeys(name for rom in roms for name in rom["products"])
        role = info["role"]
        if "logo" in info:
            logo = info["logo"]
            extra = f", {logo['frames']} frames" if logo.get("frames", 1) > 1 else ""
            role += f" ({logo['width']}x{logo['height']}{extra})"
        if "slab" in info:
            role += f" ({len(info['slab']['segments'])} SLAB segments)"
        if "acpi" in info:
            signatures = dict.fromkeys(t["signature"] for t in info["acpi"])
            role += f" [{', '.join(signatures)}]"
        if products:
            role += f" ({', '.join(products)})"
        revisions = dict.fromkeys(rom["undi"]["revision"] for rom in roms if rom["undi"])
        if revisions:
            role += f" [UNDI {', '.join(revisions)}]"
        if "size_warning" in info:
            role += f" [{info['size_warning']}]"
        row = [module.key, f"{module.offset:#010x}", str(len(module.record)), str(len(module.payload))]
        if award:
            row.append(module.name)
        rows.append([*row, pci, role])
    widths = [max(len(cell) for cell in column) for column in zip(*rows, strict=True)]
    for row in rows:
        cells = [cell.rjust(widths[i]) if i in (2, 3) else cell.ljust(widths[i]) for i, cell in enumerate(row[:-1])]
        print("  ".join([*cells, row[-1]]))


def _run(args: argparse.Namespace) -> int:
    image = BiosImage.parse(_read(args.image))
    exit_code = 0
    if args.command == "inspect":
        if args.module:
            result = image.describe_module(image.module(args.module))
        elif args.json:
            result = image.inspect()
        else:
            layout = image.layout
            print(f"{layout.family.upper()}  {layout.profile}  {len(image.data)} bytes")
            print("Editing enabled" if layout.writable else "Read-only layout")
            identity = image.identity()
            for key, label in (("core", "Core"), ("bios_id", "BIOS ID"), ("setup", "Setup"), ("post", "POST")):
                if key in identity:
                    print(f"{label}: {identity[key]}")
            dmi = identity.get("dmi", {})
            for key in ("system", "board"):
                if key in dmi:
                    print(f"DMI {key}: {' '.join(dmi[key].values())}")
            if "free_bytes" in layout.details:
                print(f"Free space: {layout.details['free_bytes']} bytes")
            _print_inventory(image)
            return 0
    elif args.command == "layout":
        text = image.flashrom_layout(split_nvram=args.split_nvram)
        if image.layout.profile == "pcm-5825f":
            print(
                "unibios: warning: PCM-5825F stores the whole-image checksum in bootblock at 0x3E054. "
                "Writing only main can invalidate it.",
                file=sys.stderr,
            )
        if args.output:
            _write(args.output, text.encode("ascii"), [args.image])
        else:
            sys.stdout.write(text)
        return 0
    elif args.command == "extract":
        m = image.module(args.selector)
        if args.frame is not None and args.format not in ("png", "bmp"):
            raise BiosError("Use --frame with --format png or bmp")
        if args.acpi is not None:
            if args.format != "raw":
                raise BiosError("Extract ACPI tables in raw format")
            data = extract_table(m.payload, args.acpi)
        elif args.segment is not None:
            if args.format != "raw":
                raise BiosError("Extract SLAB segments in raw format")
            data = image.slab(m).extract(args.segment)
        elif args.patch is not None:
            if args.format != "raw":
                raise BiosError("Extract individual microcode patches in raw format")
            patches = [p.blob for p in Bank.parse(m.payload).slots if p and p.sha256 == args.patch]
            if len(patches) != 1:
                raise BiosError("Expected exactly one patch matching the supplied SHA-256")
            data = patches[0]
        elif args.format in ("png", "bmp"):
            data = export_logo(m.payload, args.format.upper(), frame=args.frame)
        else:
            data = m.record if args.format == "record" else m.payload
        _write(args.output, data, [args.image])
        return 0
    elif args.command == "diff":
        other = BiosImage.parse(_read(args.other))
        result = {
            "before_sha256": sha(image.data),
            "after_sha256": sha(other.data),
            "before_bytes": len(image.data),
            "after_bytes": len(other.data),
            "modules": image.diff(other),
            "non_module_changes": image.non_module_changes(other),
            "region_changes": image.region_changes(other),
        }
    elif args.command == "verify":
        result = image.verify(emulate=args.emulate)
        exit_code = {"verified": 0, "invalid": 1, "partial": 2}[result["status"]]
    else:
        operations, inputs = _recipe(args.recipe, image)
        plan = image.plan(operations)
        if args.output:
            _write(args.output, plan.image, [args.image, *inputs])
        result = plan.report
    print(json.dumps(result, indent=2, ensure_ascii=True))
    return exit_code


def main(argv: list[str] | None = None) -> int:
    try:
        return _run(_parser().parse_args(argv))
    except (OSError, ValueError) as exc:
        print(f"unibios: {exc}", file=sys.stderr)
        return 1
