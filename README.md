# UniBIOS

UniBIOS is a Python library and command-line editor for legacy Award and AMI BIOS images. It reads raw dumps and firmware update images, extracts modules, and writes the edited BIOS to a new ROM file. The wheel includes a native LH5 encoder and uses `lhafile` for decompression. All firmware operations run offline.

## Disclaimer

UniBIOS is an independent project. Neither the project nor its maintainers are affiliated with or endorsed by Award Software, Phoenix Technologies, AMI (American Megatrends), or any of the hardware manufacturers mentioned here.

Flashing an incorrect or incompatible BIOS image can leave your board unable to boot, even if the image passes `unibios verify`. You flash firmware at your own risk. To the extent permitted by applicable law, the authors and maintainers accept no liability for hardware damage, data loss, or other loss resulting from flashing firmware prepared or checked with UniBIOS.

Before flashing, we recommend using an external programmer compatible with your flash chip and its programming voltage to read and verify a backup of the original firmware. Keep the backup and programmer available so you can restore the chip if the board fails to boot.

## Getting started

From the project directory, install UniBIOS with `uv` and check the available commands. UniBIOS requires Python 3.11 or later. Building the native extension from source requires a C++17 compiler and the CPython headers.

```sh
uv sync --locked --python 3.13
uv run unibios --help
```

Supply your own legacy BIOS image as `stock.rom` or substitute its filename in the examples.

```sh
uv run unibios inspect stock.rom
uv run unibios verify stock.rom
```

Run `uv build` to produce a source distribution and a wheel for the build interpreter and platform. To install a compatible wheel in an active virtual environment, pass its filename to `uv pip install`. Once installed, you can invoke `unibios` directly.

## Reading the module inventory

`inspect` shows the BIOS core, BIOS ID, POST message and DMI system and board information when available. `inspect --json` records the sources under `identity`. Offsets refer to the decoded module, or to the flash image for a source named `image`. A DMI template can differ from the values populated at boot. UniBIOS omits serial numbers and UUIDs from this summary.

On AMI, the runtime BIOS ID and the separate ROM ID module (`rom_id`) can differ. The core date may predate the OEM release. When a language module supplies the OEM POST message, `runtime_post` retains the runtime banner. Module details also list recognized `$$CT` register table names and offsets under `register_tables`. Identification is informational. Use each module’s `strings` list and the image’s write profile to determine which fields can be edited.

`uv run unibios inspect SST39SF020A.rom` lists the following modules in the Advantech PCM-5825F dump.

```text
Module key    ROM offset  Stored (B)  Decoded (B)  Filename                PCI VID:DID  Role
award:4100:0  0x00000000       19131        28544  awardext.rom            -            Award BIOS extension
award:4080:0  0x00004abb       16824        32768  ..\DRIVER\gxivideo.205  1078:0104    VGA option ROM
award:4004:0  0x00008c73       39695       131072  ..\DRIVER\GXM55306.lm4  -            Virtual System Architecture (VSA) driver
award:1800:0  0x00012782         126           91  ..\DRIVER\lcd.bin       -            LCD panel data
award:4086:0  0x00012800       31951        53248  Rtsrom_m.lom            10ec:8139    Network option ROM (Realtek Boot Agent) [UNDI 2.1.0]
award:5000:0  0x00020000       79909       131072  5825V200.BIN            -            Main BIOS
```

- **Module key** selects a module for inspection, extraction, or editing. In `award:4080:0`, `4080` is the hexadecimal type in the Award record header and `0` selects the first occurrence of that type. AMI uses `class:identifier`, both hexadecimal. If several AMI records share both fields, their keys end in `#1`, `#2`, and so on.
- **ROM offset** is the zero-based byte position of the record header in the input file. **Stored (B)** counts all bytes the record occupies, including its header, stored data, and any record padding or trailer. **Decoded (B)** is the payload size returned by the default `extract` command. For the Cyrix video BIOS above, `extract --format record` writes 16,824 bytes and a normal extraction writes 32,768 bytes.
- **Filename** is the name stored in an Award LHA header. AMI records use numeric identifiers.
- **PCI VID:DID** lists the hexadecimal vendor and device IDs declared by the option ROM, including additional devices and images. A dash means there is no decoded PCI ID. An invalid ROM is marked `invalid`. If an AMI selector differs from the IDs in the ROM, it is shown in parentheses. On the ASUS A4G, for example, module `20:4e511002` selects `1002:4e51` and contains a ROM declaring `1002:4e50`.
- **Role** describes the module’s function. For option ROMs, UniBIOS also uses the PCI device class and lists distinct product names from all Plug and Play headers in ROM order. In JSON, `products` lists those names per image and `product` holds the first name, when present. OEMs can reuse type codes. On the ASUS CUV4X-M, both the main BIOS and the OEM boot logo use type `5000`, and the layout identifies them by their fixed banks. Unrecognized roles are shown as `Unknown module`.

For a single record, run `uv run unibios inspect SST39SF020A.rom --module award:4086:0`. The JSON includes the payload hash, per-image PCI fields, and any decoding diagnostics.

On PXE network ROMs, `undi` describes the Universal Network Device Interface header, its revision, loader offset and memory requirements. The offsets are relative to the individual expansion ROM image. A valid header identifies network firmware even when the PCI class is inconclusive. A malformed UNDI header produces a warning.

AMI roles depend on the BIOS generation and sometimes on the board. Class `30` is the font database in AMI's version 7 module table and the PARTIES logo in the Pundit-R's version 8 inventory. On the Acer 915G-M5, the class `29` payload contains an Intel video BIOS table. UniBIOS retains the numeric keys for OEM modules whose function is unknown.

Some AMIBIOS 7 and 8 records retain an outdated 16-bit body size after an edit. UniBIOS uses the outer 32-bit length and checks the record checksum and boundaries. `inspect` and `verify` flag disagreements. For example, the Pundit-R flash backup declares 53,256 bytes in the inner field of `11:00000000`. The stored body occupies 47,112 bytes. Following the inner field would include 6,144 bytes of padding and adjacent records.

## Comparing a flash backup with an update

Run `uv run unibios diff backup.rom update.rom` to compare modules and physical changes outside the records. For images with matching profiles and sizes, `region_changes` also summarizes changes to known persistent areas and AMI boot blocks. `inspect --json` shows their bounds and hashes in `regions`. The start is inclusive and the end is exclusive. An empty region list means no named areas are available for this layout.

On the MS-6309, the 3.6 backup contains DMI and ESCD data at `0x38000` and `0x3A000`. The 3.8 update has only `FF` bytes in the entire persistent area, which triggers a warning in the diff. UniBIOS also recognizes the corresponding AMIBIOS 7 containers and the AMIBIOS 8 block directory found on the Pundit and Acer. `verify` warns about a nonzero sum in a recognized DMI or ESCD container with a known checksum. These checks cover flash data. The live CMOS contents and the flasher’s preservation policy cannot be inferred from this comparison.

## Exporting a flashrom layout

`layout` prints a [flashrom layout](https://flashrom.org/classic_cli_manpage.html) to standard output. Use `-o` to save it to a file. UniBIOS works offline and never invokes flashrom. Export requires a verified physical layout, even for read-only images such as the MS-6309.

```sh
uv run unibios layout backup.rom
uv run unibios layout backup.rom -o board.layout
```

The MS-6309 backup and update produce the same map. Both ends of each hexadecimal range are **inclusive**. For example, the last byte of `main` is one byte before the start of `nvram`.

```text
000000:037fff main
038000:03bfff nvram
03c000:03ffff bootblock
```

Use `uv run unibios layout backup.rom --split-nvram -o split.layout` to name the `dmi` and `escd` slots separately. This requires a populated AMI image with both records recognized and all known record checksums valid. The command rejects an erased update in this mode. The ranges cover the complete slots, including headers and padding. On AMIBIOS 8, `nvram0` and `nvram1` cover the remaining bytes before and after the slots. In `inspect --json`, `slot_range` gives the same allocation with an exclusive end.

On Award, `nvram` covers the Linutop 2 prefix or the PCM-5825F persistent area. The CUV4X-M profile has no verified NVRAM boundary. Its fixed area between the module banks and the boot block is labeled `reserved`. On the other two Award profiles, `reserved` also keeps fixed bytes outside `main` and `bootblock`.

**Check the backup and update with `unibios diff` before selecting regions.** In flashrom, `-l board.layout -i main` selects only the named range. A layout describes offsets and cannot guarantee that a partial write will boot. In particular, editing `main` on the PCM-5825F can also change the whole-image checksum at `0x3E054` in `bootblock`. Writing only `main` can leave that checksum invalid.

## Replacing the Linutop 2 network ROM

Use the stock Linutop 2 BIOS as `stock.rom`. Save the following recipe as `network.json` and place the iPXE option ROM `10ec8139-a040f957-i386.rom` in the same directory.

```json
{
  "input_sha256": "e3dcf1a75dc5f3970514654d4c736126245fad669df307b69d3f217407fa714f",
  "operations": [
    {
      "op": "replace",
      "target": "award:4086:0",
      "name": "10ec8139.rom",
      "file": "10ec8139-a040f957-i386.rom"
    }
  ]
}
```

```sh
uv run unibios apply stock.rom network.json --dry-run
uv run unibios apply stock.rom network.json -o linutop-ipxe.rom
uv run unibios diff stock.rom linutop-ipxe.rom
uv run unibios verify linutop-ipxe.rom
```

With the specified stock BIOS and iPXE payload (SHA-256 `f9e2c77e80af0ce38966d783ab1e4eb9006a0bcd99ebd322f3efd5a4f9dc08f2`), the output has SHA-256 `ef64cb2216d7777df4f932bb5f70df09083c150fcbcc53bd1975decb772d78f5` and 96,155 bytes of free space. The filename stored in the LHA record contributes to this hash.

A dry run recompresses the modules and verifies the result by reading it back. The JSON report lists offsets, space usage, hashes, write ranges, and changes in microcode coverage. With `-o`, UniBIOS writes the verified image by atomically replacing the destination file. It rejects output paths that would overwrite the source ROM, the recipe, or any of its payload files.

## Modules, strings, logos, and microcode

These examples use the stock Linutop image and an ASUS Pundit-R image named `pundit.rom`. Use `inspect` to find the module keys for another image.

```sh
uv run unibios inspect stock.rom --json
uv run unibios inspect stock.rom --module award:5000:0
uv run unibios extract stock.rom award:5000:0 -o main.bin
uv run unibios extract stock.rom award:4000:0 --format png -o logo.png
uv run unibios inspect pundit.rom --module 11:00000000
uv run unibios inspect pundit.rom --module 1b:00000000
uv run unibios extract pundit.rom 1b:00000000 --segment 0 -o runtime.bin
uv run unibios extract pundit.rom 1b:00000000 --acpi DSDT -o dsdt.aml
```

`extract` writes the decompressed payload by default. Use `--format record` for the complete on-disk record. For logos, use `--format png` or `--format bmp`. For Intel microcode banks, `--patch SHA256` extracts an individual update.

`inspect` shows recognized ACPI signatures beside their containing modules. The JSON `acpi` list gives each table's key, decoded offset, length, revision, identifiers and checksum result. Use `--acpi SSDT:0` to select the first SSDT when a module contains several. Extraction includes the table header. Firmware may populate addresses and finalize checksums during boot, so a nonzero sum in a stored template is informational. UniBIOS leaves the original bytes intact.

On the MS-6309, the large logo is an indexed PCX. The MSI X58 uses animated GIFs in classes `0e` and `0f`. Export defaults to the first frame. Use a zero-based frame number for a still or omit the format and frame to keep the entire GIF. GIFs support extraction only. Both boards currently have read-only layouts.

```sh
uv run unibios extract ms6309.rom 33:00000200 --format png -o splash.png
uv run unibios extract x58.rom 0e:00000000 --format png --frame 12 -o frame.png
```

AMIBIOS 8 main modules (class `1b`) can contain a SLAB segment directory. The `slab` inventory lists zero-based indices, optional names, load addresses, sizes and offsets within the decoded module. Use `--segment POST_CSEG` on named images or an index on any recognized SLAB. Segments without initialized data have no stored bytes to extract. In Python, use `bios.slab(bios.module("1b:00000000")).extract(0)`. Segment access is read-only.

Each recipe contains an ordered `operations` list. Each `file` path is relative to the recipe directory. The `target` field accepts a module key or a unique module name from `inspect --json`. The optional `sha256` field checks the current payload immediately before that operation. Numeric fields accept JSON integers or hexadecimal strings prefixed with `0x`.

| Operation | Fields and behavior |
| --- | --- |
| `replace` | Supply `target` and `file`. For Award modules, use `name` to rename the record or `header_hex` to import metadata from a compatible LHA header. This operation also supports the main BIOS module and complete microcode banks. |
| `insert` | Supply `kind` and `file`. For Award, also specify `name`. AMI accepts `ident` and `flags` and reads the PCI ID from the PCIR structure for PCI option ROMs. Use `before` or `after` to name an adjacent module. If you omit both, UniBIOS chooses a position that respects the layout’s fixed records. |
| `remove` | Supply `target`. Format constraints protect the main BIOS module and any records the module chain requires. |
| `text` | Supply `target`, `field`, and `value`. `inspect --module` lists the available fields under `strings`. Supported Award layouts expose the POST message, version, and BIOS ID. On the Pundit, editing the POST message also updates the language table offsets. |
| `logo` | Supply `target` and a PNG or BMP `file` with the original dimensions. UniBIOS encodes the image in the format the firmware expects. Supported formats include AWBM, cell-based EPA, native BMP, indexed 8-bit RLE PCX, GLE v1, and 4-bit GRFX IMA/SIMA. |
| `microcode-add` | Supply `target` and a `file` containing a complete Intel microcode update. |
| `microcode-replace` | Supply `target`, the old patch’s `patch_sha256`, and the new patch in `file`. |
| `microcode-remove` | Supply `target` and `patch_sha256`. Selecting a patch by hash distinguishes revisions and platform masks for the same CPU. |

On the PCM-5825F, the ATA fallback change requires two `replace` operations in one transaction, one for the main BIOS module and one for `awardext.rom`. Apply code patches to the extracted payloads. When reinserting them, UniBIOS checks compression, available space, and the positions of fixed records.

On AMI images, you can inspect the ROM ID module’s identifier (`bios-id`), the POST message, and the DMI module’s `smbios-version-template` separately. The Pundit firmware regenerates the SMBIOS version visible to the operating system at boot. For Intel microcode banks, `coverage` lists the highest revision present for each CPUID and platform pair. Check the CPU to see which revision it actually loaded.

## Python API

```python
from pathlib import Path
from unibios import BiosImage

bios = BiosImage.parse(Path("pundit.rom").read_bytes())
plan = bios.plan(
    [
        {
            "op": "text",
            "target": "21:00045553",
            "field": "post",
            "value": "ASUS P4R8L ACPI BIOS Revision 1006.004-custom",
        }
    ]
)
print(plan.report["changed_bytes"], plan.output_sha256)
updated = BiosImage.parse(plan.image)
print(updated.verify())
```

`bios.modules` exposes module records and payloads. `bios.flashrom_layout()` returns the layout as a string and accepts `split_nvram=True`. `bios.apply(operations)` returns the verified image as `bytes`. When importing a payload through the Python API, pass its contents as `bytes` in the `data` field. Invalid input or an edit the layout cannot represent raises `BiosError`.

## Supported layouts

AwdBedit uses **file-table layout** to describe the trailer after each LHA header and its compressed data in a contiguous module table. Its writer emits a zero byte for a one-byte trailer. A two-byte trailer adds the low byte of the sum of the header and compressed data. AwdBedit handles components stored at fixed offsets separately. See `awdbedit/bios.cpp` in the [AwdBedit 1.0 source release](https://sourceforge.net/projects/awdbedit/files/awdbedit/awdbedit-1.0/awdbedit-1.0_src.zip/download).

| AwdBedit file-table layout | First record | Each subsequent record | Examples checked |
| --- | --- | --- | --- |
| `1-1-1` | 1 byte | 1 byte | PCM-5825F and CUV4X-M auxiliary tables |
| `2-1-1` | 2 bytes | 1 byte | Linutop 2, AOpen AK33 R1.27, and `Vx4_8.bin` |
| `2-2-2` | 2 bytes | 2 bytes | Defined in AwdBedit 1.0 |

A UniBIOS **write profile** also specifies writable ranges, fixed module locations, and firmware checksum rules. The PCM-5825F and CUV4X-M illustrate why those details matter. Both have a `1-1-1` auxiliary table and a fixed main BIOS at `0x20000` with a two-byte trailer. The CUV4X-M also has a fixed OEM logo at `0x34000`, and the two boards use different checksum rules. UniBIOS checks fingerprints of the relevant executable regions before applying these write profiles.

| ROM organization | Reference images and checks |
| --- | --- |
| Award 6.00PG with the module table after a DMI prefix | 512 KiB Linutop 2. Verification checks both the checksum bytes at `0x6FFFE–0x6FFFF` and the decompressor instruction at `0x6EFFE`. |
| Award with split banks | 256 KiB PCM-5825F. The main module stays at `0x20000`. UniBIOS checks the POST checksum and word sum and preserves the CMOS/ESCD area in flash readbacks. |
| Award with a fixed main BIOS and OEM logo | CUV4X-M with an indexed microcode bank. The original Symbios ROM omits the PCI last-image indicator, which `verify` reports as a warning for that payload. |
| Segmented AMIBIOS 6.27 (read-only) | MSI MS-6309 PCB 2.0, BIOS 3.6 and 3.8. UniBIOS follows the 12-byte record headers, checks the main region and boot block, and displays the runtime POST banner. |
| Segmented AMIBIOS 7 and 8 | K7S5A, ASUS Pundit-R, and Acer 915G-M5. UniBIOS checks the module chain, checksums, and physical bounds. On the Pundit it relocates pointers in the memory initialization module and preserves NVRAM and the boot block. |
| Additional read-only variants | Module listing and extraction are available for images including the ASUS A4G and 4 MiB MSI X58. Run `inspect` to see whether UniBIOS can edit a given image. |

UniBIOS identifies a layout by its firmware structure and constraints. The sizes and offsets in the table apply to the specified layouts. Individual microcode operations support Intel patches, including updates with extended signatures. Software checks verify the integrity of the rebuilt image. Testing whether new code or payloads boot requires the target board.

`verify` exits with code `0` when the image passes all requested checks, `1` on error, and `2` for partial coverage (for example, a layout with only a record inventory).

### Verifying the firmware's own decompressor

On Linutop 2, PCM-5825F, and ASUS CUV4X-M images, add `--emulate` to check that the board's own LH5 routine can decode the modules in your ROM. From a project checkout, you can verify an edited image with the following command.

```sh
uv run --extra unicorn unibios verify edited.rom --emulate
```

In Python, call `bios.verify(emulate=True)` with the `unicorn` extra installed. After the structural checks, UniBIOS runs the decoder from the supplied image on each compressed stream and compares every output byte with its independently decoded payload. This also covers modules that share an ID, such as the CUV4X-M main BIOS and OEM logo. The JSON report lists the result for each module under `decompressor.modules`.

A decoder fault or output mismatch fails verification. An unsupported profile, a stream that exceeds the emulator's memory budget, or a run that exceeds its execution limits gives partial coverage. This check exercises the decompression routine directly. Module lookup, POST, and hardware initialization are outside its scope.

## Development and regression tests

```sh
uv run ruff check
uv run ruff format --check
uv run ty check
uv run pytest
uv build
```

The default test run uses synthetic images and CLI recipes. For optional hardware regressions, set `UNIBIOS_BIOS_DIR` to a directory containing BIOS reference files, or `UNIBIOS_RECOVERY_DIR` for the Pundit-R recovery files. You can set either or both. The tests accept the names listed in the manifest or locate matching files in subdirectories by size and SHA-256. Hashes for XZ files cover the compressed bytes. Run `uv run pytest -rs` to see which fixtures were missing. [Corpus manifest](tests/corpus.json)

The GitHub Actions workflow runs on tag pushes and manual dispatch. It tests and builds on Linux, Windows, and macOS with Python 3.11 and 3.13.

UniBIOS is licensed under GPL-2.0-or-later. For the historical sources, analysis, and compression component credits, see the [format references](references/README.md) and the [encoder attribution notice](vendor/awdbedit/NOTICE).
