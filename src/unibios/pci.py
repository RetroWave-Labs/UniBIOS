"""Validation of legacy expansion ROMs, including multi-image PCI ROMs."""

import hashlib
import struct
from dataclasses import dataclass

from .model import BiosError


@dataclass(frozen=True)
class UndiHeader:
    offset: int
    revision: str
    loader_offset: int
    stack_bytes: int
    data_bytes: int
    code_bytes: int


def _undi(image: bytes) -> UndiHeader | None:
    # Offset 0x16 is the PXE ROM ID pointer on legacy network ROMs. Other
    # expansion ROMs can use this word for unrelated code or data.
    offset = struct.unpack_from("<H", image, 0x16)[0]
    if not image.startswith(b"UNDI", offset):
        return None
    if offset < 0x1C or offset + 18 > len(image):
        raise BiosError("Invalid UNDI header bounds")
    length = image[offset + 4]
    if length < 18 or offset + length > len(image) or sum(image[offset : offset + length]) % 256:
        raise BiosError("Invalid UNDI header length or checksum")
    if image[offset + 6]:
        raise BiosError("Unknown UNDI header revision")
    revision = ".".join(str(v) for v in reversed(image[offset + 7 : offset + 10]))
    loader, stack, data, code = struct.unpack_from("<4H", image, offset + 10)
    if not 0 < loader < len(image):
        raise BiosError("UNDI loader offset outside initialization image")
    return UndiHeader(offset, revision, loader, stack, data, code)


@dataclass(frozen=True)
class RomImage:
    offset: int
    size: int
    vendor: int | None
    device: int | None
    code_type: int
    pnp_headers: int
    additional_devices: tuple[int, ...] = ()
    warning: str | None = None
    product: str | None = None
    class_code: int | None = None
    products: tuple[str, ...] = ()
    undi: UndiHeader | None = None

    @property
    def role(self) -> str:
        if self.class_code is not None:
            if self.class_code >> 8 in (0x0001, 0x0300):
                return "VGA option ROM"
            base_class = self.class_code >> 16
            if base_class == 0x01:
                return "Storage option ROM"
            if base_class == 0x02:
                return "Network option ROM"
            if base_class == 0x03:
                return "Display option ROM"
        if self.undi:
            return "Network option ROM"
        return "PCI option ROM"


def _pnp(image: bytes, offset: int) -> tuple[int, tuple[str, ...]]:
    visited = set()
    products: dict[str, None] = {}
    while offset:
        if offset in visited or offset + 32 > len(image) or image[offset : offset + 4] != b"$PnP":
            raise BiosError("Invalid or cyclic PnP expansion header")
        visited.add(offset)
        size = 16 * image[offset + 5]
        if size < 32 or offset + size > len(image) or sum(image[offset : offset + size]) & 255:
            raise BiosError("Invalid PnP header size or checksum")
        # The optional product string pointer is relative to this ROM image.
        pointer = int.from_bytes(image[offset + 16 : offset + 18], "little")
        if pointer:
            end = image.find(b"\0", pointer, pointer + 256)
            if end > pointer:
                label = image[pointer:end].strip(b" ")
                if label and all(32 <= c < 127 for c in label):
                    products[label.decode("ascii")] = None
        offset = int.from_bytes(image[offset + 6 : offset + 8], "little")
    return len(visited), tuple(products)


def inspect_rom(data: bytes) -> list[RomImage]:
    images = []
    start = 0
    while True:
        if start + 28 > len(data) or data[start : start + 2] != b"\x55\xaa":
            raise BiosError(f"Missing option ROM signature at {start:#x}")
        init_size = data[start + 2] * 512
        pci, pnp = struct.unpack_from("<HH", data, start + 24)
        vendor = device = None
        class_code = None
        device_list = 0
        code_type, last, size = 0, True, init_size
        if pci:
            header = start + pci
            if header + 24 > len(data) or data[header : header + 4] != b"PCIR":
                raise BiosError("Invalid PCIR pointer or signature")
            vendor, device = struct.unpack_from("<HH", data, header + 4)
            class_code = int.from_bytes(data[header + 13 : header + 16], "little")
            header_size = struct.unpack_from("<H", data, header + 10)[0]
            size = 512 * struct.unpack_from("<H", data, header + 16)[0]
            code_type = data[header + 20]
            last = bool(data[header + 21] & 0x80)
            if header_size < 24 or pci + header_size > size:
                raise BiosError("PCIR header exceeds image bounds")
            if data[header + 12] >= 3:
                if header_size < 28:
                    raise BiosError("Truncated PCI 3.0 data structure")
                offset = struct.unpack_from("<H", data, header + 8)[0]
                if offset:
                    if offset < header_size or offset % 2:
                        raise BiosError("Invalid PCI device list offset")
                    device_list = pci + offset
        if size == 0 or start + size > len(data):
            raise BiosError(f"Invalid option ROM image length at {start:#x}")
        image = data[start : start + size]
        devices = []
        if device_list:
            for pos in range(device_list, len(image) - 1, 2):
                did = struct.unpack_from("<H", image, pos)[0]
                if not did:
                    break
                devices.append(did)
            else:
                raise BiosError("Unterminated PCI device list")
        if code_type == 0 and (not 0 < init_size <= size or sum(image[:init_size]) & 255):
            raise BiosError(f"Invalid x86 option ROM initialization size or checksum at {start:#x}")
        # On non-PnP display/PCI firmware this word may be executable code
        # or a vendor pointer (Intel VGA uses it for the VBT).
        count = 0
        products: tuple[str, ...] = ()
        if code_type == 0 and pnp and image[pnp : pnp + 4] == b"$PnP":
            count, products = _pnp(image, pnp)
        elif code_type == 0:
            # Distinguish vendor data/code at 0x1a from a broken pointer
            # to an otherwise intact Plug and Play expansion header.
            pos = image.find(b"$PnP", 28)
            while pos >= 0:
                if pos + 32 <= size and image[pos + 4] == 1:
                    length = image[pos + 5] * 16
                    if 32 <= length <= size - pos and sum(image[pos : pos + length]) % 256 == 0:
                        raise BiosError("PnP header exists but its option ROM pointer is invalid")
                pos = image.find(b"$PnP", pos + 4)
        warning = None
        undi = None
        if code_type == 0:
            try:
                undi = _undi(image[:init_size])
            except BiosError as exc:
                warning = str(exc)
        if start + size == len(data) and not last:
            # The complete Symbios ROM distributed with the ASUS CUV4X-M
            # predates reliable use of the PCIR last-image indicator.
            if hashlib.sha256(data).hexdigest() == "089cf11d9d1045b9ac32e6f8de1a6db718c4669586bcce2a569c238cd7203d36":
                warning = "Original CUV4X-M Symbios ROM omits the PCIR last-image indicator"
                last = True
        images.append(
            RomImage(
                start,
                size,
                vendor,
                device,
                code_type,
                count,
                tuple(devices),
                warning,
                product=products[0] if products else None,
                class_code=class_code,
                products=products,
                undi=undi,
            )
        )
        start += size
        if last:
            if start != len(data):
                raise BiosError("Unexpected bytes after the final option ROM image")
            return images
