"""Convert the native logo, preserving its dimensions, depth and firmware layout."""

from __future__ import annotations

import struct
from collections import Counter
from dataclasses import dataclass
from io import BytesIO

from PIL import Image

from .model import BiosError

# Default indexed palette used by the Award EPA and planar AWBM formats.
_EGA = bytes.fromhex(
    "000000 000080 008000 008080 800000 800080 808000 c0c0c0 808080 0000ff 00ff00 00ffff ff0000 ff00ff ffff00 ffffff"
)
# Standard VGA text colours used by the GLE foreground attribute.
_VGA = bytes.fromhex(
    "000000 0000aa 00aa00 00aaaa aa0000 aa00aa aa5500 aaaaaa 555555 5555ff 55ff55 55ffff ff5555 ff55ff ffff55 ffffff"
)
_MAX_PIXELS = 4 * 1024 * 1024


def _dimensions(width: int, height: int) -> None:
    if width < 1 or height < 1 or width * height > _MAX_PIXELS:
        raise BiosError("Unsupported logo dimensions")


def _indexed(size: tuple[int, int], data: bytes, palette: bytes) -> Image.Image:
    if len(palette) < 3 or max(data) >= len(palette) // 3:
        raise BiosError("Logo uses an undefined palette index")
    im = Image.frombytes("P", size, data)
    im.putpalette(palette)
    return im


def _open_image(data: bytes, formats: tuple[str, ...] = ("PNG", "BMP"), frame: int | None = None) -> Image.Image:
    try:
        with Image.open(BytesIO(data), formats=formats) as im:
            _dimensions(*im.size)
            if frame is not None:
                if frame < 0 or frame > 511 or im.width * im.height * (frame + 1) > 128 * 1024 * 1024:
                    raise BiosError("GIF frame index exceeds the decoding limit")
                im.seek(frame)
                _dimensions(*im.size)
            elif getattr(im, "n_frames", 1) != 1:
                raise BiosError("Expected a single still image")
            im.load()
            if "transparency" in im.info or "A" in im.getbands():
                if min(im.convert("RGBA").getchannel("A").tobytes()) < 255:
                    raise BiosError("BIOS logos require opaque pixels")
            return im.copy()
    except EOFError as exc:
        raise BiosError("Missing or truncated logo frame") from exc
    except (OSError, SyntaxError, Image.DecompressionBombError, ValueError, IndexError, struct.error) as exc:
        if isinstance(exc, BiosError):
            raise
        raise BiosError(f"Invalid {'/'.join(formats)} logo: {exc}") from exc


@dataclass
class _Logo:
    kind: str
    image: Image.Image
    depth: int
    palette: bytes = b""


def _bmp(data: bytes) -> _Logo:
    if len(data) < 54 or struct.unpack_from("<I", data, 14)[0] != 40:
        raise BiosError("Expected Windows BITMAPINFOHEADER")
    length, offset = struct.unpack_from("<I4xI", data, 2)
    w, h, planes, depth, compression = struct.unpack_from("<iiHHI", data, 18)
    _dimensions(w, abs(h))
    if planes != 1 or compression != 0 or depth not in (4, 8, 24):
        raise BiosError("Supported BIOS BMP formats are uncompressed 4-, 8- and 24-bit")
    stride = ((w * depth + 31) // 32) * 4
    palette_size = 0
    if depth < 24:
        palette_size = struct.unpack_from("<I", data, 46)[0] or 1 << depth
        if palette_size > 1 << depth:
            raise BiosError("Invalid BMP palette length")
    if length != len(data) or offset < 54 + 4 * palette_size or offset + abs(h) * stride > length:
        raise BiosError("Invalid BMP pixel offsets or size")
    return _Logo("bmp", _open_image(data), depth)


def _planes(data: bytes, width: int, height: int) -> bytes:
    rowbytes = width // 8
    result = bytearray(width * height)
    for y in range(height):
        start = y * rowbytes * 4
        for group in range(rowbytes):
            source = data[start + group : start + group + 4 * rowbytes : rowbytes]
            for bit in range(8):
                mask = 128 >> bit
                result[y * width + group * 8 + bit] = sum(
                    weight for plane, weight in zip(source, (4, 2, 1, 8)) if plane & mask
                )
    return bytes(result)


def _awbm(data: bytes) -> _Logo:
    if len(data) < 8:
        raise BiosError("Truncated AWBM header")
    width, height = struct.unpack_from("<HH", data, 4)
    _dimensions(width, height)
    pixels = width * height
    for depth in (4, 8):
        if depth == 4 and width % 8:
            continue
        end = 8 + pixels * depth // 8
        if end > len(data):
            continue
        tail = data[end:]
        if not tail and depth == 4:
            palette = _EGA
        elif tail.startswith(b"RGB ") and 3 <= len(tail) - 4 <= 3 * (1 << depth) and (len(tail) - 4) % 3 == 0:
            if max(tail[4:]) > 63:
                raise BiosError("Unsupported AWBM palette depth")
            palette = bytes(component * 4 for component in tail[4:])
        else:
            continue
        indices = data[8:end] if depth == 8 else _planes(data[8:end], width, height)
        return _Logo("awbm", _indexed((width, height), indices, palette), depth, palette if tail else b"")
    raise BiosError("Unrecognized AWBM pixel or palette layout")


def _epa(data: bytes) -> _Logo:
    if len(data) < 2:
        raise BiosError("Unrecognized logo")
    columns, rows = data[:2]
    tiles = columns * rows
    if not tiles or len(data) != 2 + tiles * 15 + 70:
        raise BiosError("Unrecognized native BIOS logo")
    width, height = columns * 8, rows * 14
    _dimensions(width, height)
    pixels = bytearray(width * height)
    for tile, attr in enumerate(data[2 : 2 + tiles]):
        x = tile % columns * 8
        y = tile // columns * 14
        for row in range(14):
            mask = data[2 + tiles + tile * 14 + row]
            start = (y + row) * width + x
            pixels[start : start + 8] = bytes(attr & 15 if mask & (128 >> i) else attr >> 4 for i in range(8))
    return _Logo("epa", _indexed((width, height), bytes(pixels), _EGA), 4)


def _grfx(data: bytes) -> _Logo:
    # AMI_PPM (Veit Kannegieser): two length-delimited headers, then a
    # row-major 4 bpp raster. These are the uncompressed IMA/SIMA headers.
    if (
        len(data) < 86
        or data[4:8] != b"\x01\x01\x08\x00"
        or data[12:14] != b"\x4e\x00"
        or data[29:32] != b"IMA"
        or data[82:86] != b"SIMA"
    ):
        raise BiosError("Unsupported GRFX header variant")
    width, height = struct.unpack_from("<HH", data, 18)
    _dimensions(width, height)
    colors = struct.unpack_from("<H", data, 26)[0]
    if colors != 16 or max(data[32:80]) > 63 or len(data) != 86 + ((width + 1) // 2) * height:
        raise BiosError("Invalid GRFX raster size or VGA palette")
    palette = bytes((c * 255 + 31) // 63 for c in data[32:80])
    image = Image.frombytes("P", (width, height), data[86:], "raw", "P;4")
    image.putpalette(palette)
    return _Logo("grfx", image, 4)


def _gle(data: bytes) -> _Logo:
    if len(data) < 8 or data[:4] != b"GLE\x01" or data[7] != 0 or not 1 <= data[6] <= 15:
        raise BiosError("Unsupported GLE header variant")
    columns, rows, fg = data[4:7]
    _dimensions(columns * 8, rows * 14)
    if len(data) != 8 + columns * rows * 14:
        raise BiosError("Invalid GLE tile data length")
    # Each character cell stores 14 consecutive scanlines, MSB at the left.
    scanlines = bytearray(columns * rows * 14)
    for tile in range(columns * rows):
        x, y = tile % columns, tile // columns * 14
        start = y * columns + x
        scanlines[start : start + 14 * columns : columns] = data[8 + tile * 14 : 8 + (tile + 1) * 14]
    bitmap = Image.frombytes("1", (columns * 8, rows * 14), bytes(scanlines))
    indices = bitmap.convert("L").tobytes().replace(b"\xff", b"\x01")
    palette = _VGA[:3] + _VGA[3 * fg : 3 * fg + 3]
    return _Logo("gle", _indexed(bitmap.size, indices, palette), 1)


def _pcx(data: bytes) -> _Logo:
    if len(data) < 128 + 769 or data[65] != 1 or data[-769] != 12:
        raise BiosError("Expected a single-plane PCX with a 256-color palette")
    x, y, right, bottom = struct.unpack_from("<4H", data, 4)
    width, height = right - x + 1, bottom - y + 1
    _dimensions(width, height)
    stride = struct.unpack_from("<H", data, 66)[0]
    if stride != (width + 1) & ~1:
        raise BiosError("Unsupported PCX scanline stride")
    # Keep the trailing palette out of the RLE stream, even on a truncated row.
    pos, end = 128, len(data) - 769
    for _ in range(height):
        remaining = stride
        while remaining and pos < end:
            token = data[pos]
            pos += 1
            run = 1
            if token >= 0xC0:
                run = token & 63
                pos += 1
            if run == 0 or run > remaining or pos > end:
                raise BiosError("Invalid PCX run length")
            remaining -= run
        if remaining:
            raise BiosError("Truncated PCX scanline")
    if pos != end:
        raise BiosError("Unexpected data before PCX palette")
    return _Logo("pcx", _open_image(data, ("PCX",)), 8)


def raster_info(data: bytes) -> dict | None:
    if data.startswith(b"\x0a\x05\x01\x08"):
        image = _pcx(data).image
        return {"format": "PCX", "width": image.width, "height": image.height, "depth": 8}
    if not data.startswith((b"GIF87a", b"GIF89a")):
        return None
    try:
        with Image.open(BytesIO(data), formats=("GIF",)) as im:
            _dimensions(*im.size)
            return {"format": "GIF", "width": im.width, "height": im.height, "frames": getattr(im, "n_frames", 1)}
    except (OSError, EOFError, SyntaxError, Image.DecompressionBombError, ValueError, IndexError, struct.error) as exc:
        raise BiosError(f"Invalid GIF logo: {exc}") from exc


def _parse(data: bytes, frame: int | None = None) -> _Logo:
    if data.startswith((b"GIF87a", b"GIF89a")):
        if not data.endswith(b";"):
            raise BiosError("Missing GIF trailer")
        return _Logo("gif", _open_image(data, ("GIF",), frame), 8)
    if frame is not None:
        raise BiosError("Frame selection requires a GIF logo")
    if data.startswith(b"\x0a\x05\x01\x08"):
        return _pcx(data)
    if data.startswith(b"BM"):
        return _bmp(data)
    if data.startswith(b"AWBM"):
        return _awbm(data)
    if data.startswith(b"GRFX"):
        return _grfx(data)
    if data.startswith(b"GLE"):
        return _gle(data)
    return _epa(data)


def export_logo(payload: bytes, format: str = "PNG", *, frame: int | None = None) -> bytes:
    format = format.upper()
    if format not in ("PNG", "BMP"):
        raise BiosError("Logo export format must be PNG or BMP")
    if frame is None and payload.startswith(b"GIF"):
        frame = 0
    logo = _parse(payload, frame)
    if format == "BMP" and logo.kind == "bmp":
        return payload
    output = BytesIO()
    logo.image.save(output, format=format)
    return output.getvalue()


def _quantize(image: Image.Image, count: int, fixed: bytes = b"") -> tuple[bytes, bytes]:
    if fixed:
        # Repeat index zero in unused slots to keep quantization within the target palette.
        palette_image = Image.new("P", (1, 1))
        palette_image.putpalette(fixed + fixed[:3] * (256 - count))
        image = image.convert("RGB").quantize(palette=palette_image, dither=Image.Dither.NONE)
        return bytes(i if i < count else 0 for i in image.tobytes()), fixed
    if image.mode != "P" or max(image.tobytes()) >= count:
        image = image.convert("RGB").quantize(colors=count, dither=Image.Dither.NONE)
    palette = bytes(image.getpalette() or [])
    return image.tobytes(), palette[: count * 3].ljust(count * 3, b"\0")


def _encode_awbm(original: bytes, logo: _Logo, image: Image.Image) -> bytes:
    if logo.palette:
        pixels, palette = _quantize(image, len(logo.palette) // 3)
        tail = b"RGB " + bytes(min(63, (v + 2) // 4) for v in palette)
    else:
        pixels, _ = _quantize(image, 16, _EGA)
        tail = b""
    if logo.depth == 8:
        return original[:8] + pixels + tail
    w, h = image.size
    planes = bytearray()
    for y in range(h):
        row = pixels[y * w : (y + 1) * w]
        for weight in (4, 2, 1, 8):
            for i in range(0, w, 8):
                planes.append(sum(128 >> bit for bit, pixel in enumerate(row[i : i + 8]) if pixel & weight))
    return original[:8] + planes + tail


def _encode_epa(original: bytes, image: Image.Image) -> bytes:
    columns, rows = original[:2]
    pixels, _ = _quantize(image, 16, _EGA)
    rgb = [tuple(_EGA[i : i + 3]) for i in range(0, 48, 3)]
    distance = [[sum((a - b) ** 2 for a, b in zip(left, right)) for right in rgb] for left in rgb]
    attrs, masks = bytearray(), bytearray()
    for tile in range(columns * rows):
        x, y = tile % columns * 8, tile // columns * 14
        block = b"".join(pixels[(y + i) * image.width + x : (y + i) * image.width + x + 8] for i in range(14))
        counts = Counter(block)
        # Each 8x14 cell has a foreground and background. Pick the least-error pair.
        colors = sorted(counts, key=lambda color: (-counts[color], color))
        if len(colors) <= 2:
            bg, fg = colors[0], colors[-1]
        else:
            bg, fg = min(
                ((a, b) for a in range(16) for b in range(a + 1, 16)),
                key=lambda pair: sum(n * min(distance[c][pair[0]], distance[c][pair[1]]) for c, n in counts.items()),
            )
        attrs.append((bg << 4) | fg)
        for i in range(0, len(block), 8):
            masks.append(sum(128 >> bit for bit, c in enumerate(block[i : i + 8]) if distance[c][fg] < distance[c][bg]))
    return original[:2] + attrs + masks + original[-70:]


def _encode_grfx(original: bytes, image: Image.Image) -> bytes:
    pixels, palette = _quantize(image, 16)
    out = bytearray(original)
    out[32:80] = bytes((c * 63 + 127) // 255 for c in palette)
    stride = (image.width + 1) // 2
    for y in range(image.height):
        row = pixels[y * image.width : (y + 1) * image.width]
        pos = 86 + y * stride
        if len(row) % 2:
            row += bytes([out[pos + stride - 1] & 15])
        out[pos : pos + stride] = bytes((left << 4) | right for left, right in zip(row[::2], row[1::2]))
    return bytes(out)


def _encode_gle(original: bytes, image: Image.Image) -> bytes:
    columns, rows, fg = original[4:7]
    indices, _ = _quantize(image, 16, _VGA)
    colors = set(indices) - {0}
    if len(colors) == 1:
        fg = colors.pop()
    monochrome, _ = _quantize(image, 2, _VGA[:3] + _VGA[3 * fg : 3 * fg + 3])
    mask = Image.frombytes("L", image.size, monochrome.replace(b"\x01", b"\xff"))
    scanlines = mask.convert("1", dither=Image.Dither.NONE).tobytes()
    out = bytearray(original)
    out[6] = fg
    for tile in range(columns * rows):
        x, y = tile % columns, tile // columns * 14
        start = y * columns + x
        out[8 + tile * 14 : 8 + (tile + 1) * 14] = scanlines[start : start + 14 * columns : columns]
    return bytes(out)


def _encode_bmp(original: bytes, logo: _Logo, image: Image.Image) -> bytes:
    w, h = image.size
    out = bytearray(original)
    offset = struct.unpack_from("<I", out, 10)[0]
    top_down = struct.unpack_from("<i", out, 22)[0] < 0
    depth = logo.depth
    stride = ((w * depth + 31) // 32) * 4
    if depth == 24:
        pixels = image.convert("RGB").tobytes("raw", "BGR")
    else:
        count = struct.unpack_from("<I", out, 46)[0] or 1 << depth
        pixels, palette = _quantize(image, count)
        for color in range(count):
            c = 54 + 4 * color
            out[c : c + 3] = palette[3 * color : 3 * color + 3][::-1]
    for y in range(h):
        dest = offset + stride * (y if top_down else h - 1 - y)
        if depth == 24:
            row = pixels[y * w * 3 : (y + 1) * w * 3]
        else:
            row = pixels[y * w : (y + 1) * w]
            if depth == 4:
                row += b"\x00" if w % 2 else b""
                row = bytes((a << 4) | b for a, b in zip(row[::2], row[1::2]))
        out[dest : dest + len(row)] = row
    return bytes(out)


def import_logo(original: bytes, image: bytes) -> bytes:
    """Convert PNG/BMP pixels into the template's native representation."""
    logo = _parse(original)
    replacement = _open_image(image)
    if replacement.size != logo.image.size:
        raise BiosError(f"Expected a {logo.image.width}x{logo.image.height} logo")
    if replacement.convert("RGB").tobytes() == logo.image.convert("RGB").tobytes():
        return original
    if logo.kind == "gif":
        raise BiosError("GIF logos support extraction only")
    if logo.kind == "pcx":
        pixels, palette = _quantize(replacement, 256)
        indexed = _indexed(replacement.size, pixels, palette)
        out = BytesIO()
        indexed.save(out, format="PCX")
        encoded = original[:128] + out.getvalue()[128:]
        if _pcx(encoded).image.convert("RGB").tobytes() != indexed.convert("RGB").tobytes():
            raise BiosError("PCX pixels differ on readback")
        return encoded
    if logo.kind == "bmp":
        if image.startswith(b"BM"):
            # A 24/32-bit editor export may still be converted to the template's
            # indexed BMP. Only pass through fully validated compatible headers.
            if image[14:18] == original[14:18] and image[22:34] == original[22:34]:
                _bmp(image)
                return image
        return _encode_bmp(original, logo, replacement)
    if logo.kind == "awbm":
        return _encode_awbm(original, logo, replacement)
    if logo.kind == "grfx":
        return _encode_grfx(original, replacement)
    if logo.kind == "gle":
        return _encode_gle(original, replacement)
    return _encode_epa(original, replacement)
