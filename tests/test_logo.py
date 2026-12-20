import struct
from io import BytesIO

import pytest
from firmware import firmware
from PIL import Image
from PIL.Image import Image as PILImage

from unibios.logo import export_logo, import_logo
from unibios.model import BiosError


def image_bytes(im: PILImage, fmt: str = "PNG") -> bytes:
    stream = BytesIO()
    im.save(stream, fmt)
    return stream.getvalue()


@pytest.mark.parametrize("depth", [4, 8])
def test_awbm_planes_palette_and_import(depth):
    size = (8, 2)
    header = b"AWBM" + struct.pack("<HH", *size)
    palette = bytes([0, 0, 0, 0, 0, 63, 0, 63, 0] + [0] * (3 * ((1 << depth) - 3)))
    payload = bytes([0, 0, 0x80, 0, 0, 0x40, 0, 0]) if depth == 4 else bytes([1] + [0] * 8 + [2] + [0] * 6)
    native = header + payload + b"RGB " + palette
    png = export_logo(native)
    image = Image.open(BytesIO(png)).convert("RGB")
    assert image.getpixel((0, 0)) == (0, 0, 252)
    assert image.getpixel((1, 1)) == (0, 252, 0)
    assert import_logo(native, png) == native
    image.putpixel((4, 1), (252, 0, 0))
    updated = import_logo(native, image_bytes(image))
    assert updated[:8] == header
    assert len(updated) == len(native)
    exported = Image.open(BytesIO(export_logo(updated))).convert("RGB")
    assert exported.tobytes() == image.tobytes()


def test_epa_two_colors_and_footer():
    native = bytes([1, 1, 0x1F] + [0x80] * 14) + bytes(range(70))
    image = Image.open(BytesIO(export_logo(native))).convert("RGB")
    assert image.size == (8, 14)
    assert image.getpixel((0, 0)) == (255, 255, 255)
    assert image.getpixel((1, 0)) == (0, 0, 128)
    assert import_logo(native, image_bytes(image)) == native
    target = Image.new("RGB", image.size, (255, 0, 0))
    target.putpixel((0, 0), (255, 255, 255))
    result = import_logo(native, image_bytes(target))
    assert result[-70:] == bytes(range(70))
    assert Image.open(BytesIO(export_logo(result))).convert("RGB").tobytes() == target.tobytes()


def test_bmp_compatible_depth_and_header():
    original_image = Image.new("P", (7, 3))
    original_image.putpalette(bytes(range(256)) * 3)
    original = image_bytes(original_image, "BMP")
    target = Image.new("RGB", (7, 3), (30, 70, 92))
    encoded = import_logo(original, image_bytes(target))
    assert encoded[:54] == original[:54]
    assert Image.open(BytesIO(encoded)).convert("RGB").tobytes() == target.tobytes()
    assert export_logo(original, "bmp") == original
    assert import_logo(original, export_logo(original)) == original
    assert Image.open(BytesIO(import_logo(original, image_bytes(target, "BMP")))).size == target.size


def test_logo_rejects_unsupported_or_damaged():
    template = image_bytes(Image.new("RGB", (8, 2)), "BMP")
    for invalid in [b"", b"AWBM\x10", template[:-5], b"AWBM" + b"\xff" * 4]:
        with pytest.raises(BiosError):
            export_logo(invalid)
    with pytest.raises(BiosError, match="8x2"):
        import_logo(template, image_bytes(Image.new("RGB", (3, 4))))
    with pytest.raises(BiosError, match="opaque"):
        import_logo(template, image_bytes(Image.new("RGBA", (8, 2))))


def test_pundit_known_logo_if_available():
    source = firmware("pundit-stock-logo.bmp")
    target = firmware("pundit-custom-logo.bmp")
    assert import_logo(source, target) == target


def test_pcx_scanlines_and_template():
    template = Image.new("P", (17, 8))
    template.putpalette(bytes(range(256)) * 3)
    original = image_bytes(template, "PCX")
    assert import_logo(original, export_logo(original)) == original
    target = Image.new("RGB", template.size, "blue")
    target.putpixel((1, 2), (9, 77, 42))
    encoded = import_logo(original, image_bytes(target))
    assert encoded[:128] == original[:128]
    assert Image.open(BytesIO(export_logo(encoded, "bmp"))).convert("RGB").tobytes() == target.tobytes()
    for bad in (original[:-1], original[:128] + b"\xc0" + original[129:], original[:128] + original[130:]):
        with pytest.raises(BiosError):
            export_logo(bad)


def test_gif_frame_selection():
    data = BytesIO()
    images = [Image.new("RGB", (4, 4), c) for c in ("red", "blue")]
    images[0].save(data, "GIF", save_all=True, append_images=images[1:])
    gif = data.getvalue()
    assert export_logo(gif) == export_logo(gif, frame=0)
    assert Image.open(BytesIO(export_logo(gif, frame=1))).convert("RGB").tobytes() == images[1].tobytes()
    with pytest.raises(BiosError):
        import_logo(gif, image_bytes(images[0]))
    for index in (-1, 2, 100000):
        with pytest.raises(BiosError):
            export_logo(gif, frame=index)
    with pytest.raises(BiosError):
        export_logo(gif[:-1])


def test_ami_pcx_and_animated_gif(tmp_path):
    from hashlib import sha256

    from unibios import BiosImage
    from unibios.cli import main

    for name in ("ms6309-36.rom", "ms6309-38.rom"):
        bios = BiosImage.parse(firmware(name))
        payload = bios.module("33:00000200").payload
        image = Image.open(BytesIO(export_logo(payload))).convert("RGB")
        assert sha256(image.tobytes()).hexdigest() == "f7b2f0e71943667286280e04a170a1be0c2ea02d4b5356cd0eb50068373664ee"
        assert import_logo(payload, image_bytes(image)) == payload
    source = tmp_path / "input.rom"
    source.write_bytes(firmware("msi-x58-8f0.rom"))
    bios = BiosImage.parse(source.read_bytes())
    for key in ("0e:00000000", "0f:00000000"):
        assert bios.describe_module(bios.module(key))["logo"]["frames"] == 48
        path = tmp_path / "frame.png"
        assert main(["extract", str(source), key, "--format", "png", "--frame", "47", "-o", str(path)]) == 0
        pixels = Image.open(path).convert("RGB").tobytes()
        assert sha256(pixels).hexdigest() == "dfb6aa7f2323bfacd929fb5991134800d4a4bb91f35c4f00a1d398f6f9855a11"


def test_grfx_grayscale_palette_and_odd_width_padding():
    header = bytearray(86)
    header[:8] = b"GRFX\1\1\x08\x00"
    struct.pack_into("<HHHHH", header, 12, 78, 12, 30, 3, 2)
    struct.pack_into("<H", header, 26, 16)
    header[29:32] = b"IMA"
    header[35:38] = bytes([63, 63, 63])
    header[82:86] = b"SIMA"
    logo = bytes(header) + bytes.fromhex("10 19 01 08")
    image = Image.open(BytesIO(export_logo(logo))).convert("RGB")
    assert image.tobytes() == bytes.fromhex("ffffff 000000 ffffff 000000 ffffff 000000")
    image.putpixel((1, 1), (255, 0, 0))
    edited = import_logo(logo, image_bytes(image))
    assert edited[:32] == logo[:32] and edited[80:86] == logo[80:86]
    assert (edited[87] & 15, edited[89] & 15) == (9, 8)
    assert Image.open(BytesIO(export_logo(edited))).convert("RGB").tobytes() == image.tobytes()
    for bad in (logo[:-1], logo[:82] + b"XXXX" + logo[86:], logo[:32] + b"\xff" + logo[33:]):
        with pytest.raises(BiosError):
            export_logo(bad)


def test_gle_two_tiles_and_foreground_color_change():
    logo = b"GLE\1\x02\x01\x0a\0" + bytes([0x80] * 14 + [0x01] * 14)
    image = Image.open(BytesIO(export_logo(logo))).convert("RGB")
    assert image.size == (16, 14)
    assert image.getpixel((0, 8)) == image.getpixel((15, 8)) == (85, 255, 85)
    assert image.getpixel((7, 8)) == (0, 0, 0)
    red = Image.new("RGB", image.size)
    red.putpixel((9, 5), (255, 85, 85))
    revised = import_logo(logo, image_bytes(red))
    assert revised[:6] == logo[:6] and revised[6:8] == b"\x0c\0"
    assert revised[8:] == bytes(19) + b"\x40" + bytes(8)
    assert Image.open(BytesIO(export_logo(revised))).convert("RGB").tobytes() == red.tobytes()
    for bad in (logo[:3] + b"\x02" + logo[4:], logo[:-1], logo[:6] + b"\x20" + logo[7:]):
        with pytest.raises(BiosError):
            export_logo(bad)


@pytest.mark.parametrize(
    "group,fixture,kind,rgb_hash",
    [
        # RGB pixels from DOS AMI_PPM exports for Pundit and Acer.
        (
            "recovery",
            "pundit-1006.004-retroweb.rom",
            0x1A,
            "f91c9bdcd8d8922460f03e7b41ec225cbbaf5bb29f31318e345a342a73cbdf39",
        ),
        ("bios", "acer-915g-m5.rom", 0x1A, "c3393bc78b6a6abaa135b3010614f82eed11d8613357713ba7060001a57f4b9e"),
        ("bios", "k7s5a-stock.rom", 0x31, "e88465e7d42c84220bf7048c6f1b8c6ff580e34ca1ac6e0261abc0acc46cde62"),
    ],
)
def test_small_ami_logos_in_rebuilt_bios(group, fixture, kind, rgb_hash):
    from hashlib import sha256

    from unibios.editor import BiosImage

    bios = BiosImage.parse(firmware(fixture, group))
    module = next(m for m in bios.modules if m.kind == kind)
    png = export_logo(module.payload)
    original = Image.open(BytesIO(png)).convert("RGB")
    assert sha256(original.tobytes()).hexdigest() == rgb_hash
    assert import_logo(module.payload, png) == module.payload

    red = Image.new("RGB", original.size)
    red.putpixel((3, 5), (255, 85, 85))
    updated = BiosImage.parse(bios.apply([{"op": "logo", "target": module.key, "data": image_bytes(red)}]))
    new_logo = next(m.payload for m in updated.modules if m.kind == kind)
    assert len(new_logo) == len(module.payload)
    assert Image.open(BytesIO(export_logo(new_logo))).convert("RGB").tobytes() == red.tobytes()


def test_gle_matches_wrobel_reference_bitmap_if_available():
    bitmap = Image.open(BytesIO(firmware("bmp2gle-image1.bmp"))).convert("1")
    native = firmware("bmp2gle-image1.gle")
    rendered = Image.open(BytesIO(export_logo(native))).convert("L").point(lambda c: 255 if c else 0, mode="1")
    assert rendered.size == (88, 112) and bitmap.size == (87, 108)
    assert rendered.crop((0, 0, *bitmap.size)).tobytes() == bitmap.tobytes()
