import struct

import pytest
from firmware import firmware
from test_ami import ami7_image

from unibios import BiosError, BiosImage
from unibios.cli import main

AMI_LAYOUT = "000000:037fff main\n038000:03bfff nvram\n03c000:03ffff bootblock\n"
AMI_SPLIT = "000000:037fff main\n038000:039fff dmi\n03a000:03bfff escd\n03c000:03ffff bootblock\n"


def test_layout_stdout_and_atomic_file(tmp_path, capsys):
    source = tmp_path / "input.rom"
    output = tmp_path / "test.layout"
    image = ami7_image()
    source.write_bytes(image)
    assert main(["layout", str(source)]) == 0
    assert capsys.readouterr().out == AMI_LAYOUT
    assert main(["layout", str(source), "-o", str(output)]) == 0
    assert capsys.readouterr().out == ""
    assert output.read_bytes() == AMI_LAYOUT.encode("ascii")
    assert main(["layout", str(source), "-o", str(source)]) == 1
    assert "overwrite" in capsys.readouterr().err
    assert source.read_bytes() == image


def test_layout_failure_preserves_existing_output(tmp_path, capsys):
    source = tmp_path / "input.rom"
    output = tmp_path / "test.layout"
    image = ami7_image()
    source.write_bytes(image)
    output.write_bytes(b"keep")
    assert main(["layout", str(source), "--split-nvram", "-o", str(output)]) == 1
    assert "DMI and ESCD" in capsys.readouterr().err
    assert output.read_bytes() == b"keep"
    unprofiled = bytearray(image)
    unprofiled[0x37FE8] = 0
    source.write_bytes(unprofiled)
    assert main(["layout", str(source), "-o", str(output)]) == 1
    assert "No verified flashrom layout" in capsys.readouterr().err
    assert output.read_bytes() == b"keep"


def test_split_uses_complete_slots_and_checks_both_containers(tmp_path, capsys):
    data = bytearray(ami7_image())
    dmi = bytearray(0x2000)
    dmi[:8] = b"\x01\0\0\0\0\x80\0\x02"
    table = b"".join(bytes((i, 8, i, 0, 1, 0, 0, 0)) + b"OEM\0\0" for i in range(3))
    dmi[32 : 32 + len(table)] = table
    struct.pack_into("<H", dmi, 2, -sum(struct.unpack("<4096H", dmi)) & 0xFFFF)
    data[0x38000:0x3A000] = dmi
    escd = bytearray(512)
    escd[:4] = b"\x55\xaa\x01\xcb"
    struct.pack_into("<H", escd, 10, 64)
    escd[64:70] = b"\x08\0ACFG"
    escd[-1] = -sum(escd) % 256
    data[0x3A000:0x3A200] = escd
    source = tmp_path / "populated.rom"
    source.write_bytes(data)
    assert main(["layout", str(source), "--split-nvram"]) == 0
    assert capsys.readouterr().out == AMI_SPLIT
    for pos, error in ((0x39FFF, "DMI container checksum"), (0x3A1FF, "ESCD container checksum"), (0x3A000, "slots")):
        broken = data.copy()
        broken[pos] ^= 1
        bios = BiosImage.parse(bytes(broken))
        assert bios.flashrom_layout() == AMI_LAYOUT
        with pytest.raises(BiosError, match=error):
            bios.flashrom_layout(split_nvram=True)


@pytest.mark.parametrize(
    ("start", "end"), [(0x3B000, 0x40000), (0x3D000, 0x40000), (0x3C000, 0x41000), (0x3C000, 0x3FFFF)]
)
def test_reject_inconsistent_protected_ranges(start, end):
    bios = BiosImage.parse(ami7_image())
    bios.layout.details["protected_ranges"][1] = [start, end]
    with pytest.raises(BiosError, match="flashrom"):
        bios.flashrom_layout()


def test_ms6309_read_only_profile():
    backup = BiosImage.parse(firmware("ms6309-36.rom"))
    update = BiosImage.parse(firmware("ms6309-38.rom"))
    assert not update.layout.writable
    assert backup.flashrom_layout() == update.flashrom_layout() == AMI_LAYOUT
    assert backup.flashrom_layout(split_nvram=True) == AMI_SPLIT
    with pytest.raises(BiosError, match="DMI and ESCD"):
        update.flashrom_layout(split_nvram=True)


@pytest.mark.parametrize(("name", "group"), [("acer-915g-m5.rom", "bios"), ("pundit-flash-backup.rom.xz", "recovery")])
def test_ami8_slots_include_headers_and_preserve_unclassified_bytes(name, group):
    bios = BiosImage.parse(firmware(name, group))
    assert bios.flashrom_layout() == "000000:05ffff main\n060000:06ffff nvram\n070000:07ffff bootblock\n"
    assert bios.flashrom_layout(split_nvram=True) == (
        "000000:05ffff main\n060000:06bfff nvram0\n06c000:06cfff escd\n"
        "06d000:06d7ff dmi\n06d800:06ffff nvram1\n070000:07ffff bootblock\n"
    )


def test_award_prefix_and_fixed_areas():
    linutop = BiosImage.parse(firmware("linutop-stock.rom"))
    assert linutop.flashrom_layout() == (
        "000000:00ffff nvram\n010000:06ffff main\n070000:07dfff reserved\n07e000:07ffff bootblock\n"
    )
    with pytest.raises(BiosError, match="only supported on AMI"):
        linutop.flashrom_layout(split_nvram=True)
    asus = bytearray(firmware("cuv4x-m-1008.003.rom"))
    assert BiosImage.parse(bytes(asus)).flashrom_layout() == (
        "000000:035fff main\n036000:03dfff reserved\n03e000:03ffff bootblock\n"
    )
    asus[0x3E000] ^= 1
    with pytest.raises(BiosError, match="boot block boundary"):
        BiosImage.parse(bytes(asus)).flashrom_layout()


def test_pcm_checksum_warning_stays_out_of_layout(tmp_path, capsys):
    source = tmp_path / "pcm.rom"
    source.write_bytes(firmware("pcm5825-readback.rom"))
    assert main(["layout", str(source)]) == 0
    out, err = capsys.readouterr()
    assert out == "000000:037fff main\n038000:03afff nvram\n03b000:03dfff reserved\n03e000:03ffff bootblock\n"
    assert "0x3E054" in err
