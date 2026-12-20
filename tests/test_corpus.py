"""Exercise the public editor on local historical ROMs without redistributing them."""

import re

import pytest
from firmware import MANIFEST, firmware

from unibios import BiosError, BiosImage
from unibios.cli import main


@pytest.mark.parametrize(
    "group,name",
    [(group, name) for group, files in MANIFEST.items() for name in files if name.endswith((".rom", ".rom.xz"))],
)
def test_manifest_and_noop(group, name):
    data = firmware(name, group)
    assert BiosImage.parse(data).apply([]) == data


def test_ms6309_backup_and_update(tmp_path, capsys):
    backup = BiosImage.parse(firmware("ms6309-36.rom"))
    update = BiosImage.parse(firmware("ms6309-38.rom"))
    for bios, post in [(backup, "A6309MS V3.6 061101"), (update, "A6309VMS V3.8 032602")]:
        path = tmp_path / "input.rom"
        path.write_bytes(bios.data)
        assert main(["inspect", str(path)]) == 0
        listing = capsys.readouterr().out
        assert post in listing and "105a:0d30 (selector 105a:0000)" in listing
        assert len(bios.modules) == 21 and bios.verify()["status"] == "verified"
        assert bios.module("0c:00000000").payload == b"1V133001"
        slots = bios.describe_module(bios.module("11:00000000"))["microcode"]["slots"]
        assert len(slots) == 6 and slots[-1] is None
    assert {m["key"] for m in backup.diff(update) if m["payload_changed"]} == {
        "02:f0005ca0",
        "00:f0000000",
        "03:ead10000",
        "04:00000000",
        "0d:00000000",
        "12:00000000",
    }


def test_pcm_inventory(tmp_path, capsys):
    path = tmp_path / "pcm.rom"
    path.write_bytes(firmware("pcm5825-readback.rom"))
    assert main(["inspect", str(path)]) == 0
    rows = {}
    for line in capsys.readouterr().out.splitlines():
        if line.startswith("award:"):
            key, *cells = re.split(r" {2,}", line)
            rows[key] = cells
    assert rows["award:4100:0"] == ["0x00000000", "19131", "28544", "awardext.rom", "-", "Award BIOS extension"]
    assert rows["award:4080:0"] == [
        "0x00004abb",
        "16824",
        "32768",
        r"..\DRIVER\gxivideo.205",
        "1078:0104",
        "VGA option ROM",
    ]
    assert rows["award:4086:0"][-2:] == ["10ec:8139", "Network option ROM (Realtek Boot Agent) [UNDI 2.1.0]"]
    assert rows["award:1800:0"][-1] == "LCD panel data"


def test_asus_award_oem_roles():
    asus = BiosImage.parse(firmware("cuv4x-m-1008.003.rom"))
    roles = {m["key"]: m["role"] for m in asus.inspect()["modules"]}
    assert roles["award:5000:0"] == "Main BIOS"
    assert roles["award:5000:1"] == "OEM boot logo"
    assert roles["award:0800:0"] == "PCI option ROM"


def test_ami_oem_selector(capsys, tmp_path):
    path = tmp_path / "a4g.rom"
    path.write_bytes(firmware("a4g-0219aa.rom"))
    assert main(["inspect", str(path)]) == 0
    row = next(line for line in capsys.readouterr().out.splitlines() if line.startswith("20:4e511002"))
    assert "1002:4e50 (selector 1002:4e51)" in row


@pytest.mark.parametrize(
    ("path", "key", "role"),
    [
        ("linutop-stock.rom", "award:4029:0", "English language resources"),
        ("k7s5a-custom.rom", "32:00000000", "Graphics logo code"),
        ("a4g-0219aa.rom", "32:00000000", "Unknown module"),
        ("acer-915g-m5.rom", "29:00000000", "Intel video BIOS table (MBI)"),
        ("msi-x58-8f0.rom", "2b:00000000", "Memory support above 4 GiB"),
    ],
)
def test_inventory_roles_across_layouts(path, key, role):
    bios = BiosImage.parse(firmware(path))
    assert bios.describe_module(bios.module(key))["role"] == role


def test_pundit_post_and_logo():
    stock = BiosImage.parse(firmware("pundit-factory-1006.004.rom.xz", "recovery"))
    gold = BiosImage.parse(firmware("pundit-1006.004-retroweb.rom", "recovery"))
    lang = "21:00045553"
    message = gold.describe_module(gold.module(lang))["strings"]["post"]
    ops = [
        {"op": "text", "target": lang, "field": "post", "value": message},
        {"op": "logo", "target": "0e:00000000", "data": firmware("pundit-logo.bmp", "recovery")},
    ]
    out = BiosImage.parse(stock.apply(ops))
    assert out.module(lang).payload == gold.module(lang).payload
    assert out.module("0e:00000000").payload == gold.module("0e:00000000").payload
    assert out.module("0c:00000000").payload == stock.module("0c:00000000").payload
    assert out.data[0x60000:] == stock.data[0x60000:]
    ops = [{"op": "text", "target": lang, "field": "post", "value": "Pundit test"}]
    again = BiosImage.parse(out.apply(ops))
    assert again.describe_module(again.module(lang))["strings"]["post"] == "Pundit test"


def test_linutop_version_and_oversize_text():
    stock = BiosImage.parse(firmware("linutop-stock.rom"))
    target = "award:5000:0"
    before = stock.describe_module(stock.module(target))["strings"]
    op = {"op": "text", "target": target, "field": "post", "value": "UniBIOS test"}
    out = BiosImage.parse(stock.apply([op]))
    assert out.describe_module(out.module(target))["strings"] == {**before, "post": "UniBIOS test"}
    assert out.data[0x6EFFE:0x6F000] == b"\x8b\xd0"
    with pytest.raises(BiosError, match="capacity"):
        stock.plan([{**op, "value": "X" * 1024}])


def test_ami_version_template_is_independent_of_post_and_rom_id():
    bios = BiosImage.parse(firmware("pundit-1006.004-retroweb.rom", "recovery"))
    dmi = "06:00000000"
    key = "smbios-version-template"
    module = bios.module(dmi)
    old_used = int.from_bytes(module.payload[13:15], "little")
    updated = BiosImage.parse(bios.apply([{"op": "text", "target": dmi, "field": key, "value": "1006.004-custom1"}]))
    new = updated.module(dmi)
    assert updated.describe_module(new)["strings"][key] == "1006.004-custom1"
    assert int.from_bytes(new.payload[13:15], "little") == old_used + 8
    assert len(new.payload) == len(module.payload)
    for name in ("21:00045553", "0c:00000000"):
        assert updated.module(name).payload == bios.module(name).payload


def test_ami7_separate_rom_id_and_version():
    bios = BiosImage.parse(firmware("k7s5a-custom.rom"))
    assert bios.describe_module(bios.module("0c:00000000"))["strings"]["bios-id"] == "K7S5A"
    assert bios.describe_module(bios.module("06:00000000"))["strings"]["smbios-version-template"] == "07.00T"
    changed = bios.apply([{"op": "text", "target": "0c:00000000", "field": "bios-id", "value": "K7S5A-X"}])
    assert BiosImage.parse(changed).module("0c:00000000").payload == b"K7S5A-X\0"
