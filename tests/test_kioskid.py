"""Identifier of the kiosk, drawn at its first boot."""

from __future__ import annotations

import json
import logging
import socket
from pathlib import Path

import pytest

from pandora_box import kioskid
from pandora_box.config import ConfigError, parse_config
from pandora_box.logs import JsonFormatter


def test_drawn_once_then_kept(tmp_path: Path) -> None:
    path = tmp_path / "kiosk" / "id"
    first = kioskid.ensure(path)
    assert first.created and not first.replaced
    assert kioskid.valid(first.id) and len(first.id) == 32
    assert path.read_text() == f"{first.id}\n"
    assert path.stat().st_mode & 0o777 == 0o644
    again = kioskid.ensure(path)
    assert again == kioskid.Drawn(first.id)
    assert kioskid.read(path) == first.id
    assert not list(path.parent.glob(".*"))


def test_two_kiosks_differ(tmp_path: Path) -> None:
    assert kioskid.ensure(tmp_path / "a").id != kioskid.ensure(tmp_path / "b").id


@pytest.mark.parametrize(
    "content",
    [b"", b"xyz\n", b"3F9CE1A75B2D0C419E7A6F1208BD4C3E\n", b"3f9c" * 9 + b"\n", b"\xff" * 32],
)
def test_damaged_identifier_replaced(tmp_path: Path, content: bytes) -> None:
    path = tmp_path / "id"
    path.write_bytes(content)
    assert kioskid.read(path) is None
    drawn = kioskid.ensure(path)
    assert drawn.created and drawn.replaced
    assert kioskid.read(path) == drawn.id


def test_cannot_write(tmp_path: Path) -> None:
    folder = tmp_path / "read-only"
    folder.mkdir()
    folder.chmod(0o555)
    try:
        with pytest.raises(kioskid.KioskIdError):
            kioskid.ensure(folder / "id")
    finally:
        folder.chmod(0o755)


def test_name_derived_from_the_identifier(tmp_path: Path) -> None:
    path = tmp_path / "id"
    config = parse_config({"kiosk": {"id_file": str(path)}})
    assert config.kiosk.name == "" and config.kiosk.id == ""
    # Outside a kiosk: the host name
    assert kioskid.apply(config).kiosk.name == socket.gethostname()
    path.write_text("3f9ce1a75b2d0c419e7a6f1208bd4c3e\n")
    applied = kioskid.apply(config)
    assert applied.kiosk.id == "3f9ce1a75b2d0c419e7a6f1208bd4c3e"
    assert applied.kiosk.name == "pandora-box-3f9ce1a7"
    # A name in the configuration wins
    named = parse_config({"kiosk": {"name": "kiosk-01", "id_file": str(path)}})
    assert kioskid.apply(named).kiosk.name == "kiosk-01"
    assert kioskid.apply(named).kiosk.id == "3f9ce1a75b2d0c419e7a6f1208bd4c3e"


def test_identifier_is_not_a_setting() -> None:
    with pytest.raises(ConfigError, match="id"):
        parse_config({"kiosk": {"id": "3f9ce1a75b2d0c419e7a6f1208bd4c3e"}})


def test_grouped() -> None:
    assert kioskid.grouped("3f9ce1a75b2d0c419e7a6f1208bd4c3e") == (
        "3f9ce1a7 5b2d0c41 9e7a6f12 08bd4c3e"
    )


def test_every_log_entry_names_the_identifier() -> None:
    record = logging.LogRecord("pandora_box", logging.INFO, __file__, 1, "kiosk_started", (), None)
    entry = json.loads(JsonFormatter("k1", "3f9ce1a75b2d0c419e7a6f1208bd4c3e").format(record))
    assert entry["kiosk"] == "k1"
    assert entry["kiosk_id"] == "3f9ce1a75b2d0c419e7a6f1208bd4c3e"
    assert json.loads(JsonFormatter("k1").format(record))["kiosk_id"] is None


def test_command(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    path = tmp_path / "id"
    config = tmp_path / "pandora-box.toml"
    config.write_text(f'[kiosk]\nid_file = "{path}"\n')
    assert kioskid.main(["--config", str(config), "--read-only"]) == 1
    assert kioskid.main(["--config", str(config)]) == 0
    drawn = capsys.readouterr().out.strip()
    assert kioskid.valid(drawn) and kioskid.read(path) == drawn
    assert kioskid.main(["--config", str(config), "--read-only"]) == 0
    assert capsys.readouterr().out.strip() == drawn
