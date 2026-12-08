"""Identifier of the kiosk (uid): 128 random bits, drawn at the first boot.

The identifier tells the kiosks apart, in their logs, scan reports and
maintenance exports, and names the kiosk to its update server (ROADMAP,
phase 5). It is drawn by the kiosk the first time it starts and kept on the
data partition, readable by every service of the kiosk: it is not a secret,
the kiosk shows it on its waiting screen. It is never changed afterwards,
unless the file is lost or damaged: the kiosk then draws a new one, and logs
it.

    /var/lib/pandora-box-kiosk/id     32 hexadecimal digits and a newline

pandora-box-id.service draws it at boot, before the services that name the
kiosk; the kiosk draws it too when it is missing (development).
"""

from __future__ import annotations

import argparse
import dataclasses
import os
import re
import secrets
import socket
import sys
from pathlib import Path

from pandora_box.config import DEFAULT_CONFIG_PATH, Config, ConfigError, load_config

DEFAULT_PATH = Path("/var/lib/pandora-box-kiosk/id")
_ID = re.compile(r"^[0-9a-f]{32}$")
# A kiosk without a name in its configuration: pandora-box-<first digits>
NAME_PREFIX = "pandora-box-"
NAME_DIGITS = 8


class KioskIdError(Exception):
    """The identifier cannot be read or written."""


def valid(value: str) -> bool:
    return _ID.fullmatch(value) is not None


def read(path: Path) -> str | None:
    """The identifier kept in path, or None when it is missing or damaged."""
    try:
        with path.open("rb") as f:
            data = f.read(64)
    except OSError:
        return None
    try:
        value = data.decode("ascii").strip()
    except UnicodeDecodeError:
        return None
    return value if valid(value) else None


@dataclasses.dataclass(frozen=True)
class Drawn:
    id: str
    # Drawn now: the file was missing, or damaged (replaced)
    created: bool = False
    replaced: bool = False


def ensure(path: Path) -> Drawn:
    """Read the identifier, or draw it when it is missing or damaged."""
    current = read(path)
    if current is not None:
        return Drawn(current)
    replaced = path.exists()
    value = secrets.token_hex(16)
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        partial = path.with_name(f".{path.name}.partial")
        partial.unlink(missing_ok=True)
        fd = os.open(partial, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
        try:
            os.write(fd, f"{value}\n".encode("ascii"))
            os.fsync(fd)
        finally:
            os.close(fd)
        partial.chmod(0o644)
        partial.rename(path)
        directory = os.open(path.parent, os.O_RDONLY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    except OSError as ex:
        raise KioskIdError(f"{path}: {ex.strerror}") from ex
    return Drawn(value, created=True, replaced=replaced)


def default_name(kiosk_id: str) -> str:
    """The name of a kiosk whose configuration gives none."""
    if not kiosk_id:
        return socket.gethostname()
    return f"{NAME_PREFIX}{kiosk_id[:NAME_DIGITS]}"


def apply(config: Config, kiosk_id: str | None = None) -> Config:
    """The configuration with the identifier of the kiosk, and its name.

    kiosk_id: the identifier when the caller has it, else it is read from
    kiosk.id_file ("" when missing: outside a kiosk).
    """
    if kiosk_id is None:
        kiosk_id = read(config.kiosk.id_file) or ""
    name = config.kiosk.name or default_name(kiosk_id)
    return dataclasses.replace(
        config, kiosk=dataclasses.replace(config.kiosk, id=kiosk_id, name=name)
    )


def grouped(kiosk_id: str) -> str:
    """The identifier in groups of 8 digits, to read it on the screen."""
    return " ".join(kiosk_id[i : i + 8] for i in range(0, len(kiosk_id), 8))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="pandora-box-id",
        description="Print the identifier of the kiosk, drawn when it is missing.",
    )
    parser.add_argument(
        "--config",
        type=Path,
        default=Path(os.environ.get("PANDORA_BOX_CONFIG", DEFAULT_CONFIG_PATH)),
        help="configuration file (kiosk.id_file)",
    )
    parser.add_argument(
        "--read-only", action="store_true", help="never draw it: fail when it is missing"
    )
    args = parser.parse_args(argv)
    try:
        path = load_config(args.config).kiosk.id_file
    except ConfigError as ex:
        print(f"pandora-box-id: {ex}", file=sys.stderr)
        return 2
    if args.read_only:
        value = read(path)
        if value is None:
            print(f"pandora-box-id: no identifier in {path}", file=sys.stderr)
            return 1
        print(value)
        return 0
    try:
        drawn = ensure(path)
    except KioskIdError as ex:
        print(f"pandora-box-id: {ex}", file=sys.stderr)
        return 1
    if drawn.replaced:
        print(f"pandora-box-id: {path} was damaged: new identifier drawn", file=sys.stderr)
    print(drawn.id)
    return 0


if __name__ == "__main__":
    sys.exit(main())
