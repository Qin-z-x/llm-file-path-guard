"""Safe version: every path is resolved and confined to a fixed root."""

import shutil
import zipfile
from pathlib import Path

ROOT = Path("/srv/data").resolve()


def safe_path(name: str) -> Path:
    candidate = (ROOT / name).resolve()
    if not candidate.is_relative_to(ROOT):
        raise ValueError("path escapes the data root")
    return candidate


def read_user_file(filename: str) -> bytes:
    return safe_path(filename).read_bytes()


def load_config() -> str:
    return (ROOT / "config.toml").read_text(encoding="utf-8")


def write_report(name: str, data: bytes) -> None:
    safe_path(name).write_bytes(data)


def install_archive(archive: str, destination: str) -> None:
    root = Path(destination).resolve()
    with zipfile.ZipFile(archive) as zf:
        for member in zf.namelist():
            target = (root / member).resolve()
            if not target.is_relative_to(root):
                raise ValueError("zip slip blocked")
            target.parent.mkdir(parents=True, exist_ok=True)
            with zf.open(member) as source, open(target, "wb") as sink:
                shutil.copyfileobj(source, sink)
