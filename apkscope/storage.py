"""Saving uploads safely: content-addressed names, size limit, ZIP magic check.

APKs are stored as <sha256>.apk and App Bundles as <sha256>.aab: jadx picks its
input loader from the extension."""

from __future__ import annotations

import hashlib
import shutil
import tempfile
from pathlib import Path
from typing import BinaryIO

ZIP_MAGIC = (b"PK\x03\x04", b"PK\x05\x06")
CHUNK = 1024 * 1024


class UploadError(ValueError):
    pass


def safe_filename(name: str | None) -> str:
    """Display-only name: strip directories and odd characters."""
    base = Path(name or "upload.apk").name
    cleaned = "".join(ch for ch in base if ch.isalnum() or ch in "._- ")[:200].strip()
    return cleaned or "upload.apk"


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(CHUNK), b""):
            h.update(chunk)
    return h.hexdigest()


def store_apk(src: BinaryIO, uploads_dir: Path, max_bytes: int) -> tuple[Path, str, int]:
    """Stream src to uploads_dir/<sha256>.apk. Returns (path, sha256, size)."""
    uploads_dir.mkdir(parents=True, exist_ok=True)
    h = hashlib.sha256()
    size = 0
    with tempfile.NamedTemporaryFile(dir=uploads_dir, suffix=".part", delete=False) as tmp:
        tmp_path = Path(tmp.name)
        try:
            first = True
            for chunk in iter(lambda: src.read(CHUNK), b""):
                if first:
                    if not chunk.startswith(ZIP_MAGIC):
                        raise UploadError("file is not an APK or AAB (no ZIP header)")
                    first = False
                size += len(chunk)
                if size > max_bytes:
                    raise UploadError(f"file is larger than {max_bytes // (1024 * 1024)} MB")
                h.update(chunk)
                tmp.write(chunk)
            if first:
                raise UploadError("file is empty")
        except Exception:
            tmp.close()
            tmp_path.unlink(missing_ok=True)
            raise
    digest = h.hexdigest()
    from apkscope.analysis.aab import is_aab

    final = uploads_dir / f"{digest}.{'aab' if is_aab(tmp_path) else 'apk'}"
    if final.exists():
        tmp_path.unlink(missing_ok=True)
    else:
        shutil.move(tmp_path, final)
    return final, digest, size
