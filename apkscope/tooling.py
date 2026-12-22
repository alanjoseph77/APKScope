"""Install and locate the external tools APKScope needs: jadx and a Java runtime.

`apkscope setup` puts both under <data dir>/tools, so a user only needs Python:
- jadx from its GitHub release (https://github.com/skylot/jadx)
- if no Java 11+ is installed, an Eclipse Temurin JRE from the Adoptium API
  (https://adoptium.net), used only by APKScope's own jadx runs.
"""

from __future__ import annotations

import io
import os
import platform
import re
import shutil
import subprocess
import tarfile
import zipfile
from collections.abc import Callable
from pathlib import Path

import httpx

from apkscope.config import Settings, get_settings

JADX_VERSION = "1.5.7"
JADX_URL = "https://github.com/skylot/jadx/releases/download/v{v}/jadx-{v}.zip"
JAVA_FEATURE_VERSION = 17
MIN_JAVA = 11
ADOPTIUM_URL = "https://api.adoptium.net/v3/binary/latest/{feature}/ga/{os}/{arch}/jre/hotspot/normal/eclipse"

Download = Callable[[str], bytes]


def tools_dir(settings: Settings | None = None) -> Path:
    return (settings or get_settings()).data_dir / "tools"


def _windows() -> bool:
    return os.name == "nt"


def bundled_jadx(settings: Settings | None = None) -> Path | None:
    exe = tools_dir(settings) / "jadx" / "bin" / ("jadx.bat" if _windows() else "jadx")
    return exe if exe.is_file() else None


def bundled_java_home(settings: Settings | None = None) -> Path | None:
    root = tools_dir(settings) / "jre"
    if not root.is_dir():
        return None
    name = "java.exe" if _windows() else "java"
    for java in sorted(root.glob(f"**/bin/{name}")):
        return java.parent.parent
    return None


def java_version(java: str | Path) -> int | None:
    """Major version of a java executable (8, 11, 17, ...), or None if it does not run."""
    try:
        out = subprocess.run([str(java), "-version"], capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.TimeoutExpired):
        return None
    m = re.search(r'version "(\d+)(?:\.(\d+))?', (out.stderr or "") + (out.stdout or ""))
    if not m:
        return None
    major = int(m.group(1))
    return int(m.group(2) or 0) if major == 1 else major  # "1.8.0" is Java 8


def find_java(settings: Settings | None = None) -> tuple[Path | None, int | None]:
    """(java executable, major version): JAVA_HOME, then PATH, then APKScope's own JRE."""
    candidates: list[Path] = []
    name = "java.exe" if _windows() else "java"
    if os.environ.get("JAVA_HOME"):
        candidates.append(Path(os.environ["JAVA_HOME"]) / "bin" / name)
    if shutil.which("java"):
        candidates.append(Path(shutil.which("java")))
    home = bundled_java_home(settings)
    if home:
        candidates.append(home / "bin" / name)
    best: tuple[Path | None, int | None] = (None, None)
    for c in candidates:
        v = java_version(c) if c.is_file() else None
        if v and v >= MIN_JAVA:
            return c, v
        if v and best[1] is None:
            best = (c, v)
    return best


def jadx_env(settings: Settings | None = None) -> dict[str, str] | None:
    """Environment for running jadx: points JAVA_HOME at APKScope's JRE when the system has
    no usable Java. None means "inherit as is"."""
    java, version = find_java(settings)
    home = bundled_java_home(settings)
    if home and (java is None or version is None or version < MIN_JAVA or Path(java).parent.parent == home):
        env = dict(os.environ)
        env["JAVA_HOME"] = str(home)
        env["PATH"] = str(home / "bin") + os.pathsep + env.get("PATH", "")
        return env
    return None


def _download(url: str) -> bytes:
    with httpx.Client(follow_redirects=True, timeout=httpx.Timeout(30, read=300)) as client:
        r = client.get(url, headers={"User-Agent": "apkscope-setup"})
        r.raise_for_status()
        return r.content


def _safe_extract_zip(data: bytes, dest: Path) -> None:
    dest = dest.resolve()
    with zipfile.ZipFile(io.BytesIO(data)) as zf:
        for member in zf.infolist():
            target = (dest / member.filename).resolve()
            if dest not in target.parents and target != dest:
                raise ValueError(f"unsafe path in archive: {member.filename}")
        zf.extractall(dest)


def _safe_extract_tar(data: bytes, dest: Path) -> None:
    dest = dest.resolve()
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as tf:
        for member in tf.getmembers():
            target = (dest / member.name).resolve()
            if (dest not in target.parents and target != dest) or member.issym() and Path(member.linkname).is_absolute():
                raise ValueError(f"unsafe path in archive: {member.name}")
        tf.extractall(dest)


def install_jadx(settings: Settings | None = None, *, version: str = JADX_VERSION, download: Download = _download) -> Path:
    dest = tools_dir(settings) / "jadx"
    if dest.exists():
        shutil.rmtree(dest)
    dest.mkdir(parents=True)
    _safe_extract_zip(download(JADX_URL.format(v=version)), dest)
    exe = dest / "bin" / ("jadx.bat" if _windows() else "jadx")
    if not exe.is_file():
        raise RuntimeError("jadx archive did not contain bin/jadx")
    if not _windows():
        for script in (dest / "bin").iterdir():
            script.chmod(0o755)
    return exe


def adoptium_platform() -> tuple[str, str, str]:
    """(os, arch, archive extension) in Adoptium's naming."""
    system = platform.system().lower()
    os_name = {"darwin": "mac", "windows": "windows"}.get(system, "linux")
    machine = platform.machine().lower()
    arch = {"amd64": "x64", "x86_64": "x64", "arm64": "aarch64", "aarch64": "aarch64"}.get(machine, machine)
    return os_name, arch, "zip" if os_name == "windows" else "tar.gz"


def install_java(settings: Settings | None = None, *, download: Download = _download) -> Path:
    os_name, arch, ext = adoptium_platform()
    dest = tools_dir(settings) / "jre"
    if dest.exists():
        shutil.rmtree(dest)
    dest.mkdir(parents=True)
    data = download(ADOPTIUM_URL.format(feature=JAVA_FEATURE_VERSION, os=os_name, arch=arch))
    if ext == "zip":
        _safe_extract_zip(data, dest)
    else:
        _safe_extract_tar(data, dest)
    home = bundled_java_home(settings)
    if home is None:
        raise RuntimeError("Java archive did not contain bin/java")
    return home
