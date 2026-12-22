import os
import stat
import sys
import textwrap

import pytest

from apkscope.analysis.decompiler import build_command, decompile, find_js_bundles
from apkscope.config import Settings

from .conftest import fake_apk_bytes


def make_fake_jadx(tmp_path, body: str):
    """A stand-in for jadx that works on every OS: a tiny Python program behind a shell
    script (or a .bat file on Windows). --version prints 9.9.9; otherwise it runs `body`
    with OUT set to the --output-dir argument."""
    prog = tmp_path / "fake_jadx.py"
    prog.write_text(
        "import os, sys, time\n"
        "args = sys.argv[1:]\n"
        "if args[:1] == ['--version']:\n    print('9.9.9'); sys.exit(0)\n"
        "OUT = args[args.index('--output-dir') + 1]\n"
        "def write(rel, text):\n"
        "    path = os.path.join(OUT, rel); os.makedirs(os.path.dirname(path), exist_ok=True)\n"
        "    open(path, 'w').write(text)\n"
        + textwrap.dedent(body)
    )
    if os.name == "nt":
        script = tmp_path / "fake-jadx.bat"
        script.write_text(f'@"{sys.executable}" "{prog}" %*\r\n')
    else:
        script = tmp_path / "fake-jadx"
        script.write_text(f'#!/bin/sh\nexec "{sys.executable}" "{prog}" "$@"\n')
        script.chmod(script.stat().st_mode | stat.S_IEXEC)
    return script


@pytest.fixture
def apk(tmp_path):
    p = tmp_path / "app.apk"
    p.write_bytes(fake_apk_bytes())
    return p


def test_js_bundles_detected(apk):
    (bundle,) = find_js_bundles(apk)
    assert bundle.path == "assets/index.android.bundle"
    assert bundle.hermes is True


def test_missing_jadx(apk, tmp_path):
    r = decompile(apk, tmp_path / "out", Settings(jadx_path="definitely-not-jadx-xyz", data_dir=tmp_path / "data"))
    assert not r.ok
    assert "jadx not found" in r.message
    assert r.js_bundles  # still reported without jadx


def test_success(apk, tmp_path):
    jadx = make_fake_jadx(
        tmp_path,
        "os.makedirs(os.path.join(OUT, 'resources'), exist_ok=True)\n"
        "write('sources/com/x/A.java', 'class A {}')\n"
        "write('sources/com/x/B.java', 'class B {}')\n"
        "print('INFO  - done')\n",
    )
    r = decompile(apk, tmp_path / "out", Settings(jadx_path=str(jadx)))
    assert r.ok and r.message is None
    assert r.java_files == 2
    assert r.jadx_version == "9.9.9"
    assert r.sources_dir.endswith("sources")


def test_errors_but_usable(apk, tmp_path):
    jadx = make_fake_jadx(
        tmp_path,
        "write('sources/A.java', 'class A {}')\n"
        "print('ERROR - finished with errors, count: 12'); sys.exit(1)\n",
    )
    r = decompile(apk, tmp_path / "out", Settings(jadx_path=str(jadx)))
    assert r.ok
    assert r.jadx_errors == 12
    assert "usable" in r.message


def test_hard_failure(apk, tmp_path):
    jadx = make_fake_jadx(tmp_path, "print('boom', file=sys.stderr); sys.exit(3)\n")
    r = decompile(apk, tmp_path / "out", Settings(jadx_path=str(jadx)))
    assert not r.ok
    assert "exit code 3" in r.message
    assert "boom" in r.log_tail


def test_timeout(apk, tmp_path):
    jadx = make_fake_jadx(tmp_path, "time.sleep(5)\n")
    r = decompile(apk, tmp_path / "out", Settings(jadx_path=str(jadx), jadx_timeout_seconds=1))
    assert not r.ok
    assert "timed out" in r.message


def test_command_shape(tmp_path):
    cmd = build_command("jadx", tmp_path / "a.apk", tmp_path / "o", Settings(jadx_threads=2, jadx_extra_args=["--deobf"]))
    assert cmd[0] == "jadx" and cmd[-1].endswith("a.apk")
    assert "--deobf" in cmd and "--show-bad-code" in cmd
    assert cmd[cmd.index("--threads-count") + 1] == "2"


@pytest.mark.jadx
@pytest.mark.sample_apk
def test_real_jadx(sample_apk, jadx_available, tmp_path):
    r = decompile(sample_apk, tmp_path / "out", Settings())
    assert r.ok, r.log_tail
    assert r.java_files > 0
