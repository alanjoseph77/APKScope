"""Hermes bytecode string-table parsing (React Native bundles)."""

import struct
import zipfile

import pytest

from apkscope.extraction import extract
from apkscope.extraction.hermes import (
    HERMES_MAGIC,
    HermesFormatError,
    hermes_strings,
    read_header,
    read_strings,
)

from .conftest import FAKE_SECRETS, FIXTURES

REAL = FIXTURES / "hermes" / "app.hbc"


def build_hbc(strings: list[str], *, version: int = 96, functions: int = 2, identifiers: int = 3) -> bytes:
    """Write a minimal Hermes file with the same table layout hermesc produces."""

    def align(b: bytearray) -> None:
        while len(b) % 4:
            b.append(0)

    storage = bytearray()
    small, overflow = [], []
    for s in strings:
        utf16 = any(ord(c) > 0xFF for c in s)
        raw = s.encode("utf-16-le") if utf16 else s.encode("latin-1")
        offset, length = len(storage), len(s) if not utf16 else len(raw) // 2
        storage += raw
        if length >= 255:
            small.append(int(utf16) | (len(overflow) << 1) | (255 << 24))
            overflow.append((offset, length))
        else:
            small.append(int(utf16) | (offset << 1) | (length << 24))

    body = bytearray(b"\x00" * (functions * (12 if version >= 97 else 16)))
    align(body)
    body += struct.pack("<I", len(strings))  # one string-kind run covering every string
    align(body)
    body += b"\x00" * (identifiers * 4)
    align(body)
    body += b"".join(struct.pack("<I", e) for e in small)
    align(body)
    body += b"".join(struct.pack("<II", o, n) for o, n in overflow)
    align(body)
    body += storage
    align(body)

    header = bytearray(128)
    header[0:8] = HERMES_MAGIC
    struct.pack_into("<I", header, 8, version)
    total = 128 + len(body)
    struct.pack_into("<8I", header, 32, total, 0, functions, 1, identifiers, len(strings), len(overflow), len(storage))
    return bytes(header + body)


def test_real_hermesc_output():
    data = REAL.read_bytes()
    assert read_header(data).version == 96
    strings = read_strings(data)
    assert "https://rn.example-shop.io/api" in strings
    assert "https://rn.example-shop.io/api/v3/profile/" in strings
    assert "/v3/feed" in strings
    assert "Café ☃ snowman" in strings  # UTF-16 string
    assert any(s.startswith("https://cdn.example-shop.io/assets/") and len(s) > 255 for s in strings)  # overflow table
    assert hermes_strings(data)[1] == "string-table"


def test_synthetic_round_trip():
    strings = ["fetch", "https://api.x.io/v1/users", "ñandú", "€uro ✓", "a" * 300, ""]
    assert read_strings(build_hbc(strings)) == strings


def test_rejects_bad_input():
    with pytest.raises(HermesFormatError):
        read_header(b"not hermes at all" * 10)
    with pytest.raises(HermesFormatError):
        read_strings(build_hbc(["x"], version=50))
    truncated = build_hbc(["https://api.x.io/v1/users"])[:-20]
    with pytest.raises(HermesFormatError):
        read_strings(truncated)


def test_falls_back_to_printable_scan():
    data = HERMES_MAGIC + b"\x00" * 10 + b"https://api.fallback.io/v1\x00junk"
    strings, method = hermes_strings(data)
    assert method == "printable-scan"
    assert "https://api.fallback.io/v1" in strings


def _apk_with_bundle(tmp_path, data: bytes):
    apk = tmp_path / "rn.apk"
    with zipfile.ZipFile(apk, "w") as zf:
        zf.writestr("AndroidManifest.xml", b"\x03\x00\x08\x00")
        zf.writestr("assets/index.android.bundle", data)
    return apk


def test_extraction_from_real_bundle(tmp_path):
    from apkscope.inventory import build_inventory

    ex = extract(sources_dir=None, resources_dir=None, apk_path=_apk_with_bundle(tmp_path, REAL.read_bytes()))
    assert any(b.url == "https://rn.example-shop.io/api" for b in ex.base_urls)
    endpoints, hosts = build_inventory(ex)
    urls = {e.url for e in endpoints}
    # "/v3/feed" has no call syntax in bytecode, but is joined to the JS base URL.
    assert "https://rn.example-shop.io/api/v3/feed" in urls
    # An API root such as ".../v2" is recorded as a base URL (and host), not an endpoint.
    assert any(b.url == "https://staging.example-shop.io/v2" for b in ex.base_urls)
    assert any(h.host == "staging.example-shop.io" and h.non_production for h in hosts)


def test_secrets_found_in_hermes_strings(tmp_path):
    data = build_hbc(["config", FAKE_SECRETS["__STRIPE_KEY__"], "apiKey", FAKE_SECRETS["__GOOGLE_KEY__"], "/api/v2/orders"])
    ex = extract(sources_dir=None, resources_dir=None, apk_path=_apk_with_bundle(tmp_path, data))
    rules = {s.rule for s in ex.secrets}
    assert {"stripe_secret", "google_api_key"} <= rules
    stripe = next(s for s in ex.secrets if s.rule == "stripe_secret")
    assert stripe.location.file == "assets/index.android.bundle" and stripe.location.line == 2  # string index + 1
    assert FAKE_SECRETS["__STRIPE_KEY__"] not in ex.model_dump_json()
    assert any(c.kind == "js-hermes-path" and c.target == "/api/v2/orders" for c in ex.calls)


def test_multiline_string_keeps_line_numbers(tmp_path):
    data = build_hbc(["first\nsecond", "https://api.lines.io/v1/x"])
    ex = extract(sources_dir=None, resources_dir=None, apk_path=_apk_with_bundle(tmp_path, data))
    call = next(c for c in ex.calls if "api.lines.io" in c.target)
    assert call.location.line == 2
