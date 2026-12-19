"""Build small Android App Bundles for tests: protobuf manifests in aapt2's format.

Only the parts of Resources.proto that APKScope reads are encoded.
"""

from __future__ import annotations

import io
import zipfile

from lxml import etree

ANDROID = "http://schemas.android.com/apk/res/android"


def _varint(n: int) -> bytes:
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        out.append(b | (0x80 if n else 0))
        if not n:
            return bytes(out)


def _len(num: int, payload: bytes) -> bytes:
    return _varint(num << 3 | 2) + _varint(len(payload)) + payload


def _str(num: int, s: str) -> bytes:
    return _len(num, s.encode())


def _vint(num: int, n: int) -> bytes:
    return _varint(num << 3) + _varint(n)


def _compiled_item(value: str) -> bytes | None:
    """How aapt2 compiles common attribute values (used when `value` is left empty)."""
    if value in ("true", "false"):
        return _len(7, _vint(8, 1 if value == "true" else 0))  # Primitive.boolean_value
    if value.lstrip("-").isdigit():
        return _len(7, _vint(6, int(value) & 0xFFFFFFFFFFFFFFFF))  # Primitive.int_decimal_value
    if value.startswith("@"):
        return _len(1, _vint(2, 0x7F0F0001) + _str(3, value[1:]))  # Reference{id, name}
    return None


def encode_element(el: etree._Element, *, compiled_only: bool = False, root: bool = True) -> bytes:
    """lxml element -> XmlElement bytes. compiled_only drops `value` for typed attributes,
    like aapt2 does for many compiled values."""
    out = bytearray()
    if root:
        out += _len(1, _str(1, "android") + _str(2, ANDROID))
    qn = etree.QName(el)
    if qn.namespace:
        out += _str(2, qn.namespace)
    out += _str(3, qn.localname)
    for key, value in el.attrib.items():
        aq = etree.QName(key)
        attr = bytearray()
        if aq.namespace:
            attr += _str(1, aq.namespace)
        attr += _str(2, aq.localname)
        item = _compiled_item(value) if aq.namespace else None
        if not (compiled_only and item):
            attr += _str(3, value)
        if item:
            attr += _len(6, item)
        out += _len(4, bytes(attr))
    for child in el:
        if isinstance(child.tag, str):
            out += _len(5, _len(1, encode_element(child, compiled_only=compiled_only, root=False)))
    return bytes(out)


def encode_xml(xml: str, *, compiled_only: bool = False) -> bytes:
    return _len(1, encode_element(etree.fromstring(xml.encode()), compiled_only=compiled_only))


def build_aab(files: dict[str, bytes | str]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("BundleConfig.pb", b"\x0a\x02\x08\x01")
        for name, data in files.items():
            zf.writestr(name, data.encode() if isinstance(data, str) else data)
    return buf.getvalue()
