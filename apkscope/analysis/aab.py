"""Android App Bundle (.aab) support.

An .aab is a ZIP of modules (`base/`, plus optional feature modules), each with:

    <module>/manifest/AndroidManifest.xml   protobuf XmlNode (aapt2 Resources.proto)
    <module>/dex/classes*.dex
    <module>/assets/...                      e.g. the React Native / Expo Hermes bundle
    <module>/res/...                         XML resources, also protobuf
    <module>/resources.pb

androguard only reads binary-XML APKs, so the protobuf manifest is decoded here (a few
dozen lines of protobuf wire format, no extra dependency) into the same lxml shape that
androguard produces, and handed to the normal manifest analysis. jadx reads .aab files
natively, including feature-module dex.

Message layout used (frameworks/base/tools/aapt2/Resources.proto):

    XmlNode      { XmlElement element = 1; string text = 2; }
    XmlElement   { repeated XmlNamespace namespace_declaration = 1; string namespace_uri = 2;
                   string name = 3; repeated XmlAttribute attribute = 4; repeated XmlNode child = 5; }
    XmlAttribute { string namespace_uri = 1; string name = 2; string value = 3;
                   uint32 resource_id = 5; Item compiled_item = 6; }
    Item         { Reference ref = 1; String str = 2; RawString raw_str = 3; Primitive prim = 7; ... }
    Reference    { uint32 id = 2; string name = 3; }
    Primitive    { int32 int_decimal_value = 6; uint32 int_hexadecimal_value = 7; bool boolean_value = 8; ... }
"""

from __future__ import annotations

import re
import struct
import zipfile
from pathlib import Path

from lxml import etree

BASE_MANIFEST = "base/manifest/AndroidManifest.xml"
_MODULE_MANIFEST = re.compile(r"^([^/]+)/manifest/AndroidManifest\.xml$")


_ASSET_PATH = re.compile(r"^(?:[^/]+/)?assets/")


def is_asset_path(name: str) -> bool:
    """assets/... in an APK, <module>/assets/... in an App Bundle."""
    return bool(_ASSET_PATH.match(name))


class ProtoError(ValueError):
    pass


# --- protobuf wire format ---------------------------------------------------------------


def _varint(data: bytes, pos: int) -> tuple[int, int]:
    result = shift = 0
    while True:
        if pos >= len(data):
            raise ProtoError("truncated varint")
        b = data[pos]
        pos += 1
        result |= (b & 0x7F) << shift
        if not b & 0x80:
            return result, pos
        shift += 7
        if shift > 63:
            raise ProtoError("varint too long")


def fields(data: bytes) -> list[tuple[int, int | bytes]]:
    """Decode one message into (field_number, value) pairs; value is int or bytes."""
    out: list[tuple[int, int | bytes]] = []
    pos = 0
    while pos < len(data):
        key, pos = _varint(data, pos)
        num, wire = key >> 3, key & 7
        if wire == 0:
            value, pos = _varint(data, pos)
        elif wire == 1:
            value, pos = struct.unpack_from("<Q", data, pos)[0], pos + 8
        elif wire == 2:
            length, pos = _varint(data, pos)
            if pos + length > len(data):
                raise ProtoError("truncated length-delimited field")
            value, pos = data[pos : pos + length], pos + length
        elif wire == 5:
            value, pos = struct.unpack_from("<I", data, pos)[0], pos + 4
        else:
            raise ProtoError(f"unsupported wire type {wire}")
        out.append((num, value))
    return out


def _str(v: int | bytes) -> str:
    return v.decode("utf-8", errors="replace") if isinstance(v, bytes) else str(v)


# --- aapt2 XML -> lxml --------------------------------------------------------------------


def _item_to_text(item: bytes) -> str:
    for num, value in fields(item):
        if num == 1 and isinstance(value, bytes):  # Reference
            ref = dict(fields(value))
            name = ref.get(3)
            if name:
                name = _str(name).split(":", 1)[-1]  # drop "com.example:" package prefix
                return "@" + name
            if 2 in ref:
                return f"@{int(ref[2]):08X}"
        if num in (2, 3) and isinstance(value, bytes):  # String / RawString { string value = 1; }
            return _str(dict(fields(value)).get(1, b""))
        if num == 7 and isinstance(value, bytes):  # Primitive
            for pnum, pval in fields(value):
                if pnum == 8:
                    return "true" if pval else "false"
                if pnum == 6:
                    v = int(pval)
                    return str(v - (1 << 64) if v >= 1 << 63 else v)
                if pnum == 7:
                    return hex(int(pval))
                if pnum in (3, 13, 14, 9, 10, 11, 12):
                    return str(pval)
    return ""


def _element(data: bytes) -> etree._Element:
    ns_uri = ""
    name = ""
    attrs: list[tuple[str, str, str]] = []
    children: list[bytes] = []
    nsmap: dict[str, str] = {}
    for num, value in fields(data):
        if num == 1 and isinstance(value, bytes):
            ns = dict(fields(value))
            nsmap[_str(ns.get(1, b""))] = _str(ns.get(2, b""))
        elif num == 2:
            ns_uri = _str(value)
        elif num == 3:
            name = _str(value)
        elif num == 4 and isinstance(value, bytes):
            a_uri = a_name = a_value = ""
            compiled = b""
            for anum, aval in fields(value):
                if anum == 1:
                    a_uri = _str(aval)
                elif anum == 2:
                    a_name = _str(aval)
                elif anum == 3:
                    a_value = _str(aval)
                elif anum == 6 and isinstance(aval, bytes):
                    compiled = aval
            if not a_value and compiled:
                a_value = _item_to_text(compiled)
            attrs.append((a_uri, a_name, a_value))
        elif num == 5 and isinstance(value, bytes):
            children.append(value)
    if not name:
        raise ProtoError("element without a name")
    tag = f"{{{ns_uri}}}{name}" if ns_uri else name
    el = etree.Element(tag, nsmap={k or None: v for k, v in nsmap.items() if v} or None)
    for a_uri, a_name, a_value in attrs:
        el.set(f"{{{a_uri}}}{a_name}" if a_uri else a_name, a_value)
    for child in children:
        node = dict(fields(child))
        if isinstance(node.get(1), bytes):
            el.append(_element(node[1]))
    return el


def decode_proto_xml(data: bytes) -> etree._Element:
    """aapt2 protobuf XmlNode -> lxml element (same shape androguard gives for binary XML)."""
    for num, value in fields(data):
        if num == 1 and isinstance(value, bytes):
            return _element(value)
    raise ProtoError("XmlNode has no element")


# --- bundle helpers ---------------------------------------------------------------------


def is_aab(path: str | Path) -> bool:
    try:
        with zipfile.ZipFile(path) as zf:
            names = set(zf.namelist())
    except (OSError, zipfile.BadZipFile):
        return False
    return BASE_MANIFEST in names and "AndroidManifest.xml" not in names


def modules(zf: zipfile.ZipFile) -> list[str]:
    found = [m.group(1) for n in zf.namelist() if (m := _MODULE_MANIFEST.match(n))]
    return sorted(found, key=lambda m: (m != "base", m))


def read_xml(zf: zipfile.ZipFile, name: str) -> etree._Element | None:
    try:
        data = zf.read(name)
    except KeyError:
        return None
    if data.lstrip()[:1] == b"<":
        try:
            return etree.fromstring(data)
        except etree.XMLSyntaxError:
            return None
    try:
        return decode_proto_xml(data)
    except (ProtoError, struct.error):
        return None
