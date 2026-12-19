"""Read the string table out of Hermes bytecode (React Native's compiled JS bundles).

Hermes does not ship JavaScript source, but every string literal (URLs, paths, header
names, keys) is stored in one table near the start of the file. Parsing that table gives
the exact strings, including UTF-16 ones and strings longer than 255 bytes, instead of
guessing with a printable-bytes scan.

Layout (hermes/include/hermes/BCGen/HBC/BytecodeFileFormat.h), stable since bytecode
version ~70; Hermes V1 (bytecode 97+) only shrank the function headers:

    BytecodeFileHeader          128 bytes; the fields used here are at fixed offsets
    function headers            functionCount * 16 (12 from bytecode 97, Hermes V1)
    string kinds                stringKindCount * 4
    identifier hashes           identifierCount * 4
    small string table          stringCount * 4   (isUTF16:1, offset:23, length:8)
    overflow string table       overflowStringCount * 8   (offset u32, length u32)
    string storage              stringStorageSize bytes

Each section starts on a 4-byte boundary. A small-table entry whose length is 255 is a
pointer: its offset is an index into the overflow table, which holds the real offset and
length. Lengths count characters, so a UTF-16 string uses 2 bytes per unit.
"""

from __future__ import annotations

import re
import struct
from dataclasses import dataclass

HERMES_MAGIC = bytes.fromhex("c61fbc03c103191f")
HEADER_SIZE = 128
FUNCTION_HEADER_SIZE = 16
OVERFLOW_MARKER = 255
MIN_SUPPORTED_VERSION = 70

_PRINTABLE = re.compile(rb"[\x20-\x7e]{6,}")


class HermesFormatError(ValueError):
    pass


@dataclass(frozen=True)
class HermesHeader:
    version: int
    file_length: int
    function_count: int
    string_kind_count: int
    identifier_count: int
    string_count: int
    overflow_string_count: int
    string_storage_size: int


def is_hermes(data: bytes) -> bool:
    return data[:8] == HERMES_MAGIC


def _align(n: int) -> int:
    return (n + 3) & ~3


def read_header(data: bytes) -> HermesHeader:
    if not is_hermes(data):
        raise HermesFormatError("not Hermes bytecode (bad magic)")
    if len(data) < HEADER_SIZE:
        raise HermesFormatError("file shorter than the Hermes header")
    (version,) = struct.unpack_from("<I", data, 8)
    fields = struct.unpack_from("<8I", data, 32)
    header = HermesHeader(version, fields[0], *fields[2:])
    if version < MIN_SUPPORTED_VERSION:
        raise HermesFormatError(f"Hermes bytecode version {version} is older than supported ({MIN_SUPPORTED_VERSION}+)")
    return header


def _function_header_sizes(version: int) -> tuple[int, ...]:
    # Hermes "static_h" / Hermes V1 (bytecode 97+, used by newer React Native / Expo builds) packs
    # each small function header into 12 bytes; older versions use 16.
    return (12, 16) if version >= 97 else (16, 12)


def function_header_size(data: bytes) -> int:
    """12 or 16: the small function header size this file's string table parses with."""
    h = read_header(data)
    for size in _function_header_sizes(h.version):
        try:
            _read_strings(data, h, size)
            return size
        except (HermesFormatError, struct.error):
            continue
    raise HermesFormatError(f"bytecode version {h.version}: no layout fits")


def read_strings(data: bytes) -> list[str]:
    """Every string in the table, in table order. Raises HermesFormatError on bad input.

    Each layout candidate is checked end to end (every entry must fit in the storage), so
    a wrong guess fails instead of returning shifted or glued strings.
    """
    h = read_header(data)
    errors = []
    for size in _function_header_sizes(h.version):
        try:
            return _read_strings(data, h, size)
        except (HermesFormatError, struct.error) as exc:
            errors.append(f"{size}-byte function headers: {exc}")
    raise HermesFormatError(f"bytecode version {h.version}: " + "; ".join(errors))


def _read_strings(data: bytes, h: HermesHeader, function_header_size: int) -> list[str]:
    pos = HEADER_SIZE
    pos = _align(pos + h.function_count * function_header_size)
    pos = _align(pos + h.string_kind_count * 4)
    pos = _align(pos + h.identifier_count * 4)
    small_at = pos
    pos = _align(pos + h.string_count * 4)
    overflow_at = pos
    pos = _align(pos + h.overflow_string_count * 8)
    storage_at = pos
    storage_end = storage_at + h.string_storage_size
    if storage_end > len(data) or (h.file_length and storage_end > h.file_length):
        raise HermesFormatError("string storage runs past the end of the file")
    _check_string_kinds(data, h, HEADER_SIZE + _align(h.function_count * function_header_size))

    storage = data[storage_at:storage_end]
    out: list[str] = []
    for i in range(h.string_count):
        (entry,) = struct.unpack_from("<I", data, small_at + 4 * i)
        is_utf16 = entry & 1
        offset = (entry >> 1) & 0x7FFFFF
        length = entry >> 24
        if length == OVERFLOW_MARKER:
            if offset >= h.overflow_string_count:
                raise HermesFormatError(f"string {i} points past the overflow table")
            offset, length = struct.unpack_from("<II", data, overflow_at + 8 * offset)
        size = length * 2 if is_utf16 else length
        if offset + size > len(storage):
            raise HermesFormatError(f"string {i} runs past the string storage")
        raw = storage[offset : offset + size]
        out.append(raw.decode("utf-16-le", errors="replace") if is_utf16 else raw.decode("latin-1"))
    return out


def _check_string_kinds(data: bytes, h: HermesHeader, at: int) -> None:
    """The string-kind run lengths must add up to the string count: a cheap check that
    the section offsets are right."""
    if not h.string_kind_count:
        return
    total = 0
    for i in range(h.string_kind_count):
        (entry,) = struct.unpack_from("<I", data, at + 4 * i)
        total += entry & 0x7FFFFFFF
    if total != h.string_count:
        raise HermesFormatError("string kinds do not add up to the string count")


def printable_strings(data: bytes) -> list[str]:
    """Fallback for files the parser rejects: runs of printable ASCII."""
    return [m.group().decode("ascii") for m in _PRINTABLE.finditer(data)]


def hermes_strings(data: bytes) -> tuple[list[str], str]:
    """(strings, method) where method is 'string-table' or 'printable-scan'."""
    try:
        return read_strings(data), "string-table"
    except (HermesFormatError, struct.error):
        return printable_strings(data), "printable-scan"
