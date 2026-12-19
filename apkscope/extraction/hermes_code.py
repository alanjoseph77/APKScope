"""Which strings each Hermes function uses.

The string table alone says that "/api/tutor/chat" and "POST" exist somewhere in the
bundle, not that they belong together. Walking each function's bytecode and collecting
the string operands (LoadConstString, GetById names, ...) tells which strings are used by
the same function, and the CreateClosure family tells which function defines which. That
is enough to pair a path with its HTTP method and with the base URL in scope.

Only bytecode versions with a known opcode table are decoded (see hermes_opcodes.py).
Every function must decode to exactly its declared size, otherwise the map is not built.
"""

from __future__ import annotations

import logging
import struct
import time
from dataclasses import dataclass, field

from apkscope.extraction.hermes import HEADER_SIZE, HermesFormatError, _align, function_header_size, read_header
from apkscope.extraction.hermes_opcodes import OPCODES

log = logging.getLogger("apkscope.extraction")

OVERFLOWED_FLAG = 0x20
DECODE_TIME_LIMIT_SECONDS = 120.0
HTTP_METHOD_STRINGS = ("GET", "POST", "PUT", "PATCH", "DELETE")


@dataclass
class HermesCode:
    strings_by_func: list[frozenset[int]]
    parent: list[int]
    funcs_by_string: dict[int, list[int]] = field(default_factory=dict)

    def __post_init__(self) -> None:
        for fi, ids in enumerate(self.strings_by_func):
            for sid in ids:
                self.funcs_by_string.setdefault(sid, []).append(fi)

    def functions_using(self, string_id: int) -> list[int]:
        return self.funcs_by_string.get(string_id, [])

    def ancestors(self, fi: int) -> list[int]:
        """fi and the functions that define it, innermost first."""
        out, seen = [], set()
        while fi >= 0 and fi not in seen:
            seen.add(fi)
            out.append(fi)
            fi = self.parent[fi]
        return out


def _function_ranges(data: bytes, version: int, count: int, small: int) -> list[tuple[int, int]]:
    out = []
    for i in range(count):
        at = HEADER_SIZE + i * small
        w1, w2, w3 = struct.unpack_from("<III", data, at)
        flags = data[at + small - 1]
        if small == 16:
            offset, size = w1 & 0x1FFFFFF, w2 & 0x7FFF
            if flags & OVERFLOWED_FLAG:
                large = ((w3 & 0x1FFFFFF) << 16) | offset
                offset, size = struct.unpack_from("<I", data, large)[0], struct.unpack_from("<I", data, large + 8)[0]
        else:
            offset, size = w1 & 0x1FFFFFF, w2 & 0x3FFF
            if flags & OVERFLOWED_FLAG:
                large = (((w2 >> 14) & 0xFF) << 24) | offset
                offset, size = struct.unpack_from("<I", data, large)[0], struct.unpack_from("<I", data, large + 12)[0]
        out.append((offset, size))
    return out


class _Literals:
    """Object and array literals stored in side buffers (e.g. `{method: "POST"}`): their
    keys and string values count as strings used by the function that creates them."""

    def __init__(self, data: bytes, version: int, small: int):
        f = struct.unpack_from("<15I", data, 32)
        h = read_header(data)
        pos = HEADER_SIZE
        pos = _align(pos + h.function_count * small)
        pos = _align(pos + h.string_kind_count * 4)
        pos = _align(pos + h.identifier_count * 4)
        pos = _align(pos + h.string_count * 4)
        pos = _align(pos + h.overflow_string_count * 8)
        pos = _align(pos + h.string_storage_size)
        self.data = data
        self.v1 = version >= 97
        if self.v1:
            # literal values, object keys, object shape table (keyOffset u32, numProps u32)
            self.values = pos
            self.keys = _align(pos + f[12])
            self.shapes = _align(self.keys + f[13])
            self.shape_count = f[14]
            self.arrays = self.values
        else:
            # array buffer, object keys, object values
            self.arrays = pos
            self.keys = _align(pos + f[12])
            self.values = _align(self.keys + f[13])
            self.shape_count = 0

    def strings(self, at: int, count: int) -> list[int]:
        """String ids among `count` serialized literals starting at byte `at`."""
        data, out, got = self.data, [], 0
        while got < count and at < len(data):
            tag = data[at]
            if tag & 0x80:
                length = ((tag & 0x0F) << 8) | data[at + 1]
                at += 2
            else:
                length = tag & 0x0F
                at += 1
            kind = (tag & 0x70) >> 4
            if kind in (4, 5) or (kind == 6 and not self.v1):  # long, short, (v96) byte string
                size = {4: 4, 5: 2, 6: 1}[kind]
                for _ in range(length):
                    out.append(int.from_bytes(data[at : at + size], "little"))
                    at += size
            else:
                at += length * {3: 8, 7: 4}.get(kind, 0)  # number, integer; null/true/false/undefined
            got += length or 1
        return out

    def object(self, operands: list[int], name: str) -> list[int]:
        if self.v1:
            shape, val = (operands[2], operands[3]) if name.startswith("NewObjectWithBufferAndParent") else (operands[1], operands[2])
            if shape >= self.shape_count:
                return []
            key_off, n = struct.unpack_from("<II", self.data, self.shapes + 8 * shape)
            return self.strings(self.keys + key_off, n) + self.strings(self.values + val, n)
        n, key_off, val = operands[2], operands[3], operands[4]
        return self.strings(self.keys + key_off, n) + self.strings(self.values + val, n)

    def array(self, operands: list[int]) -> list[int]:
        return self.strings(self.arrays + operands[3], operands[2])


def build_code_map(data: bytes) -> HermesCode | None:
    """Per-function string ids and parent links, or None when the bytecode version has no
    known opcode table or does not decode cleanly."""
    try:
        h = read_header(data)
        table = OPCODES.get(h.version)
        if table is None:
            log.info("Hermes bytecode %s: no opcode table, HTTP methods stay unknown", h.version)
            return None
        small = function_header_size(data)
        ranges = _function_ranges(data, h.version, h.function_count, small)
        literals = _Literals(data, h.version, small)
    except (HermesFormatError, struct.error):
        return None

    lengths = [1 + sum(sizes) for _name, sizes, _s, _f in table]
    # Only opcodes with string or function operands need their operands read.
    interesting = {
        op: (name, sizes, s, f)
        for op, (name, sizes, s, f) in enumerate(table)
        if s or f or name.startswith(("NewObjectWithBuffer", "NewArrayWithBuffer"))
    }
    n_ops = len(table)
    started = time.monotonic()
    strings_by_func: list[frozenset[int]] = []
    parent = [-1] * len(ranges)
    end_of_data = len(data)
    for fi, (offset, size) in enumerate(ranges):
        end = offset + size
        if end > end_of_data:
            return None
        ids: set[int] = set()
        p = offset
        while p < end:
            op = data[p]
            if op >= n_ops:
                return None
            spec = interesting.get(op)
            if spec is not None:
                name, sizes, s_ops, f_ops = spec
                q = p + 1
                operands = []
                for sz in sizes:
                    operands.append(int.from_bytes(data[q : q + sz], "little"))
                    q += sz
                for k in s_ops:
                    ids.add(operands[k - 1])
                for k in f_ops:
                    child = operands[k - 1]
                    if 0 <= child < len(parent) and parent[child] == -1 and child != fi:
                        parent[child] = fi
                if name.startswith("NewObjectWithBuffer"):
                    ids.update(_safe(literals.object, operands, name))
                elif name.startswith("NewArrayWithBuffer"):
                    ids.update(_safe(literals.array, operands))
            p += lengths[op]
        if p != end:
            log.info("Hermes bytecode %s: function %d does not decode cleanly; skipping code map", h.version, fi)
            return None
        strings_by_func.append(frozenset(ids))
        if fi % 2000 == 0 and time.monotonic() - started > DECODE_TIME_LIMIT_SECONDS:
            log.warning("Hermes code map took over %.0fs; skipping it", DECODE_TIME_LIMIT_SECONDS)
            return None
    log.info("Hermes code map: %d functions decoded in %.1fs", len(ranges), time.monotonic() - started)
    return HermesCode(strings_by_func, parent)


def _safe(fn, *args) -> list[int]:
    try:
        return fn(*args)
    except (IndexError, struct.error):
        return []
