"""Small parsing helpers shared by the extractors: line numbers, string literals,
balanced argument lists and string concatenation."""

from __future__ import annotations

import bisect
import re

from apkscope.schemas import SourceLocation

SNIPPET_MAX = 200

_IDENT = re.compile(r"[A-Za-z_$][\w$.]*")


class LineIndex:
    def __init__(self, text: str):
        self.text = text
        self.starts = [0] + [m.end() for m in re.finditer("\n", text)]

    def line(self, pos: int) -> int:
        return bisect.bisect_right(self.starts, pos)

    def location(self, file: str, pos: int) -> SourceLocation:
        """file:line plus a snippet of at most SNIPPET_MAX chars around pos.

        Only a window around pos is searched for line ends: scanning a whole line made
        this quadratic on minified bundles, where one line can be megabytes long."""
        n = self.line(pos)
        half = SNIPPET_MAX // 2
        lo = max(self.starts[n - 1], pos - half)
        nl = self.text.find("\n", pos, pos + half)
        hi = nl if nl != -1 else min(len(self.text), pos + half)
        return SourceLocation(file=file, line=n, snippet=self.text[lo:hi].strip())


def matching_paren(text: str, open_pos: int, limit: int = 4000) -> int:
    """Index of the ')' that closes text[open_pos] == '(' (or -1), skipping strings."""
    depth = 0
    quote: str | None = None
    i = open_pos
    end = min(len(text), open_pos + limit)
    while i < end:
        ch = text[i]
        if quote:
            if ch == "\\":
                i += 2
                continue
            if ch == quote:
                quote = None
        elif ch in "\"'`":
            quote = ch
        elif ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
            if depth == 0:
                return i
        i += 1
    return -1


def split_top_level(expr: str, sep: str) -> list[str]:
    """Split on sep where it is not inside brackets or strings."""
    parts, depth, quote, buf = [], 0, None, []
    i = 0
    while i < len(expr):
        ch = expr[i]
        if quote:
            buf.append(ch)
            if ch == "\\" and i + 1 < len(expr):
                buf.append(expr[i + 1])
                i += 2
                continue
            if ch == quote:
                quote = None
        elif ch in "\"'`":
            quote = ch
            buf.append(ch)
        elif ch in "([{":
            depth += 1
            buf.append(ch)
        elif ch in ")]}":
            depth -= 1
            buf.append(ch)
        elif ch == sep and depth == 0:
            parts.append("".join(buf).strip())
            buf = []
        else:
            buf.append(ch)
        i += 1
    parts.append("".join(buf).strip())
    return parts


def call_args(text: str, open_pos: int) -> list[str] | None:
    close = matching_paren(text, open_pos)
    if close == -1:
        return None
    inner = text[open_pos + 1 : close]
    return split_top_level(inner, ",") if inner.strip() else []


def unquote(literal: str) -> str | None:
    literal = literal.strip()
    if len(literal) >= 2 and literal[0] == literal[-1] and literal[0] in "\"'`":
        body = literal[1:-1]
        if literal[0] == "`":
            body = re.sub(r"\$\{\s*([^}]*?)\s*\}", lambda m: "{" + _short(m.group(1)) + "}", body)
        return body.replace('\\"', '"').replace("\\'", "'").replace("\\/", "/")
    return None


def _short(expr: str) -> str:
    # `${encodeURIComponent(id)}` -> {id}, `${String(user.id)}` -> {id}
    inner = re.fullmatch(r"\s*[\w$.]+\s*\((.*)\)\s*", expr)
    if inner and inner.group(1).strip():
        expr = inner.group(1)
    m = _IDENT.search(expr)
    return _simple_name(m.group() if m else "")


def _simple_name(dotted: str) -> str:
    """`user.getId` -> `id`, `item.id` -> `id`, `BASE_URL` -> `BASE_URL`."""
    name = dotted.rsplit(".", 1)[-1]
    if re.match(r"get[A-Z]", name):
        name = name[3].lower() + name[4:]
    return name or "param"


def resolve_concat(expr: str, constants: dict[str, str] | None = None) -> tuple[str | None, bool]:
    """Turn `BASE_URL + "/users/" + id` into ("https://x/users/{id}", True).

    Returns (target, has_literal). Identifiers resolve through `constants` (by simple
    name) when possible and otherwise become {placeholders}.
    """
    constants = constants or {}
    out: list[str] = []
    has_literal = False
    for part in split_top_level(expr, "+"):
        lit = unquote(part)
        if lit is not None:
            out.append(lit)
            has_literal = True
            continue
        # String.valueOf(x), x.toString(), (String) x  → x
        inner = re.sub(r"^\(\s*[\w.]+\s*\)\s*", "", part)
        # encodeURIComponent(id), String(id), encodeURI(x) -> the argument
        wrapped = re.fullmatch(r"\s*(?:encodeURIComponent|encodeURI|String|Number|escape)\s*\((.+)\)\s*", inner)
        if wrapped:
            inner = wrapped.group(1).strip()
        inner = re.sub(r"^(?:java\.lang\.)?String\.valueOf\((.*)\)$", r"\1", inner)
        name_match = _IDENT.match(inner)
        raw_name = name_match.group().rsplit(".", 1)[-1] if name_match else ""
        name = _simple_name(name_match.group()) if name_match else ""
        if raw_name in constants:
            out.append(constants[raw_name])
            has_literal = True
        elif name in constants:
            out.append(constants[name])
            has_literal = True
        else:
            out.append("{" + (name or "param") + "}")
    if not has_literal:
        return None, False
    return "".join(out), True
