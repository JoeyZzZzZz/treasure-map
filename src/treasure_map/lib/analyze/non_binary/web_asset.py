# Copyright (C) 2026 JoeyZzZzZz
# SPDX-License-Identifier: Apache-2.0
"""WebAsset ingester: detect + ingest HTML/JS/CGI/PHP/etc. web asset files.

Detection: file extension in {html, htm, js, mjs, cgi, php, asp, aspx, jsp, jspx}, or a
single-stream .lzma / .xz file that unpacks to text carrying web markup (subtype "packed").
Ingestion: ordered regex extraction of HTTP endpoint references (fetch / axios / XHR /
ajax / form action / cgi_ref / literal path). Stores each endpoint path verbatim as
evidence (the firmware's OWN content; not generated). No AST parser, no new dependency.

A .cgi that begins with a shell shebang is claimed first by the shell_script
ingester (registry index 0) -- its command-injection view is the higher-value analysis.
web_asset covers pure web assets (html/js/templates) and non-shell CGI/PHP only.

A packed file is read as ONE asset: the record layout inside it is not parsed, so its rows name the
packed file and never a page inside it. Known boundaries: the walk skips files over 5 MiB, so a
larger pack is never seen; a valid .xz with stream padding or with several streams is refused as
trailing bytes; a cpio archive or a kernel image that carries web markup and does not start with
the ELF magic is read like any other pack; no other compression or archive format is unpacked.

ENDPOINT_RULES note: goform and cgi-bin are generic embedded-web-server conventions, not vendor
brands. Field extraction additionally recognises one SDK form-fill helper (nvram_char_to_ascii,
below): a matcher name kept because it is how such pages pre-fill an editable field.
"""

from __future__ import annotations

import re
import sqlite3
from collections.abc import Iterable
from pathlib import Path

from treasure_map.lib.analyze.non_binary.framework import (
    NonBinaryFile,
    NonBinaryIngester,
)

_WEB_EXTENSIONS = frozenset(
    {"html", "htm", "js", "mjs", "cgi", "php", "asp", "aspx", "jsp", "jspx"}
)

_EXT_NORMALIZE: dict[str, str] = {"htm": "html", "mjs": "js"}

# Ordered compiled endpoint-extraction rules. Group semantics by source:
#   fetch / ajax / cgi_ref / literal : group(1) = path
#   axios                             : group(1) = verb, group(2) = path
#   xhr                               : group(1) = method, group(2) = path
#   form                              : group(1) = attribute blob (post-processed below)
_RULES: list[tuple[str, re.Pattern[str]]] = [
    (
        "fetch",
        re.compile(r"""fetch\(\s*['"]([^'"]+)['"]""", re.IGNORECASE),
    ),
    (
        "axios",
        re.compile(
            r"""axios\.(get|post|put|delete|patch)\(\s*['"]([^'"]+)['"]""",
            re.IGNORECASE,
        ),
    ),
    (
        "xhr",
        re.compile(
            r"""\.open\(\s*['"]([A-Za-z]+)['"]\s*,\s*['"]([^'"]+)['"]""",
            re.IGNORECASE,
        ),
    ),
    (
        "ajax",
        re.compile(r"""url\s*:\s*['"]([^'"]+)['"]""", re.IGNORECASE),
    ),
    (
        "form",
        # [^>]* matches across newlines (character class, not .). Searched only up to the text's
        # last '>' (see _closed_end).
        re.compile(r"""<form\b([^>]*)>""", re.IGNORECASE),
    ),
    (
        "cgi_ref",
        re.compile(r"""(/cgi-bin/[A-Za-z0-9_.\-]+)"""),
    ),
    (
        "literal",
        re.compile(r"""['"](/(?:api|rest|goform|cgi-bin)/[^'"\s]*)['"]"""),
    ),
]

_FORM_ACTION_RE = re.compile(r"""\baction\s*=\s*['"]([^'"]+)['"]""", re.IGNORECASE)
_FORM_METHOD_RE = re.compile(r"""\bmethod\s*=\s*['"]([^'"]+)['"]""", re.IGNORECASE)

# A packed web asset: a compressed file whose content is the firmware's pages.
_PACKED_EXTENSIONS = frozenset({"lzma", "xz"})
_MAX_UNPACKED_BYTES = 32 * 1024 * 1024  # bounds the memory one small file can unpack into
_WEB_MARKER_RE = re.compile(r"<(?:form|input|script|html)", re.IGNORECASE)

# ── SaTC front-end surface: USER-EDITABLE form field names ────────────────────────────────
# A field name is collected only when it is EDITABLE; a hidden field counts only when a script fill
# of it is recognised. The name/type attributes sit before any value, so matching a tag up to its
# first '>' is enough even when the value carries a server-side <% %> template (which itself
# contains '>'). Field names are nvram-key-shaped ([A-Za-z0-9_]).
_NAME_ATTR_RE = re.compile(r"""\bname\s*=\s*['"]?([A-Za-z0-9_]+)""", re.IGNORECASE)
_TYPE_ATTR_RE = re.compile(r"""\btype\s*=\s*['"]?([A-Za-z]+)""", re.IGNORECASE)
_INPUT_TAG_RE = re.compile(r"""<input\b([^>]*)>""", re.IGNORECASE)
_TEXTAREA_TAG_RE = re.compile(r"""<textarea\b([^>]*)>""", re.IGNORECASE)
_SELECT_TAG_RE = re.compile(r"""<select\b([^>]*)>""", re.IGNORECASE)
# A JS assignment that WRITES a form field's value (the field is scripted, hence settable).
_JS_FORM_ASSIGN_RE = re.compile(r"""\bdocument\.form\.([A-Za-z0-9_]+)\.value\s*=""", re.IGNORECASE)
# The same write through the forms collection, document.forms[<index or name>].<field>.value = or
# +=, with no ']' or newline inside the brackets. It is read in two steps (_forms_assign_names):
# the opening, then the tail at the first ']' or newline after it.
_JS_FORMS_OPEN_RE = re.compile(r"""\bdocument\.forms\[""", re.IGNORECASE)
_JS_FORMS_TAIL_RE = re.compile(r"""\]\.([A-Za-z0-9_]+)\.value\s*\+?=(?!=)""", re.IGNORECASE)
_JS_FORMS_INDEX_END_RE = re.compile(r"""[\]\n]""")
# Any <object>.<name>.value write. Too wide alone: it counts only for the name of a hidden input.
_JS_VALUE_ASSIGN_RE = re.compile(r"""\.([A-Za-z0-9_]+)\.value\s*\+?=(?!=)""")
# An object literal that opens with a constant name and then a value: {name:'x', value:...}. A
# {name:...} with no value is often a menu item or a label, so it is not read as a field.
_JS_NAME_VALUE_RE = re.compile(
    r"""\{\s*(['"]?)name\1\s*:\s*(['"])([A-Za-z0-9_]+)\2\s*,\s*(['"]?)value\4\s*:"""
)
# A form-fill helper: nvram_char_to_ascii("area", "key") pre-populates a field from an nvram value —
# the 2nd argument names the key. Catches editable keys a hidden mirror field would otherwise hide.
_NVRAM_ASCII_RE = re.compile(
    r"""nvram_char_to_ascii\(\s*['"][^'"]*['"]\s*,\s*['"]([A-Za-z0-9_]+)['"]""",
    re.IGNORECASE,
)


# The <input> types the tag rule does not collect: a button or reset one only triggers an action,
# and a hidden one is taken as a read-only round-trip value unless a script fill of it is recognised
# (the script rules in _extract_form_fields). A submit / image input stays: it names a value the
# form sends. (A <button> tag is not read here at all.)
_NOT_ENTRY_INPUT_TYPES = frozenset({"hidden", "button", "reset"})


def _closed_end(text: str) -> int:
    """The end of the span a tag rule (``<tag``, any attributes, ``>``) can match in: just past
    the text's last '>'.

    Such a rule matches from a tag's start to the next '>', so a tag that starts after the last '>'
    can never match. Searching up to here gives the same matches, and keeps a text with many tags
    left open from being scanned to its end once per tag, which takes time in the square of its
    length."""
    return text.rfind(">") + 1


def _forms_assign_names(text: str) -> list[str]:
    """The field names ``document.forms[...].<name>.value`` is assigned to (= or +=), in order.

    The same matches as one pattern (the opening, anything but ']' or a newline, then the tail)
    searched left to right, read in two steps so that the time stays linear. One pattern would scan
    from every opening to the first ']' or newline after it and read the tail there, again for each
    opening that shares that end; here the end is found once for them all and its tail read once.
    """
    names: list[str] = []
    resume = 0  # a match consumes its text: an opening inside it is not tried
    index_end = -1  # the first ']' or newline at or after the latest opening
    failed_at = -1  # an index end whose tail did not match
    for opening in _JS_FORMS_OPEN_RE.finditer(text):
        if opening.start() < resume:
            continue
        if index_end < opening.end():
            found = _JS_FORMS_INDEX_END_RE.search(text, opening.end())
            if found is None:
                break  # no later opening has a ']' either
            index_end = found.start()
        if index_end == failed_at:
            continue
        tail = _JS_FORMS_TAIL_RE.match(text, index_end)
        if tail is None:
            failed_at = index_end
            continue
        names.append(tail.group(1))
        resume = tail.end()
    return names


def _extract_form_fields(text: str) -> list[tuple[str, str]]:
    """Extract (field_keyword, source_rule) pairs for USER-EDITABLE web form fields.

    Editable = a <textarea>/<select> (always user-entry), an <input> that is not hidden / button /
    reset, a JS form-value assignment (``document.form.<name>.value`` or
    ``document.forms[...].<name>.value``), an nvram_char_to_ascii form-fill, or a
    ``{name:'<name>', value:...}`` object literal. A ``<input type="hidden">`` is collected only
    when a script fill of it is recognised: one of those script rules names it, or the asset also
    writes ``.<name>.value`` through any object (js_hidden_fill). Otherwise it is taken as a
    read-only round-trip value (e.g. a firmware-version echo from nvram_get) and excluded, so a
    displayed-but-not-settable key stays out of the front-end surface.

    The rules run in order. The first five are deduped on (keyword, rule); each of the last three
    (the forms[...] assignment, js_hidden_fill, js_name_value) adds only names no earlier rule
    collected from this asset, so it never adds a second row for a field.

    Known boundaries. Under-count (web_settable may read likely / uncertain for a settable key,
    never "no"): a hidden field filled any other way (``getElementById(...).value =`` etc.) is
    excluded with the read-only ones; an object literal whose name is built by concatenation, is
    not the first member or is not followed by ``value`` is not read. Over-count: comments are not
    skipped, so a name in commented-out code is collected; js_hidden_fill does not check that the
    form is saved, so a name that only matches a back-end key (a query parameter, say) is collected
    too; and one packed asset may hold several pages, so a hidden input and the assignment that
    fills it may come from different pages.
    """
    out: list[tuple[str, str]] = []
    seen: set[tuple[str, str]] = set()

    def emit(keyword: str | None, rule: str) -> None:
        if not keyword:
            return
        pair = (keyword, rule)
        if pair in seen:
            return
        seen.add(pair)
        out.append(pair)

    def emit_new(keywords: Iterable[str], rule: str) -> None:
        """Emit only the names no earlier rule collected."""
        taken = {kw for kw, _rule in out}
        for kw in keywords:
            if kw not in taken:
                emit(kw, rule)

    closed = _closed_end(text)
    hidden: list[str] = []
    for attrs in _INPUT_TAG_RE.findall(text, 0, closed):
        tm = _TYPE_ATTR_RE.search(attrs)
        input_type = tm.group(1).lower() if tm else None
        nm = _NAME_ATTR_RE.search(attrs)
        if input_type == "hidden" and nm is not None:
            hidden.append(nm.group(1))
        if input_type in _NOT_ENTRY_INPUT_TYPES:
            continue  # not collected by its tag alone (see _NOT_ENTRY_INPUT_TYPES)
        emit(nm.group(1) if nm else None, "input")
    for attrs in _TEXTAREA_TAG_RE.findall(text, 0, closed):
        nm = _NAME_ATTR_RE.search(attrs)
        emit(nm.group(1) if nm else None, "textarea")
    for attrs in _SELECT_TAG_RE.findall(text, 0, closed):
        nm = _NAME_ATTR_RE.search(attrs)
        emit(nm.group(1) if nm else None, "select")
    for kw in _JS_FORM_ASSIGN_RE.findall(text):
        emit(kw, "js_assign")
    for kw in _NVRAM_ASCII_RE.findall(text):
        emit(kw, "nvram_ascii")
    emit_new(_forms_assign_names(text), "js_assign")
    filled = set(_JS_VALUE_ASSIGN_RE.findall(text))
    emit_new((kw for kw in hidden if kw in filled), "js_hidden_fill")
    emit_new((m.group(3) for m in _JS_NAME_VALUE_RE.finditer(text)), "js_name_value")
    return out


def _unpack_web_text(path: Path) -> str | None:
    """The text inside a packed web asset, or None when the file is not one.

    Claimed only when the whole file is ONE complete LZMA / XZ stream with nothing after it, it
    unpacks to at most ``_MAX_UNPACKED_BYTES``, the result is not an ELF, and its text carries web
    markup. Any failure to read or decompress is None: the file stays unclaimed.
    """
    try:
        import lzma  # an optional module of the Python build
    except ImportError:
        return None
    try:
        unpacker = lzma.LZMADecompressor(format=lzma.FORMAT_AUTO)
        data = unpacker.decompress(path.read_bytes(), max_length=_MAX_UNPACKED_BYTES + 1)
    except Exception:
        return None
    if len(data) > _MAX_UNPACKED_BYTES or not unpacker.eof or unpacker.unused_data:
        return None
    if data.startswith(b"\x7fELF"):
        return None
    text = data.decode("utf-8", errors="replace")
    return text if _WEB_MARKER_RE.search(text) else None


def _read_web_asset(f: NonBinaryFile) -> tuple[str, str] | None:
    """(subtype, text) if the file is a web asset, else None."""
    ext = f.name.rsplit(".", 1)[-1].lower() if "." in f.name else ""
    if ext in _PACKED_EXTENSIONS:
        unpacked = _unpack_web_text(f.path)
        return None if unpacked is None else ("packed", unpacked)
    if f.text is None or ext not in _WEB_EXTENSIONS:
        return None
    return _EXT_NORMALIZE.get(ext, ext), f.text


def _detect_web_asset(f: NonBinaryFile) -> str | None:
    """The web asset's subtype (its normalized extension, or "packed"), else None."""
    asset = _read_web_asset(f)
    return None if asset is None else asset[0]


def _ingest_web_asset(conn: sqlite3.Connection, file_id: int, f: NonBinaryFile) -> int:
    """Extract and insert web endpoint rows (relevant-only evidence).

    Stores the asset's OWN endpoint references verbatim -- never generates attack output.
    Deduplicates within file on path: specific rules precede the literal catch-all, so
    the first (most context-rich) match wins and literal never double-counts.
    """
    asset = _read_web_asset(f)
    if asset is None:
        return 0

    subtype, text = asset
    seen: set[str] = set()  # dedup on path; rule order ensures specific rules win
    rows: list[tuple[int, str, str | None, str, str]] = []

    closed = _closed_end(text)
    for source, pattern in _RULES:
        end = closed if source == "form" else len(text)
        for m in pattern.finditer(text, 0, end):
            method: str | None = None
            path: str | None = None

            if source == "axios":
                method = m.group(1).upper()
                path = m.group(2)
            elif source == "xhr":
                method = m.group(1).upper()
                path = m.group(2)
            elif source == "form":
                attrs = m.group(1)
                am = _FORM_ACTION_RE.search(attrs)
                if am is None:
                    continue
                path = am.group(1)
                mm = _FORM_METHOD_RE.search(attrs)
                method = mm.group(1).upper() if mm else None
            else:
                path = m.group(1)

            if not path:
                continue

            if path in seen:
                continue
            seen.add(path)

            rows.append((file_id, subtype, method, path, source))

    if rows:
        conn.executemany(
            """INSERT INTO web_endpoints
               (file_id, asset_type, method, path, source)
               VALUES (?, ?, ?, ?, ?)""",
            rows,
        )

    # SaTC front-end surface: user-editable form field names (a separate table; does not affect
    # the endpoint count this returns). _extract_form_fields collects an <input type=hidden> only
    # when a script fill of it is recognised, so a read-only round-trip field stays out.
    field_rows = [(file_id, kw, rule) for kw, rule in _extract_form_fields(text)]
    if field_rows:
        conn.executemany(
            """INSERT INTO web_form_fields (file_id, field_keyword, source_rule)
               VALUES (?, ?, ?)""",
            field_rows,
        )
    return len(rows)


WEB_ASSET_INGESTER = NonBinaryIngester(
    kind="web_asset",
    detect=_detect_web_asset,
    ingest=_ingest_web_asset,
)
