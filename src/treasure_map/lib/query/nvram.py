# Copyright (C) 2026 JoeyZzZzZz
# SPDX-License-Identifier: Apache-2.0
"""Read-side nvram key-flow query over the atlas nvram_key_flow table.

The table holds per-op nvram read/write facts flattened at hunt time; this reader assembles the
key GRAPH on read — "who writes / who reads this key" across binaries — with a three-tier honesty
contract so the agent never over-trusts a connection:

  exact     — key_kind='constant' AND key == the requested key. A concrete nvram string key is the
              same key everywhere it appears, so these connect exactly. Returned as writers/readers.
  template  — key_kind='parametric' whose printf/strcpy TEMPLATE (wl%d_ssid) the requested concrete
              key satisfies. A POSSIBLE match (the %d is unproven), surfaced SEPARATELY as
              template_matches and flagged match='template' — never folded into the exact set.
  unresolved— key_kind='unresolved' (key came from a caller; key is NULL). These could touch ANY
              key, so they are NEVER attributed to a concrete key here. They are not silently
              dropped: their presence sets completeness='may_be_incomplete' with an explicit note,
              so the agent knows this key's writers/readers may be incomplete.

Every entry carries binary + func + source_run_id so a cross-firmware atlas stays legible (the same
key name in two firmware runs is two device instances, tagged distinctly — the reader states facts,
it does not assert one firmware's writer feeds another's reader). A surfaced fact, never a verdict.
"""

from __future__ import annotations

import json
import re
import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from typing import Any

# One printf conversion specifier: flags, width, precision, length modifier, then the conversion
# char. Mirrors a subset of the C format grammar sufficient for nvram key templates.
_SPEC_RE = re.compile(r"%[-+ 0#]*\d*(?:\.\d+)?[hljztL]*([diouxXscp%])")

# Minimum count of fixed (non-specifier) characters a parametric template must carry to be a
# MEANINGFUL key pattern. Below this a "template" is only placeholders (%s, %s%s) or an opaque
# strcpy-built marker — it regex-matches ANY key, which is really "key completely unknown", not a
# known pattern. Such templates are treated as unresolved (see template_has_anchor).
_MIN_TEMPLATE_ANCHOR = 2


def template_has_anchor(template: str) -> bool:
    """True when a parametric template has a fixed-literal anchor (>= _MIN_TEMPLATE_ANCHOR
    non-specifier, non-space chars), so it can meaningfully constrain which concrete keys match.

    A template that is only conversion specifiers (``%s``, ``%s%s``) or an opaque strcpy-built
    marker (``<built:...>``) matches any string — it carries NO information about the key, so it is
    really "key completely unknown" and must be classified unresolved, never surfaced as a
    parametric that silently matches an arbitrary key (the honesty red line). ``wl%d_ssid`` keeps
    its ``wl``/``_ssid`` anchor and stays a real template.
    """
    if not isinstance(template, str) or "<built:" in template:
        return False
    fixed = _SPEC_RE.sub("", template)  # drop every %-specifier, leaving only the literal parts
    fixed = "".join(ch for ch in fixed if not ch.isspace())
    return len(fixed) >= _MIN_TEMPLATE_ANCHOR


def _template_to_regex(template: str) -> str | None:
    """Convert a printf-style nvram key template to a full-match regex, or None if it cannot be
    matched safely (an unknown specifier or the opaque ``<built:...>`` writer marker). Returning
    None means "cannot decide" — the honest choice is no match, never a coerced one.
    """
    if "<built:" in template:  # opaque strcpy-built key: not a decidable template
        return None
    out: list[str] = []
    i = 0
    n = len(template)
    while i < n:
        ch = template[i]
        if ch != "%":
            out.append(re.escape(ch))
            i += 1
            continue
        m = _SPEC_RE.match(template, i)
        if m is None:
            return None  # malformed / unsupported specifier -> cannot match safely
        conv = m.group(1)
        if conv == "%":
            out.append(re.escape("%"))
        elif conv in "diou":  # integer index (nvram indices) -> digits
            out.append(r"\d+")
        elif conv in "xX":  # hex
            out.append(r"[0-9a-fA-F]+")
        elif conv in "sp":  # string / pointer token -> any non-empty run
            out.append(r".+")
        elif conv == "c":  # single char
            out.append(r".")
        else:  # pragma: no cover - _SPEC_RE cannot capture other chars
            return None
        i = m.end()
    return "".join(out)


def _template_matches(template: str, key: str) -> bool:
    """True when a concrete key satisfies a parametric template (a possible, not exact, match).

    Defense-in-depth: an anchorless template (%s, %s%s, <built:*>) never matches — even if a stale
    row stored one as parametric (fresh hunts reclassify these to unresolved at flatten time)."""
    if not template_has_anchor(template):
        return False
    regex = _template_to_regex(template)
    if regex is None:
        return False
    try:
        return re.fullmatch(regex, key) is not None
    except re.error:  # pragma: no cover - regex is machine-built from a small grammar
        return False


def _parse_value_source(raw: str | None) -> dict[str, Any] | None:
    if not raw:
        return None
    try:
        data = json.loads(raw)
    except (ValueError, TypeError):
        return None
    return data if isinstance(data, dict) else None


def _entry(row: sqlite3.Row) -> dict[str, Any]:
    """One writer/reader entry: where the op lives + the write value source (controllability)."""
    entry: dict[str, Any] = {
        "binary": row["binary"],
        "func": row["func"],
        "api": row["api"],
        "op": row["op"],
        "source_run_id": row["source_run_id"],
    }
    via = row["via_wrapper"]
    if via:
        # An INDIRECT edge — the key was a literal at a thin-nvram-wrapper call site, resolved
        # one hop. func is the CALLER; it reads/writes the key THROUGH via_wrapper. Flagged so a
        # consumer never mistakes a one-hop indirect access for a direct call.
        entry["via_wrapper"] = via
        entry["indirect"] = True
    if row["op"] == "write":
        # value_source is the write-side controllability signal (param/call_return/constant/...).
        # For an indirect (via_wrapper) write the value lives inside the wrapper and is not resolved
        # here, so value_source is None — not a claim of "no source".
        entry["value_source"] = _parse_value_source(row["value_source"])
    return entry


# The standing coverage boundary of the key graph, stated on EVERY result so a consumer can never
# read an empty writers/readers list as "confirmed no one touches this key". The extractor only
# recognizes a DIRECT nvram_get/set call with a literal key; a key reached through a business
# wrapper (a helper that internally calls nvram_get/set and forwards a caller-supplied key) is NOT
# captured yet, and a dynamically-built key is a separate blind spot. This is the honesty red line
# a real audit exposed: a key showed empty readers while a wrapper read it into a shell command
# sink. Absence here means "no DIRECT call found", never "unused".
COVERAGE_NOTE = (
    "This key graph captures DIRECT nvram_get/set calls with a literal key, PLUS one-hop "
    "wrapper-indirect edges where the key was a literal at a thin-nvram-wrapper call site (each "
    "such edge is flagged via_wrapper). NOT captured: a wrapper key forwarded from the caller's "
    "own parameter (non-literal), deeper multi-hop wrapper nesting, and dynamic keys. Empty "
    "writers/readers means no such edge was found — it does NOT mean the key is unused; a "
    "non-literal or deeper wrapper path may still read or write it."
)


# The run whose evidence a web_settable reading may use, when the caller did not name one, and the
# run whose tables ``source_origin`` (triage) marks names by: set by ``run_scope`` around the
# reading of ONE candidate, so another firmware's front end can never make this one's key read
# user-settable, or mark its names. None (no scope) reads the whole atlas, as before.
_RUN_SCOPE: ContextVar[str | None] = ContextVar("web_settable_run", default=None)


@contextmanager
def run_scope(run_id: str | None) -> Iterator[None]:
    """Inside the block, ``_web_settable`` reads only ``run_id``'s front-end fields, back-end keys
    and router defaults, and ``source_origin`` (triage) marks a name only when ``run_id``'s own
    form fields or nvram defaults have it."""
    token = _RUN_SCOPE.set(run_id)
    try:
        yield
    finally:
        _RUN_SCOPE.reset(token)


def _scoped(run_id: str | None) -> tuple[str, tuple[str, ...]]:
    """(" AND source_run_id = ?", (run_id,)) — or nothing at all when unscoped."""
    return (" AND source_run_id = ?", (run_id,)) if run_id is not None else ("", ())


def _wl_normalize(key: str) -> str:
    """Collapse an indexed wireless-interface prefix (``wl0_`` / ``wl1_`` / ``wl%d_``) to the
    generic ``wl_`` the front-end templates use, so a back-end ``wl0_ssid`` can match a front-end
    ``wl_ssid``. A generic naming rule (aligned with the analyzer's ``wl%d_`` template concept), not
    a hardcoded key list; a key without that prefix is returned unchanged."""
    return re.sub(r"^wl\d+_", "wl_", key)


def _frontend_settable(conn: sqlite3.Connection, key: str, run_id: str | None = None) -> bool | str:
    """Is ``key`` an editable front-end form field (web_form_fields)? True/False/'uncertain'.

    ``uncertain`` when the front-end table is EMPTY (not collected) — NEVER False (a
    false-negative red line), OR when only a NAMING-VARIANT field exists (a front-end
    ``admin_user_form`` for a back-end ``admin_user``): a variant MIGHT be the editable mirror,
    so 'not settable' is not asserted. A hit is exact or via the generic wl-index normalization."""
    try:
        sql, args = _scoped(run_id)
        collected = (
            conn.execute(f"SELECT 1 FROM web_form_fields WHERE 1 = 1{sql} LIMIT 1", args).fetchone()  # noqa: S608
            is not None
        )
    except sqlite3.OperationalError:
        return "uncertain"  # table absent (older atlas / not collected) -> never 'not settable'
    if not collected:
        return "uncertain"  # front-end not collected -> unknown, never 'not settable'
    exact = conn.execute(
        f"SELECT 1 FROM web_form_fields WHERE field_keyword IN (?, ?){sql} LIMIT 1",  # noqa: S608
        (key, _wl_normalize(key), *args),
    ).fetchone()
    if exact is not None:
        return True
    # A naming-variant editable field (starts with ``key_`` — e.g. admin_user_form for
    # admin_user) may be the editable mirror; report uncertain, not False. GLOB '_' is literal
    # (only * ? [ are special) and nvram keys carry none of those, so the pattern is safe.
    #
    # The known collection gap, stated explicitly: a key whose editable field is a suffixed MIRROR
    #   (the form-input copy of the committed nvram key, e.g. admin_user_form for admin_user) lands
    #   here. A generic suffix normalization (like the wl-index _wl_normalize) would promote these
    #   to an exact match -> web_settable=yes; until then they stay 'uncertain', never a false
    #   'no'. A key with NO editable field at all (no name="key*" anywhere in the assets) is a true
    #   absence, not a mappable miss, and stays uncertain honestly.
    variant = conn.execute(
        f"SELECT 1 FROM web_form_fields WHERE field_keyword GLOB ?{sql} LIMIT 1",  # noqa: S608
        (key + "_*", *args),
    ).fetchone()
    return "uncertain" if variant is not None else False


def _frontend_evidence(
    conn: sqlite3.Connection, key: str, run_id: str | None = None
) -> list[dict[str, Any]]:
    """The web_form_fields rows backing a front-end match for ``key`` — the concrete evidence an
    agent drills into to CONFIRM the web reach or DEMOTE a keyword collision (``type`` etc. recur
    across assets). Each row carries the matched ``field_keyword`` + the ``source_asset`` it was
    seen in + the ``source_rule`` (input / textarea / select / …), tagged with ``match_kind``
    (``exact`` or ``naming_variant``). Exact + wl-normalized hits first; only when there is no exact
    hit are the naming-variant (``key_*``) mirrors returned. [] when the table is absent/empty or
    nothing matches. This is the SAME join ``_frontend_settable`` decides the verdict from — the
    verdict is unchanged; this only exposes the rows behind it so the agent judges collisions."""
    sql, args = _scoped(run_id)
    try:
        exact = conn.execute(
            "SELECT field_keyword, source_asset, source_rule, source_run_id FROM web_form_fields "
            f"WHERE field_keyword IN (?, ?){sql} "  # noqa: S608
            "ORDER BY source_run_id, source_asset, field_keyword, source_rule",
            (key, _wl_normalize(key), *args),
        ).fetchall()
    except sqlite3.OperationalError:
        return []  # table absent (older atlas / not collected)
    if exact:
        return [
            {
                "field_keyword": r["field_keyword"],
                "source_asset": r["source_asset"],
                "source_rule": r["source_rule"],
                "source_run_id": r["source_run_id"],
                "match_kind": "exact",
            }
            for r in exact
        ]
    variant = conn.execute(
        "SELECT field_keyword, source_asset, source_rule, source_run_id FROM web_form_fields "
        f"WHERE field_keyword GLOB ?{sql} "  # noqa: S608
        "ORDER BY source_run_id, source_asset, field_keyword, source_rule",
        (key + "_*", *args),
    ).fetchall()
    return [
        {
            "field_keyword": r["field_keyword"],
            "source_asset": r["source_asset"],
            "source_rule": r["source_rule"],
            "source_run_id": r["source_run_id"],
            "match_kind": "naming_variant",
        }
        for r in variant
    ]


def _backend_nvram_key(conn: sqlite3.Connection, key: str, run_id: str | None = None) -> bool | str:
    """Is ``key`` a back-end nvram op key — a constant key in nvram_key_flow, ANY binary, read or
    write? True / False / 'uncertain' ('uncertain' only when the table is absent, an older atlas).

    ALL binaries (not just the web server): a key the web server writes through a generic loop can
    be invisible in the httpd binary yet read by another daemon — the all-binary cross recovers it.
    A constant back-end key confirms this is a real nvram key, not a pure UI control."""
    sql, args = _scoped(run_id)
    try:
        hit = conn.execute(
            f"SELECT 1 FROM nvram_key_flow WHERE key_kind = 'constant' AND key = ?{sql} LIMIT 1",  # noqa: S608
            (key, *args),
        ).fetchone()
    except sqlite3.OperationalError:
        return "uncertain"
    return hit is not None


def _router_defaults_lookup(
    conn: sqlite3.Connection, key: str, run_id: str | None = None
) -> dict[str, Any]:
    """The legacy router_defaults membership fact, kept as an AUXILIARY reference field (not the
    primary web-settability judgement). Same three-state honesty as before (True / False /
    'uncertain'); a not-located table is 'uncertain', never False."""
    sql, args = _scoped(run_id)
    try:
        located = (
            conn.execute(f"SELECT 1 FROM nvram_defaults WHERE 1 = 1{sql} LIMIT 1", args).fetchone()  # noqa: S608
            is not None
        )
    except sqlite3.OperationalError:
        located = False
    if not located:
        return {"in_router_defaults": "uncertain", "reason": "router_defaults not located"}
    hit = conn.execute(
        f"SELECT default_value, flags, binary FROM nvram_defaults WHERE key = ?{sql} "  # noqa: S608
        "ORDER BY binary, default_value LIMIT 1",
        (key, *args),
    ).fetchone()
    if hit is not None:
        return {
            "in_router_defaults": True,
            "default_value": hit["default_value"],
            "flags": hit["flags"],
            "source": f"{hit['binary'] or '(binary not recorded)'} router_defaults",
        }
    incomplete = (
        conn.execute(
            f"SELECT 1 FROM nvram_defaults WHERE key IS NULL{sql} LIMIT 1",
            args,  # noqa: S608
        ).fetchone()
        is not None
    )
    if incomplete:
        return {"in_router_defaults": "uncertain", "reason": "router_defaults parse incomplete"}
    return {"in_router_defaults": False, "source": "router_defaults (located, complete)"}


def _web_settable(conn: sqlite3.Connection, key: str, run_id: str | None = None) -> dict[str, Any]:
    """Source-side web-settability by a SaTC front/back cross — is ``key`` editable via the web?

    Crosses the front-end editable form fields (web_form_fields) against the back-end nvram op
    keys (nvram_key_flow constant, ALL binaries). THREE-STATE ``web_settable`` — deliberately NO
    "no":
      "yes"       — front-end editable AND back-end nvram key: a real, PROVEN user-settable web key.
      "likely"    — NOT a proven cross, but the key is a ``router_defaults`` member. An
                    optimistic web-settable signal — most router_defaults keys are user-facing — but
                    the table also holds read-only internal defaults (cfgver / *_state / *_time),
                    so it is a LEAD, not proof. Ranked below "yes" everywhere it is consumed.
      "uncertain" — EVERYTHING ELSE (not a proven cross AND not a router_defaults member). NOT "no":
                    inferring "not settable" from a missing side is a false-negative — a truly
                    settable key written via a DYNAMIC-key op is absent from the constant back-end
                    set, and a front-end miss is not proof of read-only.
    The single failure direction is a MISSED promote (the candidate stays visible, iron-law-safe),
    NEVER a false one. "likely" only ever ADDS visibility over "uncertain"; it never demotes. The
    cross is direction-safe but possibly slightly WIDE (the all-binary cross may attribute a key to
    the web when another service is the real writer — a caveat, not a single-service). A surfaced
    fact only. RED LINE: the likely tier is a source-side MEMBERSHIP signal — never narrow it
    with a key-side filter (flags / write-side value / name), which would false-demote a real key.
    """
    run = run_id if run_id is not None else _RUN_SCOPE.get()
    frontend = _frontend_settable(conn, key, run)
    backend = _backend_nvram_key(conn, key, run)
    router = _router_defaults_lookup(conn, key, run)
    evidence = _frontend_evidence(conn, key, run)
    if frontend is True and backend is True:
        verdict = "yes"
        source = "front-end editable field x back-end nvram key (SaTC cross)"
    elif router.get("in_router_defaults") is True:
        verdict = "likely"
        source = (
            "not a proven SaTC cross, but a router_defaults member — LIKELY web-settable "
            "(optimistic membership signal, needs review: may also be a read-only internal default)"
        )
    else:
        verdict = "uncertain"
        source = (
            "not a proven web-settable key and not a router_defaults member — uncertain, NOT 'not "
            "settable' (a false-negative would be a red-line violation)"
        )
    return {
        "web_settable": verdict,
        "frontend": frontend,
        "backend": backend,
        "source": source,
        # The concrete web_form_fields rows behind the front-end match (field / asset / rule), so an
        # agent can drill in to confirm the web reach or demote a keyword collision. Empty when the
        # front end contributed nothing (a likely/uncertain verdict resting on router_defaults, or a
        # true absence). Evidence, never a verdict — the verdict above is unchanged by it.
        "evidence": evidence,
        "caveat": "all-binary back-end cross is direction-safe but may be slightly wide (another "
        "service could be the real writer of a web-editable-looking key)",
        "router_defaults": router,
    }


# The lists of a get_nvram_key_flow answer, paged together at one index.
NVRAM_LISTS = ("writers", "readers", "template_matches")


def get_nvram_key_flow(
    conn: sqlite3.Connection,
    key: str,
    *,
    run_id: str | None = None,
    limit: int | None = None,
    offset: int = 0,
) -> dict[str, Any]:
    """Assemble the cross-binary read/write graph for one concrete nvram key.

    ``run_id`` narrows every part of the answer to one firmware. Left out (the default), the graph
    spans every firmware in the atlas — deliberate, since a key's behaviour across devices is often
    the point, and each row names its own run so the result stays readable either way. Note what
    scoping does to ``completeness``: the unresolved-key count it rests on becomes "unresolved
    within THIS run", so the caveat reads as "this run's graph may be incomplete" rather than the
    atlas-wide one.

    Returns exact writers/readers (constant key match) and a separate flagged template_matches list
    (parametric templates the key satisfies). ``found`` is False only when nothing — exact or
    template — DIRECTLY references the key. Every result carries ``coverage`` (the standing
    boundary: direct calls only, wrapper-indirect not captured) and ``notes`` (the specific blind
    spots that apply). ``completeness`` is never a bare "complete": empty writers/readers or
    unresolved keys make it ``may_be_incomplete``, and even a populated graph is ``direct_only``
    because wrapper-indirect access is not resolved. Absence is NEVER "the key is unused". A fact,
    never a verdict.

    Paged when ``limit`` (or a non-zero ``offset``) is given: the three lists are cut at ONE shared
    index — ``limit`` rows of each from ``offset`` — each with its ``total_<list>``. Each list is
    in one total order (binary, function, row id). ``found``, ``match``, ``completeness`` and the
    notes are read from the whole lists, before the cut. Unpaged, the lists are whole, without the
    totals.
    """
    # One scope clause, applied to ALL THREE reads below. Narrowing only some of them would mix
    # this run's exact hits with another firmware's templates and unresolved count — a scoped answer
    # that is quietly not scoped.
    scope_sql = " AND source_run_id = ?" if run_id is not None else ""
    scope_args: tuple[str, ...] = (run_id,) if run_id is not None else ()

    exact_rows = conn.execute(
        "SELECT source_run_id, key, key_kind, binary, func, op, value_source, api, via_wrapper "
        "FROM nvram_key_flow WHERE key_kind = 'constant' AND key = ?"
        + scope_sql
        + " ORDER BY binary, func, id",
        (key, *scope_args),
    ).fetchall()
    writers = [_entry(r) for r in exact_rows if r["op"] == "write"]
    readers = [_entry(r) for r in exact_rows if r["op"] == "read"]

    param_rows = conn.execute(
        "SELECT source_run_id, key, key_kind, binary, func, op, value_source, api, via_wrapper "
        "FROM nvram_key_flow WHERE key_kind = 'parametric' AND key IS NOT NULL"
        + scope_sql
        + " ORDER BY binary, func, id",
        scope_args,
    ).fetchall()
    template_matches = [
        {**_entry(r), "template": r["key"], "match": "template"}
        for r in param_rows
        if _template_matches(r["key"], key)
    ]

    unresolved_count = int(
        conn.execute(
            "SELECT COUNT(*) FROM nvram_key_flow WHERE key_kind = 'unresolved'" + scope_sql,
            scope_args,
        ).fetchone()[0]
    )

    # match reflects the ACTUAL match state, never an unconditional "exact": a concrete (constant)
    # writer/reader is an exact connection; only template hits is a flagged possible match; neither
    # is "none" (found is False).
    if writers or readers:
        match_state = "exact"
    elif template_matches:
        match_state = "template"
    else:
        match_state = "none"
    # Honest incompleteness — two DISTINCT blind spots, never conflated into one cause:
    #  (1) wrapper-indirect: an empty writers/readers side is "no DIRECT call found", not proof of
    #      no consumer — a wrapper reading/writing this key is invisible to the extractor.
    #  (2) dynamic key: unresolved/dynamically-built keys could touch any key.
    notes: list[str] = []
    missing = [side for side, rows in (("writers", writers), ("readers", readers)) if not rows]
    if missing:
        notes.append(
            f"empty {' and '.join(missing)}: no DIRECT nvram_get/set(literal) call and no one-hop "
            "constant-key wrapper edge was found — but a wrapper path with a non-literal "
            "(caller-parameter) key or deeper nesting is NOT captured, so absence is NOT proof the "
            "key is unused"
        )
    if unresolved_count:
        notes.append(
            f"{unresolved_count} nvram ops have an unresolved/dynamically-built key "
            "(key_from_caller) and could touch any key — a SEPARATE blind spot from "
            "wrapper-indirect access above"
        )
    # completeness never claims a bare "complete": a populated direct graph is still only
    # 'direct_only' (wrapper-indirect unresolved); any applicable blind spot -> 'may_be_incomplete'.
    completeness = "may_be_incomplete" if notes else "direct_only"

    result: dict[str, Any] = {
        "key": key,
        "found": bool(writers or readers or template_matches),
        "match": match_state,
        "writers": writers,
        "readers": readers,
        "template_matches": template_matches,
        "unresolved_count": unresolved_count,
        # source-side writability by the SaTC front-end x back-end cross: is this a USER-EDITABLE
        # nvram key? A THREE-state fact ("yes" / "likely" / "uncertain") — there is no "no":
        # "likely" is a router_defaults-member signal, non-YES/likely is always uncertain,
        # never a "not settable" inferred from a missing side. router_defaults drives likely.
        "web_settable": _web_settable(conn, key, run_id),
        "coverage": COVERAGE_NOTE,
        "completeness": completeness,
        "notes": notes,
    }
    if limit is not None or offset:
        # The page cut, at one shared index. Written out here rather than shared with the other
        # paged readers: this module is hashed whole into the hunt code stamp, so importing a
        # helper would pull that helper's module into the stamp too.
        lo = max(0, offset)
        for name in NVRAM_LISTS:
            rows = result[name]
            result[f"total_{name}"] = len(rows)
            result[name] = rows[lo:] if limit is None else rows[lo : lo + max(0, limit)]
    return result
