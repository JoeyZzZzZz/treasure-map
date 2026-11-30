# Copyright (C) 2026 JoeyZzZzZz
# SPDX-License-Identifier: Apache-2.0
"""A command candidate forwarded through a thin wrapper reads its OWN provenance record.

The def-use pass records the call to a command wrapper ``W`` as a stand-in for the sink it forwards
to: the record's ``sink`` is the wrapped sink, its ``sink_addr`` the call to ``W``. A
``cmd_via_wrapper`` ref names that same call, so the record is the candidate's own — but the sink
address reader (``callsite_abs_addr``) answers None for every wrapper class by contract, and the
read side used to fall back to the function-level reading:

  * ``writer`` short-circuited to ``via_wrapper`` without looking at the record;
  * ``controllability`` read every call to the same sink in the function, so a sibling call's
    unresolved buffer kept a literal command from reading constant;
  * the explain summary and ``get_sink_provenance`` flagged no record as the candidate's own.

Only the command class gets the address back. A format / path wrapper has no record of its own, and
handing it an address would close the constant exit on records that were never about its call —
and, in ``writer``, read a recovered format-string record as a located writer. The tests pin both
directions, and that the readers outside the dimensions (the nvram key, ``source_origin``) keep the
reading they had.

Synthetic throughout: a generic service function, standard libc sinks, a generic wrapper name.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from treasure_map.lib.atlas.connection import open_atlas
from treasure_map.lib.atlas.models import InstanceRow
from treasure_map.lib.atlas.writer import add_instance, upsert_pattern
from treasure_map.lib.callsite_ref import wrapper_call_abs_addr
from treasure_map.lib.query.triage import (
    _dim_writer,
    clear_triage_cache,
    explain_candidate,
    get_sink_provenance,
    source_origin,
)

RUN = "run_w"
ENTRY = 0x00401000
FUNC = f"{ENTRY:08x}"
# Two calls to the wrapper in one function: A runs a literal command, B a built one.
OFF_A, OFF_B = 0x20, 0x80
ADDR_A, ADDR_B = hex(ENTRY + OFF_A), hex(ENTRY + OFF_B)
WRAP_A = f"{RUN}#aaaaaaaa:{FUNC}@cmd_via_wrapper@{hex(OFF_A)}"
WRAP_B = f"{RUN}#aaaaaaaa:{FUNC}@cmd_via_wrapper@{hex(OFF_B)}"
WRAPPED = {"flow_path": {"sink_via_wrapper": True, "wrapper": {"wrapped_sink": "system"}}}

_PID = [0]


def _rec(addr: str | None, provenance: dict[str, Any], sink: str = "system") -> dict[str, Any]:
    """One record as the def-use pass writes it for a wrapper call (``sink`` = the wrapped sink)."""
    rec: dict[str, Any] = {"sink": sink, "sink_idx": 0, "arg_idx": 0, "provenance": provenance}
    if addr is not None:
        rec["sink_addr"] = addr
    if sink == "system":
        rec["via_wrapper"] = "do_cmd"
    return rec


LITERAL = {"kind": "constant", "value": "/sbin/svc_ctl restart", "value_kind": "literal_string"}
# B builds its command from an nvram value: a dominating snprintf whose %s is nvram_get("svc_opt").
NVRAM_VARARG = {
    "pos": 3,
    "spec": "%s",
    "source": {"kind": "call_return", "callee": "nvram_get", "const_args": ["svc_opt"]},
}
BUILT = {
    "kind": "stack_buf",
    "nearest_dominating_writer": "snprintf@0x4010a0",
    "writers": [
        {
            "writer": "snprintf@0x4010a0",
            "dominates_sink": True,
            "fmt": "svc_ctl --opt %s",
            "varargs": [NVRAM_VARARG],
        }
    ],
}


def _atlas(tmp: Path, rows: list[tuple[str, str, str, dict[str, Any], str | None]]) -> Path:
    """An atlas holding ``rows`` = (evidence_ref, sink_anchor, sink_class, flow_evidence,
    blocking_mechanism), one function, one run."""
    path = tmp / "atlas.db"
    conn = open_atlas(path)
    for ref, anchor, sink_class, fe, blocking in rows:
        _PID[0] += 1
        pid = upsert_pattern(
            conn,
            source_class="external_input",
            sink_class=sink_class,
            call_sequence_shape=f"source->{sink_class}",
            structural_fingerprint=f"fp_w{_PID[0]}",
            fingerprint_algo_version="callseq-v1",
        )
        add_instance(
            conn,
            InstanceRow(
                pattern_id=pid,
                pseudocode_hash=f"h{_PID[0]}",
                source_anchor="FUN_svc",
                sink_anchor=anchor,
                source_run_id=RUN,
                reachability_status="unknown",
                blocking_mechanism=blocking,
                provenance_level="L0",
                evidence_ref=ref,
                scope_origin="intra",
                origin="custom",
                binary_path="/fw/root/usr/sbin/svc",
                flow_evidence=json.dumps(fe),
            ),
        )
    conn.commit()
    conn.close()
    return path


def _explain(atlas: Path, ref: str) -> Any:
    conn = open_atlas(atlas)
    try:
        clear_triage_cache()
        ex = explain_candidate(conn, ref, read_facts=False)
    finally:
        conn.close()
    assert ex is not None
    return ex


def _two_calls(tmp: Path) -> Path:
    """One function, two calls to ``do_cmd``: A a literal command (hunt marks its argument
    ``const_sink_arg``), B a command built from an nvram value. Both records in the one function's
    provenance, as the def-use pass stores them."""
    fe = {**WRAPPED, "sink_arg_provenance": [_rec(ADDR_A, LITERAL), _rec(ADDR_B, BUILT)]}
    return _atlas(
        tmp,
        [
            (WRAP_A, "system", "cmd", fe, "const_sink_arg"),
            (WRAP_B, "system", "cmd", fe, None),
        ],
    )


def _sv(ex: Any, name: str) -> tuple[str, str]:
    d = ex.candidate.dim(name)
    return d.state, d.value


# ── the dimensions read the candidate's own record ────────────────────────────────────────────


def test_each_wrapper_call_reads_its_own_record_not_its_siblings(tmp_path: Path) -> None:
    """A's literal command reads constant and its writer located off its own record; B's writer is
    located off ITS own dominating snprintf — neither reads the other's record.

    MUTATION (verified RED): give the dimensions ``callsite_abs_addr`` (None for a wrapper) instead
    of the own-record address -> A's writer short-circuits to via_wrapper and its controllability
    reads both calls by name, B's unresolved buffer keeping it from constant -> RED."""
    atlas = _two_calls(tmp_path)
    a = _explain(atlas, WRAP_A)
    assert _sv(a, "controllability") == ("proven", "constant")
    assert _sv(a, "writer") == ("proven", "located")
    assert a.candidate.dim("writer").source == "sink_arg_provenance (constant)"
    b = _explain(atlas, WRAP_B)
    assert _sv(b, "writer") == ("proven", "located")
    assert "snprintf@0x4010a0" in b.candidate.dim("writer").source


def test_a_wrapper_call_with_no_record_of_its_own_stays_via_wrapper(tmp_path: Path) -> None:
    """A command wrapper call the def-use pass left no record for — empty provenance, or records
    only for other calls — keeps ``via_wrapper``: it never falls back to reading another call's
    record as its writer.

    MUTATION (verified RED): drop the "no own record -> via_wrapper" condition in _dim_writer ->
    the sibling call's dominating writer reads as this call's ``located`` -> RED."""
    sibling_only = {**WRAPPED, "sink_arg_provenance": [_rec(ADDR_B, BUILT)]}
    empty = {**WRAPPED, "sink_arg_provenance": []}
    atlas = _atlas(
        tmp_path,
        [(WRAP_A, "system", "cmd", sibling_only, None)],
    )
    assert _sv(_explain(atlas, WRAP_A), "writer") == ("proven", "via_wrapper")
    (tmp_path / "e").mkdir()
    atlas = _atlas(tmp_path / "e", [(WRAP_A, "system", "cmd", empty, "const_sink_arg")])
    ex = _explain(atlas, WRAP_A)
    assert _sv(ex, "writer") == ("proven", "via_wrapper")
    # The empty-provenance barrier still holds: a constant marker with nothing traced is not proof.
    assert _sv(ex, "controllability") != ("proven", "constant")


def test_a_command_wrapper_ref_without_an_offset_never_reads_by_name(tmp_path: Path) -> None:
    """A ``cmd_via_wrapper`` ref with no offset names no call, so there is no own record to read:
    writer stays ``via_wrapper`` and controllability keeps the function-level reading — the
    sibling's dominating writer is never borrowed as this candidate's ``located``.

    MUTATION (verified RED): drop the "no own record -> via_wrapper" condition in _dim_writer -> the
    None address falls through to the by-name scope and borrows the sibling's writer -> RED."""
    bare = f"{RUN}#aaaaaaaa:{FUNC}@cmd_via_wrapper"
    fe = {**WRAPPED, "sink_arg_provenance": [_rec(ADDR_B, BUILT)]}
    ex = _explain(_atlas(tmp_path, [(bare, "system", "cmd", fe, None)]), bare)
    assert _sv(ex, "writer") == ("proven", "via_wrapper")
    assert _sv(ex, "controllability") == ("unknown", "unknown")


def test_a_wrapper_writer_with_no_sink_anchor_stays_via_wrapper() -> None:
    """A candidate with no sink anchor has no "own" record to name (own = anchored sink AND
    address), so a command wrapper with an address still reads ``via_wrapper`` rather than taking
    the unscoped reading every record would give.

    MUTATION (verified RED): drop the sink-anchor condition -> _writer_scoped_records returns every
    record for a missing anchor and the sibling's writer reads as ``located`` -> RED."""
    fe = {**WRAPPED, "sink_arg_provenance": [_rec(ADDR_B, BUILT)]}
    assert _dim_writer(fe, None, callsite_addr=ENTRY + OFF_A).value == "via_wrapper"


# ── format / path wrappers keep the reading they had (the class gate, two lines of defence) ────


FMT_REF = f"{RUN}#aaaaaaaa:{FUNC}@fmt_via_wrapper@{hex(OFF_A)}"
PATH_REF = f"{RUN}#aaaaaaaa:{FUNC}@path_via_wrapper@{hex(OFF_A)}"
# The hunt's recovered format-string record: constant, no sink_addr, the format alone (no varargs).
RECOVERED_FMT = _rec(
    None, {"kind": "constant", "value": "svc: %s", "value_kind": "literal_string"}, "vfprintf"
)


def test_a_format_wrapper_keeps_its_constant_reading_and_its_via_wrapper_writer(
    tmp_path: Path,
) -> None:
    """A format wrapper whose only record is the hunt's recovered format string (constant, no
    ``sink_addr``) reads exactly as before S2: controllability ``proven:constant`` off its marker,
    writer ``via_wrapper``. The format string being constant says nothing about the varargs, so it
    must never become a ``located`` writer.

    MUTATION (verified RED), one per line of defence:
      * let the own-record address reach the format class (the class gate in _own_record_addr
        widened to every ``*_via_wrapper``) -> guard (c) finds no own record and closes the
        constant exit -> controllability RED;
      * drop the "no own record -> via_wrapper" condition in _dim_writer -> the recovered format
        record reads as a located writer -> writer RED."""
    fe = {**WRAPPED, "sink_arg_provenance": [RECOVERED_FMT]}
    atlas = _atlas(tmp_path, [(FMT_REF, "vfprintf", "fmt_string", fe, "const_sink_arg")])
    ex = _explain(atlas, FMT_REF)
    assert _sv(ex, "controllability") == ("proven", "constant")
    assert _sv(ex, "writer") == ("proven", "via_wrapper")
    assert all("is_candidate_callsite" not in s for s in ex.sink_arg_provenance_summary)


def test_a_path_wrapper_keeps_via_wrapper(tmp_path: Path) -> None:
    """A path wrapper (no def-use record at all) keeps ``via_wrapper`` and no own-record flag."""
    fe = {**WRAPPED, "sink_arg_provenance": []}
    ex = _explain(_atlas(tmp_path, [(PATH_REF, "fopen", "path_sink", fe, None)]), PATH_REF)
    assert _sv(ex, "writer") == ("proven", "via_wrapper")
    assert all("is_candidate_callsite" not in s for s in ex.sink_arg_provenance_summary)


# ── the two own-record flags ──────────────────────────────────────────────────────────────────


def test_the_explain_summary_and_get_sink_provenance_flag_the_wrapper_call_record(
    tmp_path: Path,
) -> None:
    """Exactly one record carries ``is_candidate_callsite: true`` — the one at the call to the
    wrapper — in the explain summary and in get_sink_provenance alike.

    MUTATION (verified RED): flag with ``callsite_abs_addr`` (None for a wrapper) -> the key is
    omitted entirely -> RED (one mutation per flag site)."""
    atlas = _two_calls(tmp_path)
    want = hex(wrapper_call_abs_addr(WRAP_A) or 0)
    ex = _explain(atlas, WRAP_A)
    flagged = [s for s in ex.sink_arg_provenance_summary if s.get("is_candidate_callsite")]
    assert [s["sink_addr"] for s in flagged] == [want]
    assert len(ex.sink_arg_provenance_summary) == 2
    conn = open_atlas(atlas)
    try:
        sp = get_sink_provenance(conn, WRAP_A)
    finally:
        conn.close()
    marked = [r for r in sp["records"] if r.get("is_candidate_callsite")]
    assert [r["sink_addr"] for r in marked] == [want]
    assert sum(1 for r in sp["records"] if "is_candidate_callsite" in r) == 2


# ── the readers S2 does not touch keep the function-level address ─────────────────────────────


def test_the_nvram_key_and_source_origin_keep_the_reading_they_had(tmp_path: Path) -> None:
    """The nvram key behind source_writability, and ``source_origin`` in explain and in
    get_sink_provenance, are read with the ref's sink address as before — None for a wrapper, so
    the function-level reading: A still names B's ``svc_opt``. Changing these is not S2's to do.

    MUTATION (verified RED): read them with the own-record address too -> A's own record is a
    literal with no nvram read, the key and the origin disappear -> RED (one mutation per site)."""
    atlas = _two_calls(tmp_path)
    ex = _explain(atlas, WRAP_A)
    assert ex.candidate.nvram_source_key == "svc_opt"
    conn = open_atlas(atlas)
    try:
        baseline = source_origin(
            conn,
            {**WRAPPED, "sink_arg_provenance": [_rec(ADDR_A, LITERAL), _rec(ADDR_B, BUILT)]},
            sink_anchor="system",
            callsite_addr=None,
        )
        sp = get_sink_provenance(conn, WRAP_A)
    finally:
        conn.close()
    assert baseline is not None
    assert ex.source_origin == baseline
    assert sp["source_origin"] == baseline


@pytest.mark.parametrize("ref", [WRAP_A, WRAP_B])
def test_the_wrapper_call_address_is_the_record_address(ref: str) -> None:
    """The fixture's premise, checked: each ref names the call its record sits at."""
    assert hex(wrapper_call_abs_addr(ref) or 0) == (ADDR_A if ref == WRAP_A else ADDR_B)
