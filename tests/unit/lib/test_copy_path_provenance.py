# Copyright (C) 2026 JoeyZzZzZz
# SPDX-License-Identifier: Apache-2.0
"""The copy / path source facts (``copy_path_arg_provenance``): where a copy call's SOURCE and a
path call's path argument come from, and the one thing the read side may do with them — RAISE a
copy or path candidate whose own call carries a settable key, below every constant exit.

Covers, end to end on synthetic data: the read side's placement (never floating a proven-constant
candidate, never demoting one, raising an optimistic 'free'), its strict own-call scope (name AND
address, nothing without an address), its four read points (get_sink_provenance, explain, the
command line, the MCP tools), and the transport (the column, its migration, the ingest and the hunt
copying only a candidate's own record).
"""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Any

import pytest
from click.testing import CliRunner

from tests.unit.lib.test_analyzer import _bridged, _make_db
from tests.unit.lib.test_triage_controllability import _seed_cross, _seed_default
from treasure_map import mcp_app
from treasure_map.cli.run_commands import triage as triage_cmd
from treasure_map.lib.analyze.elf_inventory import ElfRecord
from treasure_map.lib.analyze.ghidra_ingest import ingest_ghidra_output
from treasure_map.lib.atlas.connection import open_atlas
from treasure_map.lib.atlas.models import InstanceRow
from treasure_map.lib.atlas.writer import add_instance, upsert_pattern
from treasure_map.lib.hunt.analyzer import run_analyzer
from treasure_map.lib.hunt.refs import _norm_offset, build_evidence_ref, callsite_offset_suffix
from treasure_map.lib.pattern.extractor_names import REGISTRY
from treasure_map.lib.pattern.sink_vocabulary import COPY, PATH_SINK_ARG, PATH_SINK_EXTRA_ARGS
from treasure_map.lib.query import explain_candidate, get_sink_provenance, triage
from treasure_map.lib.query.triage import _sort_atoms
from treasure_map.lib.storage.connection import open_db

_ENTRY = 0x401000
_RUN = "run_1"


def _ref(sink_class: str, sink_addr: int | None = None) -> str:
    """An evidence_ref the real ref machinery forges: per-callsite when ``sink_addr`` is given,
    function-level (no address) otherwise."""
    offset = _norm_offset(sink_addr, _ENTRY) if sink_addr is not None else None
    return build_evidence_ref(
        _RUN,
        suffix=callsite_offset_suffix(sink_class, offset),
        binary_sha256="deadbeef",
        address=hex(_ENTRY),
    )


def _getter(key: str, callee: str = "nvram_get") -> dict[str, Any]:
    """A call_return source: the value a getter hands back for ``key``."""
    return {
        "kind": "call_return",
        "callee": callee,
        "const_args": [key],
        "arg_count": 1,
        "has_unresolved_args": False,
    }


def _rec(sink: str, addr: int, prov: dict[str, Any], *, idx: int = 0, arg_idx: int = 1,
         role: str = "copy_src") -> dict[str, Any]:  # fmt: skip
    return {
        "arg_record_idx": idx,
        "sink": sink,
        "sink_addr": hex(addr),
        "arg_idx": arg_idx,
        "arg_role": role,
        "provenance": prov,
    }


_N = [0]


def _add(
    conn: sqlite3.Connection,
    *,
    sink: str,
    ref: str,
    records: list[dict[str, Any]] | None,
    blocking: str | None = None,
    source_kind: str = "unknown",
) -> None:
    """One copy / path candidate whose flow_evidence carries ``records`` (None: no field at all)."""
    _N[0] += 1
    sink_class = "copy" if sink in COPY else "path_sink"
    pattern = upsert_pattern(
        conn,
        source_class="unknown",
        sink_class=sink_class,
        call_sequence_shape="source->...->sink",
        structural_fingerprint=f"fp{_N[0]}",
        fingerprint_algo_version="callseq-v1",
    )
    ev: dict[str, Any] = {"source_kind": source_kind}
    if records is not None:
        ev["copy_path_arg_provenance"] = records
    add_instance(
        conn,
        InstanceRow(
            pattern_id=pattern,
            pseudocode_hash=f"h{_N[0]}",
            source_anchor=f"fn{_N[0]}",
            sink_anchor=sink,
            source_run_id=_RUN,
            reachability_status="unknown",
            blocking_mechanism=blocking,
            provenance_level="L0",
            evidence_ref=ref,
            scope_origin="intra",
            origin="unknown",
            flow_evidence=json.dumps(ev),
        ),
    )


def _atlas(tmp_path: Path) -> sqlite3.Connection:
    conn = open_atlas(tmp_path / "atlas.db")
    _seed_cross(conn)  # rpt_comment / wl_ssid / flt_rule_t are web-settable ('yes') in run_1
    return conn


def _readings(tmp_path: Path) -> dict[str, tuple[str, str]]:
    conn = open_atlas(tmp_path / "atlas.db")
    try:
        out = {}
        for c in triage(conn):
            d = c.dim("controllability")
            out[c.evidence_ref] = (d.state, d.value)
        return out
    finally:
        conn.close()


# ── the read side: placement ────────────────────────────────────────────────────────────────────


def test_a_length_proven_copy_with_a_settable_source_stays_constant(tmp_path: Path) -> None:
    """``strncpy(d, getter("<web key>"), 16)`` with a ``const_size`` length is still
    ``proven:constant``: a copy's danger is its length, and a settable source does not change it.
    The same call with no length proof is raised to ``proven:controllable`` (the record is live).

    MUTATION (verified RED): place the copy/path step above the constant exits."""
    conn = _atlas(tmp_path)
    rec = [_rec("strncpy", 0x401010, _getter("rpt_comment"))]
    bounded = _ref("copy", 0x401010)
    _add(conn, sink="strncpy", ref=bounded, records=rec, blocking="const_size")
    conn.close()
    assert _readings(tmp_path)[bounded] == ("proven", "constant")

    conn = open_atlas(tmp_path / "other.db")
    _seed_cross(conn)
    _add(conn, sink="strncpy", ref=_ref("copy", 0x401010), records=rec)
    conn.close()
    other = open_atlas(tmp_path / "other.db")
    try:
        d = triage(other)[0].dim("controllability")
    finally:
        other.close()
    assert (d.state, d.value) == ("proven", "controllable")


def test_a_record_with_no_key_does_not_unseat_a_length_proof(tmp_path: Path) -> None:
    """``memcpy(d, param_2, 16)`` with ``const_size`` stays ``proven:constant`` with its source
    record present: the record reaches no reader of the constant exits, so it cannot count as the
    'unsafe record' that would close the marker exit.

    MUTATION (verified RED): let the copy/path records count in has_unsafe_record."""
    conn = _atlas(tmp_path)
    ref = _ref("copy", 0x401010)
    _add(conn, sink="memcpy", ref=ref, blocking="const_size",
         records=[_rec("memcpy", 0x401010, {"kind": "param", "index": 2})])  # fmt: skip
    conn.close()
    assert _readings(tmp_path)[ref] == ("proven", "constant")


@pytest.mark.parametrize(
    ("sink", "prov"),
    [
        pytest.param(
            "memcpy",
            {"kind": "constant", "value": "lit", "value_kind": "string"},
            id="literal_source_param_length",
        ),  # fmt: skip
        pytest.param(
            "strcpy",
            {"kind": "constant", "value": "0x41a000", "value_kind": "address"},
            id="writable_global_source",
        ),  # fmt: skip
    ],
)
def test_a_constant_source_never_makes_a_copy_constant(
    tmp_path: Path, sink: str, prov: dict[str, Any]
) -> None:
    """``memcpy(d, "lit", param)`` and ``strcpy(d, &global)``: a constant source says nothing about
    the length, so neither reads ``constant`` — the reading is exactly the one without the record.

    MUTATION (verified RED): let the copy/path records reach the provenance constant exit."""
    conn = _atlas(tmp_path)
    with_rec, without = _ref("copy", 0x401010), _ref("copy", 0x401020)
    _add(conn, sink=sink, ref=with_rec, records=[_rec(sink, 0x401010, prov)])
    _add(conn, sink=sink, ref=without, records=None)
    conn.close()
    got = _readings(tmp_path)
    assert got[with_rec] == got[without]
    assert got[with_rec][1] != "constant"


def test_a_settable_key_raises_an_optimistic_free_reading(tmp_path: Path) -> None:
    """A copy whose text-level source reads ``free_string`` (today ``likely:free``) with a
    web-settable key in its own source record reads ``proven:controllable``; a path whose argument
    carries a router_defaults key read from nvram reads ``likely:controllable``.

    MUTATION (verified RED): place the copy/path step below the free_string fallback."""
    conn = _atlas(tmp_path)
    _seed_default(conn, "lan_dflt_key")
    copy_ref, path_ref = _ref("copy", 0x401010), _ref("path_sink", 0x401030)
    _add(conn, sink="memcpy", ref=copy_ref, source_kind="free_string",
         records=[_rec("memcpy", 0x401010, _getter("rpt_comment"))])  # fmt: skip
    _add(conn, sink="unlink", ref=path_ref, source_kind="free_string",
         records=[_rec("unlink", 0x401030, _getter("lan_dflt_key"), arg_idx=0,
                       role="path")])  # fmt: skip
    conn.close()
    got = _readings(tmp_path)
    assert got[copy_ref] == ("proven", "controllable")
    assert got[path_ref] == ("likely", "controllable")


# ── the read side: scope ────────────────────────────────────────────────────────────────────────


def test_only_the_call_whose_own_source_carries_the_key_is_raised(tmp_path: Path) -> None:
    """Two memcpy calls in one function, both records in each candidate's evidence (as if the whole
    function's list had been copied): only the call whose OWN source carries the settable key is
    raised; the other reads exactly as it does with no record.

    MUTATION (verified RED): scope the records by sink name alone -> both are raised."""
    conn = _atlas(tmp_path)
    both = [
        _rec("memcpy", 0x401010, _getter("rpt_comment"), idx=0),
        _rec("memcpy", 0x401020, {"kind": "param", "index": 1}, idx=1),
    ]
    keyed, plain, control = _ref("copy", 0x401010), _ref("copy", 0x401020), _ref("copy", 0x401040)
    _add(conn, sink="memcpy", ref=keyed, records=both)
    _add(conn, sink="memcpy", ref=plain, records=both)
    _add(conn, sink="memcpy", ref=control, records=None)
    conn.close()
    got = _readings(tmp_path)
    assert got[keyed] == ("proven", "controllable")
    assert got[plain] == got[control]


def test_a_candidate_without_a_callsite_address_gets_nothing(tmp_path: Path) -> None:
    """A function-level copy ref (no callsite address) whose evidence holds a memcpy record with a
    settable key: nothing is contributed, the reading is the one without the field.

    MUTATION (verified RED): fall back to the sink name when there is no address -> raised."""
    conn = _atlas(tmp_path)
    no_addr = _ref("copy")
    _add(conn, sink="memcpy", ref=no_addr,
         records=[_rec("memcpy", 0x401010, _getter("rpt_comment"))])  # fmt: skip
    conn.close()
    plain = open_atlas(tmp_path / "plain.db")
    _seed_cross(plain)
    _add(plain, sink="memcpy", ref=no_addr, records=None)
    plain.close()
    p = open_atlas(tmp_path / "plain.db")
    try:
        d = triage(p)[0].dim("controllability")
    finally:
        p.close()
    assert _readings(tmp_path)[no_addr] == (d.state, d.value)


@pytest.mark.parametrize(
    "prov",
    [
        pytest.param({"kind": "unresolved", "note": "arg_absent"}, id="unresolved"),
        pytest.param({"kind": "indirect_unresolved"}, id="indirect"),
        pytest.param({"kind": "param", "index": 1}, id="param"),
        pytest.param({"kind": "multiple"}, id="multiple"),
    ],
)
def test_a_source_that_names_no_key_changes_nothing(tmp_path: Path, prov: dict[str, Any]) -> None:
    """An untraced, parameter or multiple source: the reading is exactly the one without a record,
    whatever the text-level fallback is."""
    conn = _atlas(tmp_path)
    for i, kind in enumerate(("free_string", "unknown")):
        a, b = _ref("copy", 0x401100 + 0x20 * i), _ref("copy", 0x401110 + 0x20 * i)
        _add(conn, sink="memcpy", ref=a, source_kind=kind,
             records=[_rec("memcpy", 0x401100 + 0x20 * i, prov)])  # fmt: skip
        _add(conn, sink="memcpy", ref=b, source_kind=kind, records=None)
    conn.close()
    got = _readings(tmp_path)
    for i in range(2):
        assert got[_ref("copy", 0x401100 + 0x20 * i)] == got[_ref("copy", 0x401110 + 0x20 * i)]


# ── the read side: where a raised candidate's record is shown ───────────────────────────────────


def _visible_atlas(tmp_path: Path) -> tuple[Path, str, dict[str, Any]]:
    """A raised memcpy candidate whose evidence also holds a SIBLING call's record."""
    conn = _atlas(tmp_path)
    own = _rec("memcpy", 0x401010, _getter("rpt_comment"), idx=0)
    sibling = _rec("memcpy", 0x401020, _getter("wl_ssid"), idx=1)
    ref = _ref("copy", 0x401010)
    _add(conn, sink="memcpy", ref=ref, records=[own, sibling], source_kind="free_string")
    conn.close()
    return tmp_path / "atlas.db", ref, own


def test_get_sink_provenance_returns_the_own_record(tmp_path: Path) -> None:
    """A copy candidate's old list is empty; its own source record is returned in
    ``copy_path_records`` (and its sibling's is not), instead of ``no_sink_provenance``.

    MUTATION (verified RED): keep the early return on an empty sink_arg_provenance."""
    atlas, ref, own = _visible_atlas(tmp_path)
    conn = open_atlas(atlas)
    try:
        out = get_sink_provenance(conn, ref)
    finally:
        conn.close()
    assert out["found"] is True
    assert out["records"] == []
    assert [r["sink_addr"] for r in out["copy_path_records"]] == [own["sink_addr"]]
    assert out["copy_path_records"][0]["provenance"]["const_args"] == ["rpt_comment"]


def test_explain_carries_the_own_record_in_its_own_field(tmp_path: Path) -> None:
    """explain's ``copy_path_provenance_summary`` holds the raised candidate's own record only;
    ``sink_arg_provenance_summary`` keeps its shape (empty here).

    MUTATION (verified RED): leave the summary out of explain (an empty tuple)."""
    atlas, ref, own = _visible_atlas(tmp_path)
    conn = open_atlas(atlas)
    try:
        ex = explain_candidate(conn, ref)
    finally:
        conn.close()
    assert ex is not None
    assert ex.sink_arg_provenance_summary == ()
    assert [(s["sink"], s["sink_addr"], s["arg_role"], s["kind"])
            for s in ex.copy_path_provenance_summary] == [
        ("memcpy", own["sink_addr"], "copy_src", "call_return")
    ]  # fmt: skip


def test_the_command_line_explain_shows_the_own_record(tmp_path: Path) -> None:
    """``tmap triage <run> --explain <ref>`` prints the own record (text and JSON), not the
    sibling's.

    MUTATION (verified RED): drop the text block -> RED; drop the JSON key -> RED."""
    atlas, ref, own = _visible_atlas(tmp_path)
    res = CliRunner().invoke(triage_cmd, [_RUN, "--explain", ref, "--atlas", str(atlas)])
    assert res.exit_code == 0, res.output
    assert "copy/path source provenance" in res.output
    assert f"memcpy@{own['sink_addr']}" in res.output
    assert "memcpy@0x401020" not in res.output
    res = CliRunner().invoke(triage_cmd, [_RUN, "--explain", ref, "--atlas", str(atlas), "--json"])
    assert res.exit_code == 0, res.output
    data = json.loads(res.output)
    assert [s["sink_addr"] for s in data["copy_path_provenance_summary"]] == [own["sink_addr"]]


def test_the_mcp_tools_show_the_own_record(tmp_path: Path) -> None:
    """explain_candidate and get_sink_provenance, through the MCP tool layer, both carry the own
    record of a raised candidate.

    MUTATION (verified RED): drop the field from the explain answer the tool returns."""
    atlas, ref, own = _visible_atlas(tmp_path)
    tools = mcp_app.make_tools(atlas)
    ex = tools["explain_candidate"](evidence_ref=ref)
    assert [s["sink_addr"] for s in ex["copy_path_provenance_summary"]] == [own["sink_addr"]]
    prov = tools["get_sink_provenance"](evidence_ref=ref)
    assert [r["sink_addr"] for r in prov["copy_path_records"]] == [own["sink_addr"]]


# ── the registry: the source and path positions ─────────────────────────────────────────────────


def test_the_path_positions_skip_the_directory_descriptor() -> None:
    """openat / openat64 / unlinkat read their path at arg1 (arg0 is a directory descriptor),
    renameat at arg1 and arg3; every copy reads its source at arg1. The read side's path tables
    are the registry's.

    MUTATION (verified RED): register openat's path at arg0 (the descriptor)."""
    sp = REGISTRY.sink_path
    assert sp["openat"] == sp["openat64"] == sp["unlinkat"] == (1,)
    assert sp["renameat"] == (1, 3) and sp["rename"] == (0, 1) and sp["fopen"] == (0,)
    assert PATH_SINK_ARG == {n: p[0] for n, p in sp.items()}
    assert PATH_SINK_EXTRA_ARGS == {"rename": (1,), "renameat": (3,)}
    assert dict(REGISTRY.sink_copy) == dict.fromkeys(COPY, 1)


# ── the transport: column, migration, ingest, hunt ──────────────────────────────────────────────


def test_an_older_analysis_db_gains_the_column_and_the_ingest_writes_it(tmp_path: Path) -> None:
    """An analysis.db built before the column existed gets it on open, and the ingest stores a
    function's copy/path list beside (not inside) its sink_provenance.

    MUTATION (verified RED): drop the migration entry -> "no column named copy_path_provenance"."""
    db = tmp_path / "analysis.db"
    open_db(db).close()
    raw = sqlite3.connect(db)
    raw.execute("ALTER TABLE functions DROP COLUMN copy_path_provenance")
    raw.commit()
    raw.close()
    cmd = [{"sink_idx": 0, "sink": "system", "sink_addr": "0x1010", "arg_idx": 0,
            "provenance": {"kind": "param", "index": 0}}]  # fmt: skip
    cp = [_rec("memcpy", 0x1020, _getter("rpt_comment"))]
    sha = "a" * 64
    out = tmp_path / "out"
    out.mkdir()
    func = {"name": "fn", "address": "00001000", "size": 64, "callees": [],
            "pseudocode": "void fn(void) {}", "sink_provenance": cmd,
            "copy_path_provenance": cp}  # fmt: skip
    data = {"functions": [func], "imports": [], "exports": [], "strings": []}
    (out / f"svc_{sha[:8]}_ghidra.json").write_text(json.dumps(data))
    conn = open_db(db)
    try:
        conn.execute("INSERT INTO binaries (name, sha256) VALUES ('svc', ?)", (sha,))
        bid = conn.execute("SELECT id FROM binaries").fetchone()[0]
        rec = ElfRecord(path=tmp_path / "svc", name="svc", arch="x86:LE:64:default",
                        elf_type="exec", sha256=sha, size=1)  # fmt: skip
        ingest_ghidra_output(conn, out, [rec], {sha: bid})
        row = conn.execute("SELECT sink_provenance, copy_path_provenance FROM functions").fetchone()
    finally:
        conn.close()
    assert json.loads(row[0]) == cmd
    assert json.loads(row[1]) == cp


def _hunt(tmp_path: Path) -> dict[str, dict[str, Any]]:
    """Hunt one bridged function holding a system call, two memcpy calls and an unlink, whose
    stored copy/path list carries a record for every copy / path call; returns ref -> evidence."""
    pc = (
        "void Handler(char *a,char *b,int n) {\n"
        "  system(b);\n  memcpy(a,b,4);\n  memcpy(a,b,n);\n  unlink(b);\n}\n"
    )
    fn = _bridged(
        "Handler", 0x401000, pc, ["system", "memcpy", "unlink"], body=(0x401000, 0x401100),
        addr_of={"system": [0x401008], "memcpy": [0x401010, 0x401030], "unlink": [0x401040]},
    )  # fmt: skip
    db = _make_db(tmp_path, [{"name": "httpd", "funcs": [fn]}])
    cmd = [{"sink_idx": 0, "sink": "system", "sink_addr": "0x401008", "arg_idx": 0,
            "provenance": {"kind": "param", "index": 1}}]  # fmt: skip
    cp = [
        _rec("memcpy", 0x401010, _getter("rpt_comment"), idx=0),
        _rec("memcpy", 0x401030, {"kind": "param", "index": 1}, idx=1),
        _rec("unlink", 0x401040, {"kind": "param", "index": 1}, idx=2, arg_idx=0, role="path"),
    ]
    conn = sqlite3.connect(db)
    conn.execute(
        "UPDATE functions SET sink_provenance = ?, copy_path_provenance = ? WHERE name = ?",
        (json.dumps(cmd), json.dumps(cp), "Handler"),
    )
    conn.commit()
    conn.close()
    atlas = tmp_path / "atlas.db"
    run_analyzer(db, atlas, source_run_id="run_t")
    a = open_atlas(atlas)
    try:
        rows = a.execute(
            "SELECT evidence_ref, flow_evidence FROM instance WHERE source_anchor = 'Handler'"
        ).fetchall()
    finally:
        a.close()
    return {str(r[0]): json.loads(r[1]) for r in rows}


def test_the_hunt_copies_only_a_candidates_own_record(tmp_path: Path) -> None:
    """Each copy / path candidate carries exactly its own call's record; the command candidate in
    the same function keeps its sink_arg_provenance exactly as stored and gets no copy/path field.

    MUTATION (verified RED): copy the function's whole copy/path list onto each candidate; merge
    the copy/path records into the command candidate's sink_arg_provenance."""
    ev = _hunt(tmp_path)
    by_suffix = {ref.split("@", 1)[1]: e for ref, e in ev.items()}
    assert set(by_suffix) == {
        "cmd@0x000008",
        "copy@0x000010",
        "copy@0x000030",
        "path_sink@0x000040",
    }
    own = {s: [r["sink_addr"] for r in e.get("copy_path_arg_provenance", [])]
           for s, e in by_suffix.items()}  # fmt: skip
    assert own == {
        "cmd@0x000008": [],
        "copy@0x000010": ["0x401010"],
        "copy@0x000030": ["0x401030"],
        "path_sink@0x000040": ["0x401040"],
    }
    assert [r["sink"] for r in by_suffix["cmd@0x000008"]["sink_arg_provenance"]] == ["system"]


def test_a_candidate_with_no_address_gets_no_copy_path_field(tmp_path: Path) -> None:
    """A copy call the bridge cannot pin to an address (no token for it) degrades to a
    function-level ref, and the hunt writes no copy/path field on it.

    MUTATION (verified RED): match the records by sink name when there is no address."""
    pc = "void Lone(char *a,char *b) {\n  memcpy(a,b,4);\n}\n"
    fn = _bridged("Lone", 0x402000, pc, ["memcpy"], body=(0x402000, 0x402100), addr_of={})
    fn["call_tokens"] = [{"call_token": "other", "text_off": 0, "op_addr": "0x402004",
                          "opcode": 7}]  # fmt: skip
    db = _make_db(tmp_path, [{"name": "httpd", "funcs": [fn]}])
    conn = sqlite3.connect(db)
    conn.execute(
        "UPDATE functions SET copy_path_provenance = ? WHERE name = 'Lone'",
        (json.dumps([_rec("memcpy", 0x402010, _getter("rpt_comment"))]),),
    )
    conn.commit()
    conn.close()
    atlas = tmp_path / "atlas.db"
    run_analyzer(db, atlas, source_run_id="run_n")
    a = open_atlas(atlas)
    try:
        rows = a.execute(
            "SELECT evidence_ref, flow_evidence FROM instance WHERE source_anchor = 'Lone'"
        ).fetchall()
    finally:
        a.close()
    assert len(rows) == 1
    ref, fe = str(rows[0][0]), json.loads(rows[0][1])
    assert ref.endswith("@copy")
    assert "copy_path_arg_provenance" not in fe


def test_a_minted_out_of_body_anchor_gets_its_own_record_and_a_bare_claimant_none(
    tmp_path: Path,
) -> None:
    """Two functions reach one memcpy at 0x409020 outside their bodies. The lower entry (Inl) is
    minted the call's anchor and so names its address: it carries its OWN function's record for that
    call, which get_sink_provenance then shows; Late stays bare (no address) and carries none.

    MUTATION (verified RED): skip the record on minting -> Inl's anchor has none; take the record
    from the pending set by address alone -> the wrong function's record."""
    inl_pc = "void Inl(char *a,char *b,int n) {\n  memcpy(a,b,n);\n}\n"
    inl = _bridged(
        "Inl", 0x401000, inl_pc, ["memcpy"],
        body=(0x401000, 0x401100), addr_of={"memcpy": [0x409020]},
    )  # fmt: skip
    late = _bridged(
        "Late", 0x405000, "void Late(char *a,char *b) {\n  memcpy(a,b,8);\n}\n", ["memcpy"],
        body=(0x405000, 0x405100), addr_of={"memcpy": [0x409020]},
    )  # fmt: skip
    db = _make_db(tmp_path, [{"name": "httpd", "funcs": [inl, late]}])
    conn = sqlite3.connect(db)
    for name, key in (("Inl", "rpt_comment"), ("Late", "wl_ssid")):
        conn.execute(
            "UPDATE functions SET copy_path_provenance = ? WHERE name = ?",
            (json.dumps([_rec("memcpy", 0x409020, _getter(key))]), name),
        )
    conn.commit()
    conn.close()
    atlas = tmp_path / "atlas.db"
    run_analyzer(db, atlas, source_run_id="run_o")
    a = open_atlas(atlas)
    try:
        rows = {
            str(r[0]): (str(r[1]), json.loads(r[2]))
            for r in a.execute(
                "SELECT source_anchor, evidence_ref, flow_evidence FROM instance"
                " WHERE source_run_id = 'run_o'"
            )
        }
    finally:
        a.close()
    inl_ref, inl_ev = rows["Inl"]
    late_ref, late_ev = rows["Late"]
    assert inl_ref.endswith("00401000@copy@0x008020") and inl_ev["callsite_located"] is True
    assert [r["provenance"]["const_args"] for r in inl_ev["copy_path_arg_provenance"]] == [
        ["rpt_comment"]
    ]
    assert late_ref.endswith("00405000@copy")
    assert "copy_path_arg_provenance" not in late_ev
    # the read side, scoping by the minted ref's own address, finds that record
    a = open_atlas(atlas)
    try:
        shown = get_sink_provenance(a, inl_ref)
    finally:
        a.close()
    assert [r["sink_addr"] for r in shown["copy_path_records"]] == ["0x409020"]


def test_an_addressed_candidate_with_only_another_calls_record_reads_as_without(
    tmp_path: Path,
) -> None:
    """An addressed copy candidate whose evidence holds only another call's record (same sink, same
    function, a settable key): nothing is its own, so the reading is the one without the field.

    MUTATION (verified RED): fall back to every record when the candidate has none of its own."""
    conn = _atlas(tmp_path)
    mine, control = _ref("copy", 0x401010), _ref("copy", 0x401050)
    _add(conn, sink="memcpy", ref=mine,
         records=[_rec("memcpy", 0x401030, _getter("rpt_comment"))])  # fmt: skip
    _add(conn, sink="memcpy", ref=control, records=None)
    conn.close()
    got = _readings(tmp_path)
    assert got[mine] == got[control]
    assert got[mine][1] != "controllable"


def test_a_failed_copy_path_detector_leaves_a_length_proof_standing(tmp_path: Path) -> None:
    """A const_size copy whose function's copy/path detector threw stays proven:constant: those
    records only ever raise a candidate, so their absence is no reason to doubt a length proof.

    MUTATION (verified RED): map copy_path_provenance to controllability in _DETECTOR_DIMENSIONS."""
    conn = _atlas(tmp_path)
    ref = _ref("copy", 0x401010)
    pattern = upsert_pattern(conn, source_class="unknown", sink_class="copy",
                             call_sequence_shape="source->...->sink", structural_fingerprint="fpd",
                             fingerprint_algo_version="callseq-v1")  # fmt: skip
    ev = {"source_kind": "unknown", "detector_errors": ["copy_path_provenance"]}
    add_instance(conn, InstanceRow(
        pattern_id=pattern, pseudocode_hash="hd", source_anchor="fnd", sink_anchor="memcpy",
        source_run_id=_RUN, reachability_status="unknown", blocking_mechanism="const_size",
        provenance_level="L0", evidence_ref=ref, scope_origin="intra", origin="unknown",
        flow_evidence=json.dumps(ev)))  # fmt: skip
    conn.close()
    assert _readings(tmp_path)[ref] == ("proven", "constant")


def test_source_writability_names_the_key_of_the_own_record(tmp_path: Path) -> None:
    """A copy candidate raised on its own record's web-settable key shows that key as its nvram
    source and source_writability proven:web_settable; a length-proven copy with the same record
    shows the key too, stays proven:constant, and has the same sort atoms as without the record
    (source_writability does not enter the sort). A sibling call's record names nothing.

    MUTATION (verified RED): drop the copy/path fallback for the nvram key."""
    conn = _atlas(tmp_path)
    raised, bounded, plain = _ref("copy", 0x401010), _ref("copy", 0x401020), _ref("copy", 0x401030)
    bounded_plain, sibling = _ref("copy", 0x401040), _ref("copy", 0x401050)
    _add(
        conn, sink="memcpy", ref=raised, records=[_rec("memcpy", 0x401010, _getter("rpt_comment"))]
    )
    _add(conn, sink="memcpy", ref=bounded, blocking="const_size",
         records=[_rec("memcpy", 0x401020, _getter("rpt_comment"))])  # fmt: skip
    _add(conn, sink="memcpy", ref=plain, records=None)
    _add(conn, sink="memcpy", ref=bounded_plain, blocking="const_size", records=None)
    _add(conn, sink="memcpy", ref=sibling,
         records=[_rec("memcpy", 0x401090, _getter("rpt_comment"))])  # fmt: skip
    conn.close()
    conn = open_atlas(tmp_path / "atlas.db")
    try:
        cands = {c.evidence_ref: c for c in triage(conn)}
    finally:
        conn.close()

    def sw(ref: str) -> tuple[str, str]:
        d = cands[ref].dim("source_writability")
        return (d.state, d.value)

    assert cands[raised].nvram_source_key == "rpt_comment"
    assert sw(raised) == ("proven", "web_settable")
    assert sw(bounded) == ("proven", "web_settable")
    assert cands[bounded].dim("controllability").value == "constant"
    assert _sort_atoms(cands[bounded], None) == _sort_atoms(cands[bounded_plain], None)
    assert sw(plain) == sw(sibling) == ("excluded", "n/a")
    assert cands[sibling].nvram_source_key is None
